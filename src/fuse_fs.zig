//! libfuse operation handlers: path resolution policy, read hydration,
//! write-through cache fill, daemon `State` lifecycle, and the background
//! discovery/cull loops.
const std = @import("std");
const sys = @import("sys.zig");
const fuse = @import("c.zig").c;
const c = fuse;
const piece = @import("piece.zig");
const proto = @import("proto.zig");
const store_mod = @import("store.zig");
const discover = @import("discover.zig");
const peer = @import("peer.zig");
const cull = @import("cull.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const handover = @import("handover.zig");

pub const State = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    store: store_mod.Store,
    catalog: discover.Catalog,
    server: peer.Server,
    direct_io: bool,
    /// Suspend-inclusive monotonic (`CLOCK_BOOTTIME`) start stamp for `uptime_s` in `status.json`.
    start_secs: i64,
    running: std.atomic.Value(bool) = .init(true),
    /// Background workers spawned in `ll_init` (post-`fork` daemonization; earlier threads die on fork).
    workers: std.ArrayList(std.Thread) = .empty,
    mountpoint: []const u8 = "",
    allow_other: bool = false,
    detach: bool = false,
    log_level: std.log.Level = .info,
    listen_port: u16 = 0,
    fuse_fd: c_int = -1,
    /// Self-pipe waking `ioRead` on SIGUSR2 handover (`fuse_session_exit` only sets a flag). CLOEXEC.
    wakeup_r: c_int = -1,
    wakeup_w: c_int = -1,
    /// True when `fuse_fd` is `O_NONBLOCK` so `ioRead` reads in 1 syscall and polls only on `EAGAIN`.
    fuse_nonblock: bool = false,
    /// Set by SIGUSR2: exit session loop without unmounting for `execHandover`.
    handover_asked: std.atomic.Value(bool) = .init(false),
    /// Verbatim kernel `FUSE_INIT` wire payload (`captureInit`), replayed on handover (`replayInit`).
    /// Written once before any reader thread observes `init_len != 0`.
    init_raw: [handover.init_max]u8 = undefined,
    init_len: std.atomic.Value(usize) = .init(0),
    /// Set by `ll_init`: proof that a replayed INIT was accepted.
    init_seen: std.atomic.Value(bool) = .init(false),
    /// Set during synthetic handover `FUSE_INIT` replay to drop libfuse's duplicate reply.
    swallow_reply: std.atomic.Value(bool) = .init(false),
    /// Owned low-level mount tables (`nodes`/`paths`: ino <-> mount-relative path with
    /// `nlookup` refcount; `opens`: fh -> path). Owned here so handover can serialize them.
    nodes_mu: std.Io.Mutex = .init,
    nodes: std.AutoHashMapUnmanaged(u64, Node) = .empty,
    paths: std.StringHashMapUnmanaged(u64) = .empty,
    opens: std.AutoHashMapUnmanaged(u64, []u8) = .empty,
    next_ino: u64 = 2,
    next_fh: u64 = 1,
    /// Handshake token from `update.req`, acked once the new image serves.
    update_token: ?[]const u8 = null,
    /// Reusable FUSE read reply slots (`claimReadBuf`); `read_taken` bitmask owns each slot
    /// for race-free lazy allocation.
    read_taken: std.atomic.Value(u16) = .init(0),
    read_bufs: [read_slots]?[]u8 = @splat(null),
    /// Set by `deinit` if a stuck peer handler outlived the drain so `teardownMount` does not free `State`.
    leaked: bool = false,

    /// `path` is owned here and aliased as the `paths` key.
    const Node = struct { path: []u8, nlookup: u64 };

    /// Initializes `Store`, `Catalog`, and `peer.Server` (aliasing `self.store`).
    /// Pair with `deinit`; heap callers `gpa.destroy` only when `!self.leaked`.
    pub fn init(
        self: *State,
        gpa: std.mem.Allocator,
        io: std.Io,
        origin: []const u8,
        cache: []const u8,
        piece_size: u32,
        water: cull.Water,
        id: []const u8,
        addrs: []const proto.LeaseAddr,
        local_ips: []const []const u8,
        seeds: []const proto.LeaseAddr,
        psk: []const u8,
        direct_io: bool,
    ) void {
        self.* = .{
            .gpa = gpa,
            .io = io,
            .store = store_mod.Store.init(gpa, io, origin, cache, piece_size),
            .catalog = discover.Catalog.init(gpa, io, origin, id, addrs, local_ips, seeds),
            .server = .{
                .gpa = gpa,
                .io = io,
                .psk = psk,
                .store = &self.store,
            },
            .direct_io = direct_io,
            .start_secs = sys.bootSec(io),
        };
        self.store.water = water;
    }

    /// Installs the captured `FUSE_INIT` request for an inherited connection; refuses empty/oversized payloads.
    pub fn setInitRequest(self: *State, msg: []const u8) !void {
        if (msg.len == 0 or msg.len > self.init_raw.len) return error.BadInitRequest;
        @memcpy(self.init_raw[0..msg.len], msg);
        self.init_len.store(msg.len, .release);
    }

    test "setInitRequest stores the request and refuses empty or oversized ones" {
        var st: State = undefined;
        st.init(std.testing.allocator, std.testing.io, "/nonexistent-origin", "/nonexistent-cache", 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
        defer st.deinit();
        try std.testing.expectEqual(@as(usize, 0), st.init_len.load(.acquire));
        try std.testing.expectError(error.BadInitRequest, st.setInitRequest(""));
        var big: [handover.init_max + 1]u8 = @splat(0x61);
        try std.testing.expectError(error.BadInitRequest, st.setInitRequest(&big));
        try std.testing.expectEqual(@as(usize, 0), st.init_len.load(.acquire));
        try st.setInitRequest("INITPAYLOAD");
        try std.testing.expectEqual(@as(usize, 11), st.init_len.load(.acquire));
        try std.testing.expectEqualStrings("INITPAYLOAD", st.init_raw[0..11]);
        // A second install replaces wholesale; a shorter replay must not
        // leave a tail of the first request readable past init_len.
        try st.setInitRequest("NEW");
        try std.testing.expectEqual(@as(usize, 3), st.init_len.load(.acquire));
        try std.testing.expectEqualStrings("NEW", st.init_raw[0..3]);
        // Exactly init_max fits.
        var exact: [handover.init_max]u8 = @splat(0x62);
        try st.setInitRequest(&exact);
        try std.testing.expectEqual(@as(usize, handover.init_max), st.init_len.load(.acquire));
    }

    fn spawnWorkers(self: *State) void {
        // Reserve before spawning so an append OOM cannot strand a worker unjoined.
        self.workers.ensureTotalCapacity(self.gpa, 3) catch {
            std.log.err("cannot allocate worker registry; peer http, discovery, and culling disabled", .{});
            return;
        };
        self.spawnWorker(peer.Server.serve, .{&self.server}, "peer http");
        self.spawnWorker(discLoop, .{self}, "discovery");
        self.spawnWorker(cullLoop, .{self}, "cull");
    }

    fn spawnWorker(self: *State, comptime f: anytype, args: anytype, what: []const u8) void {
        const t = std.Thread.spawn(.{}, f, args) catch |err| {
            // Degrade to serving through the origin only, but name the loss.
            std.log.err("spawn {s} thread: {t}", .{ what, err });
            return;
        };
        // Capacity pre-reserved above, so append cannot fail.
        self.workers.appendAssumeCapacity(t);
    }

    /// Shutdown sequence: stop workers/acceptors, join background threads, drain
    /// in-flight handlers (up to 40s), then free resources. If a handler outlives
    /// the drain, sets `leaked = true` and leaks `State` (matching `Store.deinit`).
    pub fn deinit(self: *State) void {
        self.running.store(false, .release);
        self.server.stop();
        // Joining HTTP accept threads prevents new handlers before draining (handlers have 30s timeouts).
        for (self.workers.items) |t| t.join();
        self.workers.deinit(self.gpa);
        var waited: u32 = 0;
        while (self.server.isBusy() and waited < 400) : (waited += 1) {
            sys.sleepMs(self.io, 100);
        }
        if (self.server.isBusy()) {
            // Stuck handler (e.g. stalled peer sink or hung NFS): leak state until process exit.
            self.leaked = true;
            std.log.warn("shutdown: peer handler still inflight after drain; leaking mount state", .{});
            return;
        }
        self.store.deinit();
        self.catalog.deinit();
        var n_it = self.nodes.iterator();
        while (n_it.next()) |e| self.gpa.free(e.value_ptr.path);
        self.nodes.deinit(self.gpa);
        self.paths.deinit(self.gpa);
        var o_it = self.opens.iterator();
        while (o_it.next()) |e| self.gpa.free(e.value_ptr.*);
        self.opens.deinit(self.gpa);
        for (self.read_bufs) |slot| {
            if (slot) |b| self.gpa.free(b);
        }
        if (self.update_token) |t| self.gpa.free(t);
        if (self.wakeup_r >= 0) sys.close(self.wakeup_r);
        if (self.wakeup_w >= 0) sys.close(self.wakeup_w);
        self.wakeup_r = -1;
        self.wakeup_w = -1;
    }
};

/// Active request's `State` (set per low-level op from `fuse_req_userdata`) so `mf_*` stay testable.
threadlocal var tls_state: ?*State = null;

fn statePtr() *State {
    return tls_state.?;
}

fn cPath(p: [*c]const u8) []const u8 {
    if (p == null) return "";
    return std.mem.span(p);
}

/// Maps `""`/`"/"` to `""`; strips leading `'/'` and validates via `proto.relOk`, else null.
fn relFromFuse(path: []const u8) ?[]const u8 {
    if (path.len == 0 or std.mem.eql(u8, path, "/")) return "";
    const rel = if (path[0] == '/') path[1..] else path;
    return if (proto.relOk(rel)) rel else null;
}

fn isCluster(path: []const u8) bool {
    const rel = if (path.len > 0 and path[0] == '/') path[1..] else path;
    return proto.relIsCluster(rel);
}

/// Unified handler path gate: denies `.cluster` with `cluster_rc` (ENOENT for lookup,
/// EPERM for mutation) and invalid/traversal paths with `-EPERM`. Returns 0 with `rel` set.
fn resolveRel(p: []const u8, cluster_rc: c_int, rel: *[]const u8) c_int {
    if (isCluster(p)) return cluster_rc;
    rel.* = relFromFuse(p) orelse return -c.EPERM;
    return 0;
}

/// Strips setuid/setgid/sticky bits from client create/mkdir/chmod modes so mount
/// writers cannot plant privileged executables owned by the daemon uid.
fn clientCreateMode(mode: fuse.mode_t) fuse.mode_t {
    return mode & 0o777;
}

test "mf_create honors O_EXCL at the origin and keeps the legacy truncate" {
    // Caller `O_EXCL` reaches origin via `fiFlags` (offset 0 of `fuse_file_info`),
    // returning EEXIST instead of truncating an existing file.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-excl");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-excl");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    st.mountpoint = "/models";
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    tls_state = &st;
    defer tls_state = null;

    // Mount-relative NUL-terminated path (`relFromFuse` strips leading `/`).
    var rel_buf: [64:0]u8 = undefined;
    const rel = try std.mem.printSentinel(&rel_buf, "/excl.bin", .{}, 0);

    // Opaque `fuse_file_info`: first int32 is the `flags` field.
    var fi_buf: [64]u8 align(8) = undefined;
    const fi: ?*fuse.fuse_file_info = @ptrCast(&fi_buf);

    @memset(&fi_buf, 0);
    std.mem.writeInt(
        i32,
        fi_buf[0..4],
        c.O_CREAT | c.O_EXCL | c.O_WRONLY,
        .little,
    );

    // First exclusive create succeeds and lands the mode.
    try std.testing.expectEqual(@as(c_int, 0), mf_create(rel.ptr, 0o644, fi));
    var sb: c.struct_stat = undefined;
    var zb: [256]u8 = undefined;
    var pb: [256]u8 = undefined;
    const zp = try sys.toZ(&zb, try std.mem.print(&pb, "{s}/excl.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(zp, &sb));
    try std.testing.expectEqual(@as(c_uint, 0o644), @as(c_uint, @intCast(sb.st_mode & 0o7777)));

    // A second exclusive create fails EEXIST instead of truncating, and the
    // first creator's bytes survive.
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(zp, "keep"));
    try std.testing.expectEqual(@as(c_int, -c.EEXIST), mf_create(rel.ptr, 0o644, fi));
    var rb: [4]u8 = undefined;
    try std.testing.expectEqualStrings("keep", try sys.readFileBuf(&rb, zp));

    // Without O_EXCL the historical truncate-on-create still applies.
    @memset(&fi_buf, 0);
    std.mem.writeInt(
        i32,
        fi_buf[0..4],
        c.O_CREAT | c.O_WRONLY,
        .little,
    );
    try std.testing.expectEqual(@as(c_int, 0), mf_create(rel.ptr, 0o644, fi));
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(zp, &sb));
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @intCast(sb.st_size)));

    // fi null (no flags reachable) keeps the legacy truncate too.
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(zp, "keep"));
    try std.testing.expectEqual(@as(c_int, 0), mf_create(rel.ptr, 0o644, null));
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(zp, &sb));
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @intCast(sb.st_size)));
}

test "mf_create replayed without intervening bytes keeps the one-create entry" {
    // FUSE create replay on an unchanged empty file keeps the live entry and generations;
    // a create after intervening writes still truncates and replaces the entry.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-create-twice");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-create-twice");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    st.mountpoint = "/models";
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    tls_state = &st;
    defer tls_state = null;

    var rel_buf: [64:0]u8 = undefined;
    const rel = try std.mem.printSentinel(&rel_buf, "/twice.bin", .{}, 0);
    var fi_buf: [64]u8 align(8) = undefined;
    const fi: ?*fuse.fuse_file_info = @ptrCast(&fi_buf);
    @memset(&fi_buf, 0);
    std.mem.writeInt(i32, fi_buf[0..4], c.O_CREAT | c.O_WRONLY, .little);

    try std.testing.expectEqual(@as(c_int, 0), mf_create(rel.ptr, 0o644, fi));
    const first = st.store.lookupRef("twice.bin") orelse return error.NoEntry;
    defer st.store.releaseFile(first);
    first.mu.lockUncancelable(std.testing.io);
    const writes_once = first.writes;
    const seq_once = first.write_seq;
    const bits_gen_once = first.bits_gen;
    first.mu.unlock(std.testing.io);

    // The replay: same empty origin file, nothing written in between.
    try std.testing.expectEqual(@as(c_int, 0), mf_create(rel.ptr, 0o644, fi));
    const second = st.store.lookupRef("twice.bin") orelse return error.NoEntry;
    defer st.store.releaseFile(second);
    try std.testing.expectEqual(first, second);
    second.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(writes_once, second.writes);
    try std.testing.expectEqual(seq_once, second.write_seq);
    try std.testing.expectEqual(bits_gen_once, second.bits_gen);
    try std.testing.expectEqual(@as(u64, 0), second.size);
    second.mu.unlock(std.testing.io);

    // Cache write bumps `write_seq`, so next create truncates and replaces the entry.
    {
        const base = st.store.snapshotWriteBase("twice.bin");
        defer if (base.file) |bf| st.store.releaseFile(bf);
        const payload = "keep";
        st.store.applyWriteThrough(base, "twice.bin", payload.len, payload.len, 0, payload, .{}, sys.monoSec(st.io));
        try std.testing.expectEqual(@as(c_int, 0), mf_create(rel.ptr, 0o644, fi));
        const replaced = st.store.lookupRef("twice.bin") orelse return error.NoEntry;
        defer st.store.releaseFile(replaced);
        try std.testing.expect(replaced != first);
        try std.testing.expectEqual(@as(u64, 0), replaced.size);
    }

    // Direct origin write (bypassing mount) is still truncated to 0 by the next create.
    var zb: [256]u8 = undefined;
    var pb: [256]u8 = undefined;
    const zp = try sys.toZ(&zb, try std.mem.print(&pb, "{s}/twice.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(zp, "keep"));
    try std.testing.expectEqual(@as(c_int, 0), mf_create(rel.ptr, 0o644, fi));
    var sb: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(zp, &sb));
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @intCast(sb.st_size)));
    const third = st.store.lookupRef("twice.bin") orelse return error.NoEntry;
    defer st.store.releaseFile(third);
    try std.testing.expectEqual(@as(u64, 0), third.size);
}

test "mf_statfs answers the origin filesystem in statvfs shape" {
    // Verify hand-mapped `statfs` -> `statvfs` fields (including `f_favail`/`f_namemax`/`f_fsid`).
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-statfs");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-statfs");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    const previous_state = tls_state;
    tls_state = &st;
    defer tls_state = previous_state;
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try st.store.originPath(&pbuf, "model.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, "weights"));

    var raw: c.struct_statfs = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statfsNoFollow(origin_z, &raw));
    var out: fuse.struct_statvfs = undefined;
    try std.testing.expectEqual(@as(c_int, 0), mf_statfs("/model.bin", &out));
    try std.testing.expect(out.f_blocks > 0);
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_bsize)), @as(u64, out.f_bsize));
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_frsize)), @as(u64, out.f_frsize));
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_blocks)), @as(u64, out.f_blocks));
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_bfree)), @as(u64, out.f_bfree));
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_bavail)), @as(u64, out.f_bavail));
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_files)), @as(u64, out.f_files));
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_ffree)), @as(u64, out.f_ffree));
    // statfs has no f_favail: the reply carries the derivation its own libc
    // wrappers make, f_ffree, not the free-block count.
    try std.testing.expectEqual(@as(u64, out.f_ffree), @as(u64, out.f_favail));
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_flags)), @as(u64, out.f_flag));
    // The spelling trap: statfs says f_namelen, statvfs says f_namemax.
    try std.testing.expectEqual(@as(u64, @intCast(raw.f_namelen)), @as(u64, out.f_namemax));
    // glibc types f_fsid as a struct, musl as a long, and the two statfs
    // spellings mirror that: the same 8 bytes either way.
    try std.testing.expectEqualSlices(
        u8,
        std.mem.asBytes(&raw.f_fsid)[0..8],
        std.mem.asBytes(&out.f_fsid)[0..8],
    );

    // Null `stbuf` still runs `statfs` so transport errors are not masked.
    try std.testing.expectEqual(@as(c_int, 0), mf_statfs("/model.bin", null));

    // Denials: ENOENT for missing/`.cluster`, ELOOP for planted symlink.
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_statfs("/missing.bin", &out));
    var lb: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(
        @as(i32, 0),
        fuse.symlink(origin_z, try st.store.originPath(&lb, "link.bin")),
    );
    try std.testing.expectEqual(@as(c_int, -c.ELOOP), mf_statfs("/link.bin", &out));
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_statfs("/.cluster", &out));
}

test "mf_open honors O_TRUNC for cold and cached files" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-open-trunc");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-open-trunc");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    const previous_state = tls_state;
    tls_state = &st;
    defer tls_state = previous_state;
    const previous_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = previous_level;
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    var fi_buf: [64]u8 align(8) = @splat(0);
    const fi: *fuse.fuse_file_info = @ptrCast(&fi_buf);
    const pattern = "0123456789abcdef";
    var rb: [16]u8 = undefined;
    for ([_][:0]const u8{ "cold.bin", "warm.bin" }, 0..) |rel, i| {
        var pb: [c.PATH_MAX]u8 = undefined;
        const origin_z = try st.store.originPath(&pb, rel);
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, pattern));
        if (i != 0) {
            std.mem.writeInt(i32, fi_buf[0..4], c.O_WRONLY, .little);
            try std.testing.expectEqual(@as(c_int, 0), mf_open(rel.ptr, fi));
            try std.testing.expectEqualStrings(pattern, try sys.readFileBuf(&rb, origin_z));
            try std.testing.expectEqual(@as(c_int, 16), mf_read(rel.ptr, &rb, rb.len, 0, null));
            try std.testing.expectEqualStrings(pattern, &rb);
        }

        std.mem.writeInt(i32, fi_buf[0..4], c.O_WRONLY | c.O_TRUNC, .little);
        try std.testing.expectEqual(@as(c_int, 0), mf_open(rel.ptr, fi));
        var ost: c.struct_stat = undefined;
        try std.testing.expectEqual(@as(i32, 0), sys.statPath(origin_z, &ost));
        try std.testing.expectEqual(@as(i64, 0), ost.st_size);
        const before_eof = st.store.stats.snap();
        try std.testing.expectEqual(@as(c_int, 0), mf_read(rel.ptr, &rb, rb.len, 0, null));
        const after_eof = st.store.stats.snap();
        try std.testing.expectEqual(before_eof.reads_ok + 1, after_eof.reads_ok);
        try std.testing.expectEqual(before_eof.reads_completed + 1, after_eof.reads_completed);
        try std.testing.expectEqual(before_eof.reads_err, after_eof.reads_err);
        try std.testing.expectEqual(before_eof.reads_warm, after_eof.reads_warm);
        try std.testing.expectEqual(before_eof.bytes_read, after_eof.bytes_read);
        const before_write = st.store.stats.snap();
        try std.testing.expectEqual(@as(c_int, 3), mf_write(rel.ptr, "new", 3, 0, fi));
        try std.testing.expectEqual(before_write.writes_completed + 1, st.store.stats.snap().writes_completed);
        try std.testing.expectEqualStrings("new", try sys.readFileBuf(&rb, origin_z));
        try std.testing.expectEqual(@as(c_int, 3), mf_read(rel.ptr, &rb, rb.len, 0, null));
        try std.testing.expectEqualStrings("new", rb[0..3]);
    }
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_open("missing.bin", fi));
}

test "truncate invalidates cached bytes and succeeds even when origin close fails" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "truncate-close-origin");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "truncate-close-cache");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());
    tls_state = &st;
    defer tls_state = null;
    const Close = struct {
        fn fail(fd: c_int) i32 {
            sys.close(fd);
            return -c.EIO;
        }
    };
    const rel = "model.bin";
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try st.store.originPath(&pbuf, rel);
    for ([_]bool{ true, false }) |live| {
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, "0123456789abcdef"));
        st.store.cacheFillIdentified(rel, 16, 0, "0123456789abcdef", .{}, 0);
        if (!live) {
            st.store.deinit();
            st.store = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        }
        const entry = st.store.lookupRef(rel);
        if (entry) |file| st.store.releaseFile(file);
        try std.testing.expectEqual(live, entry != null);
        // Origin truncate landed before close; returning 0 prevents blind retries from re-wiping cache.
        try std.testing.expectEqual(@as(c_int, 0), truncateWithClose("/model.bin", 4, null, Close.fail));
        if (st.store.lookupRef(rel)) |file| {
            defer st.store.releaseFile(file);
            try std.testing.expectEqual(@as(u64, 4), file.size);
            try std.testing.expect(file.bits.lastSet() == null);
            try std.testing.expectEqual(@as(u32, 0), file.hashes.count());
        } else {
            var mbuf: [c.PATH_MAX]u8 = undefined;
            var sb: c.struct_stat = undefined;
            try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.statPath(try st.store.cacheMetaPath(&mbuf, rel), &sb));
        }
        var out: [16]u8 = undefined;
        try std.testing.expectEqual(@as(c_int, 4), mf_read("/model.bin", &out, out.len, 0, null));
        try std.testing.expectEqualStrings("0123", out[0..4]);
        try std.testing.expectEqual(@as(c_int, 0), truncateWithClose("/model.bin", 4, null, Close.fail));
        for ([_]fuse.off_t{ 4, 8 }) |off| {
            const before_eof = st.store.stats.snap();
            try std.testing.expectEqual(@as(c_int, 0), mf_read("/model.bin", &out, out.len, off, null));
            const after_eof = st.store.stats.snap();
            try std.testing.expectEqual(before_eof.reads_ok + 1, after_eof.reads_ok);
            try std.testing.expectEqual(before_eof.reads_err, after_eof.reads_err);
            try std.testing.expectEqual(before_eof.reads_warm, after_eof.reads_warm);
            try std.testing.expectEqual(before_eof.bytes_read, after_eof.bytes_read);
        }
        st.store.forget(rel);
    }
}

test "truncate to a larger size records the new size while a read holds xfer" {
    // Verify grown `file.size` follows origin while `bits.bytes` reallocation is deferred under `xfer`.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "truncate-grow-origin");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "truncate-grow-cache");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());
    tls_state = &st;
    defer tls_state = null;

    const rel = "grow.bin";
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try st.store.originPath(&pbuf, rel);
    const ofd = sys.open(origin_z, c.O_WRONLY | c.O_CREAT | c.O_NOFOLLOW, 0o600);
    defer if (ofd >= 0) sys.close(ofd);
    try std.testing.expect(ofd >= 0);
    try std.testing.expectEqual(@as(isize, 16), sys.pwriteAll(ofd, "0123456789abcdef", 0));
    st.store.cacheFillIdentified(rel, 16, 0, "0123456789abcdef", .{}, 0);

    const file = st.store.lookupRef(rel) orelse return error.TestUnexpectedResult;
    defer st.store.releaseFile(file);

    // Hold `xfer` across grow (16 -> 160 B, 1 -> 10 pieces) to verify `file.size` updates
    // in place without reallocating `bits.bytes`.
    st.store.beginXfer(file);
    const old_bits_ptr = file.bits.bytes.ptr;
    const old_nbits = file.bits.nbits;
    {
        var grown: [160]u8 = undefined;
        for (&grown, 0..) |*g, i| g.* = @intCast('0' + i % 10);
        try std.testing.expectEqual(@as(isize, 160), sys.pwriteAll(ofd, &grown, 0));
    }
    defer st.store.endXfer(file);

    try std.testing.expectEqual(@as(c_int, 0), truncateWithClose("/grow.bin", 160, null, sys.closeWrite));
    st.store.lockContentAndState(file);
    // The recorded size must follow the origin, not stay at the old length,
    // while the bitfield storage stays un-reallocated while xfer is held.
    try std.testing.expectEqual(@as(u64, 160), file.size);
    try std.testing.expectEqual(@as(u32, 0), file.hashes.count());
    try std.testing.expectEqual(old_bits_ptr, file.bits.bytes.ptr);
    try std.testing.expectEqual(old_nbits, file.bits.nbits);
    st.store.unlockContentAndState(file);

    // And the grown bytes must be readable at their real offset, not cut off
    // at the pre-truncate length.
    var out: [160]u8 = undefined;
    try std.testing.expectEqual(@as(c_int, 160), mf_read("/grow.bin", &out, out.len, 0, null));
    try std.testing.expectEqual(@as(c_int, 144), mf_read("/grow.bin", out[16..].ptr, 144, 16, null));
    var want: [160]u8 = undefined;
    for (&want, 0..) |*w, i| w.* = @intCast('0' + i % 10);
    try std.testing.expectEqualSlices(u8, &want, &out);
}

test "clientCreateMode strips setuid, setgid, and sticky bits" {
    try std.testing.expectEqual(@as(fuse.mode_t, 0o755), clientCreateMode(0o4755));
    try std.testing.expectEqual(@as(fuse.mode_t, 0o755), clientCreateMode(0o2755));
    try std.testing.expectEqual(@as(fuse.mode_t, 0o777), clientCreateMode(0o1777));
    try std.testing.expectEqual(@as(fuse.mode_t, 0o600), clientCreateMode(0o4600));
    try std.testing.expectEqual(@as(fuse.mode_t, 0o644), clientCreateMode(0o644));
    try std.testing.expectEqual(@as(fuse.mode_t, 0), clientCreateMode(0));
}

test "resolveRel denies cluster and traversal paths" {
    var rel: []const u8 = "";
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), resolveRel("/.cluster", -c.ENOENT, &rel));
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), resolveRel("/.cluster/spark1.json", -c.ENOENT, &rel));
    // Mutation-shaped handlers pass EPERM: cluster stays hidden, and the
    // errno is the caller's, not a hardcoded ENOENT.
    try std.testing.expectEqual(@as(c_int, -c.EPERM), resolveRel("/.cluster", -c.EPERM, &rel));
    try std.testing.expectEqual(@as(c_int, -c.EPERM), resolveRel("/.cluster/spark1.json", -c.EPERM, &rel));
    // Prefix, not substring: a model named .clusterfoo is not the lease dir.
    try std.testing.expectEqual(@as(c_int, 0), resolveRel("/.clusterfoo", -c.ENOENT, &rel));
    try std.testing.expectEqualStrings(".clusterfoo", rel);
    try std.testing.expectEqual(@as(c_int, 0), resolveRel("/.clusterfoo", -c.EPERM, &rel));
    try std.testing.expectEqualStrings(".clusterfoo", rel);
    try std.testing.expectEqual(@as(c_int, 0), resolveRel("/gguf/a.gguf", -c.ENOENT, &rel));
    try std.testing.expectEqualStrings("gguf/a.gguf", rel);
    try std.testing.expectEqual(@as(c_int, -c.EPERM), resolveRel("/../etc", -c.ENOENT, &rel));
    try std.testing.expectEqual(@as(c_int, -c.EPERM), resolveRel("/../etc", -c.EPERM, &rel));
}

test "relFromFuse rejects .." {
    try std.testing.expectEqualStrings("gguf/a.gguf", relFromFuse("/gguf/a.gguf").?);
    try std.testing.expect(relFromFuse("/../etc/passwd") == null);
    try std.testing.expectEqualStrings("", relFromFuse("/").?);
    try std.testing.expect(isCluster("/.cluster"));
    try std.testing.expect(isCluster("/.cluster/spark1.json"));
    // The trailing slash in the prefix match is the boundary: without it a
    // model named .clusterfoo would vanish as a control path.
    try std.testing.expect(!isCluster("/.clusterfoo"));
    try std.testing.expect(!isCluster("/foo/.cluster"));
    try std.testing.expect(!isCluster("/gguf/a.gguf"));
}

const seed_path_root = fuzzcorpus.entry("/");
const seed_path_model = fuzzcorpus.entry("/gguf/a.gguf");
const seed_path_cluster_dir = fuzzcorpus.entry("/.cluster");
const seed_path_cluster_file = fuzzcorpus.entry("/.cluster/spark1.json");
const seed_path_dotdot = fuzzcorpus.entry("/../etc/passwd");
const seed_path_inner_dotdot = fuzzcorpus.entry("/a/../b");
const seed_path_dot_seg = fuzzcorpus.entry("/a/./b");
const seed_path_dot_name = fuzzcorpus.entry("/...");
const seed_path_double_slash = fuzzcorpus.entry("/gguf//a.gguf");
const seed_path_trailing_slash = fuzzcorpus.entry("/gguf/");
const seed_path_control = fuzzcorpus.entry("/a\x1b[31mb\x7f");
const seed_path_line_sep = fuzzcorpus.entry("/gguf/a\u{2028}ERROR.bin");
const seed_path_bidi = fuzzcorpus.entry("/gguf/a\u{202e}gnp.bin");
const seed_path_zwsp = fuzzcorpus.entry("/gguf/model\u{200b}.bin");
const seed_path_vs = fuzzcorpus.entry("/a\u{fe0f}.bin");
const seed_path_shy = fuzzcorpus.entry("/gguf/model\u{ad}.bin");
const seed_path_vs17 = fuzzcorpus.entry("/a\u{e0100}.bin");
const seed_path_fvs4 = fuzzcorpus.entry("/a\u{180f}.bin");
const seed_path_shorthand = fuzzcorpus.entry("/a\u{1bca0}.bin");
const seed_path_empty = fuzzcorpus.entry("");
const seed_path_unicode = fuzzcorpus.entry("/权重/mödel.gguf");

const fuzz_path_corpus = [_][]const u8{
    &seed_path_root,
    &seed_path_model,
    &seed_path_cluster_dir,
    &seed_path_cluster_file,
    &seed_path_dotdot,
    &seed_path_inner_dotdot,
    &seed_path_dot_seg,
    &seed_path_dot_name,
    &seed_path_double_slash,
    &seed_path_trailing_slash,
    &seed_path_control,
    &seed_path_line_sep,
    &seed_path_bidi,
    &seed_path_zwsp,
    &seed_path_vs,
    &seed_path_shy,
    &seed_path_vs17,
    &seed_path_fvs4,
    &seed_path_shorthand,
    &seed_path_empty,
    &seed_path_unicode,
};

/// Fuzzes `relFromFuse`/`resolveRel`/`isCluster`: `.cluster` always returns caller's
/// `cluster_rc`, results are deterministic, and every accepted `rel` is `""` or `relOk`.
fn fuzzPathGateOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const p = buf[0..smith.slice(&buf)];

    const gated = relFromFuse(p);

    if (isCluster(p)) {
        var rel: []const u8 = "";
        try std.testing.expectEqual(@as(c_int, -c.ENOENT), resolveRel(p, -c.ENOENT, &rel));
        try std.testing.expectEqual(@as(c_int, -c.EPERM), resolveRel(p, -c.EPERM, &rel));
        return;
    }

    const again = relFromFuse(p);
    if (gated) |rel| {
        try std.testing.expect(again != null);
        try std.testing.expectEqualStrings(rel, again.?);
    } else {
        try std.testing.expect(again == null);
    }

    var rel: []const u8 = "";
    const rc = resolveRel(p, -c.ENOENT, &rel);
    try std.testing.expectEqual(gated != null, rc == 0);
    if (rc != 0) return;

    if (rel.len == 0) {
        // Only "" and "/" name the root; anything else must produce a real
        // relative path.
        try std.testing.expect(p.len == 0 or std.mem.eql(u8, p, "/"));
        return;
    }
    try std.testing.expect(proto.relOk(rel));
}

test "fuzz fuse path gate denies cluster and traversal paths for every input" {
    try std.testing.fuzz({}, fuzzPathGateOne, .{ .corpus = &fuzz_path_corpus });
}

/// Collects what readdirResume emits, honoring a per-call quota standing in
/// for the kernel reply buffer (run returns false once it is spent).
const DirSink = struct {
    gpa: std.mem.Allocator,
    out: std.ArrayList(u8) = .empty,
    quota: usize = std.math.maxInt(usize),

    fn run(self: *DirSink, name: []const u8, ordinal: fuse.off_t) bool {
        if (self.quota == 0) return false;
        self.quota -= 1;
        var buf: [300]u8 = undefined;
        const line = std.mem.print(&buf, "{d}:{s},", .{ ordinal, name }) catch return false;
        self.out.appendSlice(self.gpa, line) catch return false;
        return true;
    }

    fn deinit(self: *DirSink) void {
        self.out.deinit(self.gpa);
    }
};

const dir_fixture = [_][]const u8{ "one", "two", "three", "four", "five" };

const DirIter = struct {
    items: []const []const u8,
    i: usize = 0,

    fn next(self: *DirIter) ?[]const u8 {
        if (self.i >= self.items.len) return null;
        const n = self.items[self.i];
        self.i += 1;
        return n;
    }
};

fn dirFixtureIter() DirIter {
    return .{ .items = &dir_fixture };
}

test "readdir resume splits a large listing without duplicates or gaps" {
    const gpa = std.testing.allocator;

    // One unlimited call emits the whole listing with stable ordinals:
    // "." and ".." lead, then the origin order.
    {
        var iter = dirFixtureIter();
        var sink = DirSink{ .gpa = gpa };
        defer sink.deinit();
        readdirResume(&iter, &sink, 0);
        try std.testing.expectEqualStrings("1:.,2:..,3:one,4:two,5:three,6:four,7:five,", sink.out.items);
    }

    // Chunked resume continues past the last ordinal; concatenation matches a single call.
    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(gpa);
    {
        var iter = dirFixtureIter();
        var sink = DirSink{ .gpa = gpa, .quota = 3 };
        defer sink.deinit();
        readdirResume(&iter, &sink, 0);
        try std.testing.expectEqualStrings("1:.,2:..,3:one,", sink.out.items);
        try joined.appendSlice(gpa, sink.out.items);
    }
    {
        // Resume from ordinal 3 (the value filler was handed for "one").
        var iter = dirFixtureIter();
        var sink = DirSink{ .gpa = gpa, .quota = 3 };
        defer sink.deinit();
        readdirResume(&iter, &sink, 3);
        try std.testing.expectEqualStrings("4:two,5:three,6:four,", sink.out.items);
        try joined.appendSlice(gpa, sink.out.items);
    }
    {
        var iter = dirFixtureIter();
        var sink = DirSink{ .gpa = gpa };
        defer sink.deinit();
        readdirResume(&iter, &sink, 6);
        try std.testing.expectEqualStrings("7:five,", sink.out.items);
        try joined.appendSlice(gpa, sink.out.items);
    }
    try std.testing.expectEqualStrings("1:.,2:..,3:one,4:two,5:three,6:four,7:five,", joined.items);

    // A rewind (fresh handle, offset 0) reproduces the full listing.
    {
        var iter = dirFixtureIter();
        var sink = DirSink{ .gpa = gpa };
        defer sink.deinit();
        readdirResume(&iter, &sink, 0);
        try std.testing.expectEqualStrings(joined.items, sink.out.items);
    }

    // A resume offset at or past the end yields nothing.
    {
        var iter = dirFixtureIter();
        var sink = DirSink{ .gpa = gpa };
        defer sink.deinit();
        readdirResume(&iter, &sink, 7);
        try std.testing.expectEqualStrings("", sink.out.items);
    }
}

test "readdir omits names relOk would refuse" {
    // Filter names rejected by `relOk` (control/invisible chars) while preserving NFC/NFD and raw non-UTF-8.
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&db, "modelfs-readdir-ctl");
    defer sys.deleteTree(std.testing.io, scratch);

    const files = [_][]const u8{
        "ok.bin",
        "a\nb.bin",
        "model\u{200b}.bin",
        "caf\u{e9}.bin",
        "cafe\u{301}.bin",
        "\xff\xfe.bin",
    };
    var zbuf: [c.PATH_MAX]u8 = undefined;
    var pbuf: [c.PATH_MAX]u8 = undefined;
    for (files) |name| {
        const fp = try std.mem.print(&pbuf, "{s}/{s}", .{ scratch, name });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "x"));
    }
    const cluster_p = try std.mem.print(&pbuf, "{s}/{s}", .{ scratch, proto.cluster_dir });
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_p, 0o755));

    const dir = sys.opendirNoFollow(try sys.toZ(&zbuf, scratch)) orelse
        return error.TestUnexpectedResult;
    defer sys.closedir(dir);
    var names = OriginDirNames{ .dir = dir, .hide_cluster = true };
    var got: std.ArrayList([]const u8) = .empty;
    defer {
        for (got.items) |n| gpa.free(n);
        got.deinit(gpa);
    }
    while (names.next()) |n| {
        try got.append(gpa, try gpa.dupe(u8, n));
    }

    var seen_ok = false;
    var seen_nfc = false;
    var seen_nfd = false;
    var seen_raw = false;
    for (got.items) |n| {
        try std.testing.expect(proto.relOk(n));
        try std.testing.expect(!std.mem.eql(u8, n, proto.cluster_dir));
        try std.testing.expect(std.mem.findScalar(u8, n, '\n') == null);
        try std.testing.expect(std.mem.find(u8, n, "\u{200b}") == null);
        if (std.mem.eql(u8, n, "ok.bin")) seen_ok = true;
        if (std.mem.eql(u8, n, "caf\u{e9}.bin")) seen_nfc = true;
        if (std.mem.eql(u8, n, "cafe\u{301}.bin")) seen_nfd = true;
        if (std.mem.eql(u8, n, "\xff\xfe.bin")) seen_raw = true;
    }
    try std.testing.expect(seen_ok);
    try std.testing.expect(seen_nfc);
    try std.testing.expect(seen_nfd);
    try std.testing.expect(seen_raw);
    try std.testing.expectEqual(@as(usize, 4), got.items.len);
}

test "rename flag passthrough keeps NOREPLACE and EXCHANGE semantics" {
    // `mf_rename` forwards `renameat2` flags (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`) verbatim.
    const io = std.testing.io;
    var db: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&db, "modelfs-rename-flags");
    defer sys.deleteTree(io, scratch);
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rename-flags");
    defer sys.deleteTree(io, cache_d);

    var st: State = undefined;
    st.init(std.testing.allocator, io, scratch, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    const previous_state = tls_state;
    tls_state = &st;
    defer tls_state = previous_state;
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    var az: [192]u8 = undefined;
    var bz: [192]u8 = undefined;
    var za: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const a_fp = try std.mem.print(&az, "{s}/a.bin", .{scratch});
    const b_fp = try std.mem.print(&bz, "{s}/b.bin", .{scratch});
    const a_z = try sys.toZ(&za, a_fp);
    const b_z = try sys.toZ(&zb, b_fp);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(a_z, "AAA"));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(b_z, "BBB"));

    // NOREPLACE onto an existing destination fails EEXIST; b keeps its bytes.
    const rc = mf_rename("/a.bin", "/b.bin", c.RENAME_NOREPLACE);
    try std.testing.expectEqual(-c.EEXIST, rc);
    var rb: [4]u8 = undefined;
    try std.testing.expectEqualStrings("AAA", try sys.readFileBuf(&rb, a_z));
    try std.testing.expectEqualStrings("BBB", try sys.readFileBuf(&rb, b_z));

    // EXCHANGE swaps the two names' contents in place.
    try std.testing.expectEqual(@as(i32, 0), mf_rename("/a.bin", "/b.bin", c.RENAME_EXCHANGE));
    try std.testing.expectEqualStrings("BBB", try sys.readFileBuf(&rb, a_z));
    try std.testing.expectEqualStrings("AAA", try sys.readFileBuf(&rb, b_z));
}

fn mf_getattr(path: [*c]const u8, stbuf: ?*fuse.struct_stat, _: ?*fuse.fuse_file_info) callconv(.c) c_int {
    const st = statePtr();
    const getattr_t0 = sys.monoNs(st.io);
    defer _ = st.store.stats.getattr_nanos.fetchAdd(@intCast(@max(sys.monoNs(st.io) - getattr_t0, 0)), .monotonic);
    const p = cPath(path);
    var rel: []const u8 = "";
    const rerr = resolveRel(p, -c.ENOENT, &rel);
    if (rerr != 0) return rerr;
    var ost: c.struct_stat = undefined;
    const rc = st.store.statOrigin(rel, &ost);
    if (rc != 0) {
        countMetaErr(st, rc);
        return rc;
    }
    // Same translated C type; a whole-struct assign keeps every stat field.
    if (stbuf) |out| out.* = ost;
    return 0;
}

fn mf_open(path: [*c]const u8, fi: ?*fuse.fuse_file_info) callconv(.c) c_int {
    const st = statePtr();
    const open_t0 = sys.monoNs(st.io);
    defer _ = st.store.stats.open_nanos.fetchAdd(@intCast(@max(sys.monoNs(st.io) - open_t0, 0)), .monotonic);
    const p = cPath(path);
    var rel: []const u8 = "";
    const rerr = resolveRel(p, -c.ENOENT, &rel);
    if (rerr != 0) return rerr;
    var attempt: u32 = 0;
    while (true) : (attempt += 1) {
        const base = st.store.snapshotWriteBase(rel);
        defer if (base.file) |bf| st.store.releaseFile(bf);
        var ost: c.struct_stat = undefined;
        // Return the captured `statOrigin` errno directly (not a later thread errno).
        const rc = st.store.statOrigin(rel, &ost);
        if (rc != 0) {
            countMetaErr(st, rc);
            return rc;
        }
        if ((ost.st_mode & c.S_IFMT) == c.S_IFLNK) return -c.ELOOP;
        if ((ost.st_mode & c.S_IFMT) != c.S_IFREG) return 0;
        if ((fiFlags(fi) & c.O_TRUNC) != 0) return mf_truncate(path, 0, fi);
        const size = sys.sizeFromStat(ost.st_size) orelse {
            // Count unusable origin size in `opens_err` (matching `reads_err` on read).
            _ = st.store.stats.opens_err.fetchAdd(1, .monotonic);
            std.log.warn("origin size unusable for {s}; failing open", .{rel});
            return -c.EIO;
        };
        const opened = st.store.getIdentifiedGuarded(base, rel, size, store_mod.OriginId.fromStat(ost), sys.monoSec(st.io)) catch |err| {
            // Count cache-entry alloc failures in `opens_err` (matching `fileForRead`).
            _ = st.store.stats.opens_err.fetchAdd(1, .monotonic);
            std.log.warn("cache entry open failed for {s} ({t}); failing open", .{ rel, err });
            return -c.ENOMEM;
        };
        const file = switch (opened) {
            .entry => |f| f,
            .raced => {
                if (attempt + 1 < store_mod.Store.raced_attempts_max) continue;
                // Persistent mutation race: origin exists, so succeed open without inserting stale state.
                return 0;
            },
        };
        defer st.store.releaseFile(file);
        const fd = st.store.openCache(file);
        if (fd < 0) {
            // Best-effort cache warmup: origin exists and `mf_read` falls back to origin on cache failure.
            std.log.warn("cache open failed for {s} (errno {d}); reads will use origin until the cache recovers", .{ rel, -fd });
        }
        return 0;
    }
}

fn mf_create(path: [*c]const u8, mode: fuse.mode_t, fi: ?*fuse.fuse_file_info) callconv(.c) c_int {
    const st = statePtr();
    const p = cPath(path);
    var rel: []const u8 = "";
    const rerr = resolveRel(p, -c.EPERM, &rel);
    if (rerr != 0) return rerr;
    const irc = st.store.originIntermediatesOk(rel);
    if (irc != 0) return irc;
    var buf: [c.PATH_MAX]u8 = undefined;
    const op = st.store.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
    // O_NOFOLLOW blocks symlink truncation; O_NONBLOCK avoids FIFO hang; forward caller O_EXCL.
    const excl = (fiFlags(fi) & c.O_EXCL) != 0;
    const cflags: c_int = c.O_CREAT | c.O_RDWR | c.O_NOFOLLOW | c.O_NONBLOCK |
        (if (excl) c.O_EXCL else @as(c_int, 0));
    const fd = sys.open(op, cflags, clientCreateMode(mode));
    if (fd < 0) {
        // Record origin I/O outages via `noteOriginIo` (ENOENT/EEXIST/EISDIR stay silent).
        const rc = sys.negErrno();
        st.store.noteOriginIo(rel, rc, "create");
        return rc;
    }
    // Avoid O_TRUNC on open (btrfs bumps mtime/ctime even on empty files); ftruncate
    // non-empty files instead so FUSE create replays on unchanged empty files keep the live entry.
    var fst: c.struct_stat = undefined;
    const fstat_ok = sys.fstat(fd, &fst) == 0;
    const is_reg = fstat_ok and (fst.st_mode & c.S_IFMT) == c.S_IFREG;
    if (!excl and is_reg and sys.sizeFromStat(fst.st_size) != 0) {
        const tr = sys.ftruncate(fd, 0);
        if (tr != 0) {
            _ = sys.closeWrite(fd);
            st.store.noteOriginIo(rel, tr, "create");
            return tr;
        }
    }
    const replay = !excl and is_reg and
        sys.sizeFromStat(fst.st_size) == 0 and
        st.store.createReplayApplied(rel, store_mod.OriginId.fromStat(fst));
    const cr = sys.closeWrite(fd);
    if (replay) {
        if (cr != 0) return cr;
        return 0;
    }
    // Detach prior live entry and unlink data/+meta/ (keeping pin/) before returning `cr`.
    st.store.detachAndDistrust(rel);
    if (cr != 0) return cr;
    // Origin create already landed; best-effort warmup never fails the syscall.
    st.store.warmupCreated(rel, sys.monoSec(st.io)) catch |err| {
        _ = st.store.stats.create_warmup_err.fetchAdd(1, .monotonic);
        std.log.warn("cache entry warmup failed for {s} ({t}); rebuilding on next open", .{ rel, err });
    };
    return 0;
}

fn originFillBuf(st: *State, file: *store_mod.Store.Cached, idx: u32, buf: []u8, origin_fd: c_int) i32 {
    const n = st.store.originPreadFd(file.rel, origin_fd, buf, piece.offset(idx, st.store.piece_size));
    if (n == @as(isize, @intCast(buf.len))) return 0;
    st.store.abortFill(file, idx, sys.monoSec(st.io));
    _ = st.store.stats.fill_err_origin.fetchAdd(1, .monotonic);
    // Log errno vs short read (matching `serveData`) before surfacing EIO to reader.
    if (n < 0)
        std.log.warn("origin fill failed for {s} piece {d} (errno {d}); failing read", .{ file.rel, idx, -n })
    else
        std.log.warn("origin fill short for {s} piece {d} ({d}/{d} bytes); failing read", .{ file.rel, idx, n, buf.len });
    if (n < 0) return @intCast(n);
    return -c.EIO;
}

fn hydratePiece(st: *State, file: *store_mod.Store.Cached, idx: u32, scratch: []u8, origin_fd: c_int) i32 {
    // `piece.len()` <= `piece_size` fits `scratch`; claim OOM fails with `-ENOMEM`.
    // Claim and completion sample separate clocks so slow fills get fresh recency.
    // Latency measures claim-to-cache-write; failed fills record only error counts.
    const fill_t0 = sys.monoNs(st.io);
    var from_peer = false;
    var prefer_origin = st.store.wroteLocally(file);
    var piece_len: u32 = 0;
    var discard_retries: u32 = 0;
    while (true) {
        if (file.dead.load(.acquire) or file.invalPending()) return 0;
        const cl = st.store.beginFill(file, idx, sys.monoSec(st.io)) catch |err| {
            std.log.warn("fill claim failed for {s} piece {d} ({t}); failing read", .{ file.rel, idx, err });
            return -c.ENOMEM;
        };
        piece_len = switch (cl) {
            // Filled concurrently, forgotten, or truncated past EOF (zero-len dropped as `.raced`).
            // Return 0 so the bounds-checked read returns a short count without underflowing `out.len - 1`.
            .filled, .raced => return 0,
            .len => |n| n,
        };
        // The `.len` arm of `beginFill` already dropped a zero-length (past-EOF) claim
        // as .raced, and piece.len never exceeds the piece grid. Release the
        // claim in ReleaseFast (asserts off) if either invariant breaks, so
        // `scratch[0..piece_len]` cannot panic or strand the fill claim.
        if (piece_len == 0 or piece_len > scratch.len) {
            std.debug.assert(piece_len > 0);
            std.debug.assert(piece_len <= scratch.len);
            st.store.abortFill(file, idx, sys.monoSec(st.io));
            return -c.EIO;
        }
        const buf = scratch[0..piece_len];
        from_peer = !prefer_origin;
        var expect: ?[piece.digest_len]u8 = null;
        if (from_peer) {
            // R2: peer fills require a trusted digest (manifest, prior origin fill, or local write-through);
            // fall back to origin when absent. `expectedHash` loads the manifest lazily.
            expect = st.store.expectedHash(file, idx, sys.monoMs(st.io));
            if (expect == null) from_peer = false;
        }
        if (from_peer) {
            peer.fillFromPeers(st.gpa, st.server.psk, &st.catalog, file.rel, idx, st.store.piece_size, buf, &st.store.stats) catch |err| {
                // Log non-`NoPeer` failures (e.g. probe OOM); `NoPeer` already warned per candidate.
                if (err != error.NoPeer)
                    std.log.warn("peer fill failed for {s} piece {d} ({t}); refilling from origin", .{ file.rel, idx, err });
                from_peer = false;
            };
        }
        var filled_digest: [piece.digest_len]u8 = undefined;
        if (from_peer) {
            // Verify before admit; digest mismatch discards peer bytes and refills from origin.
            piece.digest(buf, &filled_digest);
            const exp = expect.?;
            if (!std.mem.eql(u8, &filled_digest, &exp)) {
                _ = st.store.stats.fill_err_verify.fetchAdd(1, .monotonic);
                std.log.warn("piece {s} {d} failed digest verification; refilling from origin", .{ file.rel, idx });
                from_peer = false;
            }
        }
        if (!from_peer) {
            const oe = originFillBuf(st, file, idx, buf, origin_fd);
            if (oe != 0) return oe;
            // Origin is trust root: record fresh digest at admit (never reject against stale `expect`).
            piece.digest(buf, &filled_digest);
        }
        var marked = false;
        const rc = st.store.completeFillMarked(file, idx, buf, filled_digest, sys.monoSec(st.io), &marked);
        if (rc != 0) {
            // Cache write failed; piece stays unmarked (`serveHydrated` falls back to origin).
            _ = st.store.stats.fill_err_cache.fetchAdd(1, .monotonic);
            std.log.warn("cache write refused {s} piece {d} (errno {d}); piece unmarked", .{ file.rel, idx, -rc });
            return rc;
        }
        if (marked) break;
        // Entry died or invalidated under `xfer`: return 0 immediately for origin fallback.
        if (file.dead.load(.acquire) or file.invalPending()) return 0;
        // Local write-through discarded this fill: retry once from origin, then fail `-EIO`
        // (returning 0 unmarked would serve hole zeros; unbounded retries stall the FUSE worker).
        if (discard_retries >= 1) {
            std.log.warn("fill discarded for {s} piece {d} after origin retry; piece unmarked", .{ file.rel, idx });
            return -c.EIO;
        }
        discard_retries += 1;
        prefer_origin = true;
        from_peer = false;
        sys.sleepMs(st.io, 2);
    }
    // Aggregate per-fill stats (claim-to-cache-write latency) for `status.json` and tick logs.
    const s = &st.store.stats;
    // Sampled after the cache write lands: the published average is the full
    // claim-to-cache-write stall the reader ate for this piece.
    const fill_dt: u64 = @intCast(@max(sys.monoNs(st.io) - fill_t0, 0));
    if (from_peer) {
        _ = s.fills_peer.fetchAdd(1, .monotonic);
        _ = s.bytes_from_peer.fetchAdd(piece_len, .monotonic);
        _ = s.fill_peer_nanos.fetchAdd(fill_dt, .monotonic);
    } else {
        _ = s.fills_origin.fetchAdd(1, .monotonic);
        _ = s.bytes_from_origin.fetchAdd(piece_len, .monotonic);
        _ = s.fill_origin_nanos.fetchAdd(fill_dt, .monotonic);
    }
    return 0;
}

/// `file_size` must come from the caller's `file.mu` sample so `cover()` matches bounds checks.
fn ensureRange(st: *State, file: *store_mod.Store.Cached, span: piece.Span, file_size: u64) i32 {
    if (file.dead.load(.acquire) or file.invalPending()) return 0;
    // Ranges past `piece.trackedEnd` bypass cache in `readServedClaimed`; skip hydration.
    if (!piece.rangeTracked(span, file_size, st.store.piece_size)) return 0;
    const cov = piece.cover(span, file_size, st.store.piece_size);
    if (cov.start >= cov.end) return 0;
    // Claim one pooled hydration buffer and one origin fd lazily on first missing piece.
    var hbuf: ?store_mod.Store.HydrateBuf = null;
    defer if (hbuf) |hb| hb.release();
    // Shared origin fd across the span (opened only if hydration runs).
    var origin_fd: c_int = -c.EIO;
    var origin_opened = false;
    defer if (origin_opened and origin_fd >= 0) sys.close(origin_fd);
    // Snapshot marks under one `file.mu` acquisition (was one lock per piece);
    // `hydratePiece` rechecks under `xfer` so a concurrent punch/mutation
    // between snapshot and hydrate still cannot serve stale holes.
    var marked_buf: [256]bool = undefined;
    const marked: []bool = if (cov.end - cov.start <= marked_buf.len)
        marked_buf[0 .. cov.end - cov.start]
    else blk: {
        const heap = st.gpa.alloc(bool, cov.end - cov.start) catch {
            std.log.warn("hydration mark snapshot alloc failed for {s}; failing read", .{file.rel});
            return -c.ENOMEM;
        };
        break :blk heap;
    };
    defer if (marked.ptr != marked_buf[0..].ptr) st.gpa.free(marked);
    st.store.rangeBits(file, cov.start, cov.end, marked);
    var i = cov.start;
    while (i < cov.end) : (i += 1) {
        if (file.dead.load(.acquire) or file.invalPending()) return 0;
        if (marked[i - cov.start]) continue;
        if (hbuf == null) {
            hbuf = st.store.claimHydrateBuf() orelse {
                // Log hydration-buffer OOM (matches `hydratePiece` and `serveData`).
                std.log.warn("hydration buffer alloc failed for {s}; failing read", .{file.rel});
                return -c.ENOMEM;
            };
            origin_fd = st.store.originOpenRead(file.rel);
            origin_opened = true;
        }
        const rc = hydratePiece(st, file, i, hbuf.?.bytes, origin_fd);
        if (rc != 0) return rc;
    }
    return 0;
}

/// Hydrates missing pieces (if `!ready`) and reads `buf` at `span.off`. On hydration
/// failure, degrades to `originPread` so cache-disk outages do not fail reads of a healthy origin;
/// if origin also fails, returns the hydration errno.
fn serveHydrated(
    st: *State,
    file: *store_mod.Store.Cached,
    rel: []const u8,
    buf: []u8,
    span: piece.Span,
    file_size: u64,
    ready: bool,
    now_sec: i64,
) isize {
    std.debug.assert(span.len == buf.len);
    const rc = if (ready) 0 else ensureRange(st, file, span, file_size);
    if (rc == 0) {
        var cache_hit = false;
        // Both arms hold `xfer` (`mf_read`); `ready` keeps `file.mu` held (`readServedHeld`),
        // miss path re-acquires `file.mu` (`readServedClaimed`) with a post-hydration timestamp.
        const got = if (ready)
            st.store.readServedHeld(file, buf, span.off, now_sec, &cache_hit)
        else
            st.store.readServedClaimed(file, buf, span.off, sys.monoSec(st.io), &cache_hit);
        if (ready and cache_hit) _ = st.store.stats.reads_warm.fetchAdd(1, .monotonic);
        return got;
    }
    const got = st.store.originPread(rel, buf, span.off);
    if (got >= 0) {
        std.log.warn("hydration failed for {s} (errno {d}); serving this read from origin", .{ rel, -rc });
        return got;
    }
    return rc;
}

/// Returns a referenced live cache entry without restatting origin (NFS close-to-open:
/// mount writes update in place, external rewrites appear on next open). Cold paths stat
/// origin and guard insertion with `snapshotWriteBase`; sustained races return `.bypass`.
fn fileForRead(st: *State, rel: []const u8) union(enum) { err: c_int, bypass, file: *store_mod.Store.Cached } {
    var attempt: u32 = 0;
    while (true) : (attempt += 1) {
        if (st.store.lookupRef(rel)) |file| return .{ .file = file };
        // Snapshot the path's purge epoch before statOrigin so a concurrent
        // unlink/rename cannot be resurrected as a zombie entry in Store.files.
        const base = st.store.snapshotWriteBase(rel);
        defer if (base.file) |bf| st.store.releaseFile(bf);
        if (base.file) |bf| {
            if (!bf.dead.load(.acquire)) {
                _ = bf.refs.fetchAdd(1, .monotonic);
                return .{ .file = bf };
            }
            if (attempt + 1 < store_mod.Store.raced_attempts_max) continue;
            return .bypass;
        }
        // Report the real origin failure (EIO on NFS, ENOENT, ...): collapsing it
        // into EISDIR would send readers hunting for a directory that is not there.
        var ost: c.struct_stat = undefined;
        const rc_stat = st.store.statOrigin(rel, &ost);
        // `statOrigin` tracks `origin_down` for outage errnos; count every failed cold read here.
        if (rc_stat != 0) {
            // Count origin-outage cold-read failures in `reads_err`.
            _ = st.store.stats.reads_err.fetchAdd(1, .monotonic);
            return .{ .err = rc_stat };
        }
        if ((ost.st_mode & c.S_IFMT) != c.S_IFREG) return .{ .err = -c.EISDIR };
        const origin_size = sys.sizeFromStat(ost.st_size) orelse {
            _ = st.store.stats.reads_err.fetchAdd(1, .monotonic);
            std.log.warn("origin size unusable for {s}; failing read", .{rel});
            return .{ .err = -c.EIO };
        };
        const opened = st.store.getIdentifiedGuarded(base, rel, origin_size, store_mod.OriginId.fromStat(ost), sys.monoSec(st.io)) catch |err| {
            _ = st.store.stats.reads_err.fetchAdd(1, .monotonic);
            std.log.warn("cache entry open failed for {s} ({t}); failing read", .{ rel, err });
            return .{ .err = -c.ENOMEM };
        };
        switch (opened) {
            .entry => |file| return .{ .file = file },
            .raced => {
                if (st.store.lookupRef(rel)) |live| return .{ .file = live };
                if (attempt + 1 < store_mod.Store.raced_attempts_max) continue;
                // Sustained concurrent mutation: bypass cache to `originPread` (avoid non-POSIX `-EAGAIN`).
                return .bypass;
            },
        }
    }
}

fn mf_read(path: [*c]const u8, buf: [*c]u8, size: usize, off: fuse.off_t, _: ?*fuse.fuse_file_info) callconv(.c) c_int {
    if (buf == null) return -c.EFAULT;
    const st = statePtr();
    // Single `monoNs` sample times the whole read and supplies warm-path recency seconds.
    const rd_t0 = sys.monoNs(st.io);
    defer {
        _ = st.store.stats.read_nanos.fetchAdd(@intCast(@max(sys.monoNs(st.io) - rd_t0, 0)), .monotonic);
        _ = st.store.stats.reads_completed.fetchAdd(1, .monotonic);
    }
    var rel: []const u8 = "";
    const rerr = resolveRel(cPath(path), -c.ENOENT, &rel);
    if (rerr != 0) return rerr;
    const opened = fileForRead(st, rel);
    const file = switch (opened) {
        .err => |e| return e,
        .bypass => {
            const want = @min(size, @as(usize, std.math.maxInt(c_int)));
            if (off < 0) return -c.EINVAL;
            const uoff: u64 = @intCast(off);
            const got = st.store.originPread(rel, buf[0..want], uoff);
            if (got < 0) {
                _ = st.store.stats.reads_err.fetchAdd(1, .monotonic);
                return @intCast(got);
            }
            _ = st.store.stats.reads_ok.fetchAdd(1, .monotonic);
            _ = st.store.stats.bytes_read.fetchAdd(@intCast(got), .monotonic);
            return @intCast(got);
        },
        .file => |f| f,
    };
    defer st.store.releaseFile(file);
    const want = @min(size, @as(usize, std.math.maxInt(c_int)));
    if (off < 0) return -c.EINVAL;
    const uoff: u64 = @intCast(off);
    // Pin `xfer` from bit check through pread so `punchPiece`/`copyIntoCache` cannot race.
    const xfer_ep = st.store.beginXferEpoch(file);
    defer st.store.endXferEpoch(file, xfer_ep);
    // Sample `file.size` under `file.mu` once to avoid TOCTOU against concurrent truncate.
    file.mu.lockUncancelable(st.io);
    const fsize = file.size;
    // Warm check under the same `file.mu` window; reuse `rd_t0` seconds for LRU `touch`.
    const rd_sec: i64 = @intCast(@divTrunc(rd_t0, std.time.ns_per_s));
    file.touch(rd_sec);
    if (uoff >= fsize) {
        file.mu.unlock(st.io);
        _ = st.store.stats.reads_ok.fetchAdd(1, .monotonic);
        return 0;
    }
    const n = @min(want, @as(usize, @intCast(fsize - uoff)));
    const ready = store_mod.Store.rangeFilled(file, .{ .off = uoff, .len = @as(u64, n) }, fsize, st.store.piece_size);
    // `ready` keeps `file.mu` held into `readServedHeld`; miss unlocks for `ensureRange`.
    if (!ready) file.mu.unlock(st.io);
    const got = serveHydrated(st, file, rel, buf[0..n], .{ .off = uoff, .len = n }, fsize, ready, rd_sec);
    if (got < 0) {
        // Count op-level read failures alongside tier `fill_err_*` counters.
        _ = st.store.stats.reads_err.fetchAdd(1, .monotonic);
    } else {
        _ = st.store.stats.reads_ok.fetchAdd(1, .monotonic);
        _ = st.store.stats.bytes_read.fetchAdd(@intCast(got), .monotonic);
    }
    return @intCast(got);
}

fn mf_write(path: [*c]const u8, buf: [*c]const u8, size: usize, off: fuse.off_t, _: ?*fuse.fuse_file_info) callconv(.c) c_int {
    if (buf == null) return -c.EFAULT;
    const st = statePtr();
    // Same whole-handler coverage as mf_read: origin pwrite is the stall,
    // and wr_us on the tick line is the only way to see writes got slow.
    const wr_t0 = sys.monoNs(st.io);
    defer {
        _ = st.store.stats.write_nanos.fetchAdd(@intCast(@max(sys.monoNs(st.io) - wr_t0, 0)), .monotonic);
        _ = st.store.stats.writes_completed.fetchAdd(1, .monotonic);
    }
    var rel: []const u8 = "";
    // Lookup-shaped denial: open on /.cluster already fails with ENOENT, so
    // write must agree instead of leaking that the control dir exists.
    const rerr = resolveRel(cPath(path), -c.ENOENT, &rel);
    if (rerr != 0) return rerr;
    const want = @min(size, @as(usize, std.math.maxInt(c_int)));
    if (off < 0) return -c.EINVAL;
    const uoff: u64 = @intCast(off);
    // Snapshot entry/generation/purge_epoch before `originPwrite` so concurrent unlink/rename/truncate cannot race.
    const write_base = st.store.snapshotWriteBase(rel);
    defer if (write_base.file) |bf| st.store.releaseFile(bf);
    var ost: c.struct_stat = undefined;
    const n = st.store.originPwriteStat(rel, buf[0..want], uoff, &ost);
    if (n < 0) {
        _ = st.store.stats.writes_err.fetchAdd(1, .monotonic);
        return @intCast(n);
    }
    _ = st.store.stats.writes_ok.fetchAdd(1, .monotonic);
    _ = st.store.stats.bytes_written.fetchAdd(@intCast(n), .monotonic);
    const end = uoff + @as(u64, @intCast(n));

    // `ost` is an `fstat` on the fd we just wrote (`originPwriteStat`): one
    // intermediates walk + open serves pwrite and the size/identity sample
    // (like `truncateWithClose`), so `osize`/`oid` need no second `statOrigin`
    // path lookup (no re-walk/re-stat, retry, or TOCTOU window between pwrite
    // and stat). Failed `closeWrite` inside `originPwriteStat` already
    // surfaced delayed NFS errors and `distrust`ed. A non-regular result
    // (planted symlink/FIFO raced in) still distrusts via `osize == null` below.
    const regular = (ost.st_mode & c.S_IFMT) == c.S_IFREG;
    const osize: ?u64 = if (regular) sys.sizeFromStat(ost.st_size) else null;
    const oid = if (regular) store_mod.OriginId.fromStat(ost) else store_mod.OriginId{};
    st.store.applyWriteThrough(write_base, rel, osize, end, uoff, buf[0..@intCast(n)], oid, sys.monoSec(st.io));
    return @intCast(n);
}

fn mf_fsync(path: [*c]const u8, datasync: c_int, _: ?*fuse.fuse_file_info) callconv(.c) c_int {
    const st = statePtr();
    var rel: []const u8 = "";
    // Lookup-shaped denial: keep `.cluster` hidden and never fsync lease files.
    const rerr = resolveRel(cPath(path), -c.ENOENT, &rel);
    if (rerr != 0) return rerr;
    const t0 = sys.monoNs(st.io);
    defer {
        _ = st.store.stats.fsync_nanos.fetchAdd(@intCast(@max(sys.monoNs(st.io) - t0, 0)), .monotonic);
        _ = st.store.stats.fsync_completed.fetchAdd(1, .monotonic);
    }
    const rc = st.store.originFsync(rel, datasync != 0);
    if (rc == 0) {
        _ = st.store.stats.fsync_ok.fetchAdd(1, .monotonic);
    } else {
        _ = st.store.stats.fsync_err.fetchAdd(1, .monotonic);
    }
    return rc;
}

fn mf_release(path: [*c]const u8, _: ?*fuse.fuse_file_info) callconv(.c) c_int {
    const st = statePtr();
    var rel: []const u8 = "";
    // Same lookup-shaped denial as every other op: a release on a hidden
    // `.cluster` name must not publish anything.
    const rerr = resolveRel(cPath(path), 0, &rel);
    if (rerr != 0 or rel.len == 0) return 0;
    if (st.store.lookupRef(rel)) |file| {
        defer st.store.releaseFile(file);
        // Close-to-open: publish piece-hash manifest if hashes changed since last publish.
        st.store.publishManifest(file);
    }
    return 0;
}

fn mf_truncate(path: [*c]const u8, size: fuse.off_t, fi: ?*fuse.fuse_file_info) callconv(.c) c_int {
    return truncateWithClose(path, size, fi, sys.closeWrite);
}

fn truncateWithClose(path: [*c]const u8, size: fuse.off_t, _: ?*fuse.fuse_file_info, comptime closeWrite: anytype) c_int {
    const st = statePtr();
    var rel: []const u8 = "";
    // Mutation-shaped denial: without this, ftruncate through the mount
    // could clobber lease files that create/unlink already protect.
    const rerr = resolveRel(cPath(path), -c.EPERM, &rel);
    if (rerr != 0) return rerr;
    if (size < 0) return -c.EINVAL;
    const irc = st.store.originIntermediatesOk(rel);
    if (irc != 0) return irc;
    const new_size: u64 = @intCast(size);
    var buf: [c.PATH_MAX]u8 = undefined;
    const op = st.store.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
    // Snapshot entry/generation/sequence before `ftruncate` so stale `new_size` cannot clobber concurrent writes.
    const base = st.store.snapshotWriteBase(rel);
    defer if (base.file) |bf| st.store.releaseFile(bf);
    // O_NOFOLLOW blocks symlink targets; O_NONBLOCK avoids FIFO hang.
    const fd = sys.open(op, c.O_WRONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
    if (fd < 0) {
        // Journal origin open/truncate refusals once via `noteOriginIo`.
        const rc = sys.negErrno();
        st.store.noteOriginIo(rel, rc, "truncate");
        return rc;
    }
    const origin_tr = sys.ftruncate(fd, new_size);
    if (origin_tr != 0) {
        _ = closeWrite(fd);
        st.store.noteOriginIo(rel, origin_tr, "truncate");
        return origin_tr;
    }
    var ost: c.struct_stat = undefined;
    // `fstat` on the open (O_NOFOLLOW) fd we just truncated: same stat fields,
    // no second path lookup, and no TOCTOU window where a swapped symlink
    // could make `applyTruncate` adopt a different file's identity.
    const stat_rc = sys.fstat(fd, &ost);
    const regular = stat_rc == 0 and (ost.st_mode & c.S_IFMT) == c.S_IFREG;
    const osize: ?u64 = if (regular) sys.sizeFromStat(ost.st_size) else null;
    const oid = if (regular) store_mod.OriginId.fromStat(ost) else store_mod.OriginId{};
    const tr_rc = st.store.applyTruncate(base, rel, new_size, osize, oid);
    // Always close on the success-of-ftruncate path (was leaked when applyTruncate
    // failed). A close error after a landed truncate stays suppressed: returning
    // it would make callers blindly retry and re-wipe cache (see test below);
    // the cache errno (if any) is the actionable one.
    const cr: c_int = @call(.auto, closeWrite, .{fd});
    if (tr_rc != 0) {
        if (cr != 0) std.log.warn("truncate close failed for {s} (errno {d}); returning cache errno {d}", .{ rel, -cr, -tr_rc });
        return tr_rc;
    }
    return 0;
}

fn mf_unlink(path: [*c]const u8) callconv(.c) c_int {
    const st = statePtr();
    const p = cPath(path);
    var rel: []const u8 = "";
    const rerr = resolveRel(p, -c.EPERM, &rel);
    if (rerr != 0) return rerr;
    return st.store.unlinkOrigin(rel);
}

fn mf_mkdir(path: [*c]const u8, mode: fuse.mode_t) callconv(.c) c_int {
    const st = statePtr();
    const p = cPath(path);
    var rel: []const u8 = "";
    const rerr = resolveRel(p, -c.EPERM, &rel);
    if (rerr != 0) return rerr;
    return st.store.mkdirOrigin(rel, clientCreateMode(mode));
}

fn mf_rmdir(path: [*c]const u8) callconv(.c) c_int {
    const st = statePtr();
    const p = cPath(path);
    var rel: []const u8 = "";
    const rerr = resolveRel(p, -c.EPERM, &rel);
    if (rerr != 0) return rerr;
    return st.store.rmdirOrigin(rel);
}

fn mf_rename(old: [*c]const u8, new: [*c]const u8, flags: c_uint) callconv(.c) c_int {
    const st = statePtr();
    var orel: []const u8 = "";
    var nrel: []const u8 = "";
    const oerr = resolveRel(cPath(old), -c.EPERM, &orel);
    if (oerr != 0) return oerr;
    const nerr = resolveRel(cPath(new), -c.EPERM, &nrel);
    if (nerr != 0) return nerr;
    // Forward `renameat2` flags (`RENAME_NOREPLACE`/`EXCHANGE`) verbatim; `Store.renameOrigin` drops both cache names.
    return st.store.renameOrigin(orel, nrel, flags);
}

fn mf_chmod(path: [*c]const u8, mode: fuse.mode_t, _: ?*fuse.fuse_file_info) callconv(.c) c_int {
    const st = statePtr();
    var rel: []const u8 = "";
    // Mutation-shaped denial: chmod on lease files was reachable here even
    // though create/unlink deny the same paths.
    const rerr = resolveRel(cPath(path), -c.EPERM, &rel);
    if (rerr != 0) return rerr;
    const irc = st.store.originIntermediatesOk(rel);
    if (irc != 0) return irc;
    var buf: [c.PATH_MAX]u8 = undefined;
    const op = st.store.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
    // Mask special bits (`clientCreateMode`) and use `sys.chmod` (`O_NOFOLLOW` + `fchmod`).
    return sys.chmod(op, clientCreateMode(mode));
}

/// Offset-resumable READDIR walk emitting 1-based ordinals (".", "..", then origin entries).
/// Skips ordinals `<= off` so multi-reply directories resume without loops; concurrent
/// add/remove between replies can shift tail ordinals (accepted for read-mostly model dirs).
/// Kept separate from `ll_readdir` for unit testing.
fn readdirResume(names: anytype, emit: anytype, off: fuse.off_t) void {
    var pos: fuse.off_t = 0;
    inline for ([_][]const u8{ ".", ".." }) |dot| {
        pos += 1;
        if (pos > off) {
            if (!emit.run(dot, pos)) return;
        }
    }
    while (names.next()) |name| {
        pos += 1;
        if (pos <= off) continue;
        if (!emit.run(name, pos)) return;
    }
}

/// Filters `ll_readdir` entries (skips `.`, `..`, root `.cluster`, and non-`relOk` names)
/// so resume ordinals count only visible names.
const OriginDirNames = struct {
    dir: *anyopaque,
    hide_cluster: bool,

    fn next(self: *OriginDirNames) ?[]const u8 {
        while (sys.readdir(@ptrCast(self.dir))) |ent| {
            const name = sys.dirName(ent);
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            if (self.hide_cluster and std.mem.eql(u8, name, proto.cluster_dir)) continue;
            if (!proto.relOk(name)) continue;
            return name;
        }
        return null;
    }
};

fn mf_statfs(path: [*c]const u8, stbuf: ?*fuse.struct_statvfs) callconv(.c) c_int {
    const st = statePtr();
    const statfs_t0 = sys.monoNs(st.io);
    defer _ = st.store.stats.statfs_nanos.fetchAdd(@intCast(@max(sys.monoNs(st.io) - statfs_t0, 0)), .monotonic);
    var rel: []const u8 = "";
    // Lookup-shaped denial: /.cluster is hidden from readdir and getattr.
    const rerr = resolveRel(cPath(path), -c.ENOENT, &rel);
    if (rerr != 0) return rerr;
    var vs: c.struct_statfs = undefined;
    const rc = st.store.originStatfs(rel, &vs);
    if (rc != 0) return rc;
    if (stbuf) |out| {
        // Map `struct statfs` -> `struct statvfs` via `sys.fsCount` (handles glibc signed
        // vs musl unsigned `__fsword_t`); copy 8-byte `f_fsid` raw across LP64 libc layouts.
        out.f_bsize = @intCast(sys.fsCount(vs.f_bsize));
        out.f_frsize = @intCast(sys.fsCount(vs.f_frsize));
        out.f_blocks = @intCast(sys.fsCount(vs.f_blocks));
        out.f_bfree = @intCast(sys.fsCount(vs.f_bfree));
        out.f_bavail = @intCast(sys.fsCount(vs.f_bavail));
        out.f_files = @intCast(sys.fsCount(vs.f_files));
        out.f_ffree = @intCast(sys.fsCount(vs.f_ffree));
        // statfs has no f_favail: the libcs' own statvfs wrappers derive it
        // as f_ffree, and this reply keeps that derivation.
        out.f_favail = @intCast(sys.fsCount(vs.f_ffree));
        out.f_flag = @intCast(sys.fsCount(vs.f_flags));
        // statfs spells it f_namelen; statvfs callers know it as f_namemax.
        out.f_namemax = @intCast(sys.fsCount(vs.f_namelen));
        comptime std.debug.assert(@sizeOf(@TypeOf(out.f_fsid)) == 8);
        comptime std.debug.assert(@sizeOf(@TypeOf(vs.f_fsid)) == 8);
        @memcpy(std.mem.asBytes(&out.f_fsid), std.mem.asBytes(&vs.f_fsid));
    }
    return 0;
}

export fn ll_init(ud: ?*anyopaque, _: ?*fuse.fuse_conn_info) callconv(.c) void {
    const st: *State = @ptrCast(@alignCast(ud));
    tls_state = st;
    st.init_seen.store(true, .release);
    // First point that is guaranteed to be the final (post-fork) process:
    // background workers must start here or --detach loses them.
    st.spawnWorkers();
}

export fn ll_destroy(ud: ?*anyopaque) callconv(.c) void {
    const st: *State = @ptrCast(@alignCast(ud));
    st.running.store(false, .release);
    st.server.stop();
    // Inverse of ll_init / llEnter: drop this thread's State pointer so a
    // late path handler cannot read freed mount state via tls_state.
    tls_state = null;
}

/// Runs one publish+refresh tick and feeds the combined errno into `lease_err` and `origin_down`
/// (shared with mount startup so idle nodes still detect a dead origin).
pub fn tickCluster(st: *State, now: i64) void {
    st.catalog.publish(now);
    st.catalog.refresh(now);
    if (st.catalog.originErrno() != 0)
        _ = st.store.stats.lease_err.fetchAdd(1, .monotonic);
    st.store.noteOriginIo(proto.cluster_dir, st.catalog.originErrno(), "lease");
}

fn countMetaErr(st: *State, rc: i32) void {
    if (rc < 0 and store_mod.Store.originIoOutage(-rc))
        _ = st.store.stats.meta_err.fetchAdd(1, .monotonic);
}

/// Sleeps up to ms in 100ms slices, bailing out early once the daemon stops:
/// a plain sleepMs would keep shutdown waiting out the full tick.
fn napMs(st: *State, ms: u32) void {
    var waited: u32 = 0;
    while (waited < ms and st.running.load(.acquire)) : (waited += 100)
        sys.sleepMs(st.io, @min(ms - waited, 100));
}

fn cullLoop(st: *State) void {
    var culling = false;
    // Edge-trigger cache `statfs` errors so a broken cache mount warns once instead of every 2s.
    var statfs_failing = false;
    // Last phase a journal line named, so the driver logs each edge once.
    var logged_phase: cull.Phase = .run;
    // Reap idle uncached entries every 30s (after 300s idle) to bound map/fd footprint.
    const reap_every_secs: i64 = 30;
    const reap_idle_secs: i64 = 300;
    var last_reap = sys.monoSec(st.io);
    while (st.running.load(.acquire)) {
        // Single monotonic sample per round for `reapIdle` and `cullBatch` recency checks.
        const now = sys.monoSec(st.io);
        if (now -| last_reap >= reap_every_secs) {
            st.store.reapIdle(now, reap_idle_secs);
            last_reap = now;
        }
        const free_pct = st.store.freePercentChecked() orelse {
            if (!statfs_failing) std.log.err("cache statfs failed on {s}; culling suspended", .{st.store.cache});
            statfs_failing = true;
            napMs(st, 2000);
            continue;
        };
        // Log recovery edge when cache `statfs` resumes.
        if (statfs_failing) std.log.info("cache statfs recovered on {s}; culling resumed", .{st.store.cache});
        statfs_failing = false;
        const ph = cull.phase(free_pct, st.store.water, culling);
        // Log cull phase transitions once per edge (`cull.phase` hysteresis prevents chatter).
        if (ph != logged_phase) {
            var lbuf: [256]u8 = undefined;
            const line = formatCullPhase(ph, free_pct, st.store.water, st.store.cache, &lbuf);
            if (ph == .run) std.log.info("{s}", .{line}) else std.log.warn("{s}", .{line});
            logged_phase = ph;
        }
        culling = ph != .run;
        if (culling) {
            _ = st.store.cullBatch(now, 16);
            napMs(st, if (ph == .stop) 500 else 1000);
            continue;
        }
        napMs(st, 2000);
    }
}

/// Formats one cull phase edge message (warn for `.cull`/`.stop`, info for `.run`),
/// falling back to a truncated literal if `buf` is too small.
fn formatCullPhase(ph: cull.Phase, free_pct: u32, w: cull.Water, cache: []const u8, buf: []u8) []const u8 {
    var out = std.Io.Writer.fixed(buf);
    switch (ph) {
        .cull => out.print("cache culling started at {d}% free on {s} (brun {d} bcull {d} bstop {d}); unpinned pieces are punched", .{
            free_pct, cache, w.brun, w.bcull, w.bstop,
        }) catch return "cache culling started (line truncated)",
        .stop => out.print("cache hard culling at {d}% free on {s} (bstop {d}); punching to the floor", .{
            free_pct, cache, w.bstop,
        }) catch return "cache hard culling (line truncated)",
        .run => out.print("cache culling stopped at {d}% free on {s} (brun {d})", .{
            free_pct, cache, w.brun,
        }) catch return "cache culling stopped (line truncated)",
    }
    return out.buffered();
}

test "cull phase edges name the free percentage and the watermarks" {
    var buf: [256]u8 = undefined;
    const w = cull.Water{};
    try std.testing.expectEqualStrings("cache culling started at 7% free on /var/cache/modelfs (brun 10 bcull 7 bstop 3); unpinned pieces are punched", formatCullPhase(.cull, 7, w, "/var/cache/modelfs", &buf));
    try std.testing.expectEqualStrings("cache hard culling at 3% free on /var/cache/modelfs (bstop 3); punching to the floor", formatCullPhase(.stop, 3, w, "/var/cache/modelfs", &buf));
    // The recovery edge carries the level it recovered at, so a reader can
    // tell a cache that climbed back to half empty from one that grazed brun.
    try std.testing.expectEqualStrings("cache culling stopped at 12% free on /var/cache/modelfs (brun 10)", formatCullPhase(.run, 12, w, "/var/cache/modelfs", &buf));
    // A path that cannot fit says so rather than leaving the operator with no
    // line at all.
    var tiny: [8]u8 = undefined;
    try std.testing.expectEqualStrings("cache culling started (line truncated)", formatCullPhase(.cull, 7, w, "/var/cache/modelfs", &tiny));
}

fn discLoop(st: *State) void {
    // Baseline for the per-tick activity summary; the first tick only logs
    // what happened since daemon start.
    var last_stats = st.store.stats.snap();
    var last_peers: u32 = 0;
    while (st.running.load(.acquire)) {
        // Single wall-clock sample per tick shared by `publish` and `refresh`.
        const now = sys.nowSec(st.io);
        tickCluster(st, now);
        st.catalog.sweepLeases();
        // Log peer-count gauge transitions (idle nodes do not emit tick lines).
        const npeers = st.catalog.peerCount();
        if (npeers != last_peers) {
            std.log.info("cluster peers {d} -> {d}", .{ last_peers, npeers });
            last_peers = npeers;
        }
        writeStatus(st);
        logStatsTick(st, &last_stats);
        napMs(st, 10_000);
    }
}

/// Integer mean `total / (count * unit)` using `u128` to prevent `count * unit`
/// overflow and pre-division truncation of sub-unit averages.
fn meanPerOp(total: u64, count: u64, unit: u64) u64 {
    if (count == 0 or unit == 0) return 0;
    return @intCast(@divTrunc(@as(u128, total), @as(u128, count) * @as(u128, unit)));
}

/// Emits one delta summary line per discovery tick when any `Stats.Snap` counter moved,
/// including per-op latency means and `cache_free_pct`/`inflight` saturation gauges.
fn logStatsTick(st: *State, prev: *store_mod.Stats.Snap) void {
    const cur = st.store.stats.snap();
    defer prev.* = cur;
    var d = store_mod.Stats.Snap{};
    inline for (@typeInfo(store_mod.Stats.Snap).@"struct".field_names) |name| {
        @field(d, name) = @field(cur, name) -| @field(prev.*, name);
    }
    if (std.meta.eql(d, store_mod.Stats.Snap{})) return;
    // -1 is the same "cache filesystem could not be stat'ed" reading
    // status.json publishes, so one number means the same thing in both.
    const free_pct: i32 = if (st.store.freePercentChecked()) |pct| @intCast(pct) else -1;
    const inflight = st.server.http_inflight.load(.monotonic);
    var line_buf: [1536]u8 = undefined;
    const line = formatStatsTick(d, free_pct, inflight, &line_buf) catch |err| {
        std.log.warn("stats tick format failed ({t}); tick dropped", .{err});
        return;
    };
    std.log.info("{s}", .{line});
}

fn formatStatsTick(d: store_mod.Stats.Snap, free_pct: i32, inflight: u64, buf: []u8) ![]const u8 {
    const mib = 1024 * 1024;
    const rd_us = meanPerOp(d.read_nanos, d.reads_completed, std.time.ns_per_us);
    const wr_us = meanPerOp(d.write_nanos, d.writes_completed, std.time.ns_per_us);
    const fill_peer_ms = meanPerOp(d.fill_peer_nanos, d.fills_peer, std.time.ns_per_ms);
    const fill_origin_ms = meanPerOp(d.fill_origin_nanos, d.fills_origin, std.time.ns_per_ms);
    const http_us = meanPerOp(d.http_nanos, d.http_completed, std.time.ns_per_us);
    // Total metadata latency (saturating sum prevents u64 overflow) so metadata-only ticks are non-zero.
    const md_us = @divTrunc(d.getattr_nanos +| d.open_nanos +| d.statfs_nanos, std.time.ns_per_us);
    // Stage into a buffer because `std.log.info` caps format arguments at 32.
    var w = std.Io.Writer.fixed(buf);
    // Keys align with `Stats.Snap`/`status.json` (unambiguous names, shortened units).
    try w.print(
        "tick: reads_ok={d} reads_err={d} reads_warm={d} read_mib={d} rd_us={d} opens_err={d} create_warmup_err={d}" ++
            " writes_ok={d} writes_err={d} write_mib={d} wr_us={d}" ++
            " fills peer={d} nfs={d} fill_ms peer/nfs={d}/{d} fill_err peer/nfs/cache/verify={d}/{d}/{d}/{d}",
        .{
            d.reads_ok,
            d.reads_err,
            d.reads_warm,
            @divTrunc(d.bytes_read, mib),
            rd_us,
            d.opens_err,
            d.create_warmup_err,
            d.writes_ok,
            d.writes_err,
            @divTrunc(d.bytes_written, mib),
            wr_us,
            d.fills_peer,
            d.fills_origin,
            fill_peer_ms,
            fill_origin_ms,
            d.fill_err_peer,
            d.fill_err_origin,
            d.fill_err_cache,
            d.fill_err_verify,
        },
    );
    try w.print(
        " probe_err={d} lease_err={d} peer_mib={d} origin_mib={d} serve_mib={d} serve_verify_fail={d} culled={d} httpok={d} http401={d} http5xx={d} http_send_err={d} httpbad={d} httpdrop={d} http405={d} http_completed={d} http_us={d} md_us={d} meta_err={d}",
        .{
            d.probe_err,
            d.lease_err,
            @divTrunc(d.bytes_from_peer, mib),
            @divTrunc(d.bytes_from_origin, mib),
            @divTrunc(d.bytes_to_peer, mib),
            d.serve_verify_fail,
            d.pieces_culled,
            d.http_ok,
            d.http_unauthorized,
            d.http_5xx,
            d.http_send_err,
            d.http_malformed,
            d.http_dropped,
            d.http_405,
            d.http_completed,
            http_us,
            md_us,
            d.meta_err,
        },
    );
    try w.print(" reads_completed={d} writes_completed={d}", .{ d.reads_completed, d.writes_completed });
    try w.print(" fsync_ok={d} fsync_err={d} fsync_completed={d} fsync_us={d}", .{
        d.fsync_ok,
        d.fsync_err,
        d.fsync_completed,
        meanPerOp(d.fsync_nanos, d.fsync_completed, std.time.ns_per_us),
    });
    // Saturation gauges matching `status.json` (`cache_free_pct` = -1 on statfs error).
    try w.print(" cache_free_pct={d} inflight={d}", .{ free_pct, inflight });
    return w.buffered();
}

fn writeStatus(st: *State) void {
    // A silent failure here makes `modelfs status` claim the daemon is not
    // running, so any stage failing must reach the operator's log.
    statusJson(st) catch |err| std.log.warn("status.json update failed: {t}", .{err});
}

/// Top-level `status.json` fields paired with `Stats.Snap` (shared by daemon and widest-doc test).
const StatusFields = struct {
    id: []const u8,
    pid: i64,
    uptime_s: i64,
    peers: u32,
    piece: u32,
    inflight: u32,
    cache_free_pct: i32,
    origin_down: i32,
    now_s: i64,
    mono_s: i64,
    boot_s: i64,
    stats: store_mod.Stats.Snap,
};

// Max decimal digits (including sign) for `< 128`-bit integer `T`.
fn widestDigits(comptime T: type) usize {
    @setEvalBranchQuota(4000);
    const info = @typeInfo(T).int;
    if (info.bits >= 128) {
        @compileError("widestDigits cannot size a 128-bit integer in a u128; derive the digit count before adding one");
    }
    const sign: u7 = switch (info.signedness) {
        .signed => 1,
        .unsigned => 0,
    };
    const magnitude: u128 = (@as(u128, 1) << @intCast(info.bits - sign)) - 1;
    var n: usize = 0;
    var v = magnitude;
    while (v > 0) : (v /= 10) n += 1;
    return n + sign;
}

// `"name":<widest value>,` as the stats object emits it.
fn widestMember(name: []const u8, comptime T: type) usize {
    return 1 + name.len + 2 + widestDigits(T) + 1;
}

/// Exact byte ceiling for one `status.json` line (max-width counters + `discover.max_id_bytes`).
/// Shared by `statusJson` and readers (`liveDaemon` in `src/main.zig`); verified by test.
pub const status_doc_max_bytes: usize = blk: {
    var n: usize = 2; // the document's braces
    const status_info = @typeInfo(StatusFields).@"struct";
    for (status_info.field_names, status_info.field_types) |name, T| {
        if (std.mem.eql(u8, name, "id")) {
            n += 1 + 4 + 2 + discover.max_id_bytes + 2; // `,"id":"",`
        } else if (!std.mem.eql(u8, name, "stats")) {
            n += widestMember(name, T);
        }
    }
    n += 9; // `"stats":{`
    const snap_info = @typeInfo(store_mod.Stats.Snap).@"struct";
    for (snap_info.field_names, snap_info.field_types) |name, T| n += widestMember(name, T);
    n += 2; // the stats object's closing brace
    n += 1; // the trailing newline
    break :blk n;
};

/// Renders one `status.json` line, reflecting `Stats.Snap` fields automatically.
fn writeStatusDoc(w: *std.Io.Writer, f: StatusFields) !void {
    try w.print("{{\"id\":\"{s}\",\"pid\":{d},\"uptime_s\":{d},\"peers\":{d},\"piece\":{d},\"inflight\":{d},\"cache_free_pct\":{d},\"origin_down\":{d},\"now_s\":{d},\"mono_s\":{d},\"boot_s\":{d},\"stats\":{{", .{
        f.id,
        f.pid,
        f.uptime_s,
        f.peers,
        f.piece,
        f.inflight,
        f.cache_free_pct,
        f.origin_down,
        f.now_s,
        f.mono_s,
        f.boot_s,
    });
    inline for (@typeInfo(store_mod.Stats.Snap).@"struct".field_names, 0..) |name, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("\"{s}\":{d}", .{ name, @field(f.stats, name) });
    }
    try w.writeAll("}}\n");
}

fn statusJson(st: *State) !void {
    var buf: [status_doc_max_bytes]u8 = undefined;
    // Saturation signal for monitors: the same sample culling runs on.
    // -1 means the cache filesystem could not be stat'ed (culling suspended).
    const cache_free_pct: i32 = if (st.store.freePercentChecked()) |pct| @intCast(pct) else -1;
    const origin_down: i32 = if (st.store.origin_io_down.load(.monotonic)) 1 else 0;
    // Single-line JSON for line-oriented consumers. `boot_s`/`uptime_s` use CLOCK_BOOTTIME
    // (wedge gate, suspend-inclusive), `mono_s` uses CLOCK_MONOTONIC, `now_s` uses wall clock.
    const now_mono = sys.monoSec(st.io);
    const now_boot = sys.bootSec(st.io);
    var w = std.Io.Writer.fixed(&buf);
    try writeStatusDoc(&w, .{
        .id = st.catalog.self_id,
        .pid = sys.pidSelf(),
        .uptime_s = now_boot -| st.start_secs,
        .peers = st.catalog.peerCount(),
        .piece = st.store.piece_size,
        .inflight = st.server.http_inflight.load(.monotonic),
        .cache_free_pct = cache_free_pct,
        .origin_down = origin_down,
        .now_s = sys.nowSec(st.io),
        .mono_s = now_mono,
        .boot_s = now_boot,
        .stats = st.store.stats.snap(),
    });
    const json = w.buffered();
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = try store_mod.Store.cacheStatusPath(st.store.cache, &pbuf);
    var tbuf: [c.PATH_MAX]u8 = undefined;
    const tp = try sys.appendExt(&tbuf, p, ".tmp");
    // Atomic swap via `O_NOFOLLOW` owner-only `.tmp` + rename.
    if (sys.writeFileOwnerOnly(tp, json) != 0) {
        // Unlink partial staging file on failure.
        _ = sys.unlink(tp);
        return error.StatusWriteFailed;
    }
    if (sys.rename(tp, p) != 0) {
        _ = sys.unlink(tp);
        return error.StatusRenameFailed;
    }
}

// Low-level session owns the inode/handle tables so handover can serialize them
// across `execve`; path handlers above are reached via ino/fh resolution.

// `struct fuse_file_info` is opaque to translate-c due to bitfields. On LP64
// little-endian (libfuse 3.14..3.18): `i32 flags` at 0, bitfields at 4 (`direct_io`
// bit 1, `keep_cache` bit 2), `u64 fh` at 16. Refuse other ABIs at compile time.
comptime {
    if (@import("builtin").target.cpu.arch.endian() != .little or @sizeOf(usize) != 8) {
        @compileError("fuse_file_info is reached by LP64 little-endian offset; " ++
            "derive the head layout for this target before touching fi_bits_off/fi_fh_off");
    }
}
const fi_bits_off: usize = 4;
const fi_fh_off: usize = 16;
const fi_direct_io_bit: u5 = 1;
const fi_keep_cache_bit: u5 = 2;

fn fiFh(fi: ?*fuse.fuse_file_info) u64 {
    const p = fi orelse return 0;
    const bytes: [*]const u8 = @ptrCast(p);
    return std.mem.readInt(u64, bytes[fi_fh_off..][0..8], .little);
}

/// The open flags the kernel passed (O_CREAT, O_EXCL, O_TRUNC, access
/// modes): a plain int32 at the head of the struct, before the bitfields.
fn fiFlags(fi: ?*fuse.fuse_file_info) c_int {
    const p = fi orelse return 0;
    const bytes: [*]const u8 = @ptrCast(p);
    return std.mem.readInt(i32, bytes[0..4], .little);
}

fn setFiFh(fi: ?*fuse.fuse_file_info, fh: u64) void {
    const p = fi orelse return;
    const bytes: [*]u8 = @ptrCast(p);
    std.mem.writeInt(u64, bytes[fi_fh_off..][0..8], fh, .little);
}

/// Sets `direct_io` (default, avoids UMA RAM duplication) or `keep_cache` (`--kernel-cache`, allows mmap).
fn setFiCaching(st: *State, fi: ?*fuse.fuse_file_info) void {
    const p = fi orelse return;
    const bytes: [*]u8 = @ptrCast(p);
    const dio = @as(u32, 1) << fi_direct_io_bit;
    const keep = @as(u32, 1) << fi_keep_cache_bit;
    var bits = std.mem.readInt(u32, bytes[fi_bits_off..][0..4], .little);
    bits = if (st.direct_io) (bits | dio) & ~keep else (bits & ~dio) | keep;
    std.mem.writeInt(u32, bytes[fi_bits_off..][0..4], bits, .little);
}

/// Kernel attribute/entry cache TTL (negative lookups return uncached ENOENT).
const cache_timeout_s: f64 = 1.0;

/// The mount root. Fixed by the FUSE protocol, never in `State.nodes`.
const root_ino: u64 = 1;

/// Copies `ino`'s path (NUL-terminated) into `buf` under `nodes_mu` so concurrent FORGET cannot UAF.
fn pathForIno(st: *State, ino: u64, buf: *[c.PATH_MAX]u8) ?[:0]const u8 {
    if (ino == root_ino) {
        buf[0] = '/';
        buf[1] = 0;
        return buf[0..1 :0];
    }
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    const node = st.nodes.get(ino) orelse return null;
    if (node.path.len >= buf.len) return null;
    @memcpy(buf[0..node.path.len], node.path);
    buf[node.path.len] = 0;
    return buf[0..node.path.len :0];
}

/// Copies `fh`'s path (NUL-terminated) into `buf`; preferred over `pathForIno` across renames.
fn pathForFh(st: *State, fh: u64, buf: *[c.PATH_MAX]u8) ?[:0]const u8 {
    if (fh == 0) return null;
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    const p = st.opens.get(fh) orelse return null;
    if (p.len >= buf.len) return null;
    @memcpy(buf[0..p.len], p);
    buf[p.len] = 0;
    return buf[0..p.len :0];
}

fn pathForOp(st: *State, ino: u64, fi: ?*fuse.fuse_file_info, buf: *[c.PATH_MAX]u8) ?[:0]const u8 {
    if (pathForFh(st, fiFh(fi), buf)) |p| return p;
    return pathForIno(st, ino, buf);
}

/// Returns `path`'s inode (minting if unseen) and increments `nlookup` for kernel FORGET tracking.
fn internPath(st: *State, path: []const u8) !u64 {
    if (std.mem.eql(u8, path, "/")) return root_ino;
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    if (st.paths.get(path)) |ino| {
        // getPtr cannot be null here: paths and nodes are only ever written
        // together under this lock.
        const node = st.nodes.getPtr(ino).?;
        // Saturate `nlookup` instead of wrapping to avoid premature eviction on FORGET.
        node.nlookup +|= 1;
        return ino;
    }
    // Never mint 0 (no-record sentinel), `root_ino` (1), or wrap past `maxInt(u64)`.
    if (st.next_ino == 0 or st.next_ino == root_ino or st.next_ino == std.math.maxInt(u64)) return error.OutOfInodes;
    const owned = try st.gpa.dupe(u8, path);
    errdefer st.gpa.free(owned);
    try st.nodes.ensureUnusedCapacity(st.gpa, 1);
    try st.paths.ensureUnusedCapacity(st.gpa, 1);
    const ino = st.next_ino;
    st.next_ino += 1;
    st.nodes.putAssumeCapacity(ino, .{ .path = owned, .nlookup = 1 });
    st.paths.putAssumeCapacity(owned, ino);
    return ino;
}

/// Decrements `nlookup` by `n` and drops `ino` at 0 (numbers are never reused).
fn dropLookupLocked(st: *State, ino: u64, n: u64) void {
    if (ino == root_ino) return;
    const node = st.nodes.getPtr(ino) orelse return;
    if (node.nlookup > n) {
        node.nlookup -= n;
        return;
    }
    const path = node.path;
    // Only unmap `path` if it still points to `ino` (a rename onto `path` may have replaced it).
    if (st.paths.get(path)) |mapped| {
        if (mapped == ino) _ = st.paths.remove(path);
    }
    _ = st.nodes.remove(ino);
    st.gpa.free(path);
}

fn dropLookup(st: *State, ino: u64, n: u64) void {
    if (ino == root_ino) return;
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    dropLookupLocked(st, ino, n);
}

/// Rewrites `path` under rename `old` -> `new` (exact or component-boundary subtree), else null.
fn renamedPath(gpa: std.mem.Allocator, old: []const u8, new: []const u8, path: []const u8) !?[]u8 {
    const covered = std.mem.eql(u8, path, old) or
        (path.len > old.len and std.mem.startsWith(u8, path, old) and path[old.len] == '/');
    if (!covered) return null;
    const suffix = path[old.len..];
    const out = try gpa.alloc(u8, new.len + suffix.len);
    @memcpy(out[0..new.len], new);
    @memcpy(out[new.len..], suffix);
    return out;
}

/// Updates `nodes`, `paths`, and `opens` after a rename (kernel keeps inode numbers).
/// Displaced destinations stay reachable only by open handles until forgotten; OOM warns.
fn renameNodes(st: *State, old: []const u8, new: []const u8) void {
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    var stale: bool = false;
    var it = st.nodes.iterator();
    while (it.next()) |e| {
        const ino = e.key_ptr.*;
        const moved = renamedPath(st.gpa, old, new, e.value_ptr.path) catch {
            stale = true;
            continue;
        } orelse continue;
        if (st.paths.get(e.value_ptr.path)) |mapped| {
            if (mapped == ino) _ = st.paths.remove(e.value_ptr.path);
        }
        // Displace any existing destination mapping (survives only via open handles until FORGET).
        _ = st.paths.remove(moved);
        st.gpa.free(e.value_ptr.path);
        e.value_ptr.path = moved;
        st.paths.put(st.gpa, moved, ino) catch {
            stale = true;
        };
    }
    var oit = st.opens.iterator();
    while (oit.next()) |e| {
        const moved = renamedPath(st.gpa, old, new, e.value_ptr.*) catch {
            stale = true;
            continue;
        } orelse continue;
        st.gpa.free(e.value_ptr.*);
        e.value_ptr.* = moved;
    }
    if (stale) std.log.warn("rename bookkeeping ran out of memory; some cached inodes now answer ENOENT", .{});
}

/// Registers an open file handle, reading `ino`'s current path atomically under `nodes_mu`
/// (or `fallback` when `ino == 0`/forgotten) so concurrent `ll_rename` cannot leave `opens[fh]` stale.
/// Returns 0 ("no record kept") on OOM or counter exhaustion.
fn rememberOpenForIno(st: *State, ino: fuse.fuse_ino_t, fallback: []const u8) u64 {
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    const cur_path: []const u8 = if (ino == root_ino)
        "/"
    else if (ino != 0)
        if (st.nodes.get(ino)) |n| n.path else fallback
    else
        fallback;
    // Never mint fh 0 (no-record sentinel) or wrap `maxInt(u64)`; degrade to 0.
    if (st.next_fh == 0 or st.next_fh == std.math.maxInt(u64)) {
        std.log.warn("open handle for {s} not recorded (handle counter exhausted); requests use the inode path", .{proto.displayName(cur_path)});
        return 0;
    }
    const owned = st.gpa.dupe(u8, cur_path) catch {
        // Degrade to fh 0 (inode path fallback) and warn.
        std.log.warn("open handle for {s} not recorded (out of memory); requests use the inode path", .{proto.displayName(cur_path)});
        return 0;
    };
    const fh = st.next_fh;
    st.opens.put(st.gpa, fh, owned) catch {
        std.log.warn("open handle for {s} not recorded (out of memory); requests use the inode path", .{proto.displayName(cur_path)});
        st.gpa.free(owned);
        return 0;
    };
    st.next_fh += 1;
    return fh;
}

fn rememberOpen(st: *State, path: []const u8) u64 {
    return rememberOpenForIno(st, 0, path);
}

fn forgetOpen(st: *State, fh: u64) void {
    if (fh == 0) return;
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    if (st.opens.fetchRemove(fh)) |kv| st.gpa.free(kv.value);
}

/// Joins `parent` + `name` NUL-terminated in `buf` without doubling leading `/`.
fn childPath(buf: *[c.PATH_MAX]u8, parent: []const u8, name: []const u8) ?[:0]const u8 {
    const stem: []const u8 = if (std.mem.eql(u8, parent, "/")) "" else parent;
    const total = stem.len + 1 + name.len;
    if (total >= buf.len) return null;
    @memcpy(buf[0..stem.len], stem);
    buf[stem.len] = '/';
    @memcpy(buf[stem.len + 1 ..][0..name.len], name);
    buf[total] = 0;
    return buf[0..total :0];
}

/// Attributes plus an inode number for `path`, the reply shape LOOKUP,
/// MKDIR, and CREATE share.
fn fillEntry(st: *State, path: [:0]const u8, e: *fuse.fuse_entry_param) c_int {
    e.* = std.mem.zeroes(fuse.fuse_entry_param);
    const rc = mf_getattr(path.ptr, &e.attr, null);
    if (rc != 0) return rc;
    const ino = internPath(st, path) catch return -c.ENOMEM;
    e.ino = ino;
    // Inode numbers are never reused, so one generation covers the mount.
    e.generation = 1;
    e.attr_timeout = cache_timeout_s;
    e.entry_timeout = cache_timeout_s;
    e.attr.st_ino = ino;
    return 0;
}

fn llEnter(req: fuse.fuse_req_t) *State {
    const st: *State = @ptrCast(@alignCast(fuse.fuse_req_userdata(req)));
    tls_state = st;
    return st;
}

fn replyErr(req: fuse.fuse_req_t, rc: c_int) void {
    _ = fuse.fuse_reply_err(req, if (rc < 0) -rc else rc);
}

export fn ll_lookup(req: fuse.fuse_req_t, parent: fuse.fuse_ino_t, name: [*c]const u8) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const parent_path = pathForIno(st, parent, &pbuf) orelse return replyErr(req, c.ENOENT);
    var cbuf: [c.PATH_MAX]u8 = undefined;
    const child = childPath(&cbuf, parent_path, cPath(name)) orelse return replyErr(req, c.ENAMETOOLONG);
    var e: fuse.fuse_entry_param = undefined;
    const rc = fillEntry(st, child, &e);
    if (rc != 0) return replyErr(req, rc);
    if (fuse.fuse_reply_entry(req, &e) == -c.ENOENT) dropLookup(st, e.ino, 1);
}

export fn ll_forget(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, nlookup: u64) callconv(.c) void {
    dropLookup(llEnter(req), ino, nlookup);
    fuse.fuse_reply_none(req);
}

export fn ll_forget_multi(req: fuse.fuse_req_t, count: usize, forgets: [*c]fuse.fuse_forget_data) callconv(.c) void {
    const st = llEnter(req);
    // Batch up to 64 forgets per `nodes_mu` hold to avoid lock churn without starving lookups.
    var i: usize = 0;
    while (i < count) {
        const end = @min(i + 64, count);
        st.nodes_mu.lockUncancelable(st.io);
        while (i < end) : (i += 1) dropLookupLocked(st, forgets[i].ino, forgets[i].nlookup);
        st.nodes_mu.unlock(st.io);
    }
    fuse.fuse_reply_none(req);
}

export fn ll_getattr(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForOp(st, ino, fi, &pbuf) orelse return replyErr(req, c.ENOENT);
    var attr: c.struct_stat = undefined;
    const rc = mf_getattr(p.ptr, &attr, fi);
    if (rc != 0) return replyErr(req, rc);
    attr.st_ino = ino;
    _ = fuse.fuse_reply_attr(req, &attr, cache_timeout_s);
}

/// Supported `ll_setattr` bits (mode and size only); unsupported bits fail `-ENOSYS` before any change.
const settable_attrs: c_int = fuse.FUSE_SET_ATTR_MODE | fuse.FUSE_SET_ATTR_SIZE;

export fn ll_setattr(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, attr: [*c]fuse.struct_stat, to_set: c_int, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForOp(st, ino, fi, &pbuf) orelse return replyErr(req, c.ENOENT);
    // Reject unsupported bits up front so partial mode/size changes never land before ENOSYS.
    if ((to_set & ~settable_attrs) != 0) return replyErr(req, c.ENOSYS);
    if ((to_set & fuse.FUSE_SET_ATTR_MODE) != 0) {
        const rc = mf_chmod(p.ptr, attr.*.st_mode, fi);
        if (rc != 0) return replyErr(req, rc);
    }
    if ((to_set & fuse.FUSE_SET_ATTR_SIZE) != 0) {
        const rc = mf_truncate(p.ptr, attr.*.st_size, fi);
        if (rc != 0) return replyErr(req, rc);
    }
    var out: c.struct_stat = undefined;
    const rc = mf_getattr(p.ptr, &out, fi);
    if (rc != 0) return replyErr(req, rc);
    out.st_ino = ino;
    _ = fuse.fuse_reply_attr(req, &out, cache_timeout_s);
}

export fn ll_open(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForIno(st, ino, &pbuf) orelse return replyErr(req, c.ENOENT);
    const rc = mf_open(p.ptr, fi);
    if (rc != 0) return replyErr(req, rc);
    setFiFh(fi, rememberOpenForIno(st, ino, p));
    setFiCaching(st, fi);
    // `-ENOENT` means the request was interrupted; roll back the handle (no release will arrive).
    if (fuse.fuse_reply_open(req, fi) == -c.ENOENT) forgetOpen(st, fiFh(fi));
}

export fn ll_create(req: fuse.fuse_req_t, parent: fuse.fuse_ino_t, name: [*c]const u8, mode: fuse.mode_t, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const parent_path = pathForIno(st, parent, &pbuf) orelse return replyErr(req, c.ENOENT);
    var cbuf: [c.PATH_MAX]u8 = undefined;
    const child = childPath(&cbuf, parent_path, cPath(name)) orelse return replyErr(req, c.ENAMETOOLONG);
    const rc = mf_create(child.ptr, mode, fi);
    if (rc != 0) return replyErr(req, rc);
    var e: fuse.fuse_entry_param = undefined;
    const erc = fillEntry(st, child, &e);
    if (erc != 0) return replyErr(req, erc);
    setFiFh(fi, rememberOpenForIno(st, e.ino, child));
    setFiCaching(st, fi);
    // `-ENOENT` means interrupted request: roll back both open handle and lookup ref.
    if (fuse.fuse_reply_create(req, &e, fi) == -c.ENOENT) {
        forgetOpen(st, fiFh(fi));
        dropLookup(st, e.ino, 1);
    }
}

/// 1 MiB FUSE read reply slot (matches libfuse max_pages default so replies never short-read).
const read_slot_bytes: usize = 1 << 20;

/// Matches `peer.Server.max_inflight`; lazy-allocated slots with heap fallback on overflow.
const read_slots: usize = 16;

comptime {
    // `read_slots` must fit `State.read_taken`'s bit width.
    const Mask = @typeInfo(@FieldType(State, "read_taken")).@"struct".field_types[0];
    std.debug.assert(read_slots <= @bitSizeOf(Mask));
}

const ReadBuf = struct {
    st: *State,
    /// Null when this buffer came from the allocator, not a slot.
    slot: ?usize,
    bytes: []u8,

    fn release(self: ReadBuf) void {
        const slot = self.slot orelse {
            self.st.gpa.free(self.bytes);
            return;
        };
        _ = self.st.read_taken.fetchAnd(~(@as(u16, 1) << @intCast(slot)), .release);
    }
};

/// A buffer of exactly `want` bytes, from a slot when one fits and is free.
/// Null only when the fallback allocation also fails.
fn claimReadBuf(st: *State, want: usize) ?ReadBuf {
    if (want <= read_slot_bytes) {
        var cur = st.read_taken.load(.monotonic);
        while (true) {
            const mask: u32 = (@as(u32, 1) << @intCast(read_slots)) - 1;
            const free_bits: u32 = ~@as(u32, cur) & mask;
            if (free_bits == 0) break;
            const i: usize = @ctz(free_bits);
            const bit = @as(u16, 1) << @intCast(i);
            // Winning CAS grants exclusive ownership of slot `i` until release (race-free lazy alloc).
            if (st.read_taken.cmpxchgWeak(cur, cur | bit, .acq_rel, .monotonic)) |actual| {
                cur = actual;
                continue;
            }
            if (st.read_bufs[i] == null) {
                st.read_bufs[i] = st.gpa.alloc(u8, read_slot_bytes) catch {
                    _ = st.read_taken.fetchAnd(~bit, .release);
                    break;
                };
            }
            return .{ .st = st, .slot = i, .bytes = st.read_bufs[i].?[0..want] };
        }
    }
    const heap = st.gpa.alloc(u8, want) catch return null;
    return .{ .st = st, .slot = null, .bytes = heap };
}

export fn ll_read(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, size: usize, off: fuse.off_t, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForOp(st, ino, fi, &pbuf) orelse return replyErr(req, c.ENOENT);
    const want = @min(size, @as(usize, std.math.maxInt(c_int)));
    const buf = claimReadBuf(st, want) orelse {
        // Count buffer-claim OOM in `reads_err` so memory pressure surfaces in tick logs.
        _ = st.store.stats.reads_err.fetchAdd(1, .monotonic);
        return replyErr(req, c.ENOMEM);
    };
    defer buf.release();
    const n = mf_read(p.ptr, buf.bytes.ptr, want, off, fi);
    if (n < 0) return replyErr(req, n);
    _ = fuse.fuse_reply_buf(req, buf.bytes.ptr, @intCast(n));
}

export fn ll_write(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, buf: [*c]const u8, size: usize, off: fuse.off_t, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForOp(st, ino, fi, &pbuf) orelse return replyErr(req, c.ENOENT);
    const n = mf_write(p.ptr, buf, size, off, fi);
    if (n < 0) return replyErr(req, n);
    _ = fuse.fuse_reply_write(req, @intCast(n));
}

export fn ll_release(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForOp(st, ino, fi, &pbuf);
    forgetOpen(st, fiFh(fi));
    if (p) |path| _ = mf_release(path.ptr, fi);
    _ = fuse.fuse_reply_err(req, 0);
}

export fn ll_fsync(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, datasync: c_int, fi: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForOp(st, ino, fi, &pbuf) orelse return replyErr(req, c.ENOENT);
    replyErr(req, mf_fsync(p.ptr, datasync, fi));
}

export fn ll_unlink(req: fuse.fuse_req_t, parent: fuse.fuse_ino_t, name: [*c]const u8) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const parent_path = pathForIno(st, parent, &pbuf) orelse return replyErr(req, c.ENOENT);
    var cbuf: [c.PATH_MAX]u8 = undefined;
    const child = childPath(&cbuf, parent_path, cPath(name)) orelse return replyErr(req, c.ENAMETOOLONG);
    replyErr(req, mf_unlink(child.ptr));
}

export fn ll_mkdir(req: fuse.fuse_req_t, parent: fuse.fuse_ino_t, name: [*c]const u8, mode: fuse.mode_t) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const parent_path = pathForIno(st, parent, &pbuf) orelse return replyErr(req, c.ENOENT);
    var cbuf: [c.PATH_MAX]u8 = undefined;
    const child = childPath(&cbuf, parent_path, cPath(name)) orelse return replyErr(req, c.ENAMETOOLONG);
    const rc = mf_mkdir(child.ptr, mode);
    if (rc != 0) return replyErr(req, rc);
    var e: fuse.fuse_entry_param = undefined;
    const erc = fillEntry(st, child, &e);
    if (erc != 0) return replyErr(req, erc);
    if (fuse.fuse_reply_entry(req, &e) == -c.ENOENT) dropLookup(st, e.ino, 1);
}

export fn ll_rmdir(req: fuse.fuse_req_t, parent: fuse.fuse_ino_t, name: [*c]const u8) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const parent_path = pathForIno(st, parent, &pbuf) orelse return replyErr(req, c.ENOENT);
    var cbuf: [c.PATH_MAX]u8 = undefined;
    const child = childPath(&cbuf, parent_path, cPath(name)) orelse return replyErr(req, c.ENAMETOOLONG);
    replyErr(req, mf_rmdir(child.ptr));
}

export fn ll_rename(req: fuse.fuse_req_t, parent: fuse.fuse_ino_t, name: [*c]const u8, newparent: fuse.fuse_ino_t, newname: [*c]const u8, flags: c_uint) callconv(.c) void {
    const st = llEnter(req);
    var opbuf: [c.PATH_MAX]u8 = undefined;
    const old_parent = pathForIno(st, parent, &opbuf) orelse return replyErr(req, c.ENOENT);
    var ocbuf: [c.PATH_MAX]u8 = undefined;
    const old = childPath(&ocbuf, old_parent, cPath(name)) orelse return replyErr(req, c.ENAMETOOLONG);
    var npbuf: [c.PATH_MAX]u8 = undefined;
    const new_parent = pathForIno(st, newparent, &npbuf) orelse return replyErr(req, c.ENOENT);
    var ncbuf: [c.PATH_MAX]u8 = undefined;
    const new = childPath(&ncbuf, new_parent, cPath(newname)) orelse return replyErr(req, c.ENAMETOOLONG);
    const rc = mf_rename(old.ptr, new.ptr, flags);
    if (rc != 0) return replyErr(req, rc);
    // `RENAME_EXCHANGE` keeps both paths in place (path-identity inodes stay valid);
    // only plain renames re-point `nodes`/`opens`.
    if ((flags & c.RENAME_EXCHANGE) == 0) renameNodes(st, old, new);
    _ = fuse.fuse_reply_err(req, 0);
}

export fn ll_statfs(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForIno(st, ino, &pbuf) orelse return replyErr(req, c.ENOENT);
    var vs: fuse.struct_statvfs = undefined;
    const rc = mf_statfs(p.ptr, &vs);
    if (rc != 0) return replyErr(req, rc);
    _ = fuse.fuse_reply_statfs(req, &vs);
}

/// Max READDIR reply buffer staged per call (larger listings resume on subsequent requests).
const readdir_reply_max: usize = 64 * 1024;

/// Placeholder `st_ino` for unresolved READDIR entries (0 makes glibc `readdir(3)` skip them).
const unknown_dir_ino: u64 = 0xffff_ffff;

/// Emits READDIR entries into `buf`, returning false when full (names `>= 256` B skipped defensively).
const dir_entry_attr: c.struct_stat = blk: {
    var attr = std.mem.zeroes(c.struct_stat);
    attr.st_ino = unknown_dir_ino;
    break :blk attr;
};

const LlDirFiller = struct {
    req: fuse.fuse_req_t,
    buf: []u8,
    used: *usize,

    fn run(self: LlDirFiller, name: []const u8, ordinal: fuse.off_t) bool {
        var namez: [256]u8 = undefined;
        if (name.len >= namez.len) return true;
        const left = self.buf.len - self.used.*;
        if (left == 0) return false;
        @memcpy(namez[0..name.len], name);
        namez[name.len] = 0;
        // Single-call libfuse3 contract: fuse_add_direntry takes `const struct stat *`,
        // writes into buf only when entlen_padded <= bufsize, and always returns entlen_padded.
        const need = fuse.fuse_add_direntry(self.req, self.buf.ptr + self.used.*, left, &namez, &dir_entry_attr, ordinal);
        if (need > left) return false;
        self.used.* += need;
        return true;
    }
};

export fn ll_readdir(req: fuse.fuse_req_t, ino: fuse.fuse_ino_t, size: usize, off: fuse.off_t, _: ?*fuse.fuse_file_info) callconv(.c) void {
    const st = llEnter(req);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = pathForIno(st, ino, &pbuf) orelse return replyErr(req, c.ENOENT);
    var rel: []const u8 = "";
    const rerr = resolveRel(p, -c.ENOENT, &rel);
    if (rerr != 0) return replyErr(req, rerr);
    const irc = st.store.originIntermediatesOk(rel);
    if (irc != 0) return replyErr(req, irc);
    var opbuf: [c.PATH_MAX]u8 = undefined;
    const op = st.store.originPath(&opbuf, rel) catch return replyErr(req, c.ENAMETOOLONG);
    // O_NOFOLLOW blocks listing a planted directory symlink's target (no TOCTOU window).
    const dir = sys.opendirNoFollow(op) orelse {
        const rc = sys.negErrno();
        countMetaErr(st, rc);
        return replyErr(req, rc);
    };
    defer sys.closedir(dir);
    var reply: [readdir_reply_max]u8 = undefined;
    var used: usize = 0;
    var names = OriginDirNames{ .dir = dir, .hide_cluster = rel.len == 0 };
    const emit = LlDirFiller{ .req = req, .buf = reply[0..@min(size, reply.len)], .used = &used };
    readdirResume(&names, emit, off);
    _ = fuse.fuse_reply_buf(req, &reply[0], used);
}

fn llOps() fuse.fuse_lowlevel_ops {
    var o = std.mem.zeroes(fuse.fuse_lowlevel_ops);
    o.init = ll_init;
    o.destroy = ll_destroy;
    o.lookup = ll_lookup;
    o.forget = ll_forget;
    o.forget_multi = ll_forget_multi;
    o.getattr = ll_getattr;
    o.setattr = ll_setattr;
    o.open = ll_open;
    o.create = ll_create;
    o.read = ll_read;
    o.write = ll_write;
    o.release = ll_release;
    o.fsync = ll_fsync;
    o.unlink = ll_unlink;
    o.mkdir = ll_mkdir;
    o.rmdir = ll_rmdir;
    o.rename = ll_rename;
    o.statfs = ll_statfs;
    o.readdir = ll_readdir;
    return o;
}

// Session lifecycle: mount, attach across exec, and the handover exec itself.

const mount_opts_max: usize = 192;

/// Builds mount options. `auto_unmount` keeps a `fusermount3` socket across `execve`
/// so handed-over mounts still unmount when the replacement image exits.
fn mountOpts(buf: *[mount_opts_max]u8, allow_other: bool) ![:0]u8 {
    return std.mem.printSentinel(buf, "default_permissions,auto_unmount,fsname=modelfs,subtype=modelfs{s}", .{
        if (allow_other) ",allow_other" else "",
    }, 0);
}

fn newSession(args: *fuse.fuse_args, o: *const fuse.fuse_lowlevel_ops, st: *State) ?*fuse.fuse_session {
    // libfuse 3.17 moved the constructor behind a version-stamped call; the
    // vendored arm64 3.14 still exports the plain one.
    if (@hasDecl(fuse, "fuse_session_new_fn"))
        return fuse.fuse_session_new_fn(args, o, @sizeOf(fuse.fuse_lowlevel_ops), st);
    return fuse.fuse_session_new(args, o, @sizeOf(fuse.fuse_lowlevel_ops), st);
}

/// Mounts and serves `st.mountpoint` (exits without unmounting on SIGUSR2 handover).
/// Caller calls `st.deinit()`.
pub fn run(st: *State) c_int {
    return serve(st, null);
}

/// Serves a FUSE connection inherited across exec: no mount, no INIT
/// negotiation; `fuse_fd` is the fd the previous image was serving.
pub fn attach(st: *State, fuse_fd: c_int) c_int {
    return serve(st, fuse_fd);
}

fn serve(st: *State, inherit_fd: ?c_int) c_int {
    var opt_buf: [mount_opts_max]u8 = undefined;
    const opts = mountOpts(&opt_buf, st.allow_other) catch return 1;
    var prog_z: [8]u8 = "modelfs\x00".*;
    var dash_o: [3]u8 = "-o\x00".*;
    var argv = [_][*c]u8{ &prog_z, &dash_o, opts.ptr };
    var args = fuse.fuse_args{ .argc = argv.len, .argv = &argv, .allocated = 0 };

    const o = llOps();
    const se = newSession(&args, &o, st) orelse {
        std.log.err("fuse_session_new failed", .{});
        return 1;
    };
    var keep_session = false;
    defer if (!keep_session) fuse.fuse_session_destroy(se);

    if (inherit_fd) |fd| {
        st.fuse_fd = fd;
    } else {
        var mz_buf: [c.PATH_MAX]u8 = undefined;
        const mz = sys.toZ(&mz_buf, st.mountpoint) catch return 1;
        if (fuse.fuse_session_mount(se, mz) != 0) return 1;
        st.fuse_fd = fuse.fuse_session_fd(se);
    }
    // Install custom I/O on both mount and attach paths so `ioRead` captures `FUSE_INIT`
    // verbatim for future `modelfs update` handovers. On fresh mount, failure degrades gracefully.
    var io = std.mem.zeroes(fuse.fuse_custom_io);
    io.read = ioRead;
    io.writev = ioWritev;
    const iorc = fuse.fuse_session_custom_io(se, &io, st.fuse_fd);
    if (iorc != 0) {
        if (inherit_fd != null) {
            std.log.err("handover: custom io on FUSE fd {d} failed (rc {d})", .{ st.fuse_fd, iorc });
            return 1;
        }
        std.log.warn("custom io on FUSE fd {d} failed (rc {d}); serving normally, but 'modelfs update' cannot replace this image", .{ st.fuse_fd, iorc });
    }
    _ = sys.setCloexec(st.fuse_fd, true);
    {
        var p: [2]c_int = .{ -1, -1 };
        if (c.pipe(&p) != 0) {
            std.log.err("handover: wakeup pipe failed", .{});
            return 1;
        }
        _ = sys.setCloexec(p[0], true);
        _ = sys.setCloexec(p[1], true);
        _ = sys.setNonblocking(p[0], true);
        _ = sys.setNonblocking(p[1], true);
        st.wakeup_r = p[0];
        st.wakeup_w = p[1];
    }
    if (iorc == 0) {
        st.fuse_nonblock = sys.setNonblocking(st.fuse_fd, true) == 0;
    }
    if (inherit_fd == null) {
        if (fuse.fuse_daemonize(@intFromBool(!st.detach)) != 0) {
            std.log.err("fuse_daemonize failed; refusing to serve", .{});
            fuse.fuse_session_unmount(se);
            return 1;
        }
    } else {
        if (!replayInit(st, se)) return 1;
        // Back on for the image that is serving: a later auto_unmount
        // helper or any other fork must not inherit the peer sockets.
        st.server.setListenCloexec(true);
        std.log.info("attached to the FUSE connection on fd {d}", .{st.fuse_fd});
    }

    _ = fuse.fuse_set_signal_handlers(se);
    installHandoverSignal(st, se);
    // New image is about to serve; ack `modelfs update` now.
    if (st.update_token) |tok| writeAck(st, tok);
    const rc = fuse.fuse_session_loop_mt_31(se, 0);
    fuse.fuse_remove_signal_handlers(se);
    // `fuse_remove_signal_handlers` only resets HUP/INT/TERM/PIPE; restore SIGUSR2 too.
    removeHandoverSignal();

    if (st.handover_asked.load(.acquire)) {
        // Skip unmount/destroy to preserve `fuse_fd` across `execve`; reaching return means exec failed.
        keep_session = true;
        _ = sys.setNonblocking(st.fuse_fd, false);
        execHandover(st) catch |err| {
            std.log.err("handover exec failed: {t}; the mount is unserved, restart the daemon", .{err});
        };
        return 1;
    }
    if (inherit_fd == null) fuse.fuse_session_unmount(se);
    return rc;
}

/// Polls `fd` against the handover wakeup fd and returns its revents via
/// `revents_0`; -2 when handover was asked for during the wait.
fn pollFuseOrWakeup(st: *State, fd: c_int, revents_0: *c_short) c_int {
    var pfds = [2]c.pollfd{
        .{ .fd = fd, .events = c.POLLIN, .revents = 0 },
        .{ .fd = st.wakeup_r, .events = c.POLLIN, .revents = 0 },
    };
    const pr = c.poll(&pfds, 2, -1);
    revents_0.* = pfds[0].revents;
    if (pr > 0 and st.handover_asked.load(.acquire)) return -2;
    return pr;
}

fn ioRead(fd: c_int, buf: ?*anyopaque, size: usize, userdata: ?*anyopaque) callconv(.c) isize {
    const st: *State = @ptrCast(@alignCast(userdata.?));
    while (true) {
        if (st.handover_asked.load(.acquire)) {
            // `fuse_custom_io.read` follows `read(2)` ABI: return -1 with `errno = EINTR`.
            std.c._errno().* = c.EINTR;
            return -1;
        }
        if (st.fuse_nonblock) {
            // Nonblocking `/dev/fuse`: 1-syscall read when queued, `poll` on `EAGAIN`
            // (prevents thundering-herd workers from blocking in `read` past SIGUSR2 wakeup).
            const n = c.read(fd, buf, size);
            if (n > 0) {
                const bytes: [*]const u8 = @ptrCast(buf.?);
                captureInit(st, bytes[0..@intCast(n)]);
                return n;
            }
            if (n == 0) return 0;
            const err = sys.errno();
            if (err == c.EINTR) continue;
            if ((err == c.EAGAIN or err == c.EWOULDBLOCK) and st.wakeup_r >= 0) {
                var revents_0: c_short = 0;
                const pr = pollFuseOrWakeup(st, fd, &revents_0);
                if (pr == -2) {
                    std.c._errno().* = c.EINTR;
                    return -1;
                }
                if (pr < 0) {
                    if (sys.errno() == c.EINTR) continue;
                    return pr;
                }
                continue;
            }
            return n;
        }
        if (st.wakeup_r >= 0) {
            var revents_0: c_short = 0;
            const pr = pollFuseOrWakeup(st, fd, &revents_0);
            if (pr == -2) {
                std.c._errno().* = c.EINTR;
                return -1;
            }
            if (pr < 0) {
                if (sys.errno() == c.EINTR) continue;
                return pr;
            }
            if (revents_0 & c.POLLIN == 0) continue;
        }
        const n = c.read(fd, buf, size);
        if (n > 0) {
            const bytes: [*]const u8 = @ptrCast(buf.?);
            captureInit(st, bytes[0..@intCast(n)]);
            return n;
        }
        if (n == 0 or sys.errno() != c.EINTR) return n;
    }
}

/// Captures the first `FUSE_INIT` wire payload verbatim (libfuse's `fuse_conn_info` drops
/// wire bits like `FUSE_MAX_PAGES`, which would break 1 MiB reads after handover).
fn captureInit(st: *State, msg: []const u8) void {
    if (st.init_len.load(.acquire) != 0) return;
    if (msg.len < @sizeOf(FuseInHeader)) return;
    if (std.mem.readInt(u32, msg[4..8], .little) != fuse_opcode_init) return;
    const len = std.mem.readInt(u32, msg[0..4], .little);
    if (len < @sizeOf(FuseInHeader) or len > st.init_raw.len or len > msg.len) {
        std.log.warn("FUSE_INIT length {d} not capturable (read {d}, cap {d}); 'modelfs update' cannot replace this image", .{ len, msg.len, st.init_raw.len });
        return;
    }
    @memcpy(st.init_raw[0..len], msg[0..len]);
    st.init_len.store(len, .release);
}

fn ioWritev(fd: c_int, iov: ?*c.iovec, count: c_int, userdata: ?*anyopaque) callconv(.c) isize {
    const st: *State = @ptrCast(@alignCast(userdata.?));
    if (!st.swallow_reply.load(.acquire)) return c.writev(fd, iov, @intCast(count));
    // Synthetic handover INIT: kernel already got its reply, so report success without writing.
    var total: isize = 0;
    var i: usize = 0;
    const vec: [*]const c.iovec = @ptrCast(iov.?);
    while (i < @as(usize, @intCast(count))) : (i += 1) total += @intCast(vec[i].iov_len);
    return total;
}

/// FUSE kernel ABI (linux/fuse.h): the request header every message on the
/// connection starts with, and the one opcode the daemon recognises itself.
const fuse_opcode_init: u32 = 26;

const FuseInHeader = extern struct {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    total_extlen: u16,
    padding: u16,
};

/// Replays the captured `FUSE_INIT` into libfuse with replies swallowed (kernel already
/// negotiated once). Verifies acceptance via `st.init_seen` set by `ll_init`.
fn replayInit(st: *State, se: *fuse.fuse_session) bool {
    const len = st.init_len.load(.acquire);
    if (len == 0) {
        std.log.err("handover: no FUSE_INIT request to replay", .{});
        return false;
    }
    st.swallow_reply.store(true, .release);
    var aligned: [handover.init_max]u8 align(8) = undefined;
    @memcpy(aligned[0..len], st.init_raw[0..len]);
    var buf = fuse.fuse_buf{ .size = len, .mem = &aligned };
    fuse.fuse_session_process_buf(se, &buf);
    st.swallow_reply.store(false, .release);
    if (!st.init_seen.load(.acquire)) {
        std.log.err("handover: libfuse refused the replayed FUSE_INIT", .{});
        return false;
    }
    return true;
}

var live_session: std.atomic.Value(?*fuse.fuse_session) = .init(null);
var live_state: std.atomic.Value(?*State) = .init(null);
/// Active `onUsr2` handler count; `removeHandoverSignal` drains to 0 before session destroy.
var usr2_inflight: std.atomic.Value(u32) = .init(0);

/// Async-signal-safe SIGUSR2 handover trigger. Ignores signal if no `FUSE_INIT` was
/// captured or `update.req` is absent (no alloc/lock/log).
fn onUsr2(_: c_int) callconv(.c) void {
    // Seq_cst Dekker pair with removeHandoverSignal: either this increment is
    // visible before removeHandoverSignal checks usr2_inflight, or this load
    // observes the null live_state store before teardown destroys State/session.
    _ = usr2_inflight.fetchAdd(1, .seq_cst);
    defer _ = usr2_inflight.fetchSub(1, .release);
    const st = live_state.load(.seq_cst) orelse return;
    if (st.init_len.load(.acquire) == 0) {
        const msg = "modelfs: SIGUSR2 ignored (no FUSE_INIT captured); update cannot proceed\n";
        _ = c.write(2, msg.ptr, msg.len);
        return;
    }
    // `update.req` authorizes handover so a stray SIGUSR2 cannot drop the mount (`open` is async-signal-safe).
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const req_path = sys.joinZ(&pbuf, st.store.cache, handover.req_file) catch return;
    const fd = sys.open(req_path, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
    if (fd < 0) return;
    _ = sys.close(fd);
    st.handover_asked.store(true, .release);
    // Mark the session exited BEFORE waking blocked ioRead workers so a woken
    // worker already sees fuse_session_exited(se) == true.
    if (live_session.load(.seq_cst)) |se| fuse.fuse_session_exit(se);
    if (st.wakeup_w >= 0) {
        var b: [1]u8 = .{1};
        _ = c.write(st.wakeup_w, &b, 1);
    }
}

fn installHandoverSignal(st: *State, se: *fuse.fuse_session) void {
    // Install handler before publishing live_* so a failed sigaction cannot
    // leave a dangling handler pointer to freed State.
    if (sys.setSignalHandler(c.SIGUSR2, onUsr2, c.SA_RESTART) != 0) {
        std.log.err("handover: SIGUSR2 handler install failed (errno {d}); 'modelfs update' cannot replace this image", .{sys.errno()});
        return;
    }
    live_state.store(st, .release);
    live_session.store(se, .release);
}

/// Restores SIGUSR2 to `SIG_DFL` (using `null` since musl `SIG_DFL` fails translate-c),
/// clears `live_*` with `seq_cst`, and spins until `usr2_inflight == 0`. Idempotent.
fn removeHandoverSignal() void {
    if (sys.setSignalHandler(c.SIGUSR2, null, 0) != 0) {
        std.log.warn("handover: SIGUSR2 restore to SIG_DFL failed (errno {d})", .{sys.errno()});
    }
    live_state.store(null, .seq_cst);
    live_session.store(null, .seq_cst);
    while (usr2_inflight.load(.seq_cst) != 0) std.atomic.spinLoopHint();
}

test "removeHandoverSignal clears live_* and restores SIGUSR2 to SIG_DFL" {
    // `removeHandoverSignal` is the inverse of `installHandoverSignal` (fake session ptr suffices).
    var st: State = undefined;
    var se_slot: usize = 0;
    const se: *fuse.fuse_session = @ptrCast(@alignCast(&se_slot));
    installHandoverSignal(&st, se);
    try std.testing.expect(live_state.load(.acquire) == &st);
    try std.testing.expect(live_session.load(.acquire) == se);
    var installed = std.mem.zeroes(c.struct_sigaction);
    try std.testing.expectEqual(@as(c_int, 0), c.sigaction(c.SIGUSR2, null, &installed));
    const installed_handler = if (comptime @import("builtin").target.abi == .musl)
        installed.__sa_handler.sa_handler
    else
        installed.__sigaction_handler.sa_handler;
    try std.testing.expect(installed_handler == onUsr2);
    try std.testing.expect(installed.sa_flags & c.SA_RESTART != 0);

    removeHandoverSignal();
    try std.testing.expect(live_state.load(.acquire) == null);
    try std.testing.expect(live_session.load(.acquire) == null);

    // Idempotent inverse.
    removeHandoverSignal();
    try std.testing.expect(live_state.load(.acquire) == null);
    try std.testing.expect(live_session.load(.acquire) == null);

    var cur = std.mem.zeroes(c.struct_sigaction);
    _ = c.sigaction(c.SIGUSR2, null, &cur);
    const handler = if (comptime @import("builtin").target.abi == .musl)
        cur.__sa_handler.sa_handler
    else
        cur.__sigaction_handler.sa_handler;
    // null == SIG_DFL bits; avoid c.SIG_DFL (musl translate-c @compileError).
    try std.testing.expect(handler == null);
}

/// Snapshots `st.nodes` sorted by `ino` for deterministic handover blobs.
/// Caller frees returned slice; `path` slices borrow from `st.nodes` until teardown.
fn snapNodes(st: *State, gpa: std.mem.Allocator) ![]handover.NodeSnap {
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    var list: std.ArrayList(handover.NodeSnap) = .empty;
    errdefer list.deinit(gpa);
    var it = st.nodes.iterator();
    while (it.next()) |e| {
        try list.append(gpa, .{ .ino = e.key_ptr.*, .path = e.value_ptr.path, .nlookup = e.value_ptr.nlookup });
    }
    std.mem.sort(handover.NodeSnap, list.items, {}, struct {
        fn lessThan(_: void, a: handover.NodeSnap, b: handover.NodeSnap) bool {
            return a.ino < b.ino;
        }
    }.lessThan);
    return list.toOwnedSlice(gpa);
}

/// Snapshots `st.opens` sorted by `fh` for deterministic handover blobs. Caller frees returned slice.
fn snapOpens(st: *State, gpa: std.mem.Allocator) ![]handover.OpenSnap {
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    var list: std.ArrayList(handover.OpenSnap) = .empty;
    errdefer list.deinit(gpa);
    var it = st.opens.iterator();
    while (it.next()) |e| {
        try list.append(gpa, .{ .fh = e.key_ptr.*, .path = e.value_ptr.* });
    }
    std.mem.sort(handover.OpenSnap, list.items, {}, struct {
        fn lessThan(_: void, a: handover.OpenSnap, b: handover.OpenSnap) bool {
            return a.fh < b.fh;
        }
    }.lessThan);
    return list.toOwnedSlice(gpa);
}

/// Rebuilds `nodes`, `paths`, `opens`, and counters from handover snapshot before serving.
pub fn restoreMaps(st: *State, owned: *const handover.Owned) !void {
    st.nodes_mu.lockUncancelable(st.io);
    defer st.nodes_mu.unlock(st.io);
    st.next_ino = owned.next_ino;
    st.next_fh = owned.next_fh;
    try st.nodes.ensureUnusedCapacity(st.gpa, @intCast(owned.nodes.len));
    try st.paths.ensureUnusedCapacity(st.gpa, @intCast(owned.nodes.len));
    try st.opens.ensureUnusedCapacity(st.gpa, @intCast(owned.opens.len));
    for (owned.nodes) |n| {
        const path = try st.gpa.dupe(u8, n.path);
        st.nodes.putAssumeCapacity(n.ino, .{ .path = path, .nlookup = n.nlookup });
        st.paths.putAssumeCapacity(path, n.ino);
    }
    for (owned.opens) |o| {
        st.opens.putAssumeCapacity(o.fh, try st.gpa.dupe(u8, o.path));
    }
}

/// Replaces this process image via `execve` with the binary named in `update.req`,
/// passing `fuse_fd`, listen fds, and a sealed memfd state blob. Returns only on error.
fn execHandover(st: *State) !void {
    const gpa = st.gpa;
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const req_path = try sys.joinZ(&pbuf, st.store.cache, handover.req_file);
    var req_owner: u32 = 0;
    // The CLI fsyncs then SIGUSR2; still retry ENOENT briefly so a delayed
    // directory update cannot turn a successful update into a dead mount.
    const req_blob = blk: {
        var waited: u32 = 0;
        while (true) {
            var open_errno: i32 = 0;
            break :blk sys.readFileAllocNoFollowOpenErrno(gpa, req_path, handover.req_max_bytes, &open_errno, &req_owner) catch |err| {
                if (err == error.OpenFailed and open_errno == c.ENOENT and waited < 1000) {
                    sys.sleepMs(st.store.io, 50);
                    waited += 50;
                    continue;
                }
                std.log.err("handover: cannot read {s} ({t} errno {d})", .{ req_path, err, open_errno });
                return error.NoRequest;
            };
        }
    };
    // Check uid on the opened fd (not path stat) to reject co-tenant swaps in cache dir.
    if (!handover.reqOwnerOk(req_owner, sys.euidSelf())) {
        std.log.err("handover: {s} is owned by uid {d}, not this daemon (uid {d} or root); refusing to exec", .{ req_path, req_owner, sys.euidSelf() });
        return error.ForeignRequest;
    }
    defer gpa.free(req_blob);
    const parsed = handover.decodeReq(gpa, req_blob) catch return error.BadRequest;
    defer parsed.deinit();
    const bin = parsed.value.bin;
    if (bin.len == 0 or bin[0] != '/') return error.BadBin;

    const node_snaps = try snapNodes(st, gpa);
    defer gpa.free(node_snaps);
    const open_snaps = try snapOpens(st, gpa);
    defer gpa.free(open_snaps);
    const blob = try handover.encode(gpa, .{
        .origin = st.store.origin,
        .cache = st.store.cache,
        .id = st.catalog.self_id,
        .mount = st.mountpoint,
        .piece = st.store.piece_size,
        .listen = st.listen_port,
        .water = st.store.water,
        .direct_io = st.direct_io,
        .allow_other = st.allow_other,
        .log_level = st.log_level,
        .fuse_fd = st.fuse_fd,
        .listen_fds = st.server.listen_fds.items,
        .advertise = st.catalog.addrs,
        .seeds = st.catalog.seeds,
        .psk = st.server.psk,
        .init = st.init_raw[0..st.init_len.load(.acquire)],
        .nodes = node_snaps,
        .opens = open_snaps,
        .next_ino = st.next_ino,
        .next_fh = st.next_fh,
    });
    defer {
        std.crypto.secureZero(u8, blob);
        gpa.free(blob);
    }
    const state_fd = try sys.memfdSealed(blob);
    // Close sealed memfd (contains PSK) on any failure before/at `execve`.
    errdefer sys.close(state_fd);
    // Everything the next image must find has to survive execve; the sealed
    // memfd carries the secret, so the fd number is all argv needs.
    if (sys.setCloexec(state_fd, false) != 0) return error.Cloexec;
    if (sys.setCloexec(st.fuse_fd, false) != 0) return error.Cloexec;
    st.server.setListenCloexec(false);

    var bin_z: [c.PATH_MAX]u8 = undefined;
    const bz = try sys.toZ(&bin_z, bin);
    const argv_z = try handover.execArgvZ(gpa, bin, state_fd, st.mountpoint);
    // Only reached when execve fails: on success this image is gone.
    defer handover.freeExecArgvZ(gpa, argv_z);
    // Log handover discontinuity with sanitized `bin` path (`proto.displayName`).
    std.log.info("handover: execing into {s} to serve {s} (listen :{d})", .{
        proto.displayName(bin),
        st.mountpoint,
        st.listen_port,
    });
    _ = c.execve(bz, @ptrCast(argv_z.ptr), std.c.environ);
    return error.ExecFailed;
}

/// Writes `update.ack` so `modelfs update` knows the new image is serving; warns on failure.
fn writeAck(st: *State, token: []const u8) void {
    const gpa = st.gpa;
    const blob = handover.encodeAck(gpa, token) catch |err| {
        std.log.warn("handover ack encode failed for cache {s} ({t}); update waiter will time out", .{ proto.displayName(st.store.cache), err });
        return;
    };
    defer gpa.free(blob);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const p = sys.joinZ(&pbuf, st.store.cache, handover.ack_file) catch |err| {
        std.log.warn("handover ack path too long for cache {s} ({t}); update waiter will time out", .{ proto.displayName(st.store.cache), err });
        return;
    };
    const rc = sys.writeFileOwnerOnly(p, blob);
    if (rc != 0) {
        std.log.warn("handover ack write failed for {s} (errno {d}); update waiter will time out", .{ proto.displayName(st.store.cache), -rc });
    }
}

/// Minimal `State` for testing inode/handle tables without mount/origin/server (`freeTables` tears down).
fn tableFixture(gpa: std.mem.Allocator) State {
    return .{
        .gpa = gpa,
        .io = std.testing.io,
        .store = undefined,
        .catalog = undefined,
        .server = undefined,
        .direct_io = true,
        .start_secs = 0,
    };
}

fn freeTables(st: *State) void {
    var it = st.nodes.iterator();
    while (it.next()) |e| st.gpa.free(e.value_ptr.path);
    st.nodes.deinit(st.gpa);
    st.paths.deinit(st.gpa);
    var o = st.opens.iterator();
    while (o.next()) |e| st.gpa.free(e.value_ptr.*);
    st.opens.deinit(st.gpa);
}

test "read buffers come from slots, are reused, and fall back past the last one" {
    const gpa = std.testing.allocator;
    var st = tableFixture(gpa);
    defer {
        for (st.read_bufs) |slot| {
            if (slot) |b| gpa.free(b);
        }
        freeTables(&st);
    }

    // A slot is claimed exclusively and handed back, so the same read size
    // twice in a row costs one allocation, not two.
    const first = claimReadBuf(&st, 4096).?;
    try std.testing.expectEqual(@as(?usize, 0), first.slot);
    try std.testing.expectEqual(@as(usize, 4096), first.bytes.len);
    first.release();
    const again = claimReadBuf(&st, 8192).?;
    try std.testing.expectEqual(@as(?usize, 0), again.slot);
    try std.testing.expectEqual(@as(usize, 8192), again.bytes.len);

    // Concurrent readers take distinct slots; the whole pool is usable.
    var held: [read_slots]ReadBuf = undefined;
    held[0] = again;
    for (1..read_slots) |i| {
        held[i] = claimReadBuf(&st, read_slot_bytes).?;
        try std.testing.expectEqual(@as(?usize, i), held[i].slot);
    }

    // Past the last slot a reader still gets a buffer, from the allocator,
    // rather than blocking or replying short.
    const overflow = claimReadBuf(&st, 4096).?;
    try std.testing.expectEqual(@as(?usize, null), overflow.slot);
    try std.testing.expectEqual(@as(usize, 4096), overflow.bytes.len);
    overflow.release();

    // A request larger than a slot skips the pool entirely: a slot-sized
    // reply would be short, which the page-cache path reads as a hole.
    const huge = claimReadBuf(&st, read_slot_bytes + 1).?;
    try std.testing.expectEqual(@as(?usize, null), huge.slot);
    try std.testing.expectEqual(read_slot_bytes + 1, huge.bytes.len);
    huge.release();

    // Releasing frees the bit, not the buffer, so the next claim reuses it.
    for (held) |h| h.release();
    try std.testing.expectEqual(@as(u16, 0), st.read_taken.load(.acquire));
    const reused = claimReadBuf(&st, 16).?;
    try std.testing.expectEqual(@as(?usize, 0), reused.slot);
    reused.release();
}

test "childPath joins under the root without doubling the slash" {
    var buf: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqualStrings("/a", childPath(&buf, "/", "a").?);
    try std.testing.expectEqualStrings("/a/b", childPath(&buf, "/a", "b").?);
    try std.testing.expectEqualStrings("/a/b/c", childPath(&buf, "/a/b", "c").?);
    // A name that would not fit is refused rather than truncated: a
    // truncated path names a different file.
    var tiny: [c.PATH_MAX]u8 = undefined;
    const long = &@as([c.PATH_MAX - 1]u8, @splat('x'));
    try std.testing.expectEqual(@as(?[:0]const u8, null), childPath(&tiny, "/a", long));
}

test "internPath mints once, counts lookups, and forgets at zero" {
    const gpa = std.testing.allocator;
    var st = tableFixture(gpa);
    defer freeTables(&st);

    // The root is fixed by the protocol and never enters the table.
    try std.testing.expectEqual(root_ino, try internPath(&st, "/"));
    try std.testing.expectEqual(@as(usize, 0), st.nodes.count());

    const a = try internPath(&st, "/gguf/a.bin");
    const b = try internPath(&st, "/gguf/b.bin");
    try std.testing.expect(a != b);
    // A second lookup of the same name is the same inode with one more
    // reference, not a new number: the kernel would otherwise hold two.
    try std.testing.expectEqual(a, try internPath(&st, "/gguf/a.bin"));
    try std.testing.expectEqual(@as(u64, 2), st.nodes.get(a).?.nlookup);

    var buf: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqualStrings("/gguf/a.bin", pathForIno(&st, a, &buf).?);
    try std.testing.expectEqualStrings("/", pathForIno(&st, root_ino, &buf).?);

    // One forget of two references keeps the node; the second drops it.
    dropLookup(&st, a, 1);
    try std.testing.expectEqualStrings("/gguf/a.bin", pathForIno(&st, a, &buf).?);
    dropLookup(&st, a, 1);
    try std.testing.expectEqual(@as(?[:0]const u8, null), pathForIno(&st, a, &buf));
    try std.testing.expect(!st.paths.contains("/gguf/a.bin"));

    // Inode numbers are never reused, so a request naming a forgotten one
    // can only answer ENOENT, never a different file.
    try std.testing.expect(try internPath(&st, "/gguf/a.bin") > b);
    // A batched forget larger than the count still drops exactly once, and
    // the root is not forgettable.
    dropLookup(&st, b, 99);
    try std.testing.expectEqual(@as(?[:0]const u8, null), pathForIno(&st, b, &buf));
    dropLookup(&st, root_ino, 1);
    try std.testing.expectEqualStrings("/", pathForIno(&st, root_ino, &buf).?);
    // Counter exhaustion refuses to mint 0, `root_ino` (1), or wrap `maxInt(u64)`.
    st.nodes_mu.lockUncancelable(st.io);
    st.next_ino = std.math.maxInt(u64);
    st.nodes_mu.unlock(st.io);
    try std.testing.expectError(error.OutOfInodes, internPath(&st, "/never.bin"));
    try std.testing.expect(!st.paths.contains("/never.bin"));
    st.nodes_mu.lockUncancelable(st.io);
    st.next_ino = root_ino;
    st.nodes_mu.unlock(st.io);
    try std.testing.expectError(error.OutOfInodes, internPath(&st, "/never.bin"));
    // nlookup saturates at the top instead of wrapping to a fresh node.
    const sat = try internPath(&st, "/gguf/a.bin");
    st.nodes_mu.lockUncancelable(st.io);
    st.nodes.getPtr(sat).?.nlookup = std.math.maxInt(u64);
    st.nodes_mu.unlock(st.io);
    try std.testing.expectEqual(sat, try internPath(&st, "/gguf/a.bin"));
    try std.testing.expectEqual(std.math.maxInt(u64), st.nodes.get(sat).?.nlookup);
}

test "open handles resolve to their path and are released by fh" {
    const gpa = std.testing.allocator;
    var st = tableFixture(gpa);
    defer freeTables(&st);

    var buf: [c.PATH_MAX]u8 = undefined;
    const fh = rememberOpen(&st, "/gguf/a.bin");
    try std.testing.expect(fh != 0);
    try std.testing.expectEqualStrings("/gguf/a.bin", pathForFh(&st, fh, &buf).?);
    // Handle 0 means "no record kept", so it must never resolve.
    try std.testing.expectEqual(@as(?[:0]const u8, null), pathForFh(&st, 0, &buf));
    try std.testing.expectEqual(@as(?[:0]const u8, null), pathForFh(&st, fh + 1, &buf));

    const second = rememberOpen(&st, "/gguf/a.bin");
    try std.testing.expect(second != fh);
    forgetOpen(&st, fh);
    try std.testing.expectEqual(@as(?[:0]const u8, null), pathForFh(&st, fh, &buf));
    // The other handle on the same file is untouched.
    try std.testing.expectEqualStrings("/gguf/a.bin", pathForFh(&st, second, &buf).?);
    forgetOpen(&st, second);
    forgetOpen(&st, 0);
    // A counter-top blob must not mint fh 0 (the no-record sentinel) or
    // wrap onto a live handle: both read as the existing no-record 0.
    st.nodes_mu.lockUncancelable(st.io);
    st.next_fh = 0;
    st.nodes_mu.unlock(st.io);
    try std.testing.expectEqual(@as(u64, 0), rememberOpen(&st, "/gguf/a.bin"));
    st.nodes_mu.lockUncancelable(st.io);
    st.next_fh = std.math.maxInt(u64);
    st.nodes_mu.unlock(st.io);
    try std.testing.expectEqual(@as(u64, 0), rememberOpen(&st, "/gguf/a.bin"));
}

test "renamedPath rewrites only paths the rename covers" {
    const gpa = std.testing.allocator;
    const cases = [_]struct { path: []const u8, want: ?[]const u8 }{
        .{ .path = "/a", .want = "/z" },
        .{ .path = "/a/b", .want = "/z/b" },
        .{ .path = "/a/b/c", .want = "/z/b/c" },
        // A prefix that does not end on a component boundary is a
        // different name: /ab must not move when /a does.
        .{ .path = "/ab", .want = null },
        .{ .path = "/abc/d", .want = null },
        .{ .path = "/b", .want = null },
        .{ .path = "/", .want = null },
    };
    for (cases) |tc| {
        const got = try renamedPath(gpa, "/a", "/z", tc.path);
        if (tc.want) |want| {
            defer gpa.free(got.?);
            try std.testing.expectEqualStrings(want, got.?);
        } else {
            try std.testing.expectEqual(@as(?[]u8, null), got);
        }
    }
}

test "renameNodes moves a subtree and its open handles, and lets the destination win" {
    const gpa = std.testing.allocator;
    var st = tableFixture(gpa);
    defer freeTables(&st);

    const dir = try internPath(&st, "/d");
    const child = try internPath(&st, "/d/sub/f.txt");
    const other = try internPath(&st, "/keep");
    const fh = rememberOpen(&st, "/d/sub/f.txt");

    renameNodes(&st, "/d", "/moved");

    var buf: [c.PATH_MAX]u8 = undefined;
    // The kernel keeps these inode numbers across a rename, so they must
    // now resolve to the new names, not the old ones.
    try std.testing.expectEqualStrings("/moved", pathForIno(&st, dir, &buf).?);
    try std.testing.expectEqualStrings("/moved/sub/f.txt", pathForIno(&st, child, &buf).?);
    try std.testing.expectEqualStrings("/moved/sub/f.txt", pathForFh(&st, fh, &buf).?);
    try std.testing.expectEqualStrings("/keep", pathForIno(&st, other, &buf).?);
    try std.testing.expectEqual(child, st.paths.get("/moved/sub/f.txt").?);
    try std.testing.expect(!st.paths.contains("/d/sub/f.txt"));

    // Displaced destination loses path mapping; forgetting it must not unmap the winner.
    const victim = try internPath(&st, "/victim");
    renameNodes(&st, "/keep", "/victim");
    try std.testing.expectEqual(other, st.paths.get("/victim").?);
    dropLookup(&st, victim, 1);
    try std.testing.expectEqual(other, st.paths.get("/victim").?);
    try std.testing.expectEqualStrings("/victim", pathForIno(&st, other, &buf).?);
    forgetOpen(&st, fh);
}

test "restoreMaps rebuilds the tables a handover snapshot carried" {
    const gpa = std.testing.allocator;
    var st = tableFixture(gpa);
    defer freeTables(&st);

    var owned: handover.Owned = .{
        .origin = &.{},
        .cache = &.{},
        .id = &.{},
        .mount = &.{},
        .piece = 0,
        .listen = 0,
        .water = .{},
        .direct_io = true,
        .allow_other = false,
        .fuse_fd = -1,
        .listen_fds = &.{},
        .advertise = &.{},
        .seeds = &.{},
        .psk = &.{},
        .nodes = @constCast(&[_]handover.NodeSnap{
            .{ .ino = 5, .path = "/gguf/a.bin", .nlookup = 3 },
        }),
        .opens = @constCast(&[_]handover.OpenSnap{
            .{ .fh = 9, .path = "/gguf/a.bin" },
        }),
        .next_ino = 6,
        .next_fh = 10,
        .arena = std.heap.ArenaAllocator.init(gpa),
    };
    owned.arena.deinit();

    try restoreMaps(&st, &owned);

    var buf: [c.PATH_MAX]u8 = undefined;
    // The kernel still holds ino 5 and fh 9 across the exec, so both must
    // resolve without a fresh lookup.
    try std.testing.expectEqualStrings("/gguf/a.bin", pathForIno(&st, 5, &buf).?);
    try std.testing.expectEqualStrings("/gguf/a.bin", pathForFh(&st, 9, &buf).?);
    try std.testing.expectEqual(@as(u64, 3), st.nodes.get(5).?.nlookup);
    // The counters resume where the previous image left them, so a new
    // lookup cannot collide with an inode the kernel already holds.
    try std.testing.expectEqual(@as(u64, 6), try internPath(&st, "/new.bin"));
    try std.testing.expectEqual(@as(u64, 10), rememberOpen(&st, "/new.bin"));
    // The restored reference count is still honored: three forgets, not one.
    dropLookup(&st, 5, 2);
    try std.testing.expectEqualStrings("/gguf/a.bin", pathForIno(&st, 5, &buf).?);
    dropLookup(&st, 5, 1);
    try std.testing.expectEqual(@as(?[:0]const u8, null), pathForIno(&st, 5, &buf));
    forgetOpen(&st, 9);
    forgetOpen(&st, 10);
}

test "handover snapshot bytes do not carry hash-map iteration order" {
    const gpa = std.testing.allocator;
    // Churn `st2` maps to alter internal hash slots; encoded handover blobs must remain byte-equal.
    var st = tableFixture(gpa);
    defer freeTables(&st);
    const a = try internPath(&st, "/gguf/a.bin");
    const b = try internPath(&st, "/gguf/b.bin");
    const dir = try internPath(&st, "/gguf");
    const fh_a = rememberOpen(&st, "/gguf/a.bin");
    const fh_b = rememberOpen(&st, "/gguf/b.bin");

    var st2 = tableFixture(gpa);
    defer freeTables(&st2);
    const a2 = try internPath(&st2, "/gguf/a.bin");
    const b2 = try internPath(&st2, "/gguf/b.bin");
    const dir2 = try internPath(&st2, "/gguf");
    const fh_a2 = rememberOpen(&st2, "/gguf/a.bin");
    const fh_b2 = rememberOpen(&st2, "/gguf/b.bin");
    // Same names mint in the same order on both fixtures: the tables are a
    // function of the lookup history, not of map layout.
    try std.testing.expectEqual(a, a2);
    try std.testing.expectEqual(b, b2);
    try std.testing.expectEqual(dir, dir2);
    try std.testing.expectEqual(fh_a, fh_a2);
    try std.testing.expectEqual(fh_b, fh_b2);
    // Insert/forget churn alters `st2` hash-table layout without changing the surviving set.
    var churn: u64 = 0;
    while (churn < 24) : (churn += 1) {
        var nbuf: [32]u8 = undefined;
        const name = try std.mem.print(&nbuf, "/churn/{d}", .{churn});
        const ino = try internPath(&st2, name);
        dropLookup(&st2, ino, 1);
        const fh = rememberOpen(&st2, name);
        forgetOpen(&st2, fh);
    }

    const node_snaps = try snapNodes(&st, gpa);
    defer gpa.free(node_snaps);
    const open_snaps = try snapOpens(&st, gpa);
    defer gpa.free(open_snaps);
    const node_snaps2 = try snapNodes(&st2, gpa);
    defer gpa.free(node_snaps2);
    const open_snaps2 = try snapOpens(&st2, gpa);
    defer gpa.free(open_snaps2);

    const knobs = handover.Knobs{
        .origin = "/origin",
        .cache = "/cache",
        .id = "n1",
        .mount = "/mnt",
        .piece = 4096,
        .listen = 1,
        .water = .{},
        .direct_io = true,
        .allow_other = false,
        .fuse_fd = -1,
        .listen_fds = &.{},
        .advertise = &.{},
        .seeds = &.{},
        .psk = "secret-secret-secret-secret-0123456789ab",
        .nodes = node_snaps,
        .opens = open_snaps,
        .next_ino = st.next_ino,
        .next_fh = st.next_fh,
    };
    // Compare blobs with identical counters so only table snapshot order is tested.
    const blob = try handover.encode(gpa, knobs);
    defer gpa.free(blob);
    var knobs2 = knobs;
    knobs2.nodes = node_snaps2;
    knobs2.opens = open_snaps2;
    const blob2 = try handover.encode(gpa, knobs2);
    defer gpa.free(blob2);
    try std.testing.expectEqualSlices(u8, blob, blob2);
    // Sorted order in the snapshot itself: a diff against a divergent replay
    // names the first state that differs instead of shuffling per process.
    try std.testing.expect(std.sort.isSorted(handover.NodeSnap, node_snaps, {}, struct {
        fn lessThan(_: void, x: handover.NodeSnap, y: handover.NodeSnap) bool {
            return x.ino < y.ino;
        }
    }.lessThan));
    try std.testing.expect(std.sort.isSorted(handover.OpenSnap, open_snaps, {}, struct {
        fn lessThan(_: void, x: handover.OpenSnap, y: handover.OpenSnap) bool {
            return x.fh < y.fh;
        }
    }.lessThan));
}

test "fuse operations wire every supported handler" {
    const o = llOps();
    // Verify exact handler identity (not just non-null) so dropped/swapped ops fail.
    try std.testing.expectEqual(&ll_init, o.init);
    try std.testing.expectEqual(&ll_destroy, o.destroy);
    try std.testing.expectEqual(&ll_lookup, o.lookup);
    // Without forget the inode table grows for the life of the mount, and
    // without the batched form the kernel's FORGET_MULTI is dropped whole.
    try std.testing.expectEqual(&ll_forget, o.forget);
    try std.testing.expectEqual(&ll_forget_multi, o.forget_multi);
    try std.testing.expectEqual(&ll_getattr, o.getattr);
    try std.testing.expectEqual(&ll_setattr, o.setattr);
    try std.testing.expectEqual(&ll_open, o.open);
    try std.testing.expectEqual(&ll_create, o.create);
    try std.testing.expectEqual(&ll_read, o.read);
    try std.testing.expectEqual(&ll_write, o.write);
    try std.testing.expectEqual(&ll_release, o.release);
    try std.testing.expectEqual(&ll_fsync, o.fsync);
    try std.testing.expectEqual(&ll_unlink, o.unlink);
    try std.testing.expectEqual(&ll_mkdir, o.mkdir);
    try std.testing.expectEqual(&ll_rmdir, o.rmdir);
    try std.testing.expectEqual(&ll_rename, o.rename);
    try std.testing.expectEqual(&ll_statfs, o.statfs);
    try std.testing.expectEqual(&ll_readdir, o.readdir);
    // Unwired ops stay ENOSYS: a planted symlink/mknod/link/xattr handler
    // would let a local process create names the path gate never sees.
    try std.testing.expect(o.readlink == null);
    try std.testing.expect(o.mknod == null);
    try std.testing.expect(o.symlink == null);
    try std.testing.expect(o.link == null);
    try std.testing.expect(o.setxattr == null);
    try std.testing.expect(o.getxattr == null);
    try std.testing.expect(o.listxattr == null);
    try std.testing.expect(o.removexattr == null);
    try std.testing.expect(o.readdirplus == null);
    try std.testing.expect(o.getlk == null);
    try std.testing.expect(o.setlk == null);
    try std.testing.expect(o.ioctl == null);
}

test "status doc fits its buffer at the widest id and every counter" {
    const gpa = std.testing.allocator;
    // Render worst-case `status.json` (max id + widest counters) through `writeStatusDoc`.
    var id: [discover.max_id_bytes]u8 = undefined;
    @memset(&id, 'i');
    try std.testing.expect(discover.validId(&id));

    var stats: store_mod.Stats.Snap = .{};
    const snap_info = @typeInfo(store_mod.Stats.Snap).@"struct";
    inline for (snap_info.field_names, snap_info.field_types) |name, T| {
        @field(stats, name) = std.math.maxInt(T);
    }

    var buf: [status_doc_max_bytes]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeStatusDoc(&w, .{
        .id = &id,
        .pid = std.math.minInt(i64),
        .uptime_s = std.math.minInt(i64),
        .peers = std.math.maxInt(u32),
        .piece = std.math.maxInt(u32),
        .inflight = std.math.maxInt(u32),
        .cache_free_pct = std.math.minInt(i32),
        .origin_down = std.math.minInt(i32),
        .now_s = std.math.minInt(i64),
        .mono_s = std.math.minInt(i64),
        .boot_s = std.math.minInt(i64),
        .stats = stats,
    });
    const doc = w.buffered();
    // One line plus the newline: consumers tail/grep it line-oriented.
    try std.testing.expect(doc[doc.len - 1] == '\n');
    try std.testing.expect(std.mem.findScalar(u8, doc[0 .. doc.len - 1], '\n') == null);
    // Still the document every monitor parses, widest or not.
    const StatusDoc = struct {
        id: []const u8,
        pid: i64,
        cache_free_pct: i32,
        stats: store_mod.Stats.Snap,
    };
    const parsed = try std.json.parseFromSlice(StatusDoc, gpa, doc, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expectEqualStrings(&id, parsed.value.id);
    try std.testing.expectEqual(std.math.minInt(i64), parsed.value.pid);
    try std.testing.expectEqual(std.math.maxInt(u64), parsed.value.stats.http_5xx);
    try std.testing.expectEqual(std.math.maxInt(u64), parsed.value.stats.reads_ok);
}

test "statusJson publishes parseable liveness atomically and replaces in place" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-status");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, "/unused", cache_d, 4096, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    try std.testing.expectEqual(&st.store, st.server.store);
    // Two paths sharing one peer id plus one distinct peer: the published
    // count must be unique peers (2), not raw paths (3).
    try st.catalog.paths.append(gpa, .{ .peer_id = "dup", .ip = "10.0.0.1", .port = 18080, .ewma_bps = 1e8, .hops = 0 });
    try st.catalog.paths.append(gpa, .{ .peer_id = "dup", .ip = "10.0.0.2", .port = 18080, .ewma_bps = 1e8, .hops = 0 });
    try st.catalog.paths.append(gpa, .{ .peer_id = "other", .ip = "10.0.0.3", .port = 18080, .ewma_bps = 1e8, .hops = 0 });

    try statusJson(&st);

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const fp = try store_mod.Store.cacheStatusPath(st.store.cache, &pbuf);
    var zbuf: [c.PATH_MAX]u8 = undefined;
    const tmp_fp = try sys.appendExt(&zbuf, fp, ".tmp");
    var stbuf: c.struct_stat = undefined;
    // The rename must leave no staging file behind: a leftover .tmp next to
    // the live artifact means readers raced a torn write.
    try std.testing.expect(sys.statPath(fp, &stbuf) == 0);
    try std.testing.expectEqual(@as(c.mode_t, 0o600), stbuf.st_mode & 0o777);
    try std.testing.expect(sys.statPath(tmp_fp, &stbuf) != 0);

    const blob = try sys.readFileAlloc(gpa, fp, status_doc_max_bytes);
    defer gpa.free(blob);
    const StatsDoc = store_mod.Stats.Snap;
    const StatusDoc = struct {
        id: []const u8,
        pid: i64,
        uptime_s: i64,
        peers: u32,
        piece: u32,
        inflight: u32,
        cache_free_pct: i32,
        origin_down: i32,
        now_s: i64,
        mono_s: i64,
        boot_s: i64,
        stats: StatsDoc,
    };
    const doc = try std.json.parseFromSlice(StatusDoc, gpa, blob, .{});
    defer doc.deinit();
    try std.testing.expectEqualStrings("me", doc.value.id);
    try std.testing.expectEqual(@as(i64, sys.pidSelf()), doc.value.pid);
    try std.testing.expect(doc.value.uptime_s >= 0);
    try std.testing.expectEqual(@as(u32, 2), doc.value.peers);
    try std.testing.expectEqual(@as(u32, 4096), doc.value.piece);
    try std.testing.expectEqual(@as(u32, 0), doc.value.inflight);
    // The saturation gauge rides along: statfs works here, so a real
    // percentage, not the -1 unknown marker.
    try std.testing.expect(doc.value.cache_free_pct >= 0);
    try std.testing.expectEqual(@as(i32, 0), doc.value.origin_down);
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.http_nanos);
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.lease_err);
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.meta_err);
    // `now_s` (epoch), `mono_s` (awake), and `boot_s` (wedge gate, `>= mono_s`).
    try std.testing.expect(doc.value.now_s >= sys.nowSec(st.io) - 5);
    try std.testing.expect(doc.value.mono_s >= sys.monoSec(st.io) - 5);
    try std.testing.expect(doc.value.boot_s >= sys.bootSec(st.io) - 5);
    // `CLOCK_BOOTTIME` >= `CLOCK_MONOTONIC` (accumulates suspend time).
    try std.testing.expect(doc.value.boot_s >= doc.value.mono_s);
    // Counters ride along with the liveness fields: an operator answers
    // "is it serving, from where, is it failing" from one artifact.
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.reads_ok);
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.reads_warm);
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.http_ok);
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.bytes_to_peer);
    try std.testing.expectEqual(@as(u64, 0), doc.value.stats.write_nanos);

    // A later discovery tick republishes: the rename replaces the document
    // wholesale, so the peer count tracks membership instead of growing.
    _ = st.catalog.paths.pop();
    // Bump one counter and require it to surface: the publish path must
    // carry live stats, not a frozen snapshot.
    _ = st.store.stats.fills_peer.fetchAdd(1, .monotonic);
    _ = st.store.stats.bytes_from_peer.fetchAdd(4096, .monotonic);
    _ = st.store.stats.http_405.fetchAdd(3, .monotonic);
    _ = st.store.stats.http_completed.fetchAdd(7, .monotonic);
    _ = st.store.stats.reads_completed.fetchAdd(11, .monotonic);
    _ = st.store.stats.writes_completed.fetchAdd(5, .monotonic);
    _ = st.store.stats.http_send_err.fetchAdd(2, .monotonic);
    _ = st.store.stats.getattr_nanos.fetchAdd(2000, .monotonic);
    _ = st.store.stats.open_nanos.fetchAdd(4000, .monotonic);
    _ = st.store.stats.statfs_nanos.fetchAdd(8000, .monotonic);
    st.store.origin_io_down.store(true, .monotonic);
    try statusJson(&st);
    const blob2 = try sys.readFileAlloc(gpa, fp, status_doc_max_bytes);
    defer gpa.free(blob2);
    const doc2 = try std.json.parseFromSlice(StatusDoc, gpa, blob2, .{});
    defer doc2.deinit();
    try std.testing.expectEqual(@as(u32, 1), doc2.value.peers);
    try std.testing.expectEqual(@as(u64, 1), doc2.value.stats.fills_peer);
    try std.testing.expectEqual(@as(u64, 4096), doc2.value.stats.bytes_from_peer);
    try std.testing.expectEqual(@as(i32, 1), doc2.value.origin_down);
    // Snap fields default to 0, so a missing JSON key would still parse.
    // The four keys 0.5.0 added must actually be in the published document.
    try std.testing.expectEqual(@as(u64, 3), doc2.value.stats.http_405);
    try std.testing.expectEqual(@as(u64, 7), doc2.value.stats.http_completed);
    try std.testing.expectEqual(@as(u64, 11), doc2.value.stats.reads_completed);
    try std.testing.expectEqual(@as(u64, 5), doc2.value.stats.writes_completed);
    try std.testing.expectEqual(@as(u64, 2), doc2.value.stats.http_send_err);
    try std.testing.expectEqual(@as(u64, 2000), doc2.value.stats.getattr_nanos);
    try std.testing.expectEqual(@as(u64, 4000), doc2.value.stats.open_nanos);
    try std.testing.expectEqual(@as(u64, 8000), doc2.value.stats.statfs_nanos);

    // Existing world-readable `status.json` is tightened to 0600 via `writeFileOwnerOnly`.
    try std.testing.expectEqual(@as(i32, 0), c.chmod(fp, 0o644));
    try statusJson(&st);
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(fp, &stbuf));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), stbuf.st_mode & 0o777);
}

test "statusJson unlinks the staging file when rename fails" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-status-tmp");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, "/unused", cache_d, 4096, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const fp = try store_mod.Store.cacheStatusPath(st.store.cache, &pbuf);
    // Directory at destination fails rename; `.tmp` must be unlinked.
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(fp), 0o755));
    try std.testing.expectError(error.StatusRenameFailed, statusJson(&st));

    var zbuf: [c.PATH_MAX]u8 = undefined;
    const tmp_fp = try sys.appendExt(&zbuf, fp, ".tmp");
    var stbuf: c.struct_stat = undefined;
    try std.testing.expect(sys.statPath(tmp_fp, &stbuf) != 0);
}

test "FUSE completion counters include timed caller errors without changing health outcomes" {
    var st: State = undefined;
    st.init(std.testing.allocator, std.testing.io, "/unused", "/unused", 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    const previous_state = tls_state;
    tls_state = &st;
    defer tls_state = previous_state;

    var buf: [16]u8 = undefined;
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_read("/.cluster/lease", &buf, buf.len, 0, null));
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_write("/.cluster/lease", "x", 1, 0, null));
    try std.testing.expectEqual(@as(c_int, -c.EINVAL), mf_write("/model.bin", "x", 1, -1, null));
    const timed = st.store.stats.snap();
    try std.testing.expectEqual(@as(u64, 1), timed.reads_completed);
    try std.testing.expectEqual(@as(u64, 2), timed.writes_completed);
    try std.testing.expectEqual(@as(u64, 0), timed.reads_ok);
    try std.testing.expectEqual(@as(u64, 0), timed.reads_err);
    try std.testing.expectEqual(@as(u64, 0), timed.writes_ok);
    try std.testing.expectEqual(@as(u64, 0), timed.writes_err);

    try std.testing.expectEqual(@as(c_int, -c.EFAULT), mf_read("/model.bin", null, 1, 0, null));
    try std.testing.expectEqual(@as(c_int, -c.EFAULT), mf_write("/model.bin", null, 1, 0, null));
    try std.testing.expectEqualDeep(timed, st.store.stats.snap());
}

test "FUSE fsync publishes origin outcomes and latency without counting rejected paths" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-fsync-stats");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-fsync-stats");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    const previous_state = tls_state;
    tls_state = &st;
    defer tls_state = previous_state;

    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_fsync("/.cluster/lease", 0, null));
    try std.testing.expectEqualDeep(store_mod.Stats.Snap{}, st.store.stats.snap());
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_fsync("/missing.bin", 0, null));
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try st.store.originPath(&pbuf, "model.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, "data"));
    try std.testing.expectEqual(@as(c_int, 0), mf_fsync("/model.bin", 0, null));
    try std.testing.expectEqual(@as(c_int, 0), mf_fsync("/model.bin", 1, null));
    const stats = st.store.stats.snap();
    try std.testing.expectEqual(@as(u64, 2), stats.fsync_ok);
    try std.testing.expectEqual(@as(u64, 1), stats.fsync_err);
    try std.testing.expectEqual(@as(u64, 3), stats.fsync_completed);
    try std.testing.expect(stats.fsync_nanos > 0);
    try std.testing.expectEqual(@as(u64, 0), stats.writes_completed);

    try statusJson(&st);
    const status_z = try store_mod.Store.cacheStatusPath(cache_d, &pbuf);
    const blob = try sys.readFileAlloc(gpa, status_z, 4096);
    defer gpa.free(blob);
    const doc = try std.json.parseFromSlice(struct { stats: store_mod.Stats.Snap }, gpa, blob, .{ .ignore_unknown_fields = true });
    defer doc.deinit();
    try std.testing.expectEqualDeep(stats, doc.value.stats);
    var line_buf: [1536]u8 = undefined;
    const line = try formatStatsTick(stats, 37, 2, &line_buf);
    // Exact fields around `fsync_us` (wall time varies); verify trailing saturation gauges.
    const fsync_at = std.mem.find(u8, line, " fsync_ok=2 fsync_err=1 fsync_completed=3 fsync_us=") orelse return error.TestUnexpectedResult;
    const us_at = fsync_at + " fsync_ok=2 fsync_err=1 fsync_completed=3 fsync_us=".len;
    const us_end = std.mem.findScalarPos(u8, line, us_at, ' ') orelse line.len;
    const fsync_us = try std.fmt.parseInt(u64, line[us_at..us_end], 10);
    try std.testing.expect(fsync_us > 0);
    // Verify trailing saturation gauges (`cache_free_pct`, `inflight`) parse cleanly.
    const tail = line[us_end..];
    try std.testing.expect(std.mem.startsWith(u8, tail, " cache_free_pct="));
    const inf_at = std.mem.find(u8, tail, " inflight=") orelse return error.TestUnexpectedResult;
    _ = try std.fmt.parseInt(i32, tail[" cache_free_pct=".len..inf_at], 10);
    _ = try std.fmt.parseInt(u64, tail[inf_at + " inflight=".len ..], 10);
}

test "formatStatsTick divides latency by all timed completions" {
    var buf: [1536]u8 = undefined;
    const line = try formatStatsTick(.{
        .reads_ok = 1,
        .reads_completed = 4,
        .read_nanos = 8000,
        .writes_completed = 3,
        .write_nanos = 9000,
        .fsync_completed = 2,
        .fsync_nanos = 8000,
    }, -1, 0, &buf);
    // Exact line check: ensures means divide by `*_completed` (2/3/4 us), not `*_ok`.
    try std.testing.expectEqualStrings(
        "tick: reads_ok=1 reads_err=0 reads_warm=0 read_mib=0 rd_us=2 opens_err=0 create_warmup_err=0" ++
            " writes_ok=0 writes_err=0 write_mib=0 wr_us=3" ++
            " fills peer=0 nfs=0 fill_ms peer/nfs=0/0 fill_err peer/nfs/cache/verify=0/0/0/0" ++
            " probe_err=0 lease_err=0 peer_mib=0 origin_mib=0 serve_mib=0 serve_verify_fail=0 culled=0 httpok=0 http401=0 http5xx=0 http_send_err=0 httpbad=0 httpdrop=0 http405=0 http_completed=0 http_us=0 md_us=0 meta_err=0" ++
            " reads_completed=4 writes_completed=3" ++
            " fsync_ok=0 fsync_err=0 fsync_completed=2 fsync_us=4" ++
            " cache_free_pct=-1 inflight=0",
        line,
    );
}

test "tick line fits its buffer at every counter's widest value" {
    // Widest possible tick line must fit `buf` (overflow causes `logStatsTick` to drop the tick).
    var stats: store_mod.Stats.Snap = .{};
    const snap_info = @typeInfo(store_mod.Stats.Snap).@"struct";
    inline for (snap_info.field_names, snap_info.field_types) |name, T| {
        @field(stats, name) = std.math.maxInt(T);
    }
    var buf: [1536]u8 = undefined;
    const line = formatStatsTick(stats, std.math.minInt(i32), std.math.maxInt(u64), &buf) catch {
        return error.TestUnexpectedResult;
    };
    try std.testing.expect(std.mem.endsWith(u8, line, " cache_free_pct=-2147483648 inflight=18446744073709551615"));
    // One byte short must return `WriteFailed`, not truncate.
    try std.testing.expect(line.len < buf.len);
    var tight_buf: [1536]u8 = undefined;
    const tight = tight_buf[0 .. line.len - 1];
    try std.testing.expectError(error.WriteFailed, formatStatsTick(stats, std.math.minInt(i32), std.math.maxInt(u64), tight));
}

test "open-side failure counters reach the tick line and stay quiet on success" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-open-errs");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-open-errs");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    const previous_state = tls_state;
    tls_state = &st;
    defer tls_state = previous_state;
    const previous_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = previous_level;
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    var fi_buf: [64]u8 align(8) = @splat(0);
    const fi: *fuse.fuse_file_info = @ptrCast(&fi_buf);

    // Happy paths must not move either counter: they exist to make a real
    // open/create failure visible, not to report routine work.
    try std.testing.expectEqual(@as(c_int, 0), mf_create("m.bin", 0o644, fi));
    try std.testing.expectEqual(@as(c_int, 0), mf_open("m.bin", fi));
    var snap = st.store.stats.snap();
    try std.testing.expectEqual(@as(u64, 0), snap.opens_err);
    try std.testing.expectEqual(@as(u64, 0), snap.create_warmup_err);

    // Missing origin file is an origin stat error, not a service-side `opens_err`.
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_open("absent.bin", fi));
    snap = st.store.stats.snap();
    try std.testing.expectEqual(@as(u64, 0), snap.opens_err);

    // A real open-side failure moves the counter so it publishes.
    _ = st.store.stats.opens_err.fetchAdd(1, .monotonic);
    _ = st.store.stats.create_warmup_err.fetchAdd(1, .monotonic);
    var buf: [1536]u8 = undefined;
    const line = try formatStatsTick(st.store.stats.snap(), -1, 0, &buf);
    try std.testing.expect(std.mem.find(u8, line, " opens_err=1 ") != null);
    try std.testing.expect(std.mem.find(u8, line, " create_warmup_err=1 ") != null);
}

test "meanPerOp does not overflow the per-op divisor" {
    // Old form `total / (count * ns_per_us)` panics in safe builds when
    // count > maxInt(u64)/1000. Concrete: 2^64/1000 + 1 ops, 0 ns.
    const count: u64 = std.math.maxInt(u64) / 1000 + 1;
    try std.testing.expectEqual(@as(u64, 0), meanPerOp(0, count, 1000));
    try std.testing.expectEqual(@as(u64, 2), meanPerOp(5, 2, 1));
    try std.testing.expectEqual(@as(u64, 1), meanPerOp(2500, 2, 1000));
    try std.testing.expectEqual(@as(u64, 0), meanPerOp(100, 0, 1000));
    try std.testing.expectEqual(@as(u64, 0), meanPerOp(100, 1, 0));
    // 1500 ns/op must round to 1 us (single division), not 0 us (pre-divided).
    try std.testing.expectEqual(@as(u64, 1), meanPerOp(1500 * 4, 4, std.time.ns_per_us));
    try std.testing.expectEqual(@as(u64, 0), meanPerOp(499, 1, std.time.ns_per_us));
}

test "logStatsTick summarizes deltas and stays silent when idle" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-tick");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, "/unused", cache_d, 4096, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();

    var prev = st.store.stats.snap();

    // Idle tick stays quiet; even a stale `prev` ahead of current must catch up.
    prev.fills_origin = 99;
    logStatsTick(&st, &prev);
    try std.testing.expectEqual(@as(u64, 0), prev.fills_origin);
    try std.testing.expect(std.meta.eql(prev, st.store.stats.snap()));

    // Activity since the last tick: the delta line carries per-interval
    // counts (here: one origin fill of 4096 bytes), not lifetime totals.
    _ = st.store.stats.fills_origin.fetchAdd(1, .monotonic);
    _ = st.store.stats.bytes_from_origin.fetchAdd(4096, .monotonic);
    _ = st.store.stats.http_ok.fetchAdd(1, .monotonic);
    _ = st.store.stats.http_nanos.fetchAdd(1000, .monotonic);
    // The expected info line is below the raised threshold; restored on
    // scope exit so unexpected warnings from later tests still surface.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    logStatsTick(&st, &prev);
    try std.testing.expectEqual(@as(u64, 1), prev.fills_origin);
    try std.testing.expectEqual(@as(u64, 4096), prev.bytes_from_origin);
    try std.testing.expectEqual(@as(u64, 1), prev.http_ok);
    try std.testing.expectEqual(@as(u64, 1000), prev.http_nanos);

    // Metadata-only and 405-only deltas must still advance `prev`.
    _ = st.store.stats.getattr_nanos.fetchAdd(2000, .monotonic);
    _ = st.store.stats.http_405.fetchAdd(2, .monotonic);
    logStatsTick(&st, &prev);
    try std.testing.expectEqual(@as(u64, 2000), prev.getattr_nanos);
    try std.testing.expectEqual(@as(u64, 2), prev.http_405);

    // `lease_err` and `meta_err` deltas must also advance `prev`.
    _ = st.store.stats.lease_err.fetchAdd(1, .monotonic);
    _ = st.store.stats.meta_err.fetchAdd(4, .monotonic);
    logStatsTick(&st, &prev);
    try std.testing.expectEqual(@as(u64, 1), prev.lease_err);
    try std.testing.expectEqual(@as(u64, 4), prev.meta_err);
}

test "tickCluster counts lease_err on publish failure and meta_err on origin outage" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-tick-cluster");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-tick-cluster");
    defer sys.deleteTree(std.testing.io, cache_d);

    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));
    var lbuf: [192]u8 = undefined;
    const lease_fp = try std.mem.print(&lbuf, "{s}/me.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(lease_fp, 0o755));

    const addrs = [_]proto.LeaseAddr{.{ .ip = "10.0.0.1", .port = 18080, .mbps = 0 }};
    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 4096, .{}, "me", &addrs, &.{}, &.{}, "", true);
    defer st.deinit();

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    tickCluster(&st, sys.nowSec(st.io));
    try std.testing.expectEqual(@as(u64, 1), st.store.stats.lease_err.load(.monotonic));
    try std.testing.expect(st.catalog.originErrno() != 0);
    // EISDIR is path-level, not NFS down.
    try std.testing.expect(!st.store.origin_io_down.load(.monotonic));

    countMetaErr(&st, -c.ENOENT);
    try std.testing.expectEqual(@as(u64, 0), st.store.stats.meta_err.load(.monotonic));
    countMetaErr(&st, -c.EIO);
    try std.testing.expectEqual(@as(u64, 1), st.store.stats.meta_err.load(.monotonic));
    countMetaErr(&st, -c.ESTALE);
    try std.testing.expectEqual(@as(u64, 2), st.store.stats.meta_err.load(.monotonic));
}

test "tickCluster counts lease_err when refresh encounters an unreadable cluster walk" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-tick-ref-err");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-tick-ref-err");
    defer sys.deleteTree(std.testing.io, cache_d);

    const addrs = [_]proto.LeaseAddr{.{ .ip = "10.0.0.1", .port = 18080, .mbps = 0 }};
    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 4096, .{}, "me", &addrs, &.{}, &.{}, "", true);
    defer st.deinit();

    // Healthy tick: publish and refresh both succeed.
    tickCluster(&st, sys.nowSec(st.io));
    try std.testing.expectEqual(@as(u64, 0), st.store.stats.lease_err.load(.monotonic));
    try std.testing.expectEqual(@as(i32, 0), st.catalog.originErrno());

    // `0o300` on `.cluster`: publish succeeds, refresh `opendir` fails EACCES -> `lease_err`.
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    var zbuf: [c.PATH_MAX]u8 = undefined;
    const cz = try sys.toZ(&zbuf, cluster_d);
    try std.testing.expectEqual(@as(i32, 0), c.chmod(cz, 0o300));
    defer _ = c.chmod(cz, 0o755);

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    tickCluster(&st, sys.nowSec(st.io));
    try std.testing.expectEqual(@as(u64, 1), st.store.stats.lease_err.load(.monotonic));
    try std.testing.expect(st.catalog.originErrno() != 0);
    try std.testing.expectEqual(@as(i32, 0), st.catalog.publish_rc);
    try std.testing.expectEqual(@as(i32, -c.EACCES), st.catalog.refresh_rc);
}

test "hydratePiece fails closed when write generation keeps discarding fills" {
    // Repeated write-through discards retry once from origin, then fail `-EIO` (never spin or return 0 unmarked).
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-hydrate-discard");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-hydrate-discard");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    var tb: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const origin_z = try sys.toZ(&zb, try std.mem.print(&tb, "{s}/race.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, "0123456789abcdef"));

    const file = try st.store.get("race.bin", 16, sys.monoSec(st.io));
    defer st.store.releaseFile(file);

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var scratch: [16]u8 = undefined;
    var rc: i32 = 0;
    // Hold `content_mu` so `completeFill` blocks after claim; bump `writes` twice to trigger `-EIO`.
    file.content_mu.lockUncancelable(st.io);
    var holding_content = true;
    const hydrator = try std.Thread.spawn(.{}, struct {
        fn run(state: *State, f: *store_mod.Store.Cached, buf: []u8, out_rc: *i32) void {
            const fd = state.store.originOpenRead(f.rel);
            defer if (fd >= 0) sys.close(fd);
            out_rc.* = hydratePiece(state, f, 0, buf, fd);
        }
    }.run, .{ &st, file, scratch[0..], &rc });
    var joined = false;
    // Reverse order: content_mu is dropped before the join, so an assertion
    // that fires mid-scenario cannot deadlock on a parked hydrator.
    defer if (!joined) hydrator.join();
    defer if (holding_content) file.content_mu.unlock(st.io);

    // Match `file.filling` generation (`0`, then `1`) to distinguish initial claim from retry.
    var gen: u64 = 0;
    while (gen < 2) {
        // Wall-clock deadline (30 s) rather than spin count to avoid load-induced flakes.
        const deadline = sys.monoNs(st.io) + 30 * std.time.ns_per_s;
        while (true) {
            file.mu.lockUncancelable(st.io);
            const claim = file.filling.get(0);
            file.mu.unlock(st.io);
            if (claim) |g| {
                if (g == gen) break;
                // Hydrator still holds prior claim in `completeFill`; sleep 1 ms unlocked to avoid starving it.
                file.content_mu.unlock(st.io);
                holding_content = false;
                sys.sleepMs(st.io, 1);
                file.content_mu.lockUncancelable(st.io);
                holding_content = true;
            } else {
                // Between discard and retry claim: keep `content_mu` held and yield.
                std.Thread.yield() catch {};
            }
            if (sys.monoNs(st.io) > deadline) {
                std.debug.print("hydratePiece discard test: claim generation {d} never appeared\n", .{gen});
                return error.TestTimedOut;
            }
        }
        file.mu.lockUncancelable(st.io);
        file.writes +%= 1;
        file.mu.unlock(st.io);
        file.content_mu.unlock(st.io);
        holding_content = false;
        gen += 1;
        if (gen < 2) {
            file.content_mu.lockUncancelable(st.io);
            holding_content = true;
        }
    }
    // rc is only settled once the hydrator returns; reading it while that
    // thread still runs reports the initial 0 as a passing fill.
    hydrator.join();
    joined = true;
    try std.testing.expectEqual(@as(i32, -c.EIO), rc);
    try std.testing.expect(!st.store.hasPiece(file, 0, sys.monoSec(st.io)));
}

test "serveHydrated falls back to origin when the cache cannot land a fill" {
    // Directory at cache data path breaks `openCache` (EISDIR); `serveHydrated` must still serve origin bytes.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-serve-hydrated");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-serve-hydrated");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.store.deinit();
    defer st.catalog.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    const pattern = "0123456789abcdef";
    var tb: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const origin_z = try sys.toZ(&zb, try std.mem.print(&tb, "{s}/fb.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, pattern));

    const file = try st.store.get("fb.bin", pattern.len, sys.monoSec(st.io));
    defer st.store.releaseFile(file);

    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.store.cacheDataPath(&db, "fb.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(dp), 0o755));

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var rb: [16]u8 = undefined;
    const n = serveHydrated(&st, file, "fb.bin", &rb, .{ .off = 0, .len = rb.len }, pattern.len, false, sys.monoSec(st.io));
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), n);
    try std.testing.expectEqualStrings(pattern, rb[0..pattern.len]);
    try std.testing.expect(!st.store.hasPiece(file, 0, sys.monoSec(st.io)));
}

test "mf_read counts warm hits only when the cache serves the bytes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-read-stats");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-read-stats");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.deinit();
    const previous_state = tls_state;
    tls_state = &st;
    defer tls_state = previous_state;
    const previous_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = previous_level;
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    const pattern = "0123456789abcdef";
    var pb: [c.PATH_MAX]u8 = undefined;
    const origin_z = try st.store.originPath(&pb, "warm.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, pattern));
    var rb: [16]u8 = undefined;
    try std.testing.expectEqual(@as(c_int, 16), mf_read("/warm.bin", &rb, rb.len, 0, null));
    try std.testing.expectEqualStrings(pattern, &rb);
    try std.testing.expectEqual(@as(u64, 0), st.store.stats.snap().reads_warm);
    try std.testing.expectEqual(@as(c_int, 16), mf_read("/warm.bin", &rb, rb.len, 0, null));
    try std.testing.expectEqualStrings(pattern, &rb);
    try std.testing.expectEqual(@as(u64, 1), st.store.stats.snap().reads_warm);

    const file = st.store.lookupRef("warm.bin").?;
    defer st.store.releaseFile(file);
    sys.close(file.cache_fd);
    file.cache_fd = -1;
    var db: [c.PATH_MAX]u8 = undefined;
    const cache_z = try st.store.cacheDataPath(&db, "warm.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.unlink(cache_z));
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(cache_z), 0o755));

    try std.testing.expectEqual(@as(c_int, 16), mf_read("/warm.bin", &rb, rb.len, 0, null));
    try std.testing.expectEqualStrings(pattern, &rb);
    try std.testing.expectEqual(@as(u64, 1), st.store.stats.snap().reads_warm);
    try std.testing.expectEqual(@as(u64, 3), st.store.stats.snap().reads_ok);
    try std.testing.expectEqual(@as(u64, 48), st.store.stats.snap().bytes_read);

    try std.testing.expectEqual(@as(i32, 0), sys.unlink(origin_z));
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), mf_read("/warm.bin", &rb, rb.len, 0, null));
    try std.testing.expectEqual(@as(u64, 1), st.store.stats.snap().reads_err);
    try std.testing.expectEqual(@as(u64, 1), st.store.stats.snap().reads_warm);

    try statusJson(&st);
    var sb: [c.PATH_MAX]u8 = undefined;
    const status_z = try store_mod.Store.cacheStatusPath(st.store.cache, &sb);
    const blob = try sys.readFileAlloc(gpa, status_z, 4096);
    defer gpa.free(blob);
    const doc = try std.json.parseFromSlice(struct { stats: store_mod.Stats.Snap }, gpa, blob, .{ .ignore_unknown_fields = true });
    defer doc.deinit();
    try std.testing.expectEqual(@as(u64, 1), doc.value.stats.reads_warm);
    try std.testing.expectEqual(@as(u64, 3), doc.value.stats.reads_ok);
    try std.testing.expectEqual(@as(u64, 1), doc.value.stats.reads_err);
}

test "fileForRead uses a live entry without restatting origin" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-file-for-read");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-file-for-read");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.store.deinit();
    defer st.catalog.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    const pattern = "0123456789abcdef";
    var tb: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const origin_z = try sys.toZ(&zb, try std.mem.print(&tb, "{s}/warm.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, pattern));

    const file = try st.store.get("warm.bin", pattern.len, sys.monoSec(st.io));
    st.store.releaseFile(file);

    // Unlink origin: live entry must still answer without restatting origin.
    try std.testing.expectEqual(@as(i32, 0), sys.unlink(origin_z));
    const live = fileForRead(&st, "warm.bin");
    try std.testing.expect(std.meta.activeTag(live) == .file);
    const got = live.file;
    defer st.store.releaseFile(got);
    try std.testing.expectEqual(pattern.len, got.size);

    const cold = fileForRead(&st, "gone.bin");
    try std.testing.expect(std.meta.activeTag(cold) == .err);
    try std.testing.expectEqual(@as(c_int, -c.ENOENT), cold.err);
}

test "ioRead nonblocking mode reads queued bytes directly and wakes on wakeup_w" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-ioread");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-ioread");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.store.deinit();
    defer st.catalog.deinit();

    var data_pipe: [2]c_int = .{ -1, -1 };
    var wake_pipe: [2]c_int = .{ -1, -1 };
    try std.testing.expectEqual(@as(c_int, 0), c.pipe(&data_pipe));
    defer sys.close(data_pipe[0]);
    defer sys.close(data_pipe[1]);
    try std.testing.expectEqual(@as(c_int, 0), c.pipe(&wake_pipe));
    defer sys.close(wake_pipe[0]);
    defer sys.close(wake_pipe[1]);

    try std.testing.expectEqual(@as(i32, 0), sys.setNonblocking(data_pipe[0], true));
    try std.testing.expectEqual(@as(i32, 0), sys.setNonblocking(wake_pipe[0], true));
    st.wakeup_r = wake_pipe[0];
    st.wakeup_w = wake_pipe[1];
    st.fuse_nonblock = true;

    // Queued data returns immediately without blocking.
    try std.testing.expectEqual(@as(isize, 5), sys.writeAll(data_pipe[1], "hello"));
    var rbuf: [16]u8 = undefined;
    const got = ioRead(data_pipe[0], &rbuf, rbuf.len, &st);
    try std.testing.expectEqual(@as(isize, 5), got);
    try std.testing.expectEqualStrings("hello", rbuf[0..5]);

    // Empty nonblocking fd parks in poll and wakes immediately on handover_asked + wakeup_w,
    // returning -1 with errno == EINTR per fuse_custom_io.read / read(2) C-ABI semantics.
    var rc_out: isize = 0;
    var errno_out: i32 = 0;
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(fd: c_int, s: *State, out: *isize, err_out: *i32) void {
            var b: [16]u8 = undefined;
            std.c._errno().* = 0;
            out.* = ioRead(fd, &b, b.len, s);
            err_out.* = sys.errno();
        }
    }.run, .{ data_pipe[0], &st, &rc_out, &errno_out });
    sys.sleepMs(std.testing.io, 10);
    st.handover_asked.store(true, .release);
    _ = sys.writeAll(wake_pipe[1], "x");
    worker.join();
    try std.testing.expectEqual(@as(isize, -1), rc_out);
    try std.testing.expectEqual(@as(i32, c.EINTR), errno_out);
}

test "rememberOpenForIno records post-rename inode path under concurrent rename" {
    const gpa = std.testing.allocator;
    var st = tableFixture(gpa);
    defer freeTables(&st);

    const ino = try internPath(&st, "/a.bin");
    // Simulate a concurrent ll_rename moving "/a.bin" -> "/b.bin" after
    // ll_open sampled "/a.bin" via pathForIno and before it registers the fh.
    renameNodes(&st, "/a.bin", "/b.bin");
    const fh = rememberOpenForIno(&st, ino, "/a.bin");
    try std.testing.expect(fh != 0);
    defer forgetOpen(&st, fh);

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const resolved = pathForFh(&st, fh, &pbuf) orelse return error.MissingFh;
    try std.testing.expectEqualStrings("/b.bin", resolved);
}

test "hydratePiece returns 0 immediately without sleeping when invalPending is active" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-hp-inval");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-hp-inval");
    defer sys.deleteTree(std.testing.io, cache_d);

    var zb: [256]u8 = undefined;
    var pb: [256]u8 = undefined;
    const ofp = try std.mem.print(&pb, "{s}/m.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, ofp), "0123456789abcdef"));

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 16, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.store.deinit();
    defer st.catalog.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    const f = try st.store.get("m.bin", 16, sys.monoSec(std.testing.io));
    defer st.store.releaseFile(f);
    st.store.beginXfer(f);
    defer st.store.endXfer(f);
    f.markInvalidatedUnderXfer();

    var scratch: [16]u8 = undefined;
    const ofd = st.store.originOpenRead(f.rel);
    defer if (ofd >= 0) sys.close(ofd);
    try std.testing.expectEqual(@as(i32, 0), hydratePiece(&st, f, 0, &scratch, ofd));
}

test "ensureRange skips hydration for spans straddling piece.trackedEnd" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-er-track");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-er-track");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st: State = undefined;
    st.init(gpa, std.testing.io, origin_d, cache_d, 1, .{}, "me", &.{}, &.{}, &.{}, "", true);
    defer st.store.deinit();
    defer st.catalog.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.store.ensureLayout());

    const f = try st.store.get("huge.bin", 16, sys.monoSec(std.testing.io));
    defer st.store.releaseFile(f);
    const tail_off: u64 = @as(u64, std.math.maxInt(u32));
    const huge_size: u64 = tail_off + 8;
    // Span straddling trackedEnd: must return 0 without attempting origin
    // reads (no origin file exists, so any hydration attempt would fail).
    try std.testing.expectEqual(@as(i32, 0), ensureRange(&st, f, .{ .off = tail_off - 4, .len = 8 }, huge_size));
}
