//! Source-level guards on wall-clock and entropy doors, enforced at `zig build test`
//! because leaked raw syscalls (`clock_gettime`, `/dev/urandom`) bypass runtime
//! simulators and cause silent replay divergence.
//!
//! Scans non-comment lines in `src/*.zig` daemon modules. `sys.zig` is the sole
//! clock door (`nowSec`/`monoSec`/`bootSec`/`monoMs`/`monoNs`/`sleepMs` via `std.Io`);
//! `c.zig` (C re-export) and `root.zig` (test aggregator) are unscanned.
const std = @import("std");

/// Scanned daemon modules in `root.zig` import order (explicitly listed and
/// verified against `root.zig` imports below).
const modules = [_][]const u8{
    "piece.zig",
    "proto.zig",
    "cull.zig",
    "elf_check.zig",
    "fuzzcorpus.zig",
    "store.zig",
    "discover.zig",
    "peer.zig",
    "fuse_fs.zig",
    "handover.zig",
    "httpfetch.zig",
    "hf.zig",
    "update.zig",
    "clispec.zig",
    "main.zig",
};

/// Exempt modules: `sys.zig` (clock/syscall door), `c.zig` (C re-exports),
/// `determinism.zig` (contains pattern tables). Checked against `root.zig` below.
const exempt = [_][]const u8{
    "sys.zig",
    "c.zig",
    "determinism.zig",
};

/// Wall-clock and blocking-sleep calls that bypass the injected virtual clock.
const clock_patterns = [_][]const u8{
    "clock_gettime",
    "gettimeofday",
    "std.time.nanoTimestamp",
    "std.time.milliTimestamp",
    "std.time.timestamp",
    "std.Io.Clock.now",
    "nanosleep",
    "usleep",
    "std.Thread.sleep",
};

/// Raw OS entropy bypasses; handover tokens must use `io.randomSecure`
/// (`handover.zig`'s `randomToken`) so simulations can seed entropy.
const entropy_patterns = [_][]const u8{
    "std.crypto.random",
    "/dev/urandom",
    "/dev/random",
    "RAND_bytes",
};

/// Source read cap per module (split oversized modules rather than raising).
const max_module_bytes: usize = 1 << 20;

/// True for non-empty non-comment lines (skips comments that document avoided syscalls).
fn codeLine(line: []const u8) bool {
    const t = std.mem.trim(u8, line, " \t\r");
    return t.len != 0 and t[0] != '/' and t[0] != '*';
}

fn firstPattern(line: []const u8, patterns: []const []const u8) ?[]const u8 {
    for (patterns) |p| {
        if (std.mem.find(u8, line, p) != null) return p;
    }
    return null;
}

fn expectClean(name: []const u8, source: []const u8, patterns: []const []const u8) !void {
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |line| {
        if (!codeLine(line)) continue;
        if (firstPattern(line, patterns)) |p| {
            std.debug.print("src/{s}: {s}: nondeterminism source outside its door: {s}\n", .{ name, line, p });
            return error.NondeterminismSource;
        }
    }
}

/// Reads `src/<name>` bounded by `max_module_bytes`.
fn readModule(io: std.Io, name: []const u8) ![]u8 {
    var path_buf: [64]u8 = undefined;
    const path = try std.mem.print(&path_buf, "src/{s}", .{name});
    return std.Io.Dir.cwd().readFileAlloc(io, path, std.testing.allocator, .limited(max_module_bytes));
}

test "wall clock and sleep are read only through the sys.zig clock door" {
    const io = std.testing.io;
    for (modules) |name| {
        const src = try readModule(io, name);
        defer std.testing.allocator.free(src);
        try expectClean(name, src, &clock_patterns);
    }
    // Confirm `sys.zig` actually owns the clock door.
    const sys_src = try readModule(io, "sys.zig");
    defer std.testing.allocator.free(sys_src);
    try std.testing.expect(firstPattern(sys_src, &clock_patterns) != null);
}

test "entropy is read through io.randomSecure, never the kernel directly" {
    const io = std.testing.io;
    for (modules) |name| {
        const src = try readModule(io, name);
        defer std.testing.allocator.free(src);
        try expectClean(name, src, &entropy_patterns);
    }
    // Confirm handover tokens use injected `io.randomSecure`.
    const ho = try readModule(io, "handover.zig");
    defer std.testing.allocator.free(ho);
    try std.testing.expect(std.mem.find(u8, ho, "io.randomSecure") != null);
}

// Within `sys.zig`, only `std.Io.Clock.now`, `std.Io.sleep`, and the single
// `std.os.linux.clock_gettime` in `nowSecRaw` (for test scratch dirs) are permitted.
test "the clock door itself only samples the injected clock" {
    const io = std.testing.io;
    const src = try readModule(io, "sys.zig");
    defer std.testing.allocator.free(src);
    var raw_reads: usize = 0;
    var lines = std.mem.splitScalar(u8, src, '\n');
    while (lines.next()) |line| {
        if (!codeLine(line)) continue;
        const p = firstPattern(line, &clock_patterns) orelse continue;
        if (std.mem.find(u8, line, "std.Io.Clock.now") != null) continue;
        if (std.mem.find(u8, line, "std.Io.sleep") != null) continue;
        if (!std.mem.eql(u8, p, "clock_gettime")) {
            std.debug.print("src/sys.zig: {s}: {s}: the clock door samples the injected clock only\n", .{ line, p });
            return error.ClockDoorLeak;
        }
        raw_reads += 1;
        if (std.mem.find(u8, line, "std.os.linux.clock_gettime") == null) {
            std.debug.print("src/sys.zig: {s}: raw clock read outside nowSecRaw\n", .{line});
            return error.ClockDoorLeak;
        }
    }
    // Must be exactly 1 (anchors this check to `nowSecRaw`).
    try std.testing.expectEqual(@as(usize, 1), raw_reads);
}

/// Extracts imported `.zig` filename from a source line, ignoring non-`.zig` imports.
fn importedModule(line: []const u8) ?[]const u8 {
    const marker = "@import(\"";
    const at = std.mem.find(u8, line, marker) orelse return null;
    const rest = line[at + marker.len ..];
    const end = std.mem.findScalar(u8, rest, '"') orelse return null;
    const name = rest[0..end];
    if (!std.mem.endsWith(u8, name, ".zig")) return null;
    return name;
}

fn known(name: []const u8) bool {
    for (modules) |m| {
        if (std.mem.eql(u8, m, name)) return true;
    }
    for (exempt) |x| {
        if (std.mem.eql(u8, x, name)) return true;
    }
    return false;
}

// Enforce bidirectional parity between `root.zig` imports and `modules`/`exempt`.
test "the scanned module list is exactly what root.zig imports" {
    const io = std.testing.io;
    const src = try readModule(io, "root.zig");
    defer std.testing.allocator.free(src);
    var seen: usize = 0;
    var lines = std.mem.splitScalar(u8, src, '\n');
    while (lines.next()) |line| {
        const name = importedModule(line) orelse continue;
        if (std.mem.eql(u8, name, "root.zig")) continue;
        seen += 1;
        if (!known(name)) {
            std.debug.print("src/root.zig imports {s}, which the determinism scan does not cover; add it to modules or exempt it with a reason\n", .{name});
            return error.UnscannedModule;
        }
    }
    // Guard against parser matching zero imports.
    try std.testing.expect(seen >= modules.len);
    for (modules) |m| {
        if (std.mem.find(u8, src, m) == null) {
            std.debug.print("determinism scan lists {s}, which src/root.zig does not import\n", .{m});
            return error.StaleModule;
        }
    }
}

test "importedModule reads a module name and skips other imports" {
    try std.testing.expectEqualStrings("store.zig", importedModule("    _ = @import(\"store.zig\");").?);
    try std.testing.expect(importedModule("const build_options = @import(\"build_options\");") == null);
    try std.testing.expect(importedModule("const std = @import(\"std\");") == null);
    try std.testing.expect(importedModule("test {") == null);
}

test "codeLine skips prose and keeps code" {
    try std.testing.expect(codeLine("const x = 1;"));
    try std.testing.expect(codeLine("\tstd.log.info(\"hi\");"));
    // Syscalls named in comments are documentation, not calls.
    try std.testing.expect(!codeLine("    // yield through Io, not nanosleep"));
    try std.testing.expect(!codeLine("// clock_gettime is confined to sys.zig"));
    try std.testing.expect(!codeLine(""));
    try std.testing.expect(!codeLine("   "));
}

test "cluster-namespace predicate lives in proto, not discover" {
    // `relIsCluster` lives beside `cluster_dir`/`manifests_dir` in `proto.zig`
    // so path-gating callers do not depend on `discover.zig`.
    const discover_src = @embedFile("discover.zig");
    const proto_src = @embedFile("proto.zig");
    try std.testing.expect(std.mem.find(u8, proto_src, "pub fn relIsCluster(") != null);
    try std.testing.expect(std.mem.find(u8, discover_src, "pub fn relIsCluster(") == null);
    try std.testing.expect(std.mem.find(u8, discover_src, "proto.zig") != null);
    // `relOk` lives beside `relIsCluster` in `proto.zig` (not `store.zig`);
    // `parseV4`/`isDialableHost` live beside `dottedQuad` in `sys.zig` (not `discover.zig`).
    const store_src = @embedFile("store.zig");
    const sys_src = @embedFile("sys.zig");
    try std.testing.expect(std.mem.find(u8, proto_src, "pub fn relOk(") != null);
    try std.testing.expect(std.mem.find(u8, store_src, "pub fn relOk(") == null);
    try std.testing.expect(std.mem.find(u8, sys_src, "pub fn parseV4(") != null);
    try std.testing.expect(std.mem.find(u8, sys_src, "pub fn isDialableHost(") != null);
    try std.testing.expect(std.mem.find(u8, discover_src, "pub fn parseV4(") == null);
    try std.testing.expect(std.mem.find(u8, discover_src, "pub fn isDialableHost(") == null);
    // `isDialablePeerIp` lives in `sys.zig` (not `main.zig`'s former `undialablePeerIp`);
    // `leaseAddrs` lives in `discover.zig` (not `main.zig`).
    const main_src = @embedFile("main.zig");
    try std.testing.expect(std.mem.find(u8, sys_src, "pub fn isDialablePeerIp(") != null);
    try std.testing.expect(std.mem.find(u8, main_src, "fn undialablePeerIp(") == null);
    try std.testing.expect(std.mem.find(u8, discover_src, "pub fn leaseAddrs(") != null);
    try std.testing.expect(std.mem.find(u8, main_src, "fn leaseAddrs(") == null);
}

test "timed fetch lives in httpfetch, not in a feature module" {
    // `fetchWithTimeout` lives in leaf `httpfetch.zig` so sibling CLI modules
    // `hf.zig` and `update.zig` never cross-import each other.
    const httpfetch_src = @embedFile("httpfetch.zig");
    const hf_src = @embedFile("hf.zig");
    const update_src = @embedFile("update.zig");
    try std.testing.expect(std.mem.find(u8, httpfetch_src, "pub fn fetchWithTimeout(") != null);
    try std.testing.expect(std.mem.find(u8, update_src, "pub fn fetchWithTimeout(") == null);
    try std.testing.expect(std.mem.find(u8, hf_src, "pub fn fetchWithTimeout(") == null);
    try std.testing.expect(std.mem.find(u8, hf_src, "httpfetch.zig") != null);
    try std.testing.expect(std.mem.find(u8, update_src, "httpfetch.zig") != null);
    try std.testing.expect(std.mem.find(u8, hf_src, "@import(\"update.zig\")") == null);
}
