//! Cull phase policy: cachefilesd-style brun/bcull/bstop watermarks on cache fs percent free.
const std = @import("std");

/// Same shape as cachefilesd brun/bcull/bstop: percent **free** on the cache fs.
pub const Water = struct {
    brun: u32 = 10,
    bcull: u32 = 7,
    bstop: u32 = 3,
};

/// Valid when `brun <= 100` and `brun > bcull > bstop` (cachefilesd ordering).
/// Required for `phase()` hysteresis: `bstop >= bcull` pins `.stop` at/below `bstop`;
/// `brun <= bcull` flaps run/cull every tick inside `[brun, bcull]`.
pub fn ordered(w: Water) bool {
    return w.brun <= 100 and w.brun > w.bcull and w.bcull > w.bstop;
}

pub const Phase = enum { run, cull, stop };

/// Hysteresis over percent-free: cull at `<= bcull` until `>= brun`; `.stop` at
/// `<= bstop`. `culling` carries the prior tick's state to prevent band flapping.
pub fn phase(free_pct: u32, w: Water, culling: bool) Phase {
    std.debug.assert(ordered(w));
    if (free_pct <= w.bstop) return .stop;
    if (culling) {
        if (free_pct >= w.brun) return .run;
        return .cull;
    }
    if (free_pct <= w.bcull) return .cull;
    return .run;
}

/// Unprivileged percent free (`statfs.f_bavail`, not root-reserved `f_bfree`),
/// matching cachefilesd. `blocks == 0` returns 100 (culling off).
pub fn freePercent(bavail: u64, blocks: u64) u32 {
    if (blocks == 0) return 100;
    // Widen to u128: `bavail * 100` overflows u64 on huge filesystems.
    const pct: u128 = @divFloor(@as(u128, bavail) * 100, blocks);
    return @intCast(@min(pct, 100));
}

test "phase matches cachefilesd watermarks" {
    const w = Water{};
    try std.testing.expectEqual(Phase.run, phase(50, w, false));
    try std.testing.expectEqual(Phase.run, phase(10, w, false));
    // Not culling: (bcull, brun) stays `.run` without flapping.
    try std.testing.expectEqual(Phase.run, phase(8, w, false));
    try std.testing.expectEqual(Phase.cull, phase(7, w, false));
    try std.testing.expectEqual(Phase.cull, phase(5, w, false));
    try std.testing.expectEqual(Phase.stop, phase(3, w, false));
    try std.testing.expectEqual(Phase.stop, phase(0, w, true));
    try std.testing.expectEqual(Phase.cull, phase(8, w, true));
    // Culling continues while below `brun`.
    try std.testing.expectEqual(Phase.cull, phase(9, w, true));
    try std.testing.expectEqual(Phase.run, phase(10, w, true));
}

test "ordered rejects the orderings that break phase hysteresis" {
    // Valid strict orderings.
    try std.testing.expect(ordered(.{}));
    try std.testing.expect(ordered(.{ .brun = 100, .bcull = 99, .bstop = 0 }));
    // `bstop >= bcull`: `.stop` overrides `bcull`.
    try std.testing.expect(!ordered(.{ .brun = 90, .bcull = 70, .bstop = 80 }));
    try std.testing.expect(!ordered(.{ .brun = 7, .bcull = 3, .bstop = 3 }));
    // `brun <= bcull`: `[brun, bcull]` flaps run/cull every tick.
    try std.testing.expect(!ordered(.{ .brun = 5, .bcull = 10, .bstop = 3 }));
    try std.testing.expect(!ordered(.{ .brun = 7, .bcull = 7, .bstop = 3 }));
}

test "ordered rejects percentages above 100" {
    try std.testing.expect(!ordered(.{ .brun = 101, .bcull = 99, .bstop = 0 }));
    try std.testing.expect(!ordered(.{ .brun = 103, .bcull = 102, .bstop = 101 }));
    try std.testing.expect(!ordered(.{ .brun = std.math.maxInt(u32), .bcull = 7, .bstop = 3 }));
}

test "freePercent" {
    try std.testing.expectEqual(@as(u32, 100), freePercent(100, 0));
    try std.testing.expectEqual(@as(u32, 10), freePercent(10, 100));
    try std.testing.expectEqual(@as(u32, 7), freePercent(7, 100));
    // Clamp at 100.
    try std.testing.expectEqual(@as(u32, 100), freePercent(150, 100));
    // `bavail * 100` exceeds u64; u128 widening avoids overflow.
    const max = std.math.maxInt(u64);
    try std.testing.expectEqual(@as(u32, 0), freePercent(1, max));
    try std.testing.expectEqual(@as(u32, 50), freePercent(max / 2 + 1, max));
    try std.testing.expectEqual(@as(u32, 100), freePercent(max, max));
}
