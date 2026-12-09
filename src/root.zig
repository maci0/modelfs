//! Test aggregator: `zig build test` only discovers src/*.zig files imported here.
test {
    _ = @import("piece.zig");
    _ = @import("proto.zig");
    _ = @import("sys.zig");
    _ = @import("cull.zig");
    _ = @import("determinism.zig");
    _ = @import("elf_check.zig");
    _ = @import("fuzzcorpus.zig");
    _ = @import("store.zig");
    _ = @import("discover.zig");
    _ = @import("peer.zig");
    _ = @import("fuse_fs.zig");
    _ = @import("handover.zig");
    _ = @import("httpfetch.zig");
    _ = @import("hf.zig");
    _ = @import("update.zig");
    _ = @import("clispec.zig");
    _ = @import("main.zig");
}
