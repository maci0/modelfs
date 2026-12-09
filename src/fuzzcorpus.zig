//! Shared `std.testing.fuzz` seed framing matching `Smith.slice`.
const std = @import("std");

/// Frames `payload` as little-endian u32 length prefix followed by raw bytes.
pub fn entry(comptime payload: []const u8) [4 + payload.len]u8 {
    var out: [4 + payload.len]u8 = undefined;
    std.mem.writeInt(u32, out[0..4], @intCast(payload.len), .little);
    @memcpy(out[4..], payload);
    return out;
}

test "entry prefixes payload with a little-endian length" {
    // Smith.slice reads a u32 length prefix before bytes; raw blobs would be misread as length.
    const framed = entry("abcd");
    try std.testing.expectEqual(@as(usize, 8), framed.len);
    try std.testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, framed[0..4], .little));
    try std.testing.expectEqualSlices(u8, "abcd", framed[4..]);
    const empty = entry("");
    try std.testing.expectEqual(@as(usize, 4), empty.len);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, empty[0..4], .little));
}
