//! Piece arithmetic (`count`/`offset`/`cover`/`trackedEnd`), persisted cache bitfield
//! codec (with pad-bit defenses and `sidecarPieceSize`), and piece-hash manifest
//! overlap (`manifestOverlapPrepared`) for `modelfs dupes`.
const std = @import("std");
const fuzzcorpus = @import("fuzzcorpus.zig");

pub const default_size: u32 = 8 * 1024 * 1024;
pub const magic = "MFS1";

/// Reads piece size from a sidecar prefix (`magic` + LE u32); returns null if short,
/// foreign magic, or 0 (`--piece 0` is refused at mount).
pub fn sidecarPieceSize(blob: []const u8) ?u32 {
    if (blob.len < 8) return null;
    if (!std.mem.eql(u8, blob[0..4], magic)) return null;
    const ps = std.mem.readInt(u32, blob[4..8], .little);
    return if (ps != 0) ps else null;
}

/// Piece count clamped to `u32` max (0 when `file_size == 0` or `piece_size == 0`).
/// Prevents sparse truncates near `i64` max from panicking or wrapping the bitfield.
pub fn count(file_size: u64, piece_size: u32) u32 {
    if (file_size == 0 or piece_size == 0) return 0;
    // Clamp like `indexAt` so sparse truncates near `i64` max never panic or wrap.
    return @intCast(@min(@divCeil(file_size, @as(u64, piece_size)), @as(u64, std.math.maxInt(u32))));
}

/// pwrite byte offset for piece `idx` (`u64` product of `u32`s cannot overflow).
pub fn offset(idx: u32, piece_size: u32) u64 {
    return @as(u64, idx) * piece_size;
}

pub fn len(file_size: u64, idx: u32, piece_size: u32) u32 {
    const start = offset(idx, piece_size);
    if (start >= file_size) return 0;
    const remain = file_size - start;
    return @intCast(@min(remain, piece_size));
}

/// Byte index of bit `idx` in a packed little-endian bitfield (`floor(idx / 8)`).
fn bitByte(idx: u32) usize {
    return @divFloor(@as(usize, idx), 8);
}

/// Bit offset (0..7) inside `bitByte(idx)` (`idx mod 8`, inverse of `bitByte`).
fn bitInByte(idx: u32) u3 {
    // Equivalent to `idx - 8 * bitByte(idx)`.
    const byte_i: u32 = @intCast(bitByte(idx));
    return @intCast(idx -| byte_i * 8);
}

/// True if bit `idx` is set in packed LE `bytes` (false past slice). Shared by
/// `Bitfield.get` and `/have` wire bitmaps.
pub fn bitIsSet(bytes: []const u8, idx: u32) bool {
    const byte_i = bitByte(idx);
    if (byte_i >= bytes.len) return false;
    return bytes[byte_i] & (@as(u8, 1) << bitInByte(idx)) != 0;
}

fn indexAt(file_off: u64, piece_size: u32) u32 {
    if (piece_size == 0) return 0;
    const idx = if (@popCount(piece_size) == 1)
        file_off >> @intCast(@ctz(piece_size))
    else
        @divFloor(file_off, @as(u64, piece_size));
    return @intCast(@min(idx, std.math.maxInt(u32)));
}

/// Valid bit count in `[lo, lo+span)` below `nbits`, or null if all `span` bits
/// are valid. Uses saturating sub instead of `lo + span > nbits` so max-clamped
/// fields (`nbits = maxInt(u32)`) do not overflow u32 on the final word.
fn tailValidBits(lo: u32, span: u32, nbits: u32) ?u6 {
    const v = nbits -| lo;
    if (v >= span) return null;
    return @intCast(v);
}

/// Exclusive byte end addressable by the u32-clamped bitfield (`maxInt(u32) * piece_size`).
/// Bytes past this end have no sidecar bit; `cover` returns empty and callers must not
/// treat that tail as filled.
pub fn trackedEnd(file_size: u64, piece_size: u32) u64 {
    return @min(file_size, @as(u64, std.math.maxInt(u32)) * @as(u64, piece_size));
}

/// Byte window `[off, off+len)` with named fields to prevent arg swaps.
pub const Span = struct {
    off: u64,
    len: u64,
};

/// True when `span` lies within `trackedEnd` (empty/past-EOF spans are vacuously true).
pub fn rangeTracked(span: Span, file_size: u64, piece_size: u32) bool {
    if (span.len == 0 or span.off >= file_size) return true;
    const end = @min(span.off +| span.len, file_size);
    return end <= trackedEnd(file_size, piece_size);
}

/// Inclusive start, exclusive end of pieces overlapping span.
pub fn cover(span: Span, file_size: u64, piece_size: u32) struct { start: u32, end: u32 } {
    if (span.len == 0 or piece_size == 0 or span.off >= file_size) return .{ .start = 0, .end = 0 };
    const last_byte = @min(span.off +| span.len, file_size) -| 1;
    const start = indexAt(span.off, piece_size);
    const last = indexAt(last_byte, piece_size);
    return .{ .start = start, .end = last +| 1 };
}

/// Half-open `[start, end)` of pieces fully contained in `span` (excludes partial
/// edge pieces so untouched bytes are never marked filled and served as hole zeros).
pub fn fullCover(span: Span, piece_size: u32) struct { start: u32, end: u32 } {
    if (span.len == 0 or piece_size == 0) return .{ .start = 0, .end = 0 };
    const ps: u64 = piece_size;
    const first = @divCeil(span.off, ps);
    const stop = @divFloor(span.off +| span.len, ps);
    if (first >= stop) return .{ .start = 0, .end = 0 };
    return .{
        .start = @intCast(@min(first, std.math.maxInt(u32))),
        .end = @intCast(@min(stop, std.math.maxInt(u32))),
    };
}

pub const Bitfield = struct {
    bytes: []u8,
    nbits: u32,

    pub fn bytesLen(nbits: u32) usize {
        // ceil(nbits / 8)
        return @divCeil(@as(usize, nbits), 8);
    }

    /// Masks pad bits above `nbits` in the final byte so `filled()`/`lastSet()`/`encode` never see phantom bits.
    fn clearPadBits(bytes: []u8, nbits: u32) void {
        const rem = nbits % 8;
        if (rem != 0) bytes[bytesLen(nbits) - 1] &= (@as(u8, 1) << @intCast(rem)) - 1;
    }

    pub fn init(gpa: std.mem.Allocator, nbits: u32) !Bitfield {
        const n = bytesLen(nbits);
        const bytes = try gpa.alloc(u8, n);
        @memset(bytes, 0);
        return .{ .bytes = bytes, .nbits = nbits };
    }

    pub fn deinit(self: *Bitfield, gpa: std.mem.Allocator) void {
        gpa.free(self.bytes);
        self.* = undefined;
    }

    /// Resizes in place, keeping `min(old, new)` bits, zero-filling growth, and
    /// clearing tail pad bits. Unchanged on allocation failure.
    pub fn resize(self: *Bitfield, gpa: std.mem.Allocator, nbits: u32) !void {
        if (nbits == self.nbits) return;
        const old_bytes = bytesLen(self.nbits);
        const new_bytes = bytesLen(nbits);
        if (new_bytes != old_bytes) {
            const bytes = try gpa.realloc(self.bytes, new_bytes);
            self.bytes = bytes;
            if (new_bytes > old_bytes) @memset(bytes[old_bytes..], 0);
        }
        self.nbits = nbits;
        clearPadBits(self.bytes, nbits);
    }

    pub fn get(self: Bitfield, i: u32) bool {
        if (i >= self.nbits) return false;
        return bitIsSet(self.bytes, i);
    }

    /// True if all bits in `[start, end)` are set (empty is true; `end > nbits` is false).
    /// Scans 64-bit words for fast multi-piece FUSE `rangeFilled` checks.
    pub fn allSet(self: Bitfield, start: u32, end: u32) bool {
        if (start >= end) return true;
        if (end > self.nbits) return false;
        var i: u32 = start;
        while (i < end and (i & 7) != 0) : (i += 1) {
            if (!self.get(i)) return false;
        }
        while (end - i >= 64) : (i += 64) {
            const w = std.mem.readInt(u64, self.bytes[bitByte(i)..][0..8], .little);
            if (w != std.math.maxInt(u64)) return false;
        }
        while (end - i >= 8) : (i += 8) {
            if (self.bytes[bitByte(i)] != 0xff) return false;
        }
        while (i < end) : (i += 1) {
            if (!self.get(i)) return false;
        }
        return true;
    }

    pub fn set(self: *Bitfield, i: u32) void {
        if (i >= self.nbits) return;
        self.bytes[bitByte(i)] |= @as(u8, 1) << bitInByte(i);
    }

    pub fn clear(self: *Bitfield, i: u32) void {
        if (i >= self.nbits) return;
        self.bytes[bitByte(i)] &= ~(@as(u8, 1) << bitInByte(i));
    }

    pub fn filled(self: Bitfield) u32 {
        var total: u32 = 0;
        var i: usize = 0;
        while (i + 8 <= self.bytes.len) : (i += 8) {
            // Mask trailing pad bits in case of corruption or an unmasked writer.
            const lo: u32 = @intCast(i * 8);
            var w = std.mem.readInt(u64, self.bytes[i..][0..8], .little);
            if (tailValidBits(lo, 64, self.nbits)) |valid| {
                w &= (@as(u64, 1) << valid) - 1;
            }
            total += @popCount(w);
        }
        while (i < self.bytes.len) : (i += 1) {
            // Mask trailing pad bits in the byte tail as well.
            const lo: u32 = @intCast(i * 8);
            var b = self.bytes[i];
            if (tailValidBits(lo, 8, self.nbits)) |valid|
                b &= (@as(u8, 1) << @as(u3, @intCast(valid))) - 1;
            total += @popCount(b);
        }
        return total;
    }

    pub fn lastSet(self: Bitfield) ?u32 {
        // Backward 64-bit word scan via `@clz` (avoids per-byte scan on large fields).
        var end = self.bytes.len;
        while (end >= 8) {
            const lo: u32 = @intCast((end - 8) * 8);
            var w = std.mem.readInt(u64, self.bytes[end - 8 ..][0..8], .little);
            if (tailValidBits(lo, 64, self.nbits)) |valid| {
                // Mask pad bits above `nbits` locally on read.
                w &= (@as(u64, 1) << valid) - 1;
            }
            if (w != 0) return lo + @as(u32, 63 - @clz(w));
            end -= 8;
        }
        while (end > 0) {
            end -= 1;
            const b = self.bytes[end];
            if (b != 0) {
                var bit: u8 = 8;
                while (bit > 0) {
                    bit -= 1;
                    const idx: u32 = @intCast(end * 8 + bit);
                    if (idx < self.nbits and (b & (@as(u8, 1) << @intCast(bit))) != 0) {
                        return idx;
                    }
                }
            }
        }
        return null;
    }

    /// Lowest set index `>= from` below `self.nbits`, or null; 64-bit forward `@ctz` scan.
    pub fn nextSet(self: Bitfield, from: u32) ?u32 {
        if (from >= self.nbits) return null;
        var byte_i: usize = bitByte(from);
        const start_bit: u3 = bitInByte(from);
        if (start_bit != 0) {
            const lo: u32 = @intCast(byte_i * 8);
            var b = self.bytes[byte_i] & (~@as(u8, 0) << start_bit);
            if (tailValidBits(lo, 8, self.nbits)) |valid|
                b &= (@as(u8, 1) << @as(u3, @intCast(valid))) - 1;
            if (b != 0) return lo + @as(u32, @ctz(b));
            byte_i += 1;
        }
        while (byte_i + 8 <= self.bytes.len) : (byte_i += 8) {
            const lo: u32 = @intCast(byte_i * 8);
            var w = std.mem.readInt(u64, self.bytes[byte_i..][0..8], .little);
            if (tailValidBits(lo, 64, self.nbits)) |valid|
                w &= (@as(u64, 1) << valid) - 1;
            if (w != 0) return lo + @as(u32, @ctz(w));
        }
        while (byte_i < self.bytes.len) : (byte_i += 1) {
            const lo: u32 = @intCast(byte_i * 8);
            var b = self.bytes[byte_i];
            if (tailValidBits(lo, 8, self.nbits)) |valid|
                b &= (@as(u8, 1) << @as(u3, @intCast(valid))) - 1;
            if (b != 0) return lo + @as(u32, @ctz(b));
        }
        return null;
    }

    pub fn encodedLen(self: Bitfield) usize {
        return magic.len + 12 + self.bytes.len;
    }

    /// Encodes sidecar into caller-provided `out` without allocating (`saveBits` uses stack buf).
    pub fn encodeTo(self: Bitfield, piece_size: u32, file_size: u64, out: []u8) ![]u8 {
        const need = self.encodedLen();
        if (out.len < need) return error.NoSpaceLeft;
        @memcpy(out[0..4], magic);
        std.mem.writeInt(u32, out[4..8], piece_size, .little);
        std.mem.writeInt(u64, out[8..16], file_size, .little);
        @memcpy(out[16..][0..self.bytes.len], self.bytes);
        return out[0..need];
    }

    pub fn decode(gpa: std.mem.Allocator, blob: []const u8, piece_size: u32, file_size: u64) !Bitfield {
        if (blob.len < 16) return error.BadBitfield;
        if (!std.mem.eql(u8, blob[0..4], magic)) return error.BadBitfield;
        const ps = std.mem.readInt(u32, blob[4..8], .little);
        const fs = std.mem.readInt(u64, blob[8..16], .little);
        if (ps == 0) return error.BadBitfield;
        const body_len = 16 + bytesLen(count(fs, ps));
        if (blob.len != body_len and blob.len != body_len + manifest_identity_len and blob.len != body_len + manifest_identity_len_v2)
            return error.BadBitfield;
        const n = count(file_size, piece_size);
        var bf = try init(gpa, n);
        if (ps != piece_size or fs != file_size) {
            // stale sidecar: empty field, caller will refill
            return bf;
        }
        // Also check length against caller's geometry so extra bit bytes from a
        // larger blob are not misread as an identity trailer at `16 + bf.bytes.len`.
        if (blob.len != 16 + bf.bytes.len and blob.len != 16 + bf.bytes.len + manifest_identity_len and blob.len != 16 + bf.bytes.len + manifest_identity_len_v2) {
            bf.deinit(gpa);
            return error.BadBitfield;
        }
        const src = blob[16..];
        @memcpy(bf.bytes, src[0..bf.bytes.len]);
        clearPadBits(bf.bytes, n);
        return bf;
    }
};

/// BLAKE3 digest length (32B): fast piece-fill integrity/trust reference (chosen over SHA-256).
pub const digest_len: usize = 32;

pub fn digest(data: []const u8, out: *[digest_len]u8) void {
    std.crypto.hash.Blake3.hash(data, out, .{});
}

/// Lowercase hex of a digest, for manifest names and operator output.
fn digestHex(h: [digest_len]u8) [2 * digest_len]u8 {
    return std.fmt.bytesToHex(h, .lower);
}

/// One entry in a piece-hash manifest: piece index and its digest.
pub const ManifestEntry = struct {
    idx: u32,
    hash: [digest_len]u8,
};

/// v1 origin-identity trailer: LE `mtime_sec: i64, mtime_nsec: i64, ino: u64` (`store.OriginId.readV1`).
pub const manifest_identity_len: usize = 24;

/// v2 origin-identity trailer: v1 + LE `ctime_sec/ctime_nsec` (catches same-size
/// rewrites with preserved mtime, e.g. `cp -a`/`rsync -t`). Publishers write v2;
/// decoders accept both v1 and v2 for mixed-version fleets.
pub const manifest_identity_len_v2: usize = 40;

/// Decoded piece-hash manifest from untrusted shared storage: grid geometry,
/// strictly ascending `entries` (caller frees with `gpa.free`), and optional
/// origin-identity trailer (zero-padded to v2 width when v1; blob not owned).
pub const Manifest = struct {
    piece_size: u32,
    file_size: u64,
    entries: []ManifestEntry,
    /// Optional identity trailer (`identity_len` valid bytes: 24=v1, 40=v2).
    identity: ?[manifest_identity_len_v2]u8 = null,
    identity_len: usize = 0,
};

const manifest_magic = "MFSM";

/// Serialized manifest byte length without identity trailer (published blobs add 0, 24, or 40B).
pub fn manifestLen(n: usize) usize {
    return 4 + 4 + 8 + 4 + n * (4 + digest_len);
}

/// Encodes a manifest; `entries` must already be sorted strictly ascending by `idx`.
pub fn manifestEncode(piece_size: u32, file_size: u64, entries: []const ManifestEntry, out: []u8) ![]u8 {
    const need = manifestLen(entries.len);
    if (out.len < need) return error.NoSpaceLeft;
    @memcpy(out[0..4], manifest_magic);
    std.mem.writeInt(u32, out[4..8], piece_size, .little);
    std.mem.writeInt(u64, out[8..16], file_size, .little);
    std.mem.writeInt(u32, out[16..20], @intCast(entries.len), .little);
    var o: usize = 20;
    for (entries) |e| {
        std.mem.writeInt(u32, out[o..][0..4], e.idx, .little);
        @memcpy(out[o + 4 ..][0..digest_len], &e.hash);
        o += 4 + digest_len;
    }
    return out[0..need];
}

/// Decodes an untrusted manifest blob (fuzzed). Returns null if magic is absent,
/// `error.BadManifest` on structural corruption (length, zero piece size, ordering,
/// or out-of-grid indices).
pub fn manifestDecode(gpa: std.mem.Allocator, blob: []const u8) !?Manifest {
    // Missing/foreign magic -> null (not a manifest); present magic + bad body -> corruption.
    if (blob.len < 4) return null;
    if (!std.mem.eql(u8, blob[0..4], manifest_magic)) return null;
    if (blob.len < 20) return error.BadManifest;
    const ps = std.mem.readInt(u32, blob[4..8], .little);
    const fs = std.mem.readInt(u64, blob[8..16], .little);
    const n = std.mem.readInt(u32, blob[16..20], .little);
    if (ps == 0) return error.BadManifest;
    // Require exact length: bare body, +v1 (24B), or +v2 (40B); reject torn writes.
    const body = manifestLen(n);
    const id_len = if (blob.len == body)
        0
    else if (blob.len == body + manifest_identity_len)
        manifest_identity_len
    else if (blob.len == body + manifest_identity_len_v2)
        manifest_identity_len_v2
    else
        return error.BadManifest;
    const entries = try gpa.alloc(ManifestEntry, n);
    errdefer gpa.free(entries);
    var o: usize = 20;
    var prev: ?u32 = null;
    const max_idx = count(fs, ps);
    for (entries) |*e| {
        e.idx = std.mem.readInt(u32, blob[o..][0..4], .little);
        @memcpy(&e.hash, blob[o + 4 ..][0..digest_len]);
        o += 4 + digest_len;
        // Enforce strictly ascending `idx`.
        if (prev) |p| {
            if (e.idx <= p) return error.BadManifest;
        }
        // Reject indices outside the file's piece grid.
        if (e.idx >= max_idx) return error.BadManifest;
        prev = e.idx;
    }
    const identity: ?[manifest_identity_len_v2]u8 = if (id_len > 0) blk: {
        var buf: [manifest_identity_len_v2]u8 = @splat(0);
        @memcpy(buf[0..id_len], blob[body..][0..id_len]);
        break :blk buf;
    } else null;
    return .{ .piece_size = ps, .file_size = fs, .entries = entries, .identity = identity, .identity_len = id_len };
}

/// Deterministic flat manifest filename (`hex(blake3(rel))`) under `.cluster/manifests/`,
/// shared by daemon and `modelfs verify` (no slashes, cannot escape dir).
pub fn manifestName(rel: []const u8, out: *[2 * digest_len]u8) []const u8 {
    var h: [digest_len]u8 = undefined;
    digest(rel, &h);
    const hexed = digestHex(h);
    @memcpy(out, &hexed);
    return out[0..hexed.len];
}

/// Shared-content summary between two manifests.
pub const Overlap = struct {
    /// Same-index, same-digest piece pairs (requires matching `piece_size`).
    aligned: u64 = 0,
    /// Distinct digests present in both files at any index.
    shared: u64 = 0,
    shifted: u64 = 0,
    /// True only when both manifests share `piece_size`/`file_size`, cover the full
    /// tracked file (no partial manifests), and match at every piece index.
    identical: bool = false,
};

/// Lexicographical order for 32-byte digests.
pub fn digestOrder(a: *const [digest_len]u8, b: *const [digest_len]u8) std.math.Order {
    return std.mem.order(u8, a, b);
}

/// Equality test for 32-byte digests via portable SIMD vector compare.
pub fn digestEql(a: *const [digest_len]u8, b: *const [digest_len]u8) bool {
    const va: @Vector(digest_len, u8) = a.*;
    const vb: @Vector(digest_len, u8) = b.*;
    return @reduce(.And, va == vb);
}

test "digestOrder is lexicographic over the full 32 bytes" {
    const zero: [digest_len]u8 = @splat(0);
    const one_end: [digest_len]u8 = blk: {
        var d: [digest_len]u8 = @splat(0);
        d[digest_len - 1] = 1;
        break :blk d;
    };
    const one_mid: [digest_len]u8 = blk: {
        var d: [digest_len]u8 = @splat(0);
        d[16] = 1;
        break :blk d;
    };
    const ff: [digest_len]u8 = @splat(0xff);
    try std.testing.expectEqual(std.math.Order.eq, digestOrder(&zero, &zero));
    try std.testing.expectEqual(std.math.Order.lt, digestOrder(&zero, &one_end));
    try std.testing.expectEqual(std.math.Order.gt, digestOrder(&one_end, &zero));
    try std.testing.expectEqual(std.math.Order.lt, digestOrder(&zero, &one_mid));
    try std.testing.expectEqual(std.math.Order.gt, digestOrder(&one_mid, &one_end));
    try std.testing.expectEqual(std.math.Order.lt, digestOrder(&one_mid, &ff));
    // First differing byte decides, not the last: 0x01 at byte 0 beats 0xff at byte 31.
    const head: [digest_len]u8 = blk: {
        var d: [digest_len]u8 = @splat(0xff);
        d[0] = 1;
        break :blk d;
    };
    try std.testing.expectEqual(std.math.Order.lt, digestOrder(&head, &ff));
    try std.testing.expect(digestEql(&zero, &zero));
    try std.testing.expect(!digestEql(&zero, &one_end));
}

/// Digest ordering for the shared-content merge.
fn digestLess(_: void, x: ManifestEntry, y: ManifestEntry) bool {
    return switch (digestOrder(&x.hash, &y.hash)) {
        .lt => true,
        .gt => false,
        .eq => x.idx < y.idx,
    };
}

/// Owned copy of `entries` sorted by `(hash, idx)` for reuse across pair scans.
pub fn digestSorted(gpa: std.mem.Allocator, entries: []const ManifestEntry) ![]ManifestEntry {
    const copy = try gpa.dupe(ManifestEntry, entries);
    std.mem.sort(ManifestEntry, copy, {}, digestLess);
    return copy;
}

/// Computes aligned, shared-distinct, shifted, and identical overlap via a single
/// merge over pre-sorted `(hash, idx)` copies `a_dig`/`b_dig`.
pub fn manifestOverlapPrepared(
    a: Manifest,
    b: Manifest,
    a_dig: []const ManifestEntry,
    b_dig: []const ManifestEntry,
) Overlap {
    var ov = Overlap{};
    // Single merge over digest-sorted copies (equal-digest runs sorted by `idx`).
    var i: usize = 0;
    var j: usize = 0;
    while (i < a_dig.len and j < b_dig.len) {
        switch (digestOrder(&a_dig[i].hash, &b_dig[j].hash)) {
            .lt => i += 1,
            .gt => j += 1,
            .eq => {
                // Count each distinct digest once even if repeated in either file.
                ov.shared += 1;
                const h = &a_dig[i].hash;
                var ai = i;
                var bj = j;
                i += 1;
                j += 1;
                while (i < a_dig.len and digestEql(&a_dig[i].hash, h)) i += 1;
                while (j < b_dig.len and digestEql(&b_dig[j].hash, h)) j += 1;
                var aligned = false;
                if (a.piece_size == b.piece_size) {
                    while (ai < i and bj < j) {
                        if (a_dig[ai].idx == b_dig[bj].idx) {
                            ov.aligned += 1;
                            aligned = true;
                            ai += 1;
                            bj += 1;
                        } else if (a_dig[ai].idx < b_dig[bj].idx) {
                            ai += 1;
                        } else {
                            bj += 1;
                        }
                    }
                }
                if (!aligned) ov.shifted += 1;
            },
        }
    }
    ov.identical = a.piece_size == b.piece_size and
        a.file_size == b.file_size and
        trackedEnd(a.file_size, a.piece_size) == a.file_size and
        a.entries.len == count(a.file_size, a.piece_size) and
        a.entries.len == b.entries.len and
        ov.aligned == a.entries.len;
    return ov;
}

test "manifestOverlapPrepared counts aligned, shared, and identical content" {
    const gpa = std.testing.allocator;
    const overlap = struct {
        fn of(a: Manifest, b: Manifest) !Overlap {
            const ca = try digestSorted(gpa, a.entries);
            defer gpa.free(ca);
            const cb = try digestSorted(gpa, b.entries);
            defer gpa.free(cb);
            return manifestOverlapPrepared(a, b, ca, cb);
        }
    };
    const h0: [digest_len]u8 = @splat(0x11);
    const h1: [digest_len]u8 = @splat(0x22);
    const h2: [digest_len]u8 = @splat(0x33);
    var a_entries = [_]ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h1 },
    };
    var b_entries = [_]ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h2 },
    };
    var c_entries = [_]ManifestEntry{
        .{ .idx = 1, .hash = h0 },
        .{ .idx = 2, .hash = h1 },
    };
    const A = Manifest{ .piece_size = 16, .file_size = 32, .entries = &a_entries };
    // Same bytes at index 0, different at index 1: aligned 1, shared 1.
    const B = Manifest{ .piece_size = 16, .file_size = 32, .entries = &b_entries };
    const ab = try overlap.of(A, B);
    try std.testing.expectEqual(@as(u64, 1), ab.aligned);
    try std.testing.expectEqual(@as(u64, 1), ab.shared);
    try std.testing.expect(!ab.identical);
    // Shifted index: shared but not aligned.
    const C = Manifest{ .piece_size = 16, .file_size = 48, .entries = &c_entries };
    const ac = try overlap.of(A, C);
    try std.testing.expectEqual(@as(u64, 0), ac.aligned);
    try std.testing.expectEqual(@as(u64, 2), ac.shared);
    try std.testing.expect(!ac.identical);
    // Byte-identical manifests: every piece matches.
    const ad = try overlap.of(A, A);
    try std.testing.expectEqual(@as(u64, 2), ad.aligned);
    try std.testing.expectEqual(@as(u64, 2), ad.shared);
    try std.testing.expect(ad.identical);
    // Repeated digest counts once as one distinct shared digest.
    var d_entries = [_]ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h0 },
    };
    var e_entries = [_]ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h0 },
        .{ .idx = 2, .hash = h1 },
    };
    const D = Manifest{ .piece_size = 16, .file_size = 32, .entries = &d_entries };
    const E = Manifest{ .piece_size = 16, .file_size = 48, .entries = &e_entries };
    const de = try overlap.of(D, E);
    try std.testing.expectEqual(@as(u64, 2), de.aligned);
    try std.testing.expectEqual(@as(u64, 1), de.shared);
    try std.testing.expect(!de.identical);

    const partial = Manifest{ .piece_size = 16, .file_size = 48, .entries = &a_entries };
    try std.testing.expect(!(try overlap.of(partial, partial)).identical);
    const unknown = Manifest{ .piece_size = 16, .file_size = 48, .entries = &.{} };
    try std.testing.expect(!(try overlap.of(unknown, unknown)).identical);
    const empty = Manifest{ .piece_size = 16, .file_size = 0, .entries = &.{} };
    try std.testing.expect((try overlap.of(empty, empty)).identical);
    const other_grid = Manifest{ .piece_size = 17, .file_size = 32, .entries = &a_entries };
    const mixed = try overlap.of(A, other_grid);
    try std.testing.expect(!mixed.identical);
    try std.testing.expectEqual(@as(u64, 0), mixed.aligned);
    try std.testing.expectEqual(@as(u64, 2), mixed.shared);
    try std.testing.expectEqual(@as(u64, 2), mixed.shifted);
    try std.testing.expectEqual(@as(u64, 0), ab.shifted);
    try std.testing.expectEqual(@as(u64, 2), ac.shifted);
    try std.testing.expectEqual(@as(u64, 0), ad.shifted);
    try std.testing.expectEqual(@as(u64, 0), de.shifted);
    try std.testing.expectEqual(@as(u64, 0), (try overlap.of(empty, empty)).shifted);

    var repeated_a = [_]ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h1 },
        .{ .idx = 2, .hash = h0 },
        .{ .idx = 3, .hash = h2 },
    };
    var repeated_b = [_]ManifestEntry{
        .{ .idx = 0, .hash = h1 },
        .{ .idx = 1, .hash = h0 },
        .{ .idx = 2, .hash = h0 },
        .{ .idx = 3, .hash = h0 },
    };
    const repeated = try overlap.of(
        .{ .piece_size = 16, .file_size = 64, .entries = &repeated_a },
        .{ .piece_size = 16, .file_size = 64, .entries = &repeated_b },
    );
    try std.testing.expectEqual(@as(u64, 1), repeated.aligned);
    try std.testing.expectEqual(@as(u64, 2), repeated.shared);
    try std.testing.expectEqual(@as(u64, 1), repeated.shifted);
}

test "sidecarPieceSize reads the header and refuses a zero or foreign blob" {
    var hdr: [8]u8 = undefined;
    @memcpy(hdr[0..4], magic);
    std.mem.writeInt(u32, hdr[4..8], 4096, .little);
    try std.testing.expectEqual(@as(?u32, 4096), sidecarPieceSize(&hdr));
    std.mem.writeInt(u32, hdr[4..8], 0, .little);
    try std.testing.expect(sidecarPieceSize(&hdr) == null);
    try std.testing.expect(sidecarPieceSize("MFS1") == null);
    try std.testing.expect(sidecarPieceSize("XXXX\x00\x10\x00\x00") == null);
    try std.testing.expect(sidecarPieceSize("") == null);
}

fn pieceSizeHdr(comptime ps: u32) [8]u8 {
    var b: [8]u8 = undefined;
    @memcpy(b[0..4], magic);
    std.mem.writeInt(u32, b[4..8], ps, .little);
    return b;
}

const seed_ps_clean = fuzzcorpus.entry(&pieceSizeHdr(4096));
const seed_ps_one = fuzzcorpus.entry(&pieceSizeHdr(1));
const seed_ps_max = fuzzcorpus.entry(&pieceSizeHdr(std.math.maxInt(u32)));
const seed_ps_zero = fuzzcorpus.entry(&pieceSizeHdr(0));
const seed_ps_truncated = fuzzcorpus.entry("MFS1\x00");
const seed_ps_bad_magic = fuzzcorpus.entry("XXXX\x00\x10\x00\x00");
const seed_ps_empty = fuzzcorpus.entry("");
const seed_ps_trailing = fuzzcorpus.entry(&blk: {
    var b: [12]u8 = undefined;
    @memcpy(b[0..8], &pieceSizeHdr(16));
    @memset(b[8..], 0xff);
    break :blk b;
});

const fuzz_ps_corpus = [_][]const u8{
    &seed_ps_clean,
    &seed_ps_one,
    &seed_ps_max,
    &seed_ps_zero,
    &seed_ps_truncated,
    &seed_ps_bad_magic,
    &seed_ps_empty,
    &seed_ps_trailing,
};

/// Fuzzes `sidecarPieceSize` against an independent 8-byte oracle and round-trip check.
fn fuzzSidecarPieceSizeOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [32]u8 = undefined;
    const blob = buf[0..smith.slice(&buf)];

    const want: ?u32 = if (blob.len < 8)
        null
    else if (!std.mem.eql(u8, blob[0..4], magic))
        null
    else blk: {
        const ps = std.mem.readInt(u32, blob[4..8], .little);
        break :blk if (ps != 0) ps else null;
    };
    try std.testing.expectEqual(want, sidecarPieceSize(blob));

    if (want) |ps| {
        var canon: [8]u8 = undefined;
        @memcpy(canon[0..4], magic);
        std.mem.writeInt(u32, canon[4..8], ps, .little);
        try std.testing.expectEqual(@as(?u32, ps), sidecarPieceSize(&canon));
    }
}

test "fuzz sidecar piece-size header matches an independent 8-byte oracle" {
    try std.testing.fuzz({}, fuzzSidecarPieceSizeOne, .{ .corpus = &fuzz_ps_corpus });
}

test "digest matches published blake3 vectors" {
    var out: [digest_len]u8 = undefined;
    digest("", &out);
    try std.testing.expectEqualStrings("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", &digestHex(out));
    digest("abc", &out);
    try std.testing.expectEqualStrings("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85", &digestHex(out));
}

test "manifest encode decode round trip" {
    const gpa = std.testing.allocator;
    const entries = [_]ManifestEntry{
        .{ .idx = 0, .hash = @splat(0x11) },
        .{ .idx = 3, .hash = @splat(0x22) },
        .{ .idx = 7, .hash = @splat(0x33) },
    };
    var buf: [256]u8 = undefined;
    const blob = try manifestEncode(4096, 40960, &entries, &buf);
    var m = (try manifestDecode(gpa, blob)).?;
    defer gpa.free(m.entries);
    try std.testing.expectEqual(@as(u32, 4096), m.piece_size);
    try std.testing.expectEqual(@as(u64, 40960), m.file_size);
    try std.testing.expectEqual(@as(usize, 3), m.entries.len);
    try std.testing.expectEqual(@as(u32, 0), m.entries[0].idx);
    try std.testing.expectEqual(@as(u32, 3), m.entries[1].idx);
    try std.testing.expectEqual(@as(u32, 7), m.entries[2].idx);
    try std.testing.expectEqualSlices(u8, &@as([digest_len]u8, @splat(0x33)), &m.entries[2].hash);
    try std.testing.expect(m.identity == null);
    // encode must reject an undersized buffer without a partial write.
    try std.testing.expectError(error.NoSpaceLeft, manifestEncode(4096, 40960, &entries, buf[0..10]));
}

test "manifest identity trailer round trips; other extras are corrupt" {
    const gpa = std.testing.allocator;
    const entries = [_]ManifestEntry{.{ .idx = 0, .hash = @splat(0x11) }};
    var body_buf: [256]u8 = undefined;
    const body = try manifestEncode(1, 8, &entries, &body_buf);
    var id: [manifest_identity_len]u8 = undefined;
    @memset(&id, 0);
    std.mem.writeInt(i64, id[0..8], 100, .little);
    std.mem.writeInt(i64, id[8..16], 5, .little);
    std.mem.writeInt(u64, id[16..24], 7, .little);
    var full: [256]u8 = undefined;
    @memcpy(full[0..body.len], body);
    @memcpy(full[body.len..][0..manifest_identity_len], &id);
    var m = (try manifestDecode(gpa, full[0 .. body.len + manifest_identity_len])).?;
    defer gpa.free(m.entries);
    // v1 input decodes into the widened buffer zero-padded, length recorded.
    try std.testing.expectEqual(manifest_identity_len, m.identity_len);
    try std.testing.expectEqualSlices(u8, &id, m.identity.?[0..manifest_identity_len]);
    try std.testing.expectEqualSlices(u8, &[16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, m.identity.?[manifest_identity_len..]);
    try std.testing.expectEqual(@as(u32, 0), m.entries[0].idx);
    // 23 or 25 extra bytes are neither a body nor a body-plus-trailer.
    try std.testing.expectError(error.BadManifest, manifestDecode(gpa, full[0 .. body.len + 23]));
    var too: [256]u8 = undefined;
    @memcpy(too[0 .. body.len + manifest_identity_len], full[0 .. body.len + manifest_identity_len]);
    too[body.len + manifest_identity_len] = 0;
    try std.testing.expectError(error.BadManifest, manifestDecode(gpa, too[0 .. body.len + manifest_identity_len + 1]));
    // v2 trailer (40 bytes, ctime pair appended) round trips at its length.
    var id2: [manifest_identity_len_v2]u8 = @splat(0);
    @memcpy(id2[0..manifest_identity_len], &id);
    std.mem.writeInt(i64, id2[24..32], 101, .little);
    std.mem.writeInt(i64, id2[32..40], 9, .little);
    var full2: [256]u8 = undefined;
    @memcpy(full2[0..body.len], body);
    @memcpy(full2[body.len..][0..manifest_identity_len_v2], &id2);
    var m2 = (try manifestDecode(gpa, full2[0 .. body.len + manifest_identity_len_v2])).?;
    defer gpa.free(m2.entries);
    try std.testing.expectEqual(manifest_identity_len_v2, m2.identity_len);
    try std.testing.expectEqualSlices(u8, &id2, &m2.identity.?);
    // 39 bytes is neither v1, v2, nor bare body.
    try std.testing.expectError(error.BadManifest, manifestDecode(gpa, full2[0 .. body.len + manifest_identity_len_v2 - 1]));
}

test "manifest decode rejects corrupt and non-manifest blobs" {
    const gpa = std.testing.allocator;
    // Wrong magic: not a manifest (deleted/pre-upgrade artifact reading).
    try std.testing.expect((try manifestDecode(gpa, "NOPE1234")) == null);
    try std.testing.expect((try manifestDecode(gpa, "")) == null);
    // Present magic with a short body: torn publish.
    try std.testing.expectError(error.BadManifest, manifestDecode(gpa, "MFSM\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"));
    // Duplicate indices.
    {
        const entries = [_]ManifestEntry{
            .{ .idx = 1, .hash = @splat(0x11) },
            .{ .idx = 1, .hash = @splat(0x22) },
        };
        var buf: [256]u8 = undefined;
        const blob = try manifestEncode(1, 8, &entries, &buf);
        try std.testing.expectError(error.BadManifest, manifestDecode(gpa, blob));
    }
    // Index past the grid's piece count.
    {
        const entries = [_]ManifestEntry{.{ .idx = 9, .hash = @splat(0x11) }};
        var buf: [256]u8 = undefined;
        const blob = try manifestEncode(1, 8, &entries, &buf);
        try std.testing.expectError(error.BadManifest, manifestDecode(gpa, blob));
    }
    // Zero piece size is refused even with a valid body shape.
    {
        const entries = [_]ManifestEntry{.{ .idx = 0, .hash = @splat(0x11) }};
        var buf: [256]u8 = undefined;
        const blob = try manifestEncode(1, 8, &entries, &buf);
        std.mem.writeInt(u32, blob[4..8], 0, .little);
        try std.testing.expectError(error.BadManifest, manifestDecode(gpa, blob));
    }
}

test "manifestName is flat, fixed-length, and deterministic" {
    var oa: [2 * digest_len]u8 = undefined;
    var ob: [2 * digest_len]u8 = undefined;
    var oc: [2 * digest_len]u8 = undefined;
    const a = manifestName("gguf/model.gguf", &oa);
    const b = manifestName("gguf/model.gguf", &ob);
    const c = manifestName("other.bin", &oc);
    try std.testing.expectEqualStrings(a, b);
    try std.testing.expect(!std.mem.eql(u8, a, c));
    try std.testing.expectEqual(@as(usize, 64), a.len);
    // No slash or dot can survive the mapping: the name stays flat under
    // .cluster/manifests/ and never collides with lease names.
    try std.testing.expect(std.mem.findScalar(u8, a, '/') == null);
    try std.testing.expect(std.mem.findScalar(u8, a, '.') == null);
    try std.testing.expect(std.mem.findScalar(u8, a, 'a') != null);
}

test "tailValidBits survives the max-clamped final word" {
    const max = std.math.maxInt(u32);
    // Final word of max-clamped field (`lo + 64` would overflow u32); 63 of 64 bits valid.
    try std.testing.expectEqual(@as(?u6, 63), tailValidBits(max - 63, 64, max));
    // Same boundary in the byte tail: 7 of 8 bits valid.
    try std.testing.expectEqual(@as(?u6, 7), tailValidBits(max - 7, 8, max));
    // Fully valid spans return null, partially valid ones the remainder.
    try std.testing.expectEqual(@as(?u6, null), tailValidBits(0, 64, 128));
    try std.testing.expectEqual(@as(?u6, 60), tailValidBits(0, 64, 60));
    try std.testing.expectEqual(@as(?u6, 6), tailValidBits(64, 8, 70));
    try std.testing.expectEqual(@as(?u6, null), tailValidBits(64, 64, 128));
}

test "ceil division stays exact at u64 limits" {
    const max = std.math.maxInt(u64);
    try std.testing.expectEqual(@as(u64, 0), @divCeil(@as(u64, 0), 2));
    try std.testing.expectEqual(@as(u64, 1), @divCeil(@as(u64, 1), 2));
    try std.testing.expectEqual(@as(u64, 1), @divCeil(@as(u64, 2), 2));
    try std.testing.expectEqual(@as(u64, 2), @divCeil(@as(u64, 3), 2));
    try std.testing.expectEqual(max, @divCeil(max, 1));
    try std.testing.expectEqual(@as(u64, 1) << 63, @divCeil(max, 2));
    try std.testing.expectEqual(@as(u64, 1), @divCeil(max, max));
    try std.testing.expectEqual(@as(u64, 2), @divCeil(max, max - 1));
}

test "count clamps instead of overflowing u32" {
    const ps: u32 = 16 * 1024 * 1024;
    // Sparse truncate near `i64` max clamps instead of panicking or wrapping.
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), count(std.math.maxInt(i64), ps));
    // Largest length whose true piece count still fits stays exact.
    const fit: u64 = @as(u64, ps) * std.math.maxInt(u32);
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), count(fit, ps));
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), count(fit - 1, ps));
}

test "piece count and cover" {
    const ps: u32 = 16 * 1024 * 1024;
    try std.testing.expectEqual(@as(u32, 0), count(0, ps));
    try std.testing.expectEqual(@as(u32, 1), count(1, ps));
    try std.testing.expectEqual(@as(u32, 1), count(ps, ps));
    try std.testing.expectEqual(@as(u32, 2), count(ps + 1, ps));
    try std.testing.expectEqual(@as(u32, ps), len(ps + 100, 0, ps));
    try std.testing.expectEqual(@as(u32, 100), len(ps + 100, 1, ps));

    const c1 = cover(.{ .off = 0, .len = 100 }, 70 * 1024 * 1024 * 1024, ps);
    try std.testing.expectEqual(@as(u32, 0), c1.start);
    try std.testing.expectEqual(@as(u32, 1), c1.end);

    const c2 = cover(.{ .off = ps - 10, .len = 20 }, 3 * ps, ps);
    try std.testing.expectEqual(@as(u32, 0), c2.start);
    try std.testing.expectEqual(@as(u32, 2), c2.end);

    // offset is the pwrite address for a piece: pow2 and odd sizes must agree
    try std.testing.expectEqual(@as(u64, 12288), offset(3, 4096));
    try std.testing.expectEqual(@as(u64, 15000), offset(3, 5000));
    try std.testing.expectEqual(@as(u32, 3), indexAt(12288, 4096));
    try std.testing.expectEqual(@as(u32, 3), indexAt(16383, 4096));
    try std.testing.expectEqual(@as(u32, 4), indexAt(16384, 4096));
}

test "bitIsSet packs little-endian and stops at the slice" {
    try std.testing.expectEqual(@as(usize, 0), bitByte(0));
    try std.testing.expectEqual(@as(usize, 0), bitByte(7));
    try std.testing.expectEqual(@as(usize, 1), bitByte(8));
    var bits = [_]u8{ 0b0000_0001, 0b1000_0000 };
    try std.testing.expect(bitIsSet(&bits, 0));
    try std.testing.expect(!bitIsSet(&bits, 1));
    try std.testing.expect(bitIsSet(&bits, 15));
    try std.testing.expect(!bitIsSet(&bits, 16));
}

test "bitfield set get persist" {
    const gpa = std.testing.allocator;
    var bf = try Bitfield.init(gpa, 10);
    defer bf.deinit(gpa);
    try std.testing.expect(!bf.get(3));
    try std.testing.expect(bf.lastSet() == null);
    bf.set(3);
    bf.set(9);
    // Past nbits is a no-op: neither get nor set may wrap into byte 0.
    try std.testing.expect(!bf.get(10));
    bf.set(10);
    try std.testing.expect(!bf.get(10));
    try std.testing.expect(bf.get(3));
    try std.testing.expect(bf.get(9));
    try std.testing.expectEqual(@as(u32, 2), bf.filled());
    try std.testing.expectEqual(@as(u32, 9), bf.lastSet().?);

    var blob_buf: [256]u8 = undefined;
    const blob = try bf.encodeTo(4096, 40960, &blob_buf);
    var bf2 = try Bitfield.decode(gpa, blob, 4096, 40960);
    defer bf2.deinit(gpa);
    try std.testing.expect(bf2.get(3));
    try std.testing.expect(bf2.get(9));
    try std.testing.expect(!bf2.get(1));

    var direct: [64]u8 = undefined;
    const encoded = try bf.encodeTo(4096, 40960, &direct);
    try std.testing.expectEqualSlices(u8, blob, encoded);
    try std.testing.expectError(error.NoSpaceLeft, bf.encodeTo(4096, 40960, direct[0..8]));
}

test "bitByte and bitInByte round-trip every index" {
    // `bitInByte` is the floor remainder of `bitByte` across every byte boundary.
    var idx: u32 = 0;
    while (idx < 130) : (idx += 1) {
        try std.testing.expectEqual(idx / 8, bitByte(idx));
        try std.testing.expectEqual(@as(u3, @intCast(idx % 8)), bitInByte(idx));
        try std.testing.expectEqual(idx, @as(u32, @intCast(bitByte(idx) * 8)) + bitInByte(idx));
    }
}

test "bitfield decode rejects truncated bodies and incomplete identity trailers" {
    const gpa = std.testing.allocator;
    var bf = try Bitfield.init(gpa, 10);
    defer bf.deinit(gpa);
    bf.set(0);
    bf.set(9);
    var buf: [64]u8 = @splat(0);
    const body = try bf.encodeTo(4096, 40960, &buf);
    for (0..body.len) |n| {
        try std.testing.expectError(error.BadBitfield, Bitfield.decode(gpa, buf[0..n], 4096, 40960));
    }
    for (1..manifest_identity_len) |n| {
        try std.testing.expectError(error.BadBitfield, Bitfield.decode(gpa, buf[0 .. body.len + n], 4096, 40960));
    }
    // v1 (24B) decodes; lengths strictly between 24 and 40 are invalid.
    for (manifest_identity_len + 1..manifest_identity_len_v2) |n| {
        try std.testing.expectError(error.BadBitfield, Bitfield.decode(gpa, buf[0 .. body.len + n], 4096, 40960));
    }
    try std.testing.expectError(error.BadBitfield, Bitfield.decode(gpa, buf[0 .. body.len + manifest_identity_len_v2 + 1], 4096, 40960));
    // Blob valid for its own larger geometry (25 pieces -> body+1) must fail caller's geometry
    // so trailing bit bytes cannot be mistaken for an identity trailer.
    var wider: [64]u8 = @splat(0);
    @memcpy(wider[0..body.len], body);
    // 25 pieces = 3 body bytes (`body+1`); rejected by caller's 10-piece geometry.
    std.mem.writeInt(u64, wider[8..16], 25 * 4096, .little);
    wider[body.len] = 0x01;
    try std.testing.expectError(error.BadBitfield, Bitfield.decode(gpa, wider[0 .. body.len + 1], 4096, 40960));
    for ([_]usize{ body.len, body.len + manifest_identity_len_v2 }) |n| {
        var decoded = try Bitfield.decode(gpa, buf[0..n], 4096, 40960);
        defer decoded.deinit(gpa);
        try std.testing.expectEqualSlices(u8, bf.bytes, decoded.bytes);
    }
}

test "decode masks pad bits past nbits" {
    const gpa = std.testing.allocator;
    var bf = try Bitfield.init(gpa, 10);
    defer bf.deinit(gpa);
    bf.set(0);
    bf.set(9);
    var blob_buf: [256]u8 = undefined;
    const blob = try bf.encodeTo(4096, 40960, &blob_buf);
    // Corrupt the pad bits (bits 10..15 live in byte 1 above nbits=10).
    blob_buf[16 + 1] |= 0b11111100;
    var bf2 = try Bitfield.decode(gpa, blob, 4096, 40960);
    defer bf2.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 2), bf2.filled());
    try std.testing.expect(bf2.get(0));
    try std.testing.expect(bf2.get(9));
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x02 }, bf2.bytes);
    var normalized_buf: [256]u8 = undefined;
    const normalized = try bf2.encodeTo(4096, 40960, &normalized_buf);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x02 }, normalized[16..]);
}

test "stale bitfield size resets" {
    const gpa = std.testing.allocator;
    var bf = try Bitfield.init(gpa, 4);
    defer bf.deinit(gpa);
    bf.set(0);
    var blob_buf: [256]u8 = undefined;
    const blob = try bf.encodeTo(16, 64, &blob_buf);
    var bf2 = try Bitfield.decode(gpa, blob, 16, 128);
    defer bf2.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 8), bf2.nbits);
    try std.testing.expectEqual(@as(u32, 0), bf2.filled());
}

test "filled masks pad bits inside a full trailing word" {
    const gpa = std.testing.allocator;
    // nbits=60 (8B word, 4 pad bits): word loop must mask pad bits just like `lastSet`.
    var bf = try Bitfield.init(gpa, 60);
    defer bf.deinit(gpa);
    bf.set(0);
    bf.set(59);
    try std.testing.expectEqual(@as(u32, 2), bf.filled());
    // Corrupt every pad bit in the trailing word.
    bf.bytes[7] |= 0b11110000;
    try std.testing.expectEqual(@as(u32, 2), bf.filled());
    try std.testing.expectEqual(@as(u32, 59), bf.lastSet().?);

    // A byte-aligned tail keeps its existing defense too.
    var bf2 = try Bitfield.init(gpa, 10);
    defer bf2.deinit(gpa);
    bf2.set(9);
    bf2.bytes[1] |= 0b11110000;
    try std.testing.expectEqual(@as(u32, 1), bf2.filled());
}

test "allSet walks words and rejects a span past nbits" {
    const gpa = std.testing.allocator;
    var bf = try Bitfield.init(gpa, 70);
    defer bf.deinit(gpa);
    try std.testing.expect(bf.allSet(0, 0));
    try std.testing.expect(bf.allSet(3, 3));
    try std.testing.expect(!bf.allSet(0, 1));
    var i: u32 = 0;
    while (i < 70) : (i += 1) bf.set(i);
    try std.testing.expect(bf.allSet(0, 70));
    try std.testing.expect(bf.allSet(0, 64));
    try std.testing.expect(bf.allSet(3, 67));
    try std.testing.expect(bf.allSet(64, 70));
    bf.clear(63);
    try std.testing.expect(!bf.allSet(0, 64));
    try std.testing.expect(bf.allSet(64, 70));
    try std.testing.expect(!bf.allSet(0, 71));
    try std.testing.expect(!bf.allSet(70, 71));
    // A hole in the middle of a full word.
    bf.set(63);
    bf.clear(10);
    try std.testing.expect(!bf.allSet(0, 16));
    try std.testing.expect(bf.allSet(11, 16));
}

test "lastSet scans words and tolerates pad bits" {
    const gpa = std.testing.allocator;
    // 70 bits = 8-byte word plus 1 byte, exercising the word/byte boundary.
    var bf = try Bitfield.init(gpa, 70);
    defer bf.deinit(gpa);
    bf.set(0);
    bf.set(64);
    bf.set(69);
    try std.testing.expectEqual(@as(u32, 69), bf.lastSet().?);
    // Corrupt pad bits above `nbits` must not report a phantom piece.
    bf.bytes[8] |= 0b11000000;
    try std.testing.expectEqual(@as(u32, 69), bf.lastSet().?);

    var big = try Bitfield.init(gpa, 200);
    defer big.deinit(gpa);
    big.set(3);
    big.set(128);
    big.set(199);
    try std.testing.expectEqual(@as(u32, 199), big.lastSet().?);
}

test "resize preserves prefix bits and clears grown capacity" {
    const gpa = std.testing.allocator;
    var bf = try Bitfield.init(gpa, 4);
    defer bf.deinit(gpa);
    bf.set(0);
    bf.set(3);
    try bf.resize(gpa, 10);
    try std.testing.expectEqual(@as(u32, 10), bf.nbits);
    try std.testing.expectEqual(@as(u32, 2), bf.filled());
    try std.testing.expect(bf.get(0));
    try std.testing.expect(bf.get(3));
    try std.testing.expect(!bf.get(9));

    // Shrink keeps the low bits and masks the new pad bits.
    bf.set(8);
    try bf.resize(gpa, 5);
    try std.testing.expectEqual(@as(u32, 5), bf.nbits);
    try std.testing.expectEqual(@as(u32, 2), bf.filled());
    try std.testing.expect(bf.get(3));
}

test "zero piece_size edge cases" {
    try std.testing.expectEqual(@as(u32, 0), count(100, 0));
    try std.testing.expectEqual(@as(u32, 0), indexAt(100, 0));
    try std.testing.expectEqual(@as(u64, 0), offset(3, 0));
    try std.testing.expectEqual(@as(u32, 0), len(100, 0, 0));
    try std.testing.expectEqual(@as(u64, 0), trackedEnd(100, 0));
    const c = cover(.{ .off = 10, .len = 20 }, 100, 0);
    try std.testing.expectEqual(@as(u32, 0), c.start);
    try std.testing.expectEqual(@as(u32, 0), c.end);
    const fc = fullCover(.{ .off = 10, .len = 20 }, 0);
    try std.testing.expectEqual(@as(u32, 0), fc.start);
    try std.testing.expectEqual(@as(u32, 0), fc.end);
}

test "fullCover only claims pieces the range fully spans" {
    const ps: u32 = 16 * 1024 * 1024;
    // write of one exact piece at piece boundary fills exactly that piece
    var fc = fullCover(.{ .off = 0, .len = ps }, ps);
    try std.testing.expectEqual(@as(u32, 0), fc.start);
    try std.testing.expectEqual(@as(u32, 1), fc.end);
    // two aligned pieces
    fc = fullCover(.{ .off = ps, .len = 2 * ps }, ps);
    try std.testing.expectEqual(@as(u32, 1), fc.start);
    try std.testing.expectEqual(@as(u32, 3), fc.end);
    // Partial write inside one piece fills nothing (never marks untouched tail filled).
    fc = fullCover(.{ .off = 100, .len = 200 }, ps);
    try std.testing.expectEqual(@as(u32, 0), fc.start);
    try std.testing.expectEqual(@as(u32, 0), fc.end);
    // straddling a boundary: middle piece is full, both edges are not
    fc = fullCover(.{ .off = ps - 10, .len = ps + 20 }, ps);
    try std.testing.expectEqual(@as(u32, 1), fc.start);
    try std.testing.expectEqual(@as(u32, 2), fc.end);
    // empty range
    fc = fullCover(.{ .off = 0, .len = 0 }, ps);
    try std.testing.expectEqual(@as(u32, 0), fc.start);
    try std.testing.expectEqual(@as(u32, 0), fc.end);
}

test "cover saturation near max int" {
    const max = std.math.maxInt(u64);
    // indexAt clamps huge offsets to maxInt(u32); +| keeps end inside u32
    const c = cover(.{ .off = max - 5, .len = 100 }, max, 1024);
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), c.start);
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), c.end);
    // read fully past eof yields empty range
    const past = cover(.{ .off = max - 2049, .len = 10 }, 100, 1024);
    try std.testing.expectEqual(@as(u32, 0), past.start);
    try std.testing.expectEqual(@as(u32, 0), past.end);
}

test "trackedEnd matches file_size until the u32 piece count clamps" {
    const ps: u32 = default_size;
    try std.testing.expectEqual(@as(u64, 0), trackedEnd(0, ps));
    try std.testing.expectEqual(@as(u64, 100), trackedEnd(100, ps));
    try std.testing.expectEqual(@as(u64, ps), trackedEnd(ps, ps));
    try std.testing.expectEqual(@as(u64, ps + 100), trackedEnd(ps + 100, ps));
    try std.testing.expect(rangeTracked(.{ .off = 0, .len = 100 }, 100, ps));
    try std.testing.expect(rangeTracked(.{ .off = 100, .len = 8 }, 100, ps));
    try std.testing.expect(rangeTracked(.{ .off = 50, .len = 0 }, 100, ps));

    // Piece size 1 clamps at `maxInt(u32)` bytes; reads in the untracked tail
    // produce empty `cover()` and must fail `rangeTracked` (never look filled).
    const ps1: u32 = 1;
    const tail_off: u64 = std.math.maxInt(u32);
    const huge: u64 = tail_off + 100;
    try std.testing.expectEqual(tail_off, trackedEnd(huge, ps1));
    try std.testing.expect(rangeTracked(.{ .off = tail_off - 1, .len = 1 }, huge, ps1));
    try std.testing.expect(!rangeTracked(.{ .off = tail_off, .len = 1 }, huge, ps1));
    try std.testing.expect(!rangeTracked(.{ .off = tail_off - 10, .len = 20 }, huge, ps1));
    const empty = cover(.{ .off = tail_off, .len = 8 }, huge, ps1);
    try std.testing.expectEqual(empty.start, empty.end);

    // Default 8 MiB pieces clamp at 32 PiB (< `i64` max); tail reads are untracked.
    const clamp_off = offset(std.math.maxInt(u32), ps);
    try std.testing.expect(clamp_off < std.math.maxInt(i64));
    try std.testing.expect(!rangeTracked(.{ .off = clamp_off, .len = 1 }, std.math.maxInt(i64), ps));
    try std.testing.expect(rangeTracked(.{ .off = 0, .len = ps }, std.math.maxInt(i64), ps));
}

/// Corpus entry for `fuzzBitfieldDecodeOne`: LE u32 len + `blob` + LE u64 `geo` selector.
fn decodeEntry(comptime blob: []const u8, comptime geo: u64) [4 + blob.len + 8]u8 {
    var out: [4 + blob.len + 8]u8 = undefined;
    std.mem.writeInt(u32, out[0..4], @intCast(blob.len), .little);
    @memcpy(out[4..][0..blob.len], blob);
    std.mem.writeInt(u64, out[4 + blob.len ..][0..8], geo, .little);
    return out;
}

/// Well-formed sidecar body (`MFS1` + LE `ps` + LE `fs` + `bits`).
fn sidecarBody(comptime ps: u32, comptime fs: u64, comptime bits: []const u8) [16 + bits.len]u8 {
    var b: [16 + bits.len]u8 = undefined;
    @memcpy(b[0..4], magic);
    std.mem.writeInt(u32, b[4..8], ps, .little);
    std.mem.writeInt(u64, b[8..16], fs, .little);
    @memcpy(b[16..], bits);
    return b;
}

// Small caller geometries (pow2, odd, empty, canonical) indexed by seeds below.
const decode_geos = [_]struct { ps: u32, fs: u64 }{
    .{ .ps = 1, .fs = 0 }, // empty field
    .{ .ps = 1, .fs = 512 }, // largest field the harness allows
    .{ .ps = 7, .fs = 1001 }, // non-power-of-two piece size
    .{ .ps = 8, .fs = 520 },
    .{ .ps = 512, .fs = 8192 },
    .{ .ps = 4096, .fs = 40960 }, // matches the unit tests' shape
};

const seed_sidecar_clean = decodeEntry(&sidecarBody(4096, 40960, &.{ 0x05, 0x80 }), 5);
const seed_sidecar_pad_corrupt = decodeEntry(&sidecarBody(4096, 40960, &.{ 0x05, 0xff }), 5);
const seed_sidecar_stale_geo = decodeEntry(&sidecarBody(4096, 40960, &.{ 0x05, 0x80 }), 4);
const seed_sidecar_short_body = decodeEntry(&sidecarBody(8, 520, &.{ 0xff, 0xff, 0xff }), 3);
const seed_sidecar_bad_magic = decodeEntry("XXXX\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 3);
const seed_sidecar_truncated_header = decodeEntry("MFS1\x00", 1);
const seed_sidecar_empty = decodeEntry("", 0);

const fuzz_decode_corpus = [_][]const u8{
    &seed_sidecar_clean,
    &seed_sidecar_pad_corrupt,
    &seed_sidecar_stale_geo,
    &seed_sidecar_short_body,
    &seed_sidecar_bad_magic,
    &seed_sidecar_truncated_header,
    &seed_sidecar_empty,
};

/// Fuzzes `Bitfield.decode` against a full oracle: caller geometry governs shape,
/// matching header restores bits with pad bits masked, mismatches reset empty.
fn fuzzBitfieldDecodeOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var blob_buf: [96]u8 = undefined;
    const blob = blob_buf[0..smith.slice(&blob_buf)];
    const gi: usize = @intCast(smith.value(u64) % decode_geos.len);
    const geo = decode_geos[gi];

    const valid = blk: {
        if (blob.len < 16 or !std.mem.eql(u8, blob[0..4], magic)) break :blk false;
        const ps = std.mem.readInt(u32, blob[4..8], .little);
        const fs = std.mem.readInt(u64, blob[8..16], .little);
        if (ps == 0) break :blk false;
        // Both recorded and caller geometries must match body (+ optional v1/v2 trailer).
        const recorded_n = @min(@divCeil(fs, @as(u64, ps)), std.math.maxInt(u32));
        const recorded_body = 16 + Bitfield.bytesLen(@intCast(recorded_n));
        if (blob.len != recorded_body and blob.len != recorded_body + manifest_identity_len and blob.len != recorded_body + manifest_identity_len_v2) break :blk false;
        const caller_body = 16 + Bitfield.bytesLen(count(geo.fs, geo.ps));
        break :blk blob.len == caller_body or blob.len == caller_body + manifest_identity_len or blob.len == caller_body + manifest_identity_len_v2;
    };
    if (!valid) {
        try std.testing.expectError(error.BadBitfield, Bitfield.decode(gpa, blob, geo.ps, geo.fs));
        return;
    }
    var bf = try Bitfield.decode(gpa, blob, geo.ps, geo.fs);
    defer bf.deinit(gpa);

    try std.testing.expectEqual(count(geo.fs, geo.ps), bf.nbits);
    try std.testing.expectEqual(Bitfield.bytesLen(bf.nbits), bf.bytes.len);
    try std.testing.expect(bf.filled() <= bf.nbits);
    if (bf.lastSet()) |ls| try std.testing.expect(ls < bf.nbits);

    if (blob.len >= 16 and std.mem.eql(u8, blob[0..4], magic) and
        std.mem.readInt(u32, blob[4..8], .little) == geo.ps and
        std.mem.readInt(u64, blob[8..16], .little) == geo.fs)
    {
        const src = blob[16..];
        const copy = @min(Bitfield.bytesLen(bf.nbits), src.len);
        var i: u32 = 0;
        while (i < bf.nbits) : (i += 1) {
            const kept = bitByte(i) < copy and (src[bitByte(i)] >> bitInByte(i)) & 1 != 0;
            try std.testing.expectEqual(kept, bf.get(i));
        }
    } else {
        try std.testing.expectEqual(@as(u32, 0), bf.filled());
        try std.testing.expect(bf.lastSet() == null);
    }
}

test "fuzz bitfield sidecar decode matches stored bits or resets empty" {
    try std.testing.fuzz({}, fuzzBitfieldDecodeOne, .{ .corpus = &fuzz_decode_corpus });
}

/// Op-sequence corpus seeds: low 2 bits pick set/clear/grow/shrink, high bits carry index.
const seed_ops_sets = fuzzcorpus.entry(&.{ 0x08, 0x10, 0x18, 0xff });
const seed_ops_grow_set = fuzzcorpus.entry(&.{ 0x22, 0x2a, 0x06 });
const seed_ops_shrink = fuzzcorpus.entry(&.{ 0x23, 0x2f, 0x37, 0x03 });
const seed_ops_mixed = fuzzcorpus.entry(&.{ 0x08, 0x22, 0x1a, 0x23, 0x11, 0x2b });
const seed_ops_pad_shape = fuzzcorpus.entry(&.{ 0x22, 0x08, 0x12, 0x1c }); // stops at nbits=5, a pad-bit boundary
const seed_ops_shrink_underflow = fuzzcorpus.entry(&.{ 0x02, 0x0b }); // grows nbits=1->2, then shrinks by 3

const fuzz_persist_corpus = [_][]const u8{
    &seed_ops_sets,
    &seed_ops_grow_set,
    &seed_ops_shrink,
    &seed_ops_mixed,
    &seed_ops_pad_shape,
    &seed_ops_shrink_underflow,
};

/// Fuzzes `set`/`clear`/`resize`/`encodeTo`/`decode` against a shadow model; verifies
/// exact round-trip of `get`/`filled`/`lastSet` and empty reset on stale geometry.
fn fuzzBitfieldPersistOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    const bits_cap: u32 = 128;

    var bf = try Bitfield.init(gpa, 1);
    defer bf.deinit(gpa);
    var expect: [bits_cap]bool = @splat(false);
    var nbits: u32 = 1;

    var ops_buf: [24]u8 = undefined;
    const ops = ops_buf[0..smith.slice(&ops_buf)];
    for (ops) |op| {
        const idx: u32 = op >> 2;
        switch (@as(u2, @truncate(op & 3))) {
            0 => if (idx < nbits) {
                bf.set(idx);
                expect[idx] = true;
            },
            1 => if (idx < nbits) {
                bf.clear(idx);
                expect[idx] = false;
            },
            2 => {
                const new_nbits = @min(nbits + 1 + idx % 5, bits_cap);
                if (new_nbits != nbits) {
                    try bf.resize(gpa, new_nbits);
                    for (expect[nbits..new_nbits]) |*e| e.* = false;
                    nbits = new_nbits;
                }
            },
            else => if (nbits > 1) {
                nbits = @max(1, nbits -| (1 + idx % 5));
                try bf.resize(gpa, nbits);
            },
        }
    }

    var want_filled: u32 = 0;
    var want_last: ?u32 = null;
    for (expect[0..nbits], 0..) |set_at, i| {
        try std.testing.expectEqual(set_at, bf.get(@intCast(i)));
        if (set_at) {
            want_filled += 1;
            want_last = @intCast(i);
        }
    }
    try std.testing.expectEqual(want_filled, bf.filled());
    try std.testing.expectEqual(want_last, bf.lastSet());

    // Persist at `piece_size = 1` (`count == nbits`) and verify exact decode.
    const persist = try gpa.alloc(u8, bf.encodedLen());
    defer gpa.free(persist);
    const blob = try bf.encodeTo(1, nbits, persist);
    var back = try Bitfield.decode(gpa, blob, 1, nbits);
    defer back.deinit(gpa);
    try std.testing.expectEqual(nbits, back.nbits);
    var i: u32 = 0;
    while (i < nbits) : (i += 1) try std.testing.expectEqual(expect[i], back.get(i));
    try std.testing.expectEqual(want_filled, back.filled());
    try std.testing.expectEqual(want_last, back.lastSet());

    // Mismatched geometry must reset empty.
    var stale = try Bitfield.decode(gpa, blob, 1, nbits + 1);
    defer stale.deinit(gpa);
    try std.testing.expectEqual(count(nbits + 1, 1), stale.nbits);
    try std.testing.expectEqual(@as(u32, 0), stale.filled());
    try std.testing.expect(stale.lastSet() == null);
}

test "fuzz bitfield persist cycle reproduces the shadow model exactly" {
    try std.testing.fuzz({}, fuzzBitfieldPersistOne, .{ .corpus = &fuzz_persist_corpus });
}

fn manifestSeed(ps: u32, fs: u64, entries: []const ManifestEntry) [manifestLen(entries.len)]u8 {
    var b: [manifestLen(entries.len)]u8 = undefined;
    _ = manifestEncode(ps, fs, entries, &b) catch unreachable;
    return b;
}

const seed_manifest_clean = fuzzcorpus.entry(&manifestSeed(1, 8, &.{
    .{ .idx = 0, .hash = @splat(0x11) },
    .{ .idx = 2, .hash = @splat(0x22) },
}));
const seed_manifest_empty = fuzzcorpus.entry(&manifestSeed(1, 8, &.{}));
const seed_manifest_corrupt_magic = fuzzcorpus.entry(&blk: {
    var b = manifestSeed(1, 8, &.{.{ .idx = 0, .hash = @splat(0x11) }});
    b[0] = 'X';
    break :blk b;
});
const seed_manifest_truncated = fuzzcorpus.entry(&blk: {
    var b = manifestSeed(1, 8, &.{
        .{ .idx = 0, .hash = @splat(0x11) },
        .{ .idx = 1, .hash = @splat(0x22) },
    });
    break :blk b[0..20].*;
});
const seed_manifest_zero_ps = fuzzcorpus.entry(&blk: {
    var b = manifestSeed(1, 8, &.{.{ .idx = 0, .hash = @splat(0x11) }});
    std.mem.writeInt(u32, b[4..8], 0, .little);
    break :blk b;
});
const seed_manifest_dup_idx = fuzzcorpus.entry(&manifestSeed(1, 8, &.{
    .{ .idx = 1, .hash = @splat(0x11) },
    .{ .idx = 1, .hash = @splat(0x22) },
}));
const seed_manifest_desc_idx = fuzzcorpus.entry(&manifestSeed(1, 8, &.{
    .{ .idx = 2, .hash = @splat(0x11) },
    .{ .idx = 0, .hash = @splat(0x22) },
}));
const seed_manifest_oob_idx = fuzzcorpus.entry(&manifestSeed(1, 8, &.{
    .{ .idx = 8, .hash = @splat(0x11) },
}));
const seed_manifest_absent = fuzzcorpus.entry("");
const seed_manifest_with_id = fuzzcorpus.entry(&blk: {
    const body = manifestSeed(1, 8, &.{.{ .idx = 0, .hash = @splat(0x11) }});
    var b: [body.len + manifest_identity_len_v2]u8 = undefined;
    @memcpy(b[0..body.len], &body);
    @memset(b[body.len..], 0);
    std.mem.writeInt(i64, b[body.len..][0..8], 100, .little);
    std.mem.writeInt(u64, b[body.len + 16 ..][0..8], 7, .little);
    break :blk b;
});

const fuzz_manifest_corpus = [_][]const u8{
    &seed_manifest_clean,
    &seed_manifest_empty,
    &seed_manifest_corrupt_magic,
    &seed_manifest_truncated,
    &seed_manifest_zero_ps,
    &seed_manifest_dup_idx,
    &seed_manifest_desc_idx,
    &seed_manifest_oob_idx,
    &seed_manifest_absent,
    &seed_manifest_with_id,
};

/// Fuzzes `manifestDecode` against full codec oracle (null on foreign magic,
/// `BadManifest` on corruption, ascending in-grid indices, exact round-trip re-encode).
/// Seeds use `fuzzcorpus.entry` so `Smith.slice` reads the framed blob verbatim.
fn fuzzManifestDecodeOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var blob_buf: [160]u8 = undefined;
    const blob = blob_buf[0..smith.slice(&blob_buf)];

    const m = manifestDecode(gpa, blob) catch return;
    if (m == null) return;
    defer gpa.free(m.?.entries);

    try std.testing.expect(m.?.piece_size != 0);
    const max_idx = count(m.?.file_size, m.?.piece_size);
    const body = manifestLen(m.?.entries.len);
    if (m.?.identity == null) {
        try std.testing.expectEqual(body, blob.len);
        try std.testing.expectEqual(@as(usize, 0), m.?.identity_len);
    } else {
        try std.testing.expectEqual(body + m.?.identity_len, blob.len);
    }
    var prev: ?u32 = null;
    for (m.?.entries) |e| {
        if (prev) |p| try std.testing.expect(e.idx > p);
        try std.testing.expect(e.idx < max_idx);
        prev = e.idx;
    }

    // Re-encode (including identity trailer) must match input bytes verbatim.
    var out_buf: [160]u8 = undefined;
    const enc = try manifestEncode(m.?.piece_size, m.?.file_size, m.?.entries, out_buf[0..body]);
    if (m.?.identity) |id| {
        @memcpy(out_buf[body..][0..m.?.identity_len], id[0..m.?.identity_len]);
        try std.testing.expectEqualSlices(u8, blob, out_buf[0..blob.len]);
    } else {
        try std.testing.expectEqualSlices(u8, blob, enc);
    }
}

test "fuzz manifest decode honors the codec oracle" {
    try std.testing.fuzz({}, fuzzManifestDecodeOne, .{ .corpus = &fuzz_manifest_corpus });
}

test "Bitfield.resize skips reallocation when byte count is unchanged" {
    const gpa = std.testing.allocator;
    var bf = try Bitfield.init(gpa, 1);
    defer bf.deinit(gpa);
    bf.set(0);
    const p0 = bf.bytes.ptr;

    // Growing within the same single backing byte keeps the allocation intact.
    try bf.resize(gpa, 8);
    try std.testing.expectEqual(p0, bf.bytes.ptr);
    try std.testing.expectEqual(@as(u32, 8), bf.nbits);
    bf.set(7);

    // Same-nbits resize is a no-op.
    try bf.resize(gpa, 8);
    try std.testing.expectEqual(p0, bf.bytes.ptr);
    try std.testing.expect(bf.get(7));

    // Shrinking within the same byte keeps the allocation and clears pad bits.
    try bf.resize(gpa, 4);
    try std.testing.expectEqual(p0, bf.bytes.ptr);
    try std.testing.expect(bf.get(0));
    try std.testing.expectEqual(@as(u8, 0x01), bf.bytes[0]);

    // Growing past the byte boundary allocates the new byte zero-filled.
    try bf.resize(gpa, 9);
    try std.testing.expectEqual(@as(usize, 2), bf.bytes.len);
    try std.testing.expect(bf.get(0));
    try std.testing.expect(!bf.get(8));
}

test "trackedEnd matches piece grid across normal and clamped sizes" {
    try std.testing.expectEqual(@as(u64, 0), trackedEnd(0, 16));
    try std.testing.expectEqual(@as(u64, 0), trackedEnd(100, 0));
    try std.testing.expectEqual(@as(u64, 17), trackedEnd(17, 16));
    try std.testing.expectEqual(@as(u64, 32), trackedEnd(32, 16));
    const cap = @as(u64, std.math.maxInt(u32)) * 16;
    try std.testing.expectEqual(cap, trackedEnd(cap + 1024, 16));
}

test "digestEql SIMD compare matches std.mem.eql across all 32 lanes" {
    var base: [digest_len]u8 = undefined;
    for (&base, 0..) |*b, i| b.* = @intCast(i * 7 + 3);
    try std.testing.expect(digestEql(&base, &base));

    const zero: [digest_len]u8 = @splat(0x00);
    const ones: [digest_len]u8 = @splat(0xff);
    try std.testing.expect(!digestEql(&zero, &ones));
    try std.testing.expect(digestEql(&zero, &zero));
    try std.testing.expect(digestEql(&ones, &ones));

    // Flip one bit per lane (checks both 16B SSE2/NEON halves and `.And` reduce).
    for (0..digest_len) |lane| {
        var mutated = base;
        mutated[lane] ^= 0x01;
        try std.testing.expectEqual(std.mem.eql(u8, &base, &mutated), digestEql(&base, &mutated));
        try std.testing.expect(!digestEql(&base, &mutated));
    }

    // Verify 4-byte-aligned ManifestEntry.hash fields (non-16-byte aligned).
    const entries = [_]ManifestEntry{
        .{ .idx = 0, .hash = base },
        .{ .idx = 1, .hash = base },
    };
    try std.testing.expect(digestEql(&entries[0].hash, &entries[1].hash));
    var diff_entry = entries[1];
    diff_entry.hash[31] ^= 0x80;
    try std.testing.expect(!digestEql(&entries[0].hash, &diff_entry.hash));
}

test "Bitfield.nextSet scans words and ignores pad bits" {
    const gpa = std.testing.allocator;
    // Empty bitfield.
    var empty = try Bitfield.init(gpa, 0);
    defer empty.deinit(gpa);
    try std.testing.expectEqual(@as(?u32, null), empty.nextSet(0));

    // Multi-word sparse bitfield with partial tail byte (133 bits -> 17 bytes, 3 pad bits).
    var bf = try Bitfield.init(gpa, 133);
    defer bf.deinit(gpa);
    try std.testing.expectEqual(@as(?u32, null), bf.nextSet(0));

    bf.set(5);
    bf.set(7);
    bf.set(64);
    bf.set(130);
    // Corrupt pad bits above nbits=133 in the tail byte: nextSet must ignore them.
    bf.bytes[16] |= 0b1110_0000;

    try std.testing.expectEqual(@as(?u32, 5), bf.nextSet(0));
    try std.testing.expectEqual(@as(?u32, 5), bf.nextSet(5));
    try std.testing.expectEqual(@as(?u32, 7), bf.nextSet(6));
    try std.testing.expectEqual(@as(?u32, 64), bf.nextSet(8));
    try std.testing.expectEqual(@as(?u32, 64), bf.nextSet(64));
    try std.testing.expectEqual(@as(?u32, 130), bf.nextSet(65));
    try std.testing.expectEqual(@as(?u32, null), bf.nextSet(131));
    try std.testing.expectEqual(@as(?u32, null), bf.nextSet(133));
    try std.testing.expectEqual(@as(?u32, null), bf.nextSet(std.math.maxInt(u32)));
}
