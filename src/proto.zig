//! Peer wire helpers: range/header parsing, URL codec, bearer auth, the
//! /have bitmap document, the cluster lease JSON document, and the
//! origin-relative path gates (`relOk`, `relIsCluster`). Shared by the
//! HTTP server and client.
const std = @import("std");
const fuzzcorpus = @import("fuzzcorpus.zig");
const piece = @import("piece.zig");

const unreserved_lut: [256]bool = blk: {
    var tbl: [256]bool = @splat(false);
    for ('a'..'z' + 1) |ch| tbl[ch] = true;
    for ('A'..'Z' + 1) |ch| tbl[ch] = true;
    for ('0'..'9' + 1) |ch| tbl[ch] = true;
    tbl['-'] = true;
    tbl['_'] = true;
    tbl['.'] = true;
    tbl['~'] = true;
    break :blk tbl;
};

/// RFC 3986 percent-encoding of a path query value. The unreserved set
/// matches urlDecode: '+' stays '+', spaces become %20, so two spellings
/// cannot collapse onto one file.
pub fn urlEncode(out: []u8, s: []const u8) ![]u8 {
    const hex = "0123456789ABCDEF";
    var n: usize = 0;
    for (s) |ch| {
        if (unreserved_lut[ch]) {
            if (n >= out.len) return error.NoSpaceLeft;
            out[n] = ch;
            n += 1;
        } else {
            if (n + 3 > out.len) return error.NoSpaceLeft;
            out[n] = '%';
            out[n + 1] = hex[ch >> 4];
            out[n + 2] = hex[ch & 0x0f];
            n += 3;
        }
    }
    return out[0..n];
}

/// Strict RFC 3986 percent-decoding for the peer protocol's path parameter.
/// No form-style "+"-as-space translation: this carries a file name, where a
/// literal '+' and an encoded space (%20) are different bytes -- collapsing
/// them would let two spellings reach one file while the real "a+b.gguf"
/// misses.
pub fn urlDecode(out: []u8, s: []const u8) ![]u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        if (n >= out.len) return error.NoSpaceLeft;
        if (s[i] == '%') {
            if (s.len - i < 3) return error.BadUrl;
            const hi = hexVal(s[i + 1]) orelse return error.BadUrl;
            const lo = hexVal(s[i + 2]) orelse return error.BadUrl;
            out[n] = (hi << 4) | lo;
            n += 1;
            i += 3;
        } else {
            out[n] = s[i];
            n += 1;
            i += 1;
        }
    }
    return out[0..n];
}

fn hexVal(ch: u8) ?u8 {
    return std.fmt.charToDigit(ch, 16) catch null;
}

pub fn queryGet(target: []const u8, key: []const u8) ?[]const u8 {
    const q = std.mem.findScalar(u8, target, '?') orelse return null;
    var it = std.mem.splitScalar(u8, target[q + 1 ..], '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (eq != key.len) continue;
        if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
    }
    return null;
}

pub fn pathOnly(target: []const u8) []const u8 {
    const q = std.mem.findScalar(u8, target, '?') orelse return target;
    return target[0..q];
}

pub const Range = struct { start: u64, end: u64 };

/// Unsigned decimal (`1*DIGIT`) as used on the wire for Range,
/// Content-Range, Content-Length, and X-Piece-Size. Rejects the sign and
/// underscore forms `std.fmt.parseInt` would accept, so a `+16` or `16_0`
/// length cannot size a body (or an advertised piece grid) differently
/// from a Range the same peer sent.
pub fn parseU64Fast(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    var n: u64 = 0;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return null;
        const digit: u64 = ch - '0';
        n = std.math.mul(u64, n, 10) catch return null;
        n = std.math.add(u64, n, digit) catch return null;
    }
    return n;
}

/// Parses the 3-digit status code from an HTTP/1.1 status line.
/// RFC 9110 `status-code` is `3DIGIT`; a prefix match on `"HTTP/1.1 200"`
/// would also accept `2000` and `200OK`. A missing reason-phrase is allowed
/// (`HTTP/1.1 200`); anything other than end-of-line or SP after the code
/// is not. Prefer this when one head may match several codes.
pub fn httpStatusCode(status_line: []const u8) ?u16 {
    const p = "HTTP/1.1 ";
    if (!std.mem.startsWith(u8, status_line, p)) return null;
    const rest = status_line[p.len..];
    if (rest.len < 3) return null;
    if (rest.len > 3 and rest[3] != ' ') return null;
    const n = parseU64Fast(rest[0..3]) orelse return null;
    return @intCast(n);
}

/// True when `status_line` is HTTP/1.1 with this 3-digit status code.
pub fn httpStatusIs(status_line: []const u8, code: u16) bool {
    return httpStatusCode(status_line) == code;
}

/// Parses an HTTP Range header value ("bytes=start-end"). End is inclusive.
/// An open-ended form ("bytes=start-") names everything through EOF; the
/// server clamps the end like any over-long explicit end.
pub fn parseRange(h: []const u8) ?Range {
    const p = "bytes=";
    const s = std.mem.trim(u8, h, " \t");
    if (!std.ascii.startsWithIgnoreCase(s, p)) return null;
    const body = s[p.len..];
    const dash = std.mem.findScalar(u8, body, '-') orelse return null;
    const a = parseU64Fast(body[0..dash]) orelse return null;
    const b = if (body.len == dash + 1)
        std.math.maxInt(u64)
    else
        parseU64Fast(body[dash + 1 ..]) orelse return null;
    if (b < a) return null;
    return .{ .start = a, .end = b };
}

const ContentRange = struct { start: u64, end: u64, complete: u64 };

/// Parses an HTTP Content-Range header value ("bytes start-end/complete").
/// End is inclusive. An unknown complete length ("bytes start-end/*") is
/// recorded as maxInt(u64). The fetch client uses this to bind a 206 body
/// to the range it asked for: Content-Length alone cannot tell a piece at
/// offset 0 from the piece that was requested.
pub fn parseContentRange(h: []const u8) ?ContentRange {
    const p = "bytes ";
    const s = std.mem.trim(u8, h, " \t");
    if (!std.ascii.startsWithIgnoreCase(s, p)) return null;
    const body = s[p.len..];
    const dash = std.mem.findScalar(u8, body, '-') orelse return null;
    const rest = body[dash + 1 ..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse return null;
    const a = parseU64Fast(body[0..dash]) orelse return null;
    const b = parseU64Fast(rest[0..slash]) orelse return null;
    if (b < a) return null;
    const complete_s = rest[slash + 1 ..];
    const complete = if (complete_s.len == 1 and complete_s[0] == '*')
        std.math.maxInt(u64)
    else blk: {
        const length = parseU64Fast(complete_s) orelse return null;
        if (b >= length) return null;
        break :blk length;
    };
    return .{ .start = a, .end = b, .complete = complete };
}

pub fn headerGet(head: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitSequence(u8, head, "\r\n");
    _ = it.next(); // status / request line
    while (it.next()) |line| {
        if (line.len == 0) break;
        const col = std.mem.findScalar(u8, line, ':') orelse continue;
        if (col != name.len) continue;
        if (std.ascii.eqlIgnoreCase(line[0..col], name)) {
            return std.mem.trim(u8, line[col + 1 ..], " \t");
        }
    }
    return null;
}

/// One-pass twin of `headerGet` for two names. Same case-insensitive match
/// and value trim; first occurrence of each name wins. Prefer this over two
/// `headerGet` calls on the same head: peer request/reply heads are scanned
/// for Authorization+Range, X-Piece-Size+Content-Length, or Content-Range+
/// Content-Length on every connection and every piece body.
pub fn headerGet2(head: []const u8, name_a: []const u8, name_b: []const u8) struct { ?[]const u8, ?[]const u8 } {
    var a: ?[]const u8 = null;
    var b: ?[]const u8 = null;
    var it = std.mem.splitSequence(u8, head, "\r\n");
    _ = it.next(); // status / request line
    while (it.next()) |line| {
        if (line.len == 0) break;
        if (a != null and b != null) break;
        const col = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = line[0..col];
        if (a == null and col == name_a.len and std.ascii.eqlIgnoreCase(name, name_a))
            a = std.mem.trim(u8, line[col + 1 ..], " \t")
        else if (b == null and col == name_b.len and std.ascii.eqlIgnoreCase(name, name_b))
            b = std.mem.trim(u8, line[col + 1 ..], " \t");
    }
    return .{ a, b };
}

/// One-pass twin of `headerGet` for three names. Same match and trim as
/// `headerGet2`; first occurrence of each name wins. `handleConn` uses this
/// for Authorization+Range+Content-Length so the request head is not
/// scanned three times.
pub fn headerGet3(head: []const u8, name_a: []const u8, name_b: []const u8, name_c: []const u8) struct { ?[]const u8, ?[]const u8, ?[]const u8 } {
    var a: ?[]const u8 = null;
    var b: ?[]const u8 = null;
    var c: ?[]const u8 = null;
    var it = std.mem.splitSequence(u8, head, "\r\n");
    _ = it.next(); // status / request line
    while (it.next()) |line| {
        if (line.len == 0) break;
        if (a != null and b != null and c != null) break;
        const col = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = line[0..col];
        if (a == null and col == name_a.len and std.ascii.eqlIgnoreCase(name, name_a))
            a = std.mem.trim(u8, line[col + 1 ..], " \t")
        else if (b == null and col == name_b.len and std.ascii.eqlIgnoreCase(name, name_b))
            b = std.mem.trim(u8, line[col + 1 ..], " \t")
        else if (c == null and col == name_c.len and std.ascii.eqlIgnoreCase(name, name_c))
            c = std.mem.trim(u8, line[col + 1 ..], " \t");
    }
    return .{ a, b, c };
}

/// Precomputes the SHA-256 digest of a bearer token or PSK for `bearerOkDigest`.
pub fn bearerDigest(token: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &out, .{});
    return out;
}

/// Timing-safe bearer check against a precomputed SHA-256 digest of the
/// expected secret. Hashing the presented token first keeps comparison
/// constant-time (always 32 bytes) regardless of token length while avoiding
/// re-hashing the server's static PSK on every request.
pub fn bearerOkDigest(got: []const u8, want_hash: *const [32]u8) bool {
    const prefix = "Bearer ";
    if (!std.ascii.startsWithIgnoreCase(got, prefix)) return false;
    const token = std.mem.trim(u8, got[prefix.len..], " \t");
    const ha = bearerDigest(token);
    return std.crypto.timing_safe.eql([32]u8, ha, want_hash.*);
}

/// Timing-safe bearer check. Tokens are hashed with SHA-256 first so a
/// length mismatch cannot leak through a byte-by-byte compare: the
/// comparison is always 32 bytes.
pub fn bearerOk(got: []const u8, want: []const u8) bool {
    const hb = bearerDigest(want);
    return bearerOkDigest(got, &hb);
}

/// True when s holds a C0 byte, DEL, a UTF-8 C1 pair (U+0080..U+009F), or
/// a UTF-8 Default_Ignorable_Code_Point: line/paragraph separators, bidi
/// and zero-width format controls, variation selectors (BMP, Mongolian
/// FVS including FVS4, VS17-256), BOM, soft hyphen, CGJ, Hangul fillers,
/// shorthand format controls, tags, and the rest of that Unicode property.
/// relOk and discover.printable share this set so a planted name
/// cannot inject into logs or terminals, or spoof an identity, through
/// only one of the two gates. Incomplete UTF-8 encodings are display
/// noise, not controls.
pub fn containsControl(s: []const u8) bool {
    // Portable 16-byte SIMD fast path (SSE2 on x86_64, NEON on aarch64):
    // interpreting bytes as signed i8 maps both C0 (0x00..0x1f) and non-ASCII
    // (0x80..0xff, negative) to `< 0x20` in a single vector compare, paired
    // with `== 0x7f` for DEL. Skipped chunks are strictly printable ASCII
    // (0x20..0x7e), so no multi-byte UTF-8 control can straddle the cut.
    // Guarded by `s.len >= 16` (matching `relOk`) so short strings jump
    // straight to the scalar scan without loading vector constants.
    var i: usize = 0;
    if (s.len >= 16) {
        const Vec16u = @Vector(16, u8);
        const Vec16i = @Vector(16, i8);
        const min_print: Vec16i = @splat(@as(i8, 0x20));
        const del_vec: Vec16u = @splat(@as(u8, 0x7f));
        while (s.len - i >= 16) : (i += 16) {
            const v: Vec16u = s[i..][0..16].*;
            const signed: Vec16i = @bitCast(v);
            const bad = (signed < min_print) | (v == del_vec);
            if (@reduce(.Or, bad)) return containsControlBytes(s[i..]);
        }
    }
    return containsControlBytes(s[i..]);
}

/// The one echo gate: `s` when it is free of control bytes, else the
/// caller's `withheld` label. Callers name the field so an address and a peer
/// id do not both report themselves as a name.
pub fn shownOr(s: []const u8, withheld: []const u8) []const u8 {
    return if (!containsControl(s)) s else withheld;
}

pub fn displayName(name: []const u8) []const u8 {
    return shownOr(name, "<name withheld: control bytes>");
}

test "displayName echoes printable names and withholds the rest" {
    try std.testing.expectEqualStrings("spark1.json", displayName("spark1.json"));
    try std.testing.expectEqualStrings("POST", displayName("POST"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("a\nb"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("FOO\nforged"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("\x7f"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{2028}ERROR forged"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{202e}gnp"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{200b}"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{fe0f}"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{ad}"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{180f}"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{1bca0}"));
    try std.testing.expectEqualStrings("<name withheld: control bytes>", displayName("spark1\u{e0100}"));
}

test "shownOr returns the input or the caller's withheld label" {
    // shownOr is the one echo gate callers share; displayName only ever
    // passes one fixed label, so a drift in shownOr's withheld arm (returning
    // the tainted string) would hide behind displayName's tests if they
    // only checked the label text without the alias. Pin both arms and the
    // pointer alias.
    const clean = "node1.json";
    try std.testing.expect(shownOr(clean, "<addr withheld>").ptr == clean.ptr);
    try std.testing.expectEqualStrings("node1.json", shownOr(clean, "<addr withheld>"));
    try std.testing.expectEqualStrings("<addr withheld>", shownOr("a\nb", "<addr withheld>"));
    try std.testing.expectEqualStrings("<id withheld>", shownOr("x\ty", "<id withheld>"));
    try std.testing.expectEqualStrings("", shownOr("", "<addr withheld>"));
}

fn containsControlBytes(s: []const u8) bool {
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const ch = s[i];
        if (ch < 0x20 or ch == 0x7f) return true;
        if (ch >= 0x80 and utf8FormatControlAt(s, i)) return true;
    }
    return false;
}

/// UTF-8 C1 and Default_Ignorable sequences refused in identity-bearing
/// input. Incomplete sequences (truncated prefixes of any matched block)
/// are not controls.
pub fn utf8FormatControlAt(s: []const u8, i: usize) bool {
    const ch = s[i];
    // C1 (U+0080..U+009F) as UTF-8: some terminals still honor 8-bit CSI/OSC.
    // U+00AD SOFT HYPHEN shares the C2 lead and is Default_Ignorable.
    if (ch == 0xc2 and i + 1 < s.len) {
        const b = s[i + 1];
        if ((b >= 0x80 and b <= 0x9f) or b == 0xad) return true;
    }
    // U+034F COMBINING GRAPHEME JOINER.
    if (ch == 0xcd and i + 1 < s.len and s[i + 1] == 0x8f) return true;
    // U+061C ARABIC LETTER MARK: a bidi control that is not in the E2 block.
    if (ch == 0xd8 and i + 1 < s.len and s[i + 1] == 0x9c) return true;
    // Remaining Arabic-block Cf (U+0600..U+0605, U+06DD, U+070F, U+0890..
    // U+0891, U+08E2): number/footnote signs and disputed-ayah marks render
    // with no glyph of their own, so a planted `x\u{600}y.bin` reads as the
    // unadorned name while staying a distinct identity. U+061D (Arabic end
    // of text mark, visible punctuation) is not in this set.
    if (ch == 0xd8 and i + 1 < s.len and s[i + 1] >= 0x80 and s[i + 1] <= 0x85) return true;
    if (ch == 0xdb and i + 1 < s.len and s[i + 1] == 0x9d) return true;
    if (ch == 0xdc and i + 1 < s.len and s[i + 1] == 0x8f) return true;
    if (ch == 0xe0 and i + 2 < s.len and s[i + 1] == 0xa2 and (s[i + 2] == 0x90 or s[i + 2] == 0x91)) return true;
    if (ch == 0xe0 and i + 2 < s.len and s[i + 1] == 0xa3 and s[i + 2] == 0xa2) return true;
    // U+110BD / U+110CD Kaithi number signs and U+13430..U+1343F Egyptian
    // hieroglyph joiners/insert/overlay controls: Cf with no glyph.
    if (ch == 0xf0 and i + 3 < s.len and s[i + 1] == 0x91 and s[i + 2] == 0x82 and s[i + 3] == 0xbd) return true;
    if (ch == 0xf0 and i + 3 < s.len and s[i + 1] == 0x91 and s[i + 2] == 0x83 and s[i + 3] == 0x8d) return true;
    if (ch == 0xf0 and i + 3 < s.len and s[i + 1] == 0x93 and s[i + 2] == 0x90 and s[i + 3] >= 0xb0 and s[i + 3] <= 0xbf) return true;
    if (ch == 0xe1 and i + 2 < s.len) {
        const b = s[i + 1];
        const c3 = s[i + 2];
        // U+115F / U+1160 Hangul choseong/jungseong fillers.
        if (b == 0x85 and (c3 == 0x9f or c3 == 0xa0)) return true;
        // U+17B4 / U+17B5 Khmer inherent vowels (deprecated, invisible).
        if (b == 0x9e and (c3 == 0xb4 or c3 == 0xb5)) return true;
        // U+180B..U+180D Mongolian free variation selectors; U+180E MVS;
        // U+180F FVS FOUR.
        if (b == 0xa0 and c3 >= 0x8b and c3 <= 0x8f) return true;
    }
    if (ch == 0xe2 and i + 2 < s.len) {
        const b = s[i + 1];
        const c3 = s[i + 2];
        // U+200B ZWSP, U+200C ZWNJ, U+200D ZWJ, U+200E LRM, U+200F RLM;
        // U+2028..U+202E line separators and bidi embeddings/overrides.
        if (b == 0x80 and ((c3 >= 0x8b and c3 <= 0x8f) or (c3 >= 0xa8 and c3 <= 0xae))) return true;
        // U+2060..U+2064 invisible operators; U+2066..U+2069 bidi isolates;
        // U+206A..U+206F deprecated format. U+2065 is unassigned in that
        // run and is refused with them.
        if (b == 0x81 and c3 >= 0xa0 and c3 <= 0xaf) return true;
    }
    if (ch == 0xe3 and i + 2 < s.len) {
        // U+3164 HANGUL FILLER.
        if (s[i + 1] == 0x85 and s[i + 2] == 0xa4) return true;
    }
    if (ch == 0xef and i + 2 < s.len) {
        const b = s[i + 1];
        const c3 = s[i + 2];
        // U+FE00..U+FE0F variation selectors: the same base character with
        // and without a selector is two identities that render as one.
        if (b == 0xb8 and c3 >= 0x80 and c3 <= 0x8f) return true;
        // U+FEFF BOM / ZWNBSP: a leading BOM is invisible and prefixes a
        // different identity than the same name without it.
        if (b == 0xbb and c3 == 0xbf) return true;
        // U+FFA0 HALFWIDTH HANGUL FILLER.
        if (b == 0xbe and c3 == 0xa0) return true;
        // U+FFF0..U+FFF8 unassigned Default_Ignorable; U+FFF9..U+FFFB
        // interlinear annotation. U+FFFC/U+FFFD stay visible.
        if (b == 0xbf and c3 >= 0xb0 and c3 <= 0xbb) return true;
    }
    if (ch == 0xf0 and i + 3 < s.len) {
        // U+1BCA0..U+1BCA3 shorthand format controls (Duployan overlap/join).
        if (s[i + 1] == 0x9b and s[i + 2] == 0xb2 and s[i + 3] >= 0xa0 and s[i + 3] <= 0xa3) return true;
        // U+1D173..U+1D17A musical-symbol invisible format controls.
        if (s[i + 1] == 0x9d and s[i + 2] == 0x85 and s[i + 3] >= 0xb3 and s[i + 3] <= 0xba) return true;
    }
    if (ch == 0xf3 and i + 3 < s.len) {
        // U+E0000..U+E0FFF: tags, language tag, VS17-256, and the rest of
        // that Default_Ignorable block. F3 A0 80 80 .. F3 A3 BF BF.
        const b = s[i + 1];
        if (b >= 0xa0 and b <= 0xa3) {
            const c2 = s[i + 2];
            const c3 = s[i + 3];
            if (c2 >= 0x80 and c2 <= 0xbf and c3 >= 0x80 and c3 <= 0xbf) return true;
        }
    }
    return false;
}

/// A successful /have answer: the peer's cached-piece bitmap plus the piece
/// size its bits are indexed against. piece_size 0 means the peer did not
/// advertise one (an older build); consumers assume alignment for those.
/// A present X-Piece-Size of 0 is rejected at parse, not stored here.
///
/// bits is borrowed: a producer may hand back a view into a live catalog
/// cache entry, so this type carries no deinit. The one producer that
/// allocates, `peer.fetchHave`, frees it at its call site with the `gpa` it
/// was given; see its doc comment.
pub const HaveBits = struct {
    bits: []u8,
    piece_size: u32,

    /// True when bit `idx` is set on a grid compatible with `local_piece_size`.
    /// A mismatched advertised grid is treated as no-answer at this index
    /// (the fetch falls through) rather than reading bits that cover
    /// different byte ranges than ours.
    pub fn hasPiece(self: HaveBits, idx: u32, local_piece_size: u32) bool {
        if (self.piece_size != 0 and self.piece_size != local_piece_size) return false;
        return piece.bitIsSet(self.bits, idx);
    }
};

/// Upper bound on a bearer token in bytes: no secret longer than this rides
/// the wire, so it is the token budget every request builder and request-head
/// buffer must reserve beyond the encoded path. The file form reads up to
/// this plus a trailing CRLF and trims; the inline form trims then caps.
/// One constant here keeps the loader's cap and the wire budgets from
/// drifting apart (a longer legal secret would otherwise overflow
/// sendRequest's frame and silently disable the peer tier for that node).
pub const max_psk_bytes: usize = 4096;

/// Lower bound on a bearer token in bytes, after surrounding-whitespace
/// trim. The peer port answers bearer guesses at line rate with no
/// lockout, so a short secret ("a", "secret") is online-brute-forceable by
/// any host that can reach the listen port; 32 bytes keeps even a
/// low-entropy human-chosen passphrase out of that class, and the
/// documented `openssl rand -hex 32` secret (64 chars) clears it twice
/// over. Enforced in `loadPsk` (src/main.zig), the one boundary where an
/// operator-supplied secret enters; the handover image inherits the
/// running daemon's already-gated secret instead of re-asking, and
/// `handover.decode` re-checks this floor so a tampered blob carrying a
/// shorter secret is refused at the memfd read.
pub const min_psk_bytes: usize = 32;

/// Default TCP port of the peer HTTP protocol; every --advertise/--seed
/// address without an explicit ":PORT" resolves to it. --listen does not: a
/// bare word there is error.BadListen, never a silent fallback to this.
pub const default_port: u16 = 18080;

/// The origin's reserved namespace, one level under the origin: the lease
/// documents live directly in it, the piece-hash manifests in the
/// `manifests` subdirectory, and every path under it is hidden from the
/// mount, `/have`, and `/data`. Every layer that names this directory takes
/// it from here, so a spelling change cannot leave the writer of a lease
/// disagreeing with the reader of one.
pub const cluster_dir: []const u8 = ".cluster";

/// Last component of `manifests_dir`, for callers that already hold
/// `<origin>/.cluster` and append one more segment to it.
pub const manifests_dir_leaf: []const u8 = "manifests";

/// `<origin>/.cluster/manifests`. Flat hex names (piece.manifestName), so no
/// nested directories and no traversal risk; walkLeases only parses .json
/// files and so never descends here. The lease sweep reaches it by appending
/// `manifests_dir_leaf` to the `.cluster` path it already holds.
pub const manifests_dir: []const u8 = cluster_dir ++ "/" ++ manifests_dir_leaf;

/// True when rel is a safe origin-relative path at a trust boundary: not
/// empty, not absolute, no "." or ".." component, no empty component
/// (a doubled or trailing slash), no control character. Empty components
/// are refused because the kernel collapses `//` during path resolution
/// while cache keys are byte-exact: `"a//b"` and `"a/b"` are distinct keys
/// that name the same data/meta/pin artifacts, and a fill or cull through
/// one would alias the other's marks onto shared bytes.
/// Applied to every externally supplied path before it joins a root (FUSE
/// handlers and FUSE readdir components, peer HTTP, CLI pin); without it a
/// peer request can escape the origin/cache trees or forge multi-line
/// entries in operator logs via \n in a path.
/// `.cluster` is a sibling policy (`proto.relIsCluster`), not part of
/// this gate: a leading-dot component is a legal model name.
/// Control characters are containsControl's set (C0, DEL, UTF-8 C1,
/// and UTF-8 Default_Ignorable_Code_Point including line separators, bidi
/// and zero-width format controls, variation selectors, BOM, soft hyphen,
/// CGJ, Hangul fillers, Mongolian FVS4, shorthand format controls, and tags),
/// the same displayName applies
/// before echoing a lease name. Non-control text above that set (NFC/NFD
/// spellings, astral emoji without a selector, names that are not valid
/// UTF-8 at all) passes byte-exact; identity is byte equality all the way
/// down.
fn segOk(seg: []const u8) bool {
    if (seg.len == 0) return false;
    if (seg[0] == '.' and (seg.len == 1 or (seg.len == 2 and seg[1] == '.'))) return false;
    return true;
}

pub fn relOk(rel: []const u8) bool {
    if (rel.len == 0 or rel[0] == '/') return false;
    // Single-pass portable 16-byte SIMD scan (SSE2 on x86_64, NEON on aarch64):
    // checks for C0/non-ASCII (`@bitCast` to i8 < 0x20), DEL (0x7f), and '/'
    // simultaneously. Short paths (< 16 B) and tails skip vector setup and run
    // the pure scalar loop directly.
    var seg_start: usize = 0;
    var i: usize = 0;
    if (rel.len >= 16) {
        const Vec16u = @Vector(16, u8);
        const Vec16i = @Vector(16, i8);
        const min_print: Vec16i = @splat(@as(i8, 0x20));
        const del_vec: Vec16u = @splat(@as(u8, 0x7f));
        const slash_vec: Vec16u = @splat(@as(u8, '/'));
        while (rel.len - i >= 16) {
            const v: Vec16u = rel[i..][0..16].*;
            const signed: Vec16i = @bitCast(v);
            const stop = (signed < min_print) | (v == del_vec) | (v == slash_vec);
            if (!@reduce(.Or, stop)) {
                i += 16;
                continue;
            }
            // On x86_64 SSE2, `@bitCast(stop)` reuses the `pmovmskb` from
            // `@reduce(.Or, stop)` and `@ctz` lowers to a single `bsf` instead
            // of `std.simd.firstTrue`'s 22-insn SSE2 horizontal reduction tree.
            // On aarch64 NEON (or big-endian), `firstTrue` uses native `uminv`.
            const lane: usize = if (comptime @import("builtin").target.cpu.arch == .aarch64 or
                @import("builtin").target.cpu.arch.endian() != .little)
                std.simd.firstTrue(stop).?
            else
                @ctz(@as(u16, @bitCast(stop)));
            i += lane;
            const ch = rel[i];
            if (ch == '/') {
                if (!segOk(rel[seg_start..i])) return false;
                seg_start = i + 1;
                i += 1;
            } else if (ch < 0x20 or ch == 0x7f) {
                return false;
            } else {
                if (utf8FormatControlAt(rel, i)) return false;
                i += 1;
            }
        }
    }
    while (i < rel.len) : (i += 1) {
        const ch = rel[i];
        if (ch == '/') {
            if (!segOk(rel[seg_start..i])) return false;
            seg_start = i + 1;
        } else if (ch < 0x20 or ch == 0x7f) {
            return false;
        } else if (ch >= 0x80) {
            if (utf8FormatControlAt(rel, i)) return false;
        }
    }
    return segOk(rel[seg_start..]);
}

/// True when an origin-relative path names the lease directory or a file
/// under it. Prefix, not substring: a model named `.clusterfoo` is not the
/// control plane. Applied at every external path boundary after `relOk`
/// (FUSE `resolveRel`, peer `handleConn`, CLI `cmdPin`) so a PSK holder
/// cannot hydrate lease JSON as a piece and a local pin cannot mark the
/// control dir uncullable. It lives in proto, next to `cluster_dir` and
/// the lease document that lives in it, because store, discover, peer,
/// fuse_fs and the CLI all name that namespace: putting the predicate in
/// discover made every one of them depend on the lease-walk module to ask
/// a path question.
pub fn relIsCluster(rel: []const u8) bool {
    return std.mem.eql(u8, rel, cluster_dir) or
        std.mem.startsWith(u8, rel, cluster_dir ++ "/");
}

test "the cluster path namespace is spelled once and nests" {
    // store, discover, peer, fuse_fs and the CLI all name these three. The
    // manifests dir is the cluster dir plus its leaf by construction, so a
    // change to either cannot leave a second spelling in the tree.
    try std.testing.expectEqualStrings(".cluster", cluster_dir);
    try std.testing.expectEqualStrings("manifests", manifests_dir_leaf);
    try std.testing.expectEqualStrings(".cluster/manifests", manifests_dir);
    // The leaf is what a caller holding <origin>/.cluster appends, so it
    // must be the last segment of the joined path and nothing else.
    try std.testing.expect(std.mem.endsWith(u8, manifests_dir, "/" ++ manifests_dir_leaf));
    try std.testing.expect(std.mem.startsWith(u8, manifests_dir, cluster_dir ++ "/"));
}

test "relIsCluster matches the lease dir by prefix, not substring" {
    try std.testing.expect(relIsCluster(cluster_dir));
    try std.testing.expect(relIsCluster(cluster_dir ++ "/spark1.json"));
    try std.testing.expect(relIsCluster(cluster_dir ++ "/a/b.json"));
    // Prefix, not substring: a model named .clusterfoo is not the lease dir.
    try std.testing.expect(!relIsCluster(cluster_dir ++ "foo"));
    try std.testing.expect(!relIsCluster("foo/" ++ cluster_dir));
    try std.testing.expect(!relIsCluster("gguf/a.gguf"));
    try std.testing.expect(!relIsCluster(""));
}

test "relOk rejects traversal and absolute paths" {
    try std.testing.expect(relOk("gguf/a.gguf"));
    try std.testing.expect(relOk("a.bin"));
    // traversal in every position
    try std.testing.expect(!relOk("../etc/passwd"));
    try std.testing.expect(!relOk("gguf/../../etc/passwd"));
    try std.testing.expect(!relOk("a/../b"));
    try std.testing.expect(!relOk("a/./b"));
    try std.testing.expect(!relOk("a/.."));
    try std.testing.expect(!relOk(".."));
    try std.testing.expect(!relOk("./a.bin"));
    // absolute and empty
    try std.testing.expect(!relOk("/etc/passwd"));
    try std.testing.expect(!relOk(""));
    // doubled and trailing slashes alias a distinct byte key onto the same
    // on-disk artifacts (`a//b` and `a/b` name the same data/meta/pin file
    // once the kernel collapses the run), so they must refuse like "." / ".."
    try std.testing.expect(!relOk("a//b"));
    try std.testing.expect(!relOk("a/"));
    try std.testing.expect(!relOk("gguf/"));
    // NUL would truncate the path at the syscall boundary
    try std.testing.expect(!relOk("a\x00b"));
    // CR/LF/ESC must not reach log sinks: a peer-supplied path could forge
    // multi-line log entries or inject terminal escapes
    try std.testing.expect(!relOk("a\n2026-08-23 INFO forged"));
    try std.testing.expect(!relOk("a\rb"));
    try std.testing.expect(!relOk("\x1b[31mred\x1b[0m"));
    try std.testing.expect(!relOk("a\tb"));
    try std.testing.expect(!relOk("a\x7fb"));
    // C1 controls arrive UTF-8-encoded (0xC2 0x80..0xC2 0x9F) and several
    // terminal families honor them as 8-bit OSC/CSI even in UTF-8 mode, so
    // the same log/terminal-injection class ESC closes needs the C1 pair
    // closed too.
    try std.testing.expect(!relOk("a\xc2\x9bb.bin"));
    try std.testing.expect(!relOk("\xc2\x9d0;pwned\xc2\x9c.bin"));
    // Unicode line/paragraph separators (U+2028/U+2029) are the remaining
    // Unicode line terminators after C0/C1: a C0/C1-only gate still lets
    // "gguf/a\u{2028}ERROR forged.bin" pass and split a journal line.
    try std.testing.expect(!relOk("gguf/a\u{2028}ERROR forged.bin"));
    try std.testing.expect(!relOk("a\u{2029}b.bin"));
    // Bidi format controls spoof display order in the same log and pin
    // lines: "gguf/a\u{202e}gnp.bin" renders as a .png next to a .bin.
    try std.testing.expect(!relOk("gguf/a\u{202e}gnp.bin"));
    try std.testing.expect(!relOk("a\u{200e}b.bin"));
    try std.testing.expect(!relOk("a\u{2066}b.bin"));
    try std.testing.expect(!relOk("a\u{061c}b.bin"));
    // Zero-width format controls in the same E2 80 / E2 81 blocks as the
    // bidi marks already refused: `gguf/model\u{200b}.bin` renders as
    // `gguf/model.bin` in the journal and pin lines.
    try std.testing.expect(!relOk("gguf/model\u{200b}.bin"));
    try std.testing.expect(!relOk("a\u{200c}b.bin"));
    try std.testing.expect(!relOk("a\u{200d}b.bin"));
    try std.testing.expect(!relOk("a\u{2060}b.bin"));
    try std.testing.expect(!relOk("a\u{206a}b.bin"));
    // Variation selectors and BOM: the emoji without a selector still
    // passes below; U+FE0F or a leading U+FEFF is an invisible extra.
    try std.testing.expect(!relOk("\u{1f512}\u{fe0f}locked.bin"));
    try std.testing.expect(!relOk("\u{feff}model.bin"));
    // Remaining Default_Ignorable: `gguf/model\u{ad}.bin` and
    // `a\u{e0100}.bin` render as the unadorned names.
    try std.testing.expect(!relOk("gguf/model\u{ad}.bin"));
    try std.testing.expect(!relOk("a\u{34f}b.bin"));
    try std.testing.expect(!relOk("a\u{180b}b.bin"));
    try std.testing.expect(!relOk("a\u{180f}b.bin"));
    try std.testing.expect(!relOk("a\u{1bca0}b.bin"));
    try std.testing.expect(!relOk("a\u{3164}b.bin"));
    try std.testing.expect(!relOk("a\u{e0020}b.bin"));
    try std.testing.expect(!relOk("a\u{e0100}b.bin"));
}

test "relOk passes non-ASCII and non-UTF-8 names through byte-exact" {
    // Paths are bytes at every boundary here: identity is byte equality all
    // the way down (kernel, cache keys, URL codec), nothing normalizes or
    // folds. So NFC and NFD spellings of the same display name are two
    // different files, and a name that is not valid UTF-8 at all is still
    // legal on Linux filesystems. The gate refuses only control bytes; these
    // cases pin that a future Unicode-awareness pass cannot quietly start
    // rejecting or rewriting legal names.
    try std.testing.expect(relOk("gguf/权重.gguf"));
    try std.testing.expect(relOk("caf\u{e9}.bin"));
    // Same display name in NFD (e + combining acute): distinct bytes, kept.
    try std.testing.expect(relOk("cafe\u{301}.bin"));
    // Astral-plane emoji (UTF-16 surrogate pair in other encodings).
    try std.testing.expect(relOk("\u{1f512}locked.bin"));
    // Bare high bytes, not valid UTF-8.
    try std.testing.expect(relOk("\xff\xfe.bin"));
    // NBSP is U+00A0: same 0xC2 lead byte as the rejected C1 controls but a
    // continuation above their range, so the C1 gate must not swallow it.
    try std.testing.expect(relOk("model\u{a0}v2.bin"));
    // Incomplete U+2028/bidi/VS encodings are invalid UTF-8 display noise, not
    // a control, matching a trailing 0xC2 with no C1 continuation.
    try std.testing.expect(relOk("a\xe2\x80.bin"));
    try std.testing.expect(relOk("a\xe2.bin"));
    try std.testing.expect(relOk("a\xe2\x81.bin"));
    try std.testing.expect(relOk("a\xd8.bin"));
    try std.testing.expect(relOk("a\xef.bin"));
    try std.testing.expect(relOk("a\xef\xb8.bin"));
    try std.testing.expect(relOk("a\xef\xbb.bin"));
    try std.testing.expect(relOk("a\xcd.bin"));
    try std.testing.expect(relOk("a\xe1\xa0.bin"));
    try std.testing.expect(relOk("a\xf3.bin"));
    try std.testing.expect(relOk("a\xf3\xa0.bin"));
    try std.testing.expect(relOk("a\xf3\xa0\x84.bin"));
    // U+2010 hyphen sits between ZWSP and U+2028 in the same lead-byte run
    // and is visible punctuation, not a format control.
    try std.testing.expect(relOk("a\u{2010}b.bin"));
    try std.testing.expect(relOk("a\u{ac}b.bin"));
    try std.testing.expect(relOk("a\u{180a}b.bin"));
    try std.testing.expect(relOk("a\u{1810}b.bin"));
    try std.testing.expect(relOk("a\u{1bc9f}b.bin"));
    try std.testing.expect(relOk("a\xf0\x9b\xb2.bin"));
    try std.testing.expect(relOk("a\u{fffc}b.bin"));
}

const seed_rel_model = fuzzcorpus.entry("gguf/a.gguf");
const seed_rel_dotdot = fuzzcorpus.entry("../etc/passwd");
const seed_rel_inner_dotdot = fuzzcorpus.entry("a/../b");
const seed_rel_dot_seg = fuzzcorpus.entry("a/./b");
const seed_rel_dot_name = fuzzcorpus.entry("...");
const seed_rel_absolute = fuzzcorpus.entry("/etc/passwd");
const seed_rel_empty = fuzzcorpus.entry("");
const seed_rel_double_slash = fuzzcorpus.entry("gguf//a.gguf");
const seed_rel_trailing_slash = fuzzcorpus.entry("gguf/");
const seed_rel_control = fuzzcorpus.entry("a\x1b[31mb\x7f");
const seed_rel_nul = fuzzcorpus.entry("a\x00b");
const seed_rel_c1 = fuzzcorpus.entry("a\xc2\x9bb.bin");
const seed_rel_line_sep = fuzzcorpus.entry("gguf/a\u{2028}ERROR.bin");
const seed_rel_bidi = fuzzcorpus.entry("gguf/a\u{202e}gnp.bin");
const seed_rel_zwsp = fuzzcorpus.entry("gguf/model\u{200b}.bin");
const seed_rel_vs = fuzzcorpus.entry("a\u{fe0f}.bin");
const seed_rel_bom = fuzzcorpus.entry("\u{feff}model.bin");
const seed_rel_shy = fuzzcorpus.entry("gguf/model\u{ad}.bin");
const seed_rel_vs17 = fuzzcorpus.entry("a\u{e0100}.bin");
const seed_rel_fvs4 = fuzzcorpus.entry("a\u{180f}.bin");
const seed_rel_shorthand = fuzzcorpus.entry("a\u{1bca0}.bin");
const seed_rel_tag = fuzzcorpus.entry("a\u{e007f}.bin");
const seed_rel_nbsp = fuzzcorpus.entry("model\u{a0}v2.bin");
const seed_rel_lone_c1byte = fuzzcorpus.entry("a\x9bb.bin");
const seed_rel_trailing_c2 = fuzzcorpus.entry("foo\xc2");
const seed_rel_unicode = fuzzcorpus.entry("权重/mödel.gguf");

const fuzz_rel_corpus = [_][]const u8{
    &seed_rel_model,
    &seed_rel_dotdot,
    &seed_rel_inner_dotdot,
    &seed_rel_dot_seg,
    &seed_rel_dot_name,
    &seed_rel_absolute,
    &seed_rel_empty,
    &seed_rel_double_slash,
    &seed_rel_trailing_slash,
    &seed_rel_control,
    &seed_rel_nul,
    &seed_rel_c1,
    &seed_rel_line_sep,
    &seed_rel_bidi,
    &seed_rel_zwsp,
    &seed_rel_vs,
    &seed_rel_bom,
    &seed_rel_shy,
    &seed_rel_vs17,
    &seed_rel_fvs4,
    &seed_rel_shorthand,
    &seed_rel_tag,
    &seed_rel_nbsp,
    &seed_rel_lone_c1byte,
    &seed_rel_trailing_c2,
    &seed_rel_unicode,
};

/// Independent restatement of relOk: empty/absolute refuse, C0/DEL, and
/// proto.utf8FormatControlAt's set (C1 and Default_Ignorable, including
/// variation selectors, tags, soft hyphen) refuse, "." / ".." components refuse,
/// empty components (double slash, trailing slash) refuse too -- a doubled
/// or trailing slash aliases a distinct byte key onto the same on-disk
/// artifacts. Walks segments by index instead of splitScalar so a corrupted
/// splitter cannot self-confirm.
fn refRelOk(rel: []const u8) bool {
    if (rel.len == 0 or rel[0] == '/') return false;
    var seg_start: usize = 0;
    var i: usize = 0;
    while (i <= rel.len) : (i += 1) {
        if (i != rel.len and rel[i] != '/') {
            const ch = rel[i];
            if (ch < 0x20 or ch == 0x7f) return false;
            if (utf8FormatControlAt(rel, i)) return false;
            continue;
        }
        const seg = rel[seg_start..i];
        if (seg.len == 0) return false;
        if (seg[0] == '.' and (seg.len == 1 or (seg.len == 2 and seg[1] == '.'))) return false;
        seg_start = i + 1;
    }
    return true;
}

/// relOk is the only path-safety gate at every external boundary (FUSE after
/// the leading slash is stripped, peer HTTP after URL decode, CLI pin). The
/// FUSE and request-head harnesses call it as a downstream check; this one
/// drives it as the parser under test, against an independent oracle, on
/// every byte string including C1 spellings, lone high bytes, and empty
/// components the unit tests pin by example.
fn fuzzRelOkOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const rel = buf[0..smith.slice(&buf)];

    const got = relOk(rel);
    try std.testing.expectEqual(refRelOk(rel), got);
    try std.testing.expectEqual(got, relOk(rel));

    if (!got) return;
    try std.testing.expect(rel.len > 0);
    try std.testing.expect(rel[0] != '/');
    var i: usize = 0;
    while (i < rel.len) : (i += 1) {
        try std.testing.expect(rel[i] >= 0x20 and rel[i] != 0x7f);
        try std.testing.expect(!utf8FormatControlAt(rel, i));
    }
    var seg_start: usize = 0;
    var j: usize = 0;
    while (j <= rel.len) : (j += 1) {
        if (j != rel.len and rel[j] != '/') continue;
        const seg = rel[seg_start..j];
        try std.testing.expect(!(std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")));
        seg_start = j + 1;
    }
}

test "fuzz relOk denies traversal controls and C1 spellings for every input" {
    try std.testing.fuzz({}, fuzzRelOkOne, .{ .corpus = &fuzz_rel_corpus });
}

test "relOk single-pass SIMD matches reference split and control scan" {
    const cases = [_][]const u8{
        "",
        "/",
        "a",
        ".",
        "..",
        "...",
        ".hidden",
        "a/",
        "a//b",
        "a/./b",
        "a/../b",
        "a/.",
        "a/..",
        "gguf/llama-3.1-70b-instruct-q4_k_m.gguf",
        "very/deeply/nested/directory/structure/model-weights-00001-of-00016.safetensors",
        "very/deeply/nested/directory/../escape.bin",
        "very/deeply/nested/directory/./dot.bin",
        "very/deeply/nested/directory//empty.bin",
        "very/deeply/nested/directory/trailing/",
        "0123456789abcdef\nmore",
        "0123456789abcdef\x7fmore",
        "0123456789abcde\u{200b}more",
        "0123456789abcde\u{30e2}more/weights.gguf",
    };
    for (cases) |s| {
        try std.testing.expectEqual(refRelOk(s), relOk(s));
    }

    // Exhaustive lane sweep across 0..35 offsets and 0..48 lengths to prove
    // exact lane-order equivalence on both x86_64 SSE2 and aarch64 NEON.
    var buf: [48]u8 = @splat('a');
    for (0..buf.len + 1) |len| {
        try std.testing.expectEqual(refRelOk(buf[0..len]), relOk(buf[0..len]));
    }
    for (0..36) |pos| {
        for ([_]u8{ '/', 0x00, '\n', '\r', 0x1b, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 0xc2 }) |bad| {
            buf[pos] = bad;
            try std.testing.expectEqual(refRelOk(buf[0..36]), relOk(buf[0..36]));
        }
        buf[pos] = 'a';
        if (pos + 4 <= 36) {
            @memcpy(buf[pos..][0..4], "/../");
            try std.testing.expectEqual(refRelOk(buf[0..36]), relOk(buf[0..36]));
            @memcpy(buf[pos..][0..4], "aaaa");
        }
        if (pos + 3 <= 36) {
            @memcpy(buf[pos..][0..3], "\xe2\x80\x8b");
            try std.testing.expectEqual(refRelOk(buf[0..36]), relOk(buf[0..36]));
            @memcpy(buf[pos..][0..3], "aaa");
        }
    }
    for ([_]usize{ 0, 1, 15, 16, 31, 35 }) |pos| {
        for (0..256) |v| {
            buf[pos] = @intCast(v);
            try std.testing.expectEqual(refRelOk(buf[0..36]), relOk(buf[0..36]));
        }
        buf[pos] = 'a';
    }
}

pub const LeaseAddr = struct {
    ip: []const u8,
    port: u16,
    mbps: u32 = 0,
};

/// One --advertise entry before the effective listen port fills a
/// missing port. discover.leaseAddrs consumes this; LeaseAddr is the
/// resolved form published in the lease.
pub const AdvertiseAddr = struct {
    ip: []const u8,
    port: ?u16 = null,
};

/// Strict base-10 unsigned integer parser: accepts 1+ ASCII digits ('0'..'9')
/// only, rejecting leading '+'/'-', '_' separators, and whitespace that
/// `std.fmt.parseInt` allows.
pub fn parseStrictUint(comptime T: type, s: []const u8) error{ InvalidCharacter, Overflow }!T {
    if (s.len == 0) return error.InvalidCharacter;
    var acc: T = 0;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidCharacter;
        acc = try std.math.mul(T, acc, 10);
        acc = try std.math.add(T, acc, @as(T, ch - '0'));
    }
    return acc;
}

/// Split `HOST[:PORT]` into a `LeaseAddr`. A missing port is `default_port`.
/// The host slice borrows `s`. An empty host (`""`, `":1234"`) is
/// `error.BadHostPort`: every consumer inet_pton's the ip field, so the
/// empty form can only fail later. Port 0 is `error.ZeroPort`: it is a
/// kernel ephemeral bind, not a dialable address, and a lease or seed that
/// advertises it is silently unreachable. A port past u16 is
/// `error.Overflow`. The ip is not checked to be a dotted quad here: a
/// `--seed` value may still be a hostname that `buildSeeds` resolves.
pub fn parseHostPort(s: []const u8) !LeaseAddr {
    if (std.mem.findScalarLast(u8, s, ':')) |i| {
        if (i == 0) return error.BadHostPort;
        const port = try parseStrictUint(u16, s[i + 1 ..]);
        if (port == 0) return error.ZeroPort;
        return .{ .ip = s[0..i], .port = port, .mbps = 0 };
    }
    if (s.len == 0) return error.BadHostPort;
    return .{ .ip = s, .port = default_port, .mbps = 0 };
}

test "parseHostPort splits and defaults" {
    const a = try parseHostPort("192.168.1.5:9999");
    try std.testing.expectEqualStrings("192.168.1.5", a.ip);
    try std.testing.expectEqual(@as(u16, 9999), a.port);
    try std.testing.expectEqual(@as(u32, 0), a.mbps);
    const b = try parseHostPort("spark1");
    try std.testing.expectEqualStrings("spark1", b.ip);
    try std.testing.expectEqual(default_port, b.port);
    try std.testing.expectError(error.Overflow, parseHostPort("h:70000"));
    // An empty host names no interface: bind/dial inet_pton would reject it
    // later (a bad --seed silently, on every discovery tick), so refuse it
    // at the flag boundary instead.
    try std.testing.expectError(error.BadHostPort, parseHostPort(""));
    try std.testing.expectError(error.BadHostPort, parseHostPort(":19081"));
    // Port 0 would publish an undialable lease / seed.
    try std.testing.expectError(error.ZeroPort, parseHostPort("10.0.0.9:0"));
    try std.testing.expectError(error.ZeroPort, parseHostPort("spark1:0"));
    // Sign prefixes and underscore separators must not pass as ports.
    try std.testing.expectError(error.InvalidCharacter, parseHostPort("10.0.0.9:+18080"));
    try std.testing.expectError(error.InvalidCharacter, parseHostPort("10.0.0.9:18_080"));
}

test "parseStrictUint accepts digits only and detects overflow" {
    try std.testing.expectEqual(@as(u16, 0), try parseStrictUint(u16, "0"));
    try std.testing.expectEqual(@as(u16, 65535), try parseStrictUint(u16, "65535"));
    try std.testing.expectError(error.Overflow, parseStrictUint(u16, "65536"));
    try std.testing.expectError(error.InvalidCharacter, parseStrictUint(u16, ""));
    try std.testing.expectError(error.InvalidCharacter, parseStrictUint(u16, "+10"));
    try std.testing.expectError(error.InvalidCharacter, parseStrictUint(u16, "-1"));
    try std.testing.expectError(error.InvalidCharacter, parseStrictUint(u16, "1_000"));
    try std.testing.expectError(error.InvalidCharacter, parseStrictUint(u16, " 10"));
}

test "containsControl SIMD path matches scalar scan across all 16-byte lanes" {
    var buf: [48]u8 = @splat('a');
    // Printable ASCII across multiple vector widths.
    for (0..buf.len + 1) |len| {
        try std.testing.expect(!containsControl(buf[0..len]));
    }
    // Control bytes, boundary values, and all 256 byte values across SIMD lanes
    // so any constant drift (e.g., min_print 0x20 vs 0x1f) fails immediately.
    for (0..36) |pos| {
        for ([_]u8{ 0x00, '\n', '\r', 0x1b, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 0xc2 }) |b| {
            buf[pos] = b;
            try std.testing.expectEqual(containsControlBytes(buf[0..36]), containsControl(buf[0..36]));
        }
        buf[pos] = 'a';
    }
    for ([_]usize{ 0, 1, 15, 16, 31, 35 }) |pos| {
        for (0..256) |v| {
            buf[pos] = @intCast(v);
            try std.testing.expectEqual(containsControlBytes(buf[0..36]), containsControl(buf[0..36]));
        }
        buf[pos] = 'a';
    }
    // UTF-8 format control (U+200B: E2 80 8B) straddling the 16-byte cut.
    var straddle: [32]u8 = @splat('x');
    straddle[15] = 0xe2;
    straddle[16] = 0x80;
    straddle[17] = 0x8b;
    try std.testing.expect(containsControl(&straddle));
    // Non-control UTF-8 straddling the 16-byte cut must pass.
    var benign: [32]u8 = @splat('x');
    benign[15] = 0xe3;
    benign[16] = 0x83;
    benign[17] = 0xa2; // U+30E2 KATAKANA LETTER MO
    try std.testing.expect(!containsControl(&benign));
}

test "bearerOkDigest matches bearerOk" {
    const h = bearerDigest("cluster-secret");
    try std.testing.expect(bearerOkDigest("Bearer cluster-secret", &h));
    try std.testing.expect(bearerOkDigest("bearer   cluster-secret\t", &h));
    try std.testing.expect(!bearerOkDigest("Bearer wrong", &h));
    try std.testing.expect(!bearerOkDigest("Basic cluster-secret", &h));
}

pub const Lease = struct {
    id: []const u8,
    until: i64,
    addrs: []LeaseAddr,
};

pub fn parseLease(gpa: std.mem.Allocator, json: []const u8) !std.json.Parsed(Lease) {
    return std.json.parseFromSlice(Lease, gpa, json, .{ .ignore_unknown_fields = true });
}

pub fn formatLease(buf: []u8, id: []const u8, until: i64, addrs: []const LeaseAddr) ![]u8 {
    // The verbatim embedding is the contract leaseJsonClean documents, and
    // the refresh-side parser refuses documents that break it; enforcing
    // the gate here too means a caller that skips its own validation fails
    // its publish instead of sending a lease every peer's parser rejects
    // and silently dropping out of the cluster.
    if (!leaseJsonClean(id)) return error.LeaseStringUnclean;
    for (addrs) |a| {
        if (!leaseJsonClean(a.ip)) return error.LeaseStringUnclean;
    }
    var w = std.Io.Writer.fixed(buf);
    try w.print("{{\"id\":\"{s}\",\"until\":{d},\"addrs\":[", .{ id, until });
    for (addrs, 0..) |a, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{{\"ip\":\"{s}\",\"port\":{d},\"mbps\":{d}}}", .{ a.ip, a.port, a.mbps });
    }
    try w.writeAll("]}");
    return w.buffered();
}

test "containsControl covers C0 C1 line separators and format controls" {
    try std.testing.expect(!containsControl("gguf/a.gguf"));
    try std.testing.expect(!containsControl("model\u{a0}v2.bin"));
    try std.testing.expect(!containsControl("a\xe2\x80.bin"));
    try std.testing.expect(!containsControl("a\xe2\x81.bin"));
    try std.testing.expect(!containsControl("a\xd8.bin"));
    try std.testing.expect(!containsControl("a\xef.bin"));
    try std.testing.expect(!containsControl("a\xef\xb8.bin"));
    try std.testing.expect(!containsControl("a\xef\xbb.bin"));
    try std.testing.expect(!containsControl("a\xcd.bin"));
    try std.testing.expect(!containsControl("a\xe1.bin"));
    try std.testing.expect(!containsControl("a\xe1\xa0.bin"));
    try std.testing.expect(!containsControl("a\xe3.bin"));
    try std.testing.expect(!containsControl("a\xef\xbe.bin"));
    try std.testing.expect(!containsControl("a\xf0.bin"));
    try std.testing.expect(!containsControl("a\xf0\x9b.bin"));
    try std.testing.expect(!containsControl("a\xf0\x9b\xb2.bin"));
    try std.testing.expect(!containsControl("a\xf0\x9d\x85.bin"));
    try std.testing.expect(!containsControl("a\xf3.bin"));
    try std.testing.expect(!containsControl("a\xf3\xa0.bin"));
    try std.testing.expect(!containsControl("a\xf3\xa0\x84.bin"));
    // U+2010 hyphen sits in the E2 80 gap between ZWSP and U+2028; visible
    // punctuation in that block is not a format control.
    try std.testing.expect(!containsControl("a\u{2010}b"));
    // Neighbours of newly refused Default_Ignorables: visible, kept.
    try std.testing.expect(!containsControl("a\u{ac}b"));
    try std.testing.expect(!containsControl("a\u{ae}b"));
    try std.testing.expect(!containsControl("a\u{180a}b"));
    try std.testing.expect(!containsControl("a\u{1810}b"));
    try std.testing.expect(!containsControl("a\u{1bc9f}b"));
    try std.testing.expect(!containsControl("a\u{fffc}b"));
    try std.testing.expect(containsControl("a\nb"));
    try std.testing.expect(containsControl("a\x7fb"));
    // Word skip must still see a control after a printable-ASCII prefix
    // longer than 8 bytes, and must not flag a long clean path.
    try std.testing.expect(!containsControl("gguf/llama-70b-instruct-q4_k_m.gguf"));
    try std.testing.expect(containsControl("gguf/llama-70b-instruct\nq4.gguf"));
    try std.testing.expect(containsControl("gguf/llama-70b-instruct\x7fq4.gguf"));
    try std.testing.expect(containsControl("a\xc2\x9bb"));
    try std.testing.expect(containsControl("a\u{2028}b"));
    try std.testing.expect(containsControl("a\u{2029}b"));
    // Bidi marks, embeddings, overrides, isolates, and Arabic letter mark:
    // a path or lease name carrying these spoofs display order in logs and
    // `modelfs peers` (`gguf/txt.exe` via U+202E) without splitting lines.
    try std.testing.expect(containsControl("a\u{200e}b"));
    try std.testing.expect(containsControl("a\u{200f}b"));
    try std.testing.expect(containsControl("gguf/a\u{202e}gnp.bin"));
    try std.testing.expect(containsControl("a\u{202a}b"));
    try std.testing.expect(containsControl("a\u{2066}b"));
    try std.testing.expect(containsControl("a\u{2069}b"));
    try std.testing.expect(containsControl("a\u{061c}b"));
    // Zero-width format controls in the same E2 80 / E2 81 blocks: a path
    // `gguf/model\u{200b}.bin` and a lease id `spark1\u{200b}` render as the
    // unadorned names while remaining distinct byte identities.
    try std.testing.expect(containsControl("gguf/model\u{200b}.bin"));
    try std.testing.expect(containsControl("a\u{200c}b"));
    try std.testing.expect(containsControl("a\u{200d}b"));
    try std.testing.expect(containsControl("a\u{2060}b"));
    try std.testing.expect(containsControl("a\u{2062}b"));
    try std.testing.expect(containsControl("a\u{206a}b"));
    try std.testing.expect(containsControl("a\u{206f}b"));
    // Variation selectors and BOM: a name with U+FE0F or a leading U+FEFF
    // is a different identity that renders as the unadorned name.
    try std.testing.expect(containsControl("a\u{fe00}b"));
    try std.testing.expect(containsControl("a\u{fe0f}b"));
    try std.testing.expect(containsControl("\u{feff}a"));
    // Remaining Default_Ignorable_Code_Point: a path `gguf/model\u{ad}.bin`
    // or a lease id `spark1\u{e0100}` renders as the unadorned name.
    try std.testing.expect(containsControl("gguf/model\u{ad}.bin"));
    try std.testing.expect(containsControl("a\u{34f}b"));
    try std.testing.expect(containsControl("a\u{115f}b"));
    try std.testing.expect(containsControl("a\u{180b}b"));
    try std.testing.expect(containsControl("a\u{180e}b"));
    try std.testing.expect(containsControl("a\u{180f}b"));
    try std.testing.expect(containsControl("a\u{1bca0}b"));
    try std.testing.expect(containsControl("a\u{1bca3}b"));
    try std.testing.expect(containsControl("a\u{3164}b"));
    try std.testing.expect(containsControl("a\u{ffa0}b"));
    try std.testing.expect(containsControl("a\u{1d173}b"));
    try std.testing.expect(containsControl("a\u{e0020}b"));
    try std.testing.expect(containsControl("a\u{e007f}b"));
    try std.testing.expect(containsControl("a\u{e0100}b"));
    try std.testing.expect(containsControl("a\u{e01ef}b"));
    // Remaining invisible Cf beyond Default_Ignorable: Arabic number/footnote
    // signs, Syriac abbreviation mark, Kaithi number signs, Egyptian joiners.
    try std.testing.expect(containsControl("a\u{600}b"));
    try std.testing.expect(containsControl("a\u{605}b"));
    try std.testing.expect(containsControl("a\u{6dd}b"));
    try std.testing.expect(containsControl("a\u{70f}b"));
    try std.testing.expect(containsControl("a\u{890}b"));
    try std.testing.expect(containsControl("a\u{891}b"));
    try std.testing.expect(containsControl("a\u{8e2}b"));
    try std.testing.expect(containsControl("a\u{110bd}b"));
    try std.testing.expect(containsControl("a\u{110cd}b"));
    try std.testing.expect(containsControl("a\u{13430}b"));
    try std.testing.expect(containsControl("a\u{1343f}b"));
    // Visible neighbours in the same blocks stay legal display text.
    try std.testing.expect(!containsControl("a\u{606}b"));
    try std.testing.expect(!containsControl("a\u{61d}b"));
    try std.testing.expect(!containsControl("a\u{6de}b"));
    try std.testing.expect(!containsControl("a\u{6dc}b"));
    try std.testing.expect(!containsControl("a\u{8e1}b"));
    try std.testing.expect(!containsControl("a\u{110bc}b"));
    try std.testing.expect(!containsControl("a\u{1342f}b"));
}

/// Independent restatement of the refused set as Unicode scalar ranges instead
/// of UTF-8 byte patterns, decoded with std.unicode. C0/DEL are checked here
/// too so refContainsControl is a complete oracle for containsControl.
fn isControlScalar(cp: u21) bool {
    if (cp < 0x20 or cp == 0x7f) return true;
    if (cp >= 0x80 and cp <= 0x9f) return true;
    switch (cp) {
        0x00ad, 0x034f, 0x061c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x3164, 0xfeff, 0xffa0 => return true,
        else => {},
    }
    if (cp >= 0x180b and cp <= 0x180f) return true;
    if (cp >= 0x1bca0 and cp <= 0x1bca3) return true;
    if (cp >= 0x200b and cp <= 0x200f) return true;
    if (cp >= 0x2028 and cp <= 0x202e) return true;
    if (cp >= 0x2060 and cp <= 0x206f) return true;
    if (cp >= 0xfe00 and cp <= 0xfe0f) return true;
    if (cp >= 0xfff0 and cp <= 0xfffb) return true;
    if (cp >= 0x1d173 and cp <= 0x1d17a) return true;
    if (cp >= 0xe0000 and cp <= 0xe0fff) return true;
    if (cp >= 0x600 and cp <= 0x605) return true;
    if (cp == 0x6dd or cp == 0x70f or cp == 0x890 or cp == 0x891 or cp == 0x8e2) return true;
    if (cp == 0x110bd or cp == 0x110cd) return true;
    if (cp >= 0x13430 and cp <= 0x1343f) return true;
    return false;
}

/// Oracle for containsControl: a C0/DEL byte, or a valid multi-byte scalar in
/// the refused set, refuses. Invalid and truncated sequences are display
/// noise, never controls -- the same contract the byte walker documents.
fn refContainsControl(s: []const u8) bool {
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const ch = s[i];
        if (ch < 0x20 or ch == 0x7f) return true;
        const seq_len = std.unicode.utf8ByteSequenceLength(ch) catch continue;
        if (seq_len == 1 or i + seq_len > s.len) continue;
        const cp = switch (seq_len) {
            2 => std.unicode.utf8Decode2(s[i..][0..2].*) catch continue,
            3 => std.unicode.utf8Decode3(s[i..][0..3].*) catch continue,
            4 => std.unicode.utf8Decode4(s[i..][0..4].*) catch continue,
            else => continue,
        };
        if (isControlScalar(cp)) return true;
    }
    return false;
}

/// Per-position oracle for utf8FormatControlAt: the scalar starting at i must
/// be a refused C1 or Default_Ignorable control. C0/DEL are not this
/// function's job in either implementation.
fn refFormatControlAt(s: []const u8, i: usize) bool {
    if (i >= s.len) return false;
    const seq_len = std.unicode.utf8ByteSequenceLength(s[i]) catch return false;
    if (seq_len == 1 or i + seq_len > s.len) return false;
    const cp = switch (seq_len) {
        2 => std.unicode.utf8Decode2(s[i..][0..2].*) catch return false,
        3 => std.unicode.utf8Decode3(s[i..][0..3].*) catch return false,
        4 => std.unicode.utf8Decode4(s[i..][0..4].*) catch return false,
        else => return false,
    };
    return isControlScalar(cp) and cp >= 0x80;
}

const seed_ctl_clean = fuzzcorpus.entry("gguf/model.gguf");
const seed_ctl_c0 = fuzzcorpus.entry("a\x00b");
const seed_ctl_lf = fuzzcorpus.entry("a\nb");
const seed_ctl_del = fuzzcorpus.entry("a\x7fb");
const seed_ctl_c1 = fuzzcorpus.entry("a\xc2\x9bb");
const seed_ctl_soft_hyphen = fuzzcorpus.entry("a\xc2\xadb");
const seed_ctl_bidi = fuzzcorpus.entry("gguf/a\xe2\x80\xaegnp.bin");
const seed_ctl_zwsp = fuzzcorpus.entry("a\xe2\x80\x8bb");
const seed_ctl_invisible_op = fuzzcorpus.entry("a\xe2\x81\xafb");
const seed_ctl_bom = fuzzcorpus.entry("a\xef\xbb\xbfb");
const seed_ctl_tag = fuzzcorpus.entry("a\xf3\xa0\x80\x80b");
const seed_ctl_fvs4 = fuzzcorpus.entry("a\xe1\xa0\x8fb");
const seed_ctl_shorthand = fuzzcorpus.entry("a\xf0\x9b\xb2\xa0b");
const seed_ctl_musical = fuzzcorpus.entry("a\xf0\x9d\x85\xb3b");
const seed_ctl_truncated_2 = fuzzcorpus.entry("a\xc2");
const seed_ctl_truncated_3 = fuzzcorpus.entry("a\xe2\x80");
const seed_ctl_invalid_byte = fuzzcorpus.entry("a\xffb");
const seed_ctl_nbsp = fuzzcorpus.entry("model\xa0v2.bin");
const seed_ctl_surrogate = fuzzcorpus.entry("a\xed\xa0\x80b");

const fuzz_control_corpus = [_][]const u8{
    &seed_ctl_clean,
    &seed_ctl_c0,
    &seed_ctl_lf,
    &seed_ctl_del,
    &seed_ctl_c1,
    &seed_ctl_soft_hyphen,
    &seed_ctl_bidi,
    &seed_ctl_zwsp,
    &seed_ctl_invisible_op,
    &seed_ctl_bom,
    &seed_ctl_tag,
    &seed_ctl_fvs4,
    &seed_ctl_shorthand,
    &seed_ctl_musical,
    &seed_ctl_truncated_2,
    &seed_ctl_truncated_3,
    &seed_ctl_invalid_byte,
    &seed_ctl_nbsp,
    &seed_ctl_surrogate,
};

/// The byte-walker control detector gates every external path (relOk,
/// discover.printable, the FUSE and peer path gates) but its only oracle so
/// far was itself: refRelOk calls proto.utf8FormatControlAt, so a bug shared
/// by both is invisible. This harness restates the set from Unicode scalar
/// values instead of byte patterns, so the two cannot drift together.
fn fuzzControlOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [256]u8 = undefined;
    const s = buf[0..smith.slice(&buf)];

    try std.testing.expectEqual(refContainsControl(s), containsControl(s));
    for (s, 0..) |_, i| {
        try std.testing.expectEqual(refFormatControlAt(s, i), utf8FormatControlAt(s, i));
    }
}

test "fuzz control-char detection matches an independent unicode scalar oracle" {
    try std.testing.fuzz({}, fuzzControlOne, .{ .corpus = &fuzz_control_corpus });
}

test "url encode decode" {
    var ebuf: [64]u8 = undefined;
    var dbuf: [64]u8 = undefined;
    const e = try urlEncode(&ebuf, "gguf/foo.gguf");
    try std.testing.expectEqualStrings("gguf%2Ffoo.gguf", e);
    const d = try urlDecode(&dbuf, e);
    try std.testing.expectEqualStrings("gguf/foo.gguf", d);
    // Strict percent-decoding only: '+' is a literal plus in a path (form
    // encoding's space meaning would conflate it with %20), uppercase hex,
    // and every unreserved passthrough
    try std.testing.expectEqualStrings("a+b", try urlDecode(&dbuf, "a+b"));
    try std.testing.expectEqualStrings("a b", try urlDecode(&dbuf, "a%20b"));
    try std.testing.expectEqualStrings("/", try urlDecode(&dbuf, "%2f"));
}

test "url codec round-trips multi-byte UTF-8 names byte for byte" {
    // A non-ASCII model file name with a space and a slash: every byte above
    // the unreserved set escapes as %XX and decodes back to the identical
    // byte sequence -- no split multi-byte sequence, no case or plus folding.
    const name = "gguf/llama 70B/权重.gguf";
    var ebuf: [128]u8 = undefined;
    var dbuf: [128]u8 = undefined;
    const enc = try urlEncode(&ebuf, name);
    // Round-trip alone would still pass if reserved or high bytes rode
    // through unescaped; the wire form must be percent-encoded.
    try std.testing.expect(std.mem.find(u8, enc, " ") == null);
    try std.testing.expect(std.mem.find(u8, enc, "/") == null);
    try std.testing.expect(std.mem.find(u8, enc, "\xe6") == null);
    try std.testing.expect(std.mem.find(u8, enc, "%20") != null);
    try std.testing.expect(std.mem.find(u8, enc, "%2F") != null);
    try std.testing.expect(std.mem.find(u8, enc, "%E6") != null);
    try std.testing.expectEqualStrings(name, try urlDecode(&dbuf, enc));
}

test "url codec round-trips bytes that are not valid UTF-8" {
    // Filesystem paths are bytes and need not be UTF-8 at all: the wire
    // codec must escape-carriage arbitrary high bytes exactly like the
    // multi-byte UTF-8 case, with no validation or lossy replacement --
    // a peer serving such a legal name must stay reachable byte-exact.
    const name = "raw \xff\xfe bytes.bin";
    var ebuf: [64]u8 = undefined;
    var dbuf: [64]u8 = undefined;
    const enc = try urlEncode(&ebuf, name);
    // A pass-through encoder still round-trips; the encoded form must not
    // contain the raw high bytes or the space.
    try std.testing.expect(std.mem.find(u8, enc, " ") == null);
    try std.testing.expect(std.mem.findScalar(u8, enc, 0xff) == null);
    try std.testing.expect(std.mem.findScalar(u8, enc, 0xfe) == null);
    try std.testing.expect(std.mem.find(u8, enc, "%FF") != null);
    try std.testing.expect(std.mem.find(u8, enc, "%FE") != null);
    try std.testing.expectEqualStrings(name, try urlDecode(&dbuf, enc));
}

test "url codec rejects bad hex and undersized buffers" {
    var buf: [32]u8 = undefined;
    // invalid escape digit after a syntactically complete %XX position
    try std.testing.expectError(error.BadUrl, urlDecode(&buf, "%zz"));
    try std.testing.expectError(error.BadUrl, urlDecode(&buf, "ok%2G"));
    for ([_][]const u8{ "%", "%2", "100%", "ok%2", "%20%", "%25%2" }) |wire| {
        try std.testing.expectError(error.BadUrl, urlDecode(&buf, wire));
    }
    try std.testing.expectEqualStrings("100%", try urlDecode(&buf, "100%25"));
    try std.testing.expectEqualStrings("%2", try urlDecode(&buf, "%252"));
    // buffer too small for the decoded bytes
    try std.testing.expectError(error.NoSpaceLeft, urlDecode(buf[0..2], "abc"));
    // encode needs 3 bytes per escaped character
    var tiny: [4]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, urlEncode(tiny[0..3], "ab/d"));
}

test "range and query" {
    const r = parseRange("bytes=0-16777215").?;
    try std.testing.expectEqual(@as(u64, 0), r.start);
    try std.testing.expectEqual(@as(u64, 16777215), r.end);
    try std.testing.expect(parseRange("bytes=10-1") == null);
    try std.testing.expect(parseRange("bytes=-5") == null);
    // A one-byte window is legal; trailing garbage after the end is not.
    const one = parseRange("bytes=0-0").?;
    try std.testing.expectEqual(@as(u64, 0), one.start);
    try std.testing.expectEqual(@as(u64, 0), one.end);
    try std.testing.expect(parseRange("bytes=0-5foo") == null);
    // the open-ended form names everything through EOF; the suffix form
    // (last N bytes) stays unsupported and rejected
    const open = parseRange("bytes=10-").?;
    try std.testing.expectEqual(@as(u64, 10), open.start);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), open.end);
    try std.testing.expect(parseRange("bytes=-") == null);
    try std.testing.expect(parseRange("chunks=0-5") == null);
    try std.testing.expect(parseRange("bytes=0-99999999999999999999") == null);
    try std.testing.expect(parseRange("bytes=99999999999999999999-0") == null);
    try std.testing.expect(parseU64Fast("18446744073709551616") == null);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), parseU64Fast("18446744073709551615").?);
    const maxr = parseRange("bytes=18446744073709551615-18446744073709551615").?;
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), maxr.start);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), maxr.end);
    try std.testing.expect(parseRange("bytes=0-18446744073709551616") == null);
    // The same digit-only rule Range uses: a leading sign or interior
    // underscore is not a length, so Content-Length/X-Piece-Size cannot
    // accept what Range would refuse.
    try std.testing.expectEqual(@as(u64, 0), parseU64Fast("0").?);
    try std.testing.expectEqual(@as(u64, 16), parseU64Fast("016").?);
    try std.testing.expect(parseU64Fast("") == null);
    try std.testing.expect(parseU64Fast("+16") == null);
    try std.testing.expect(parseU64Fast("16_0") == null);
    try std.testing.expect(parseU64Fast("16Mi") == null);
    try std.testing.expect(parseU64Fast("-1") == null);
    try std.testing.expect(parseU64Fast(" 16") == null);

    try std.testing.expectEqual(@as(?u16, 200), httpStatusCode("HTTP/1.1 200 OK"));
    try std.testing.expectEqual(@as(?u16, 206), httpStatusCode("HTTP/1.1 206 Partial Content"));
    try std.testing.expectEqual(@as(?u16, 404), httpStatusCode("HTTP/1.1 404 Not Found"));
    try std.testing.expectEqual(@as(?u16, 200), httpStatusCode("HTTP/1.1 200"));
    try std.testing.expectEqual(@as(?u16, 200), httpStatusCode("HTTP/1.1 200 "));
    try std.testing.expect(httpStatusCode("HTTP/1.1 2000") == null);
    try std.testing.expect(httpStatusCode("HTTP/1.1 200OK") == null);
    try std.testing.expect(httpStatusCode("HTTP/1.1 4040") == null);
    try std.testing.expect(httpStatusCode("HTTP/1.0 200 OK") == null);
    try std.testing.expect(httpStatusCode("HTTP/1.1 20") == null);
    try std.testing.expect(httpStatusIs("HTTP/1.1 200 OK", 200));
    try std.testing.expect(httpStatusIs("HTTP/1.1 206 Partial Content", 206));
    try std.testing.expect(!httpStatusIs("HTTP/1.1 206", 200));

    const cr = parseContentRange("bytes 16-31/48").?;
    try std.testing.expectEqual(@as(u64, 16), cr.start);
    try std.testing.expectEqual(@as(u64, 31), cr.end);
    try std.testing.expectEqual(@as(u64, 48), cr.complete);
    const cr_star = parseContentRange("bytes 0-7/*").?;
    try std.testing.expectEqual(@as(u64, 0), cr_star.start);
    try std.testing.expectEqual(@as(u64, 7), cr_star.end);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), cr_star.complete);
    try std.testing.expect(parseContentRange("bytes 10-1/20") == null);
    try std.testing.expect(parseContentRange("bytes=0-7/8") == null);
    try std.testing.expect(parseContentRange("bytes 0-7") == null);
    try std.testing.expect(parseContentRange("bytes 0-/8") == null);

    const q = queryGet("/have?path=foo%2Fbar&x=1", "path").?;
    try std.testing.expectEqualStrings("foo%2Fbar", q);
    // key must match whole token, not a suffix
    try std.testing.expect(queryGet("/have?xpath=1", "path") == null);
    // An empty value is present (the caller URL-decodes it); a missing key is not.
    try std.testing.expectEqualStrings("", queryGet("/have?path=", "path").?);
    try std.testing.expect(queryGet("/have?x=1", "path") == null);
    try std.testing.expectEqualStrings("/have", pathOnly("/have?path=x"));
    try std.testing.expectEqualStrings("/data", pathOnly("/data"));
}

test "wire integers accept leading zeros without weakening overflow checks" {
    const zeros: *const [32]u8 = &@as([32]u8, @splat('0'));
    try std.testing.expectEqual(@as(?u64, 0), parseU64Fast(zeros));
    try std.testing.expectEqual(@as(?u64, 16), parseU64Fast(zeros ++ "16"));
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), parseU64Fast(zeros ++ "18446744073709551615"));
    for ([_][]const u8{ "18446744073709551616", "100000000000000000000", "+16", "16_0", "16Mi", " 16" }) |suffix| {
        var buf: [64]u8 = undefined;
        const value = try std.mem.print(&buf, "{s}{s}", .{ zeros, suffix });
        try std.testing.expect(parseU64Fast(value) == null);
    }
    const range = parseRange("bytes=" ++ zeros ++ "16-" ++ zeros ++ "31").?;
    try std.testing.expectEqual(@as(u64, 16), range.start);
    try std.testing.expectEqual(@as(u64, 31), range.end);
    const content_range = parseContentRange("bytes " ++ zeros ++ "16-" ++ zeros ++ "31/" ++ zeros ++ "48").?;
    try std.testing.expectEqual(@as(u64, 16), content_range.start);
    try std.testing.expectEqual(@as(u64, 31), content_range.end);
    try std.testing.expectEqual(@as(u64, 48), content_range.complete);
}

test "Content-Range requires a complete length beyond the inclusive end" {
    for ([_][]const u8{
        "bytes 0-0/0",
        "bytes 0-7/7",
        "bytes 0-7/6",
        "bytes 18446744073709551615-18446744073709551615/18446744073709551615",
    }) |value| {
        try std.testing.expect(parseContentRange(value) == null);
    }
    for ([_][]const u8{
        "bytes 0-0/1",
        "bytes 0-7/8",
        "bytes 0-7/32",
        "bytes 0-7/*",
        "bytes 18446744073709551614-18446744073709551614/18446744073709551615",
        "bytes 18446744073709551615-18446744073709551615/*",
    }) |value| {
        try std.testing.expect(parseContentRange(value) != null);
    }
}

test "headerGet is case-insensitive and trims" {
    const head = "GET /ping HTTP/1.1\r\nHost: node1:18080\r\nAuthorization: Bearer  tok123 \r\nRange: bytes=0-9\r\n\r\n";
    try std.testing.expectEqualStrings("Bearer  tok123", headerGet(head, "Authorization").?);
    try std.testing.expectEqualStrings("Bearer  tok123", headerGet(head, "authorization").?);
    try std.testing.expectEqualStrings("node1:18080", headerGet(head, "Host").?);
    try std.testing.expectEqualStrings("bytes=0-9", headerGet(head, "range").?);
    try std.testing.expect(headerGet(head, "Content-Length") == null);
}

test "headerGet2 matches two headerGet calls in one pass" {
    const head = "GET /data HTTP/1.1\r\nAuthorization: Bearer  tok123 \r\nRange: bytes=0-9\r\nX-Piece-Size: 4096\r\nContent-Length: 16\r\n\r\n";
    const auth, const rh = headerGet2(head, "Authorization", "Range");
    try std.testing.expectEqualStrings("Bearer  tok123", auth.?);
    try std.testing.expectEqualStrings("bytes=0-9", rh.?);
    const ps, const cl = headerGet2(head, "X-Piece-Size", "Content-Length");
    try std.testing.expectEqualStrings("4096", ps.?);
    try std.testing.expectEqualStrings("16", cl.?);
    const missing, const host = headerGet2(head, "Content-Range", "Host");
    try std.testing.expect(missing == null);
    try std.testing.expect(host == null);
    // Case-insensitive names; first occurrence wins.
    const dup = "HTTP/1.1 206\r\ncontent-length: 1\r\nContent-Length: 99\r\nContent-Range: bytes 0-0/1\r\n\r\n";
    const cr, const cl2 = headerGet2(dup, "Content-Range", "Content-Length");
    try std.testing.expectEqualStrings("bytes 0-0/1", cr.?);
    try std.testing.expectEqualStrings("1", cl2.?);
}

test "headerGet3 matches three headerGet calls in one pass" {
    const head = "GET /data HTTP/1.1\r\nAuthorization: Bearer  tok123 \r\nRange: bytes=0-9\r\nX-Piece-Size: 4096\r\nContent-Length: 16\r\n\r\n";
    const auth, const rh, const cl = headerGet3(head, "Authorization", "Range", "Content-Length");
    try std.testing.expectEqualStrings("Bearer  tok123", auth.?);
    try std.testing.expectEqualStrings("bytes=0-9", rh.?);
    try std.testing.expectEqualStrings("16", cl.?);
    const a, const b = headerGet2(head, "Authorization", "Range");
    try std.testing.expectEqual(a, auth);
    try std.testing.expectEqual(b, rh);
    try std.testing.expectEqual(headerGet(head, "Content-Length"), cl);
    const missing, const host, const extra = headerGet3(head, "Content-Range", "Host", "X-No-Such");
    try std.testing.expect(missing == null);
    try std.testing.expect(host == null);
    try std.testing.expect(extra == null);
    const dup = "HTTP/1.1 206\r\ncontent-length: 1\r\nContent-Length: 99\r\nContent-Range: bytes 0-0/1\r\nAuthorization: Bearer x\r\n\r\n";
    const cr, const cl2, const auth2 = headerGet3(dup, "Content-Range", "Content-Length", "Authorization");
    try std.testing.expectEqualStrings("bytes 0-0/1", cr.?);
    try std.testing.expectEqualStrings("1", cl2.?);
    try std.testing.expectEqualStrings("Bearer x", auth2.?);
}

test "headerGet3 retires fewer instructions than headerGet2 plus headerGet" {
    // Work counter, not wall clock: one pass must beat two walks on the
    // handleConn Authorization+Range then Content-Length shape. Skips when
    // perf_event_open is unavailable (paranoid, missing PMU) or the counter
    // reads zero (virtualized PMU). The previous shape asserted one < two
    // on a single noisy sample: perf includes interrupts, migrations, and
    // warmup, so a real regression could pass and a good build could flake.
    // Assert on the minimum of repeated interleaved samples instead, which
    // tracks the best-case instruction count for each shape.
    if (@import("builtin").target.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    // Linux UAPI `enum perf_event_read_format` (<linux/perf_event.h>).
    const perf_format_total_time_enabled: u64 = 1 << 0;
    const perf_format_total_time_running: u64 = 1 << 1;
    var attr = linux.perf_event_attr{
        .type = .HARDWARE,
        .config = @backingInt(linux.PERF.COUNT.HW.INSTRUCTIONS),
        .read_format = perf_format_total_time_enabled | perf_format_total_time_running,
        .flags = .{
            .disabled = true,
            .exclude_kernel = true,
            .exclude_hv = true,
            .exclude_idle = true,
        },
    };
    const rc = linux.perf_event_open(&attr, 0, -1, -1, 0);
    const n: isize = @bitCast(rc);
    if (n < 0) return error.SkipZigTest;
    const fd: linux.fd_t = @intCast(n);
    defer _ = linux.close(fd);

    const head_lit = "GET /data?path=gguf%2Fmodel.gguf HTTP/1.1\r\nHost: 10.0.0.1:18080\r\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\r\nRange: bytes=0-8388607\r\nX-Piece-Size: 8388608\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    // Copy to a runtime buffer and pass through an opaque slice barrier each
    // iteration so ReleaseFast cannot constant-fold or hoist the header scan
    // out of the timed loop.
    var head_buf = head_lit.*;
    var head_slice: []const u8 = &head_buf;
    const inner: usize = 2000;
    var w: usize = 0;
    while (w < 200) : (w += 1) {
        std.mem.doNotOptimizeAway(&head_slice);
        std.mem.doNotOptimizeAway(headerGet2(head_slice, "Authorization", "Range"));
        std.mem.doNotOptimizeAway(headerGet(head_slice, "Content-Length"));
        std.mem.doNotOptimizeAway(headerGet3(head_slice, "Authorization", "Range", "Content-Length"));
    }

    const read_count = struct {
        fn go(pfd: linux.fd_t, prev_enabled: *u64, prev_running: *u64) ?u64 {
            var buf: [24]u8 = undefined;
            const got = linux.read(pfd, &buf, buf.len);
            if (@as(isize, @bitCast(got)) != buf.len) return null;
            const count = std.mem.readInt(u64, buf[0..8], .little);
            const time_enabled = std.mem.readInt(u64, buf[8..16], .little);
            const time_running = std.mem.readInt(u64, buf[16..24], .little);
            // PERF_EVENT_IOC_RESET clears only `count`; `time_enabled` and
            // `time_running` accumulate over the lifetime of `pfd`. Track
            // per-window deltas so one early multiplexing blip cannot poison
            // every subsequent clean round.
            const d_enabled = time_enabled -| prev_enabled.*;
            const d_running = time_running -| prev_running.*;
            prev_enabled.* = time_enabled;
            prev_running.* = time_running;
            if (count == 0 or d_running == 0 or d_running != d_enabled) return null;
            return count;
        }
    }.go;

    var prev_enabled: u64 = 0;
    var prev_running: u64 = 0;
    var min_two: u64 = std.math.maxInt(u64);
    var min_one: u64 = std.math.maxInt(u64);
    const rounds: usize = 7;
    var r: usize = 0;
    while (r < rounds) : (r += 1) {
        // Alternate order each round so warmup favors neither shape.
        const two_first = (r % 2) == 0;
        for ([_]bool{ two_first, !two_first }) |is_two| {
            try std.testing.expect(@as(isize, @bitCast(linux.ioctl(fd, linux.PERF.EVENT_IOC.RESET, 0))) >= 0);
            try std.testing.expect(@as(isize, @bitCast(linux.ioctl(fd, linux.PERF.EVENT_IOC.ENABLE, 0))) >= 0);
            var i: usize = 0;
            while (i < inner) : (i += 1) {
                std.mem.doNotOptimizeAway(&head_slice);
                if (is_two) {
                    const a, const b = headerGet2(head_slice, "Authorization", "Range");
                    const c = headerGet(head_slice, "Content-Length");
                    std.mem.doNotOptimizeAway(a);
                    std.mem.doNotOptimizeAway(b);
                    std.mem.doNotOptimizeAway(c);
                } else {
                    const a, const b, const c = headerGet3(head_slice, "Authorization", "Range", "Content-Length");
                    std.mem.doNotOptimizeAway(a);
                    std.mem.doNotOptimizeAway(b);
                    std.mem.doNotOptimizeAway(c);
                }
            }
            try std.testing.expect(@as(isize, @bitCast(linux.ioctl(fd, linux.PERF.EVENT_IOC.DISABLE, 0))) >= 0);
            const got = read_count(fd, &prev_enabled, &prev_running) orelse continue;
            if (is_two) {
                min_two = @min(min_two, got);
            } else {
                min_one = @min(min_one, got);
            }
        }
    }

    if (min_one == std.math.maxInt(u64) or min_two == std.math.maxInt(u64)) return error.SkipZigTest;
    try std.testing.expect(min_one < min_two);
}

test "HaveBits.hasPiece respects advertised grid" {
    var bits = [_]u8{0b0000_0001};
    const aligned = HaveBits{ .bits = &bits, .piece_size = 4096 };
    try std.testing.expect(aligned.hasPiece(0, 4096));
    try std.testing.expect(!aligned.hasPiece(1, 4096));
    // Past the advertised bitmap is no-answer, not a wrap into byte 0.
    try std.testing.expect(!aligned.hasPiece(8, 4096));
    try std.testing.expect(!aligned.hasPiece(0, 8192));
    // Absent X-Piece-Size (piece_size 0) is assumed aligned, so a fetcher
    // talking to an older peer still reads the bits it advertised.
    const unknown = HaveBits{ .bits = &bits, .piece_size = 0 };
    try std.testing.expect(unknown.hasPiece(0, 8192));
}

test "bearer compare is length-independent" {
    try std.testing.expect(bearerOk("Bearer secret", "secret"));
    try std.testing.expect(!bearerOk("Bearer secre", "secret"));
    try std.testing.expect(!bearerOk("Bearer secretx", "secret"));
    try std.testing.expect(!bearerOk("secret", "secret"));
    // Scheme match is case-insensitive (RFC 9110 auth-scheme); a peer that
    // sent "bearer" must still authenticate. The token itself is not folded.
    try std.testing.expect(bearerOk("bearer secret", "secret"));
    try std.testing.expect(bearerOk("BEARER secret", "secret"));
    try std.testing.expect(!bearerOk("Bearer Secret", "secret"));
    try std.testing.expect(!bearerOk("Basic secret", "secret"));
    // headerGet trims the header value, but interior padding after the
    // scheme still reaches here; surrounding space/tab on the token is trim.
    try std.testing.expect(bearerOk("Bearer  secret", "secret"));
    try std.testing.expect(bearerOk("Bearer secret\t", "secret"));
    try std.testing.expect(!bearerOk("Bearer ", "secret"));
    try std.testing.expect(!bearerOk("", "secret"));
}

test "lease json roundtrip" {
    var buf: [256]u8 = undefined;
    const addrs = [_]LeaseAddr{
        .{ .ip = "192.168.100.1", .port = 18080, .mbps = 200000 },
        .{ .ip = "192.168.0.11", .port = 18080, .mbps = 10000 },
    };
    const s = try formatLease(&buf, "spark1", 1710000060, &addrs);
    const parsed = try parseLease(std.testing.allocator, s);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("spark1", parsed.value.id);
    try std.testing.expectEqual(@as(i64, 1710000060), parsed.value.until);
    try std.testing.expectEqual(@as(usize, 2), parsed.value.addrs.len);
    try std.testing.expectEqualStrings("192.168.100.1", parsed.value.addrs[0].ip);
    try std.testing.expectEqual(@as(u16, 18080), parsed.value.addrs[0].port);
    try std.testing.expectEqual(@as(u32, 200_000), parsed.value.addrs[0].mbps);
    try std.testing.expectEqualStrings("192.168.0.11", parsed.value.addrs[1].ip);
    try std.testing.expectEqual(@as(u16, 18080), parsed.value.addrs[1].port);
    try std.testing.expectEqual(@as(u32, 10000), parsed.value.addrs[1].mbps);

    // Lease documents come off shared NFS storage: unknown fields from a
    // newer peer must be tolerated...
    {
        const extended = "{\"id\":\"n1\",\"until\":5,\"addrs\":[],\"proto_version\":9}";
        const p = try parseLease(std.testing.allocator, extended);
        defer p.deinit();
        try std.testing.expectEqualStrings("n1", p.value.id);
    }
    // ...while malformed JSON is rejected, not half-parsed.
    try std.testing.expectError(error.UnexpectedEndOfInput, parseLease(std.testing.allocator, "{\"id\":"));
    try std.testing.expectError(error.SyntaxError, parseLease(std.testing.allocator, "not json at all"));
    // Well-formed JSON missing the required addrs list is malformed too:
    // a peer publishing such a document must fail closed here, never read
    // downstream as an empty-address (unreachable) or empty-cluster node.
    try std.testing.expectError(error.MissingField, parseLease(std.testing.allocator, "{\"id\":\"n1\",\"until\":5}"));
    try std.testing.expectError(error.MissingField, parseLease(std.testing.allocator, "{\"until\":5,\"addrs\":[]}"));

    // The writer refuses an undersized buffer instead of truncating: publish
    // ships this document verbatim to every peer, so a torn tail would look
    // like a corrupt lease and drop the node from the cluster silently. The
    // exact fit succeeds byte-for-byte; one byte short is refused whole.
    var tight: [128]u8 = undefined;
    const single = [_]LeaseAddr{.{ .ip = "192.168.0.11", .port = default_port, .mbps = 7 }};
    const full = try formatLease(&tight, "spark1", 1710000060, &single);
    const need = full.len;
    try std.testing.expectEqualStrings(full, try formatLease(tight[0..need], "spark1", 1710000060, &single));
    try std.testing.expectError(error.WriteFailed, formatLease(tight[0 .. need - 1], "spark1", 1710000060, &single));

    // Invalid UTF-8, DEL, and truncated UTF-8 are refused whole too: the
    // verbatim embedding would otherwise publish bytes every peer's
    // parser rejects (SyntaxError), dropping the node from the cluster.
    try std.testing.expectError(error.LeaseStringUnclean, formatLease(&tight, "\xff", 1710000060, &single));
    try std.testing.expectError(error.LeaseStringUnclean, formatLease(&tight, "a\xc3", 1710000060, &single));
    try std.testing.expectError(error.LeaseStringUnclean, formatLease(&tight, "a\x7fb", 1710000060, &single));
    try std.testing.expectError(error.LeaseStringUnclean, formatLease(&tight, "spark1", 1710000060, &[_]LeaseAddr{.{ .ip = "\xff", .port = default_port }}));
    // A valid non-ASCII UTF-8 id (e.g. "caf\xc3\xa9") is still clean here:
    // validId at the publish site is the ASCII gate, formatLease's job is
    // only to never publish unreadable JSON.
    try std.testing.expect((try formatLease(&tight, "caf\xc3\xa9", 1710000060, &single)).len > 0);
}

const seed_lease_ok = fuzzcorpus.entry("{\"id\":\"spark1\",\"until\":1710000060,\"addrs\":[{\"ip\":\"192.168.100.1\",\"port\":18080,\"mbps\":200000},{\"ip\":\"192.168.0.11\",\"port\":18080,\"mbps\":10000}]}");
const seed_lease_unknown_field = fuzzcorpus.entry("{\"id\":\"n1\",\"until\":5,\"addrs\":[],\"proto_version\":9}");
const seed_lease_truncated = fuzzcorpus.entry("{\"id\":");
const seed_lease_not_json = fuzzcorpus.entry("not json at all");
const seed_lease_quote_id = fuzzcorpus.entry("{\"id\":\"a\\\"b\\\\c\",\"until\":1,\"addrs\":[]}");
const seed_lease_escape_id = fuzzcorpus.entry("{\"id\":\"a\\nb\",\"until\":1,\"addrs\":[]}");
const seed_lease_until_overflow = fuzzcorpus.entry("{\"id\":\"x\",\"until\":18446744073709551615,\"addrs\":[]}");
const seed_lease_dup_keys = fuzzcorpus.entry("{\"id\":\"a\",\"id\":\"b\",\"until\":7,\"addrs\":[]}");
const seed_lease_deep_unknown = fuzzcorpus.entry("{\"id\":\"d\",\"until\":1,\"addrs\":[],\"z\":[[[[[[[[]]]]]]]]}");
const seed_lease_extreme_addrs = fuzzcorpus.entry("{\"id\":\"m\",\"until\":-5,\"addrs\":[{\"ip\":\"\",\"port\":0,\"mbps\":4294967295}]}");

const fuzz_lease_corpus = [_][]const u8{
    &seed_lease_ok,
    &seed_lease_unknown_field,
    &seed_lease_truncated,
    &seed_lease_not_json,
    &seed_lease_quote_id,
    &seed_lease_escape_id,
    &seed_lease_until_overflow,
    &seed_lease_dup_keys,
    &seed_lease_deep_unknown,
    &seed_lease_extreme_addrs,
};

/// True when s survives formatLease's verbatim embedding: the writer does
/// no JSON escaping, so a quote, backslash, or C0 byte would publish a
/// document every peer's parser refuses, and invalid UTF-8 would publish
/// bytes std.json refuses on read (SyntaxError). Producers gate ids
/// through discover.validId (printable ASCII); this mirrors just the
/// JSON-hostile part of that gate, plus UTF-8 validity, so a caller that
/// bypasses validId (a future non-ASCII id) cannot publish a lease whose
/// own peers reject as corrupt and silently drop the node from the
/// cluster. DEL (0x7f) is also rejected: it is not valid in a JSON string
/// per RFC 8259's unescaped range and validId already excludes it.
/// Note: a lone-surrogate escape (`\uD800`) is rejected by the parser
/// itself (SyntaxError), so no parsed lease ever carries one here.
fn leaseJsonClean(s: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(s)) return false;
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7f or ch == '"' or ch == '\\') return false;
    }
    return true;
}

/// Lease documents cross a trust boundary twice: written by one node onto
/// shared NFS storage, parsed by every peer (refresh, `modelfs peers`).
/// The harness asserts fail-closed parsing, determinism across re-reads,
/// and the writer contract: any parsed document whose strings carry no
/// JSON-hostile bytes must survive a formatLease/parseLease cycle with all
/// values intact. Documents with hostile ids legitimately skip that leg.
fn fuzzLeaseDocOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var doc_buf: [512]u8 = undefined;
    const json = doc_buf[0..smith.slice(&doc_buf)];
    const parsed = parseLease(gpa, json) catch return;
    defer parsed.deinit();
    const lease = parsed.value;

    {
        const again = try parseLease(gpa, json);
        defer again.deinit();
        try std.testing.expectEqualStrings(lease.id, again.value.id);
        try std.testing.expectEqual(lease.until, again.value.until);
        try std.testing.expectEqual(lease.addrs.len, again.value.addrs.len);
        for (lease.addrs, again.value.addrs) |a, b| {
            try std.testing.expectEqualStrings(a.ip, b.ip);
            try std.testing.expectEqual(a.port, b.port);
            try std.testing.expectEqual(a.mbps, b.mbps);
        }
    }

    if (!leaseJsonClean(lease.id)) return;
    for (lease.addrs) |a| {
        if (!leaseJsonClean(a.ip)) return;
    }
    var size: usize = 64 + lease.id.len;
    for (lease.addrs) |a| size += a.ip.len + 48;
    const out = try gpa.alloc(u8, size);
    defer gpa.free(out);
    const formatted = formatLease(out, lease.id, lease.until, lease.addrs) catch return;
    const reparsed = try parseLease(gpa, formatted);
    defer reparsed.deinit();
    try std.testing.expectEqualStrings(lease.id, reparsed.value.id);
    try std.testing.expectEqual(lease.until, reparsed.value.until);
    try std.testing.expectEqual(lease.addrs.len, reparsed.value.addrs.len);
    for (lease.addrs, reparsed.value.addrs) |a, b| {
        try std.testing.expectEqualStrings(a.ip, b.ip);
        try std.testing.expectEqual(a.port, b.port);
        try std.testing.expectEqual(a.mbps, b.mbps);
    }
}

test "fuzz lease document parsing fails closed and round-trips clean docs" {
    try std.testing.fuzz({}, fuzzLeaseDocOne, .{ .corpus = &fuzz_lease_corpus });
}

// The URL codec is one wire contract split across the peer trust boundary:
// clients escape model paths into the query string (sendRequest) and servers
// decode them back (the relOk gate). Only the decode half sits inside the
// request-head harness, so an encoder/decoder drift there -- say a "+"
// folding or case-insensitive hex change on one side alone -- would silently
// split one file into two spellings instead of failing loudly. This harness
// pins the pair end to end.

/// RFC 3986 unreserved set, derived independently of urlEncode's lookup
/// table so a corrupted table cannot self-confirm the length oracle below.
fn codecUnreserved(ch: u8) bool {
    return switch (ch) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '_', '.', '~' => true,
        else => false,
    };
}

fn expectedEncodedLen(s: []const u8) usize {
    var n: usize = 0;
    for (s) |ch| n += if (codecUnreserved(ch)) 1 else 3;
    return n;
}

/// Two framed slices per corpus entry: the path the client encodes, then an
/// arbitrary wire form fed straight into the decoder.
fn codecEntry(comptime name: []const u8, comptime wire: []const u8) [8 + name.len + wire.len]u8 {
    var out: [8 + name.len + wire.len]u8 = undefined;
    std.mem.writeInt(u32, out[0..4], @intCast(name.len), .little);
    @memcpy(out[4..][0..name.len], name);
    std.mem.writeInt(u32, out[4 + name.len ..][0..4], @intCast(wire.len), .little);
    @memcpy(out[8 + name.len ..], wire);
    return out;
}

const seed_codec_plain = codecEntry("gguf/model.gguf", "%zz");
const seed_codec_spaced = codecEntry("llama 70B/v2.gguf", "%2");
const seed_codec_utf8 = codecEntry("权重/mödel.gguf", "100%");
const seed_codec_raw_bytes = codecEntry("raw \xff\xfe.bin", "a+b%20c");
const seed_codec_control = codecEntry("\x00\x1b\x7f", "%41%4");
const seed_codec_empty = codecEntry("", "");
const seed_codec_escapes_only = codecEntry("%%%", "%25%25%25");
const seed_codec_expanded_utf8 = codecEntry("model.bin", blk: {
    const unit = "权";
    var out: [unit.len * 30]u8 = undefined;
    for (0..30) |i| @memcpy(out[i * unit.len ..][0..unit.len], unit);
    break :blk &out;
});

const fuzz_codec_corpus = [_][]const u8{
    &seed_codec_plain,
    &seed_codec_spaced,
    &seed_codec_utf8,
    &seed_codec_raw_bytes,
    &seed_codec_control,
    &seed_codec_empty,
    &seed_codec_escapes_only,
    &seed_codec_expanded_utf8,
};

/// Asserts the codec contract from both ends of the trust boundary: the
/// encoded form's length matches an independent RFC 3986 oracle exactly
/// (tight buffer succeeds, one byte short refuses), carries only unreserved
/// bytes and complete uppercase-hex escapes, decodes back to the original
/// bytes, and the decoder alone never asks for more room than its input --
/// so server-side callers sizing buffers off the query length cannot be
/// made to fail by any crafted request line.
fn fuzzUrlCodecOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var name_buf: [256]u8 = undefined;
    const name = name_buf[0..smith.slice(&name_buf)];

    const want_len = expectedEncodedLen(name);
    var enc_buf: [3 * 256]u8 = undefined;
    const enc = try urlEncode(&enc_buf, name);
    try std.testing.expectEqual(want_len, enc.len);

    var tight: [enc_buf.len]u8 = undefined;
    try std.testing.expectEqualStrings(enc, try urlEncode(tight[0..want_len], name));
    if (want_len > 0)
        try std.testing.expectError(error.NoSpaceLeft, urlEncode(tight[0 .. want_len - 1], name));

    var i: usize = 0;
    while (i < enc.len) {
        if (codecUnreserved(enc[i])) {
            i += 1;
            continue;
        }
        try std.testing.expect(enc[i] == '%');
        try std.testing.expect(i + 3 <= enc.len);
        try std.testing.expect(hexVal(enc[i + 1]) != null);
        try std.testing.expect(hexVal(enc[i + 2]) != null);
        i += 3;
    }

    var dec_buf: [enc_buf.len]u8 = undefined;
    const dec = try urlDecode(dec_buf[0..enc.len], enc);
    try std.testing.expectEqualStrings(name, dec);

    var wire_buf: [256]u8 = undefined;
    const wire = wire_buf[0..smith.slice(&wire_buf)];
    var out_buf: [256]u8 = undefined;
    const got = urlDecode(out_buf[0..wire.len], wire) catch |err| switch (err) {
        error.BadUrl => return,
        else => return err,
    };
    var reenc_buf: [enc_buf.len]u8 = undefined;
    const re_enc = try urlEncode(&reenc_buf, got);
    var again_buf: [256]u8 = undefined;
    const again = try urlDecode(again_buf[0..got.len], re_enc);
    try std.testing.expectEqualStrings(got, again);
}

test "fuzz url codec round-trips across the peer trust boundary" {
    try std.testing.fuzz({}, fuzzUrlCodecOne, .{ .corpus = &fuzz_codec_corpus });
}

// headerGet, queryGet, parseRange, parseContentRange, and httpStatusIs
// are the extraction layer every untrusted-byte decision rides:
// Authorization on both server and client, Content-Length and
// X-Piece-Size sizing the bitmap allocation, the path= query parameter
// feeding the relOk gate, the Range clamp before origin reads,
// Content-Range binding a 206 body to the offset the fetch asked for,
// and the 3-digit status gate that decides whether a /have 200, /have
// 404, or /data 206 is even a reply. The harnesses above execute them
// on every input but read their expectations back through these same
// functions -- a drift there (returning the last duplicate instead of
// the first, matching a prefix of the name, trimming more than OWS,
// wrapping a 21-digit value, treating `2000` as `200`) would reconfirm
// itself in every assertion and ship silently. These oracles restate
// each contract independently so the fuzzer sees the difference.

fn refHeaderGet(head: []const u8, name: []const u8) ?[]const u8 {
    // Manual offset walk instead of splitSequence: skip the status/request
    // line, then scan lines until the blank terminator, honoring exact-name
    // case-insensitive matches and space/tab-only OWS trimming.
    const first_end = std.mem.find(u8, head, "\r\n") orelse return null;
    var pos: usize = first_end + 2;
    while (pos <= head.len) {
        const rel_end = std.mem.find(u8, head[pos..], "\r\n") orelse head.len - pos;
        const line = head[pos .. pos + rel_end];
        if (line.len == 0) return null;
        if (std.mem.findScalar(u8, line, ':')) |colon| {
            if (colon == name.len and std.ascii.eqlIgnoreCase(line[0..colon], name)) {
                var v = line[colon + 1 ..];
                while (v.len > 0 and (v[0] == ' ' or v[0] == '\t')) v = v[1..];
                while (v.len > 0 and (v[v.len - 1] == ' ' or v[v.len - 1] == '\t')) v = v[0 .. v.len - 1];
                return v;
            }
        }
        pos += rel_end + 2;
    }
    return null;
}

fn refQueryGet(target: []const u8, key: []const u8) ?[]const u8 {
    const q = std.mem.findScalar(u8, target, '?') orelse return null;
    var rest = target[q + 1 ..];
    while (rest.len > 0) {
        const amp = std.mem.findScalar(u8, rest, '&') orelse rest.len;
        const pair = rest[0..amp];
        if (std.mem.findScalar(u8, pair, '=')) |eq| {
            if (eq == key.len and std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
        }
        if (amp == rest.len) break;
        rest = rest[amp + 1 ..];
    }
    return null;
}

/// Overflow via parseInt's machinery instead of parseU64Fast's hand-rolled
/// mul/add ladder, so a corrupted ladder cannot self-confirm (same shape as
/// main.zig's refParseSize). The digit pre-scan keeps parseInt's sign and
/// underscore tolerance out of the accepted set. Test-only; peer.zig
/// aliases this copy instead of carrying a second one.
pub fn refDigitsU64(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return null;
    }
    return std.fmt.parseInt(u64, s, 10) catch null;
}

fn refParseRange(h: []const u8) ?Range {
    const s = std.mem.trim(u8, h, " \t");
    const prefix = "bytes=";
    if (s.len < prefix.len) return null;
    for (prefix, s[0..prefix.len]) |expected, actual| {
        if (std.ascii.toLower(actual) != expected) return null;
    }
    const body = s[prefix.len..];
    const dash = std.mem.findScalar(u8, body, '-') orelse return null;
    const start = refDigitsU64(body[0..dash]) orelse return null;
    const tail = body[dash + 1 ..];
    const end: u64 = if (tail.len == 0) std.math.maxInt(u64) else refDigitsU64(tail) orelse return null;
    if (end < start) return null;
    return .{ .start = start, .end = end };
}

fn refParseContentRange(h: []const u8) ?ContentRange {
    const s = std.mem.trim(u8, h, " \t");
    const prefix = "bytes ";
    if (s.len < prefix.len) return null;
    for (prefix, s[0..prefix.len]) |expected, actual| {
        if (std.ascii.toLower(actual) != expected) return null;
    }
    const body = s[prefix.len..];
    const dash = std.mem.findScalar(u8, body, '-') orelse return null;
    const rest = body[dash + 1 ..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse return null;
    const start = refDigitsU64(body[0..dash]) orelse return null;
    const end = refDigitsU64(rest[0..slash]) orelse return null;
    if (end < start) return null;
    const complete_s = rest[slash + 1 ..];
    const complete: u64 = if (complete_s.len == 1 and complete_s[0] == '*')
        std.math.maxInt(u64)
    else blk: {
        const length = refDigitsU64(complete_s) orelse return null;
        if (length <= end) return null;
        break :blk length;
    };
    return .{ .start = start, .end = end, .complete = complete };
}

/// Independent restatement of httpStatusIs: "HTTP/1.1" SP 3DIGIT, then
/// end-of-line or SP. Digit math instead of parseU64Fast so a corrupted
/// 3-digit slice cannot self-confirm.
pub fn refHttpStatusIs(status_line: []const u8, code: u16) bool {
    const tag = "HTTP/1.1 ";
    if (status_line.len < tag.len + 3) return false;
    if (!std.mem.eql(u8, status_line[0..tag.len], tag)) return false;
    const d0 = status_line[tag.len];
    const d1 = status_line[tag.len + 1];
    const d2 = status_line[tag.len + 2];
    if (d0 < '0' or d0 > '9' or d1 < '0' or d1 > '9' or d2 < '0' or d2 > '9') return false;
    const n: u16 = (@as(u16, d0 - '0') * 100) + (@as(u16, d1 - '0') * 10) + (d2 - '0');
    if (n != code) return false;
    if (status_line.len == tag.len + 3) return true;
    return status_line[tag.len + 3] == ' ';
}

/// Five framed slices per corpus entry: the raw head, the header name to
/// look up in it, the request target queryGet scans, the Range value, and
/// the Content-Range value the fetch client binds a 206 body against.
fn extractEntry(
    comptime head: []const u8,
    comptime name: []const u8,
    comptime target: []const u8,
    comptime range: []const u8,
    comptime crange: []const u8,
) [20 + head.len + name.len + target.len + range.len + crange.len]u8 {
    var out: [20 + head.len + name.len + target.len + range.len + crange.len]u8 = undefined;
    comptime var off: usize = 0;
    inline for (.{ head, name, target, range, crange }) |part| {
        std.mem.writeInt(u32, out[off..][0..4], @intCast(part.len), .little);
        @memcpy(out[off + 4 ..][0..part.len], part);
        off += 4 + part.len;
    }
    return out;
}

const seed_extract_ok = extractEntry(
    "GET /have?path=gguf%2Fmodel.gguf HTTP/1.1\r\nAuthorization: Bearer tok\r\nRange: bytes=0-1023\r\n\r\n",
    "Authorization",
    "/have?path=gguf%2Fmodel.gguf&x=1",
    "bytes=0-1023",
    "bytes 0-1023/4096",
);
const seed_extract_dup_cl = extractEntry(
    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\ncontent-length: 999\r\nX-Piece-Size: 4096\r\nConnection: close\r\n\r\nabc",
    "Content-Length",
    "/data?path=a.bin",
    "bytes=536870912-536870913",
    "bytes 0-1/16",
);
const seed_extract_prefix_name = extractEntry(
    "HTTP/1.1 200 OK\r\nX-Piece-Size-Extra: 9\r\nX-Piece-Size: 16\r\n\r\n",
    "X-Piece-SIZE",
    "?path=%2F..%2Fetc",
    "bytes=10-",
    "bytes 10-15/*",
);
const seed_extract_lf_only = extractEntry(
    "GET / HTTP/1.1\nAuthorization: Bearer x\n",
    "authorization",
    "/have?path",
    "bytes=-",
    "bytes -5/10",
);
const seed_extract_odd_lines = extractEntry(
    "H: v\r\nno-colon\r\nA:\r\n \t spaced \t\r\n",
    "A",
    "?a=b=c&path=z=9",
    "BYTES=0-1",
    "BYTES 0-1/2",
);
const seed_extract_space_before_colon = extractEntry(
    "S\r\na: 1\r\nA : 2\r\nAuthorization: B\r\n\r\n",
    "A",
    "//?=&path",
    "bytes=18446744073709551615-18446744073709551615",
    "bytes 18446744073709551615-18446744073709551615/18446744073709551615",
);
const seed_extract_empty = extractEntry("", "", "", "", "");
const seed_extract_bad_range = extractEntry(
    "%zz\r\nRange: bytes=x-\r\n",
    "Range",
    "no-question-mark",
    "bytes=99999999999999999999-1",
    "bytes 99999999999999999999-1/1",
);
const seed_extract_cr_ok = extractEntry(
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 16-31/48\r\nContent-Length: 16\r\n\r\n",
    "Content-Range",
    "/data?path=a.bin",
    "bytes=16-31",
    "bytes 16-31/48",
);
const seed_extract_cr_star = extractEntry(
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/*\r\n\r\n",
    "Content-Range",
    "/data?path=x",
    "bytes=0-7",
    "bytes 0-7/*",
);
const seed_extract_cr_inverted = extractEntry(
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-1/20\r\n\r\n",
    "Content-Range",
    "/data",
    "bytes=10-1",
    "bytes 10-1/20",
);
const seed_extract_cr_eq = extractEntry(
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes=0-7/8\r\n\r\n",
    "Content-Range",
    "/data?path=y",
    "bytes=0-7",
    "bytes=0-7/8",
);
const seed_extract_cr_ows = extractEntry(
    "HTTP/1.1 206 Partial Content\r\nContent-Range:   bytes 8-15/16\t\r\n\r\n",
    "content-range",
    "/data?path=z",
    "bytes=8-15",
    "  bytes 8-15/16\t",
);
const seed_extract_status_2000 = extractEntry(
    "HTTP/1.1 2000 OK\r\nContent-Length: 1\r\n\r\nz",
    "Content-Length",
    "/have",
    "bytes=0-0",
    "bytes 0-0/1",
);
const seed_extract_status_200ok = extractEntry(
    "HTTP/1.1 200OK\r\nContent-Length: 0\r\n\r\n",
    "Content-Length",
    "/have",
    "bytes=0-0",
    "bytes 0-0/1",
);
const seed_extract_status_4040 = extractEntry(
    "HTTP/1.1 4040 Not Found\r\nContent-Length: 0\r\n\r\n",
    "Content-Length",
    "/have",
    "bytes=0-0",
    "bytes 0-0/1",
);
const seed_extract_status_http10 = extractEntry(
    "HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nz",
    "Content-Length",
    "/have",
    "bytes=0-0",
    "bytes 0-0/1",
);
const seed_extract_status_bare = extractEntry(
    "HTTP/1.1 206\r\nContent-Length: 2\r\n\r\nhi",
    "Content-Length",
    "/data",
    "bytes=0-1",
    "bytes 0-1/2",
);

const fuzz_extract_corpus = [_][]const u8{
    &seed_extract_ok,
    &seed_extract_dup_cl,
    &seed_extract_prefix_name,
    &seed_extract_lf_only,
    &seed_extract_odd_lines,
    &seed_extract_space_before_colon,
    &seed_extract_empty,
    &seed_extract_bad_range,
    &seed_extract_cr_ok,
    &seed_extract_cr_star,
    &seed_extract_cr_inverted,
    &seed_extract_cr_eq,
    &seed_extract_cr_ows,
    &seed_extract_status_2000,
    &seed_extract_status_200ok,
    &seed_extract_status_4040,
    &seed_extract_status_http10,
    &seed_extract_status_bare,
};

/// Asserts each extractor against its independent oracle on arbitrary bytes:
/// identical accept/reject and identical values for headerGet, queryGet,
/// parseRange, parseContentRange, and httpStatusIs; a canonically
/// reformatted accepted range, Content-Range, or 3-digit status reparses
/// to the same bounds/code; and the first-match-wins property the wire
/// depends on holds for duplicated headers and repeated query keys
/// (synthesized only when the fuzzed name/key cannot corrupt the frame
/// itself).
fn fuzzExtractorsOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var head_buf: [512]u8 = undefined;
    const head = head_buf[0..smith.slice(&head_buf)];
    var name_buf: [64]u8 = undefined;
    const name = name_buf[0..smith.slice(&name_buf)];

    {
        const got = headerGet(head, name);
        const want = refHeaderGet(head, name);
        if (want) |w| {
            try std.testing.expectEqualStrings(w, got orelse return error.HeaderOracleMismatch);
        } else try std.testing.expect(got == null);
    }

    {
        const status_end = std.mem.find(u8, head, "\r\n") orelse head.len;
        const status_line = head[0..status_end];
        for ([_]u16{ 200, 206, 404 }) |code| {
            try std.testing.expectEqual(refHttpStatusIs(status_line, code), httpStatusIs(status_line, code));
        }
        const matched: ?u16 = if (httpStatusIs(status_line, 200))
            200
        else if (httpStatusIs(status_line, 206))
            206
        else if (httpStatusIs(status_line, 404))
            404
        else
            null;
        if (matched) |n| {
            var canon: [16]u8 = undefined;
            const rt = try std.mem.print(&canon, "HTTP/1.1 {d}", .{n});
            try std.testing.expect(httpStatusIs(rt, n));
            try std.testing.expect(refHttpStatusIs(rt, n));
        }
    }

    var target_buf: [256]u8 = undefined;
    const target = target_buf[0..smith.slice(&target_buf)];
    {
        const got = queryGet(target, name);
        const want = refQueryGet(target, name);
        if (want) |w| {
            try std.testing.expectEqualStrings(w, got orelse return error.QueryOracleMismatch);
        } else try std.testing.expect(got == null);
    }

    var range_buf: [64]u8 = undefined;
    const range_val = range_buf[0..smith.slice(&range_buf)];
    {
        const got = parseRange(range_val);
        const want = refParseRange(range_val);
        if (want) |w| {
            const g = got orelse return error.RangeOracleMismatch;
            try std.testing.expectEqual(w.start, g.start);
            try std.testing.expectEqual(w.end, g.end);
            var canon: [64]u8 = undefined;
            const rt = try std.mem.print(&canon, "bytes={d}-{d}", .{ g.start, g.end });
            const reparsed = parseRange(rt) orelse return error.RangeRoundTripFailed;
            try std.testing.expectEqual(g.start, reparsed.start);
            try std.testing.expectEqual(g.end, reparsed.end);
        } else try std.testing.expect(got == null);
    }

    var cr_buf: [96]u8 = undefined;
    const cr_val = cr_buf[0..smith.slice(&cr_buf)];
    {
        const got = parseContentRange(cr_val);
        const want = refParseContentRange(cr_val);
        if (want) |w| {
            const g = got orelse return error.ContentRangeOracleMismatch;
            try std.testing.expectEqual(w.start, g.start);
            try std.testing.expectEqual(w.end, g.end);
            try std.testing.expectEqual(w.complete, g.complete);
            try std.testing.expect(g.end >= g.start);
            var canon: [96]u8 = undefined;
            const rt = if (g.complete == std.math.maxInt(u64))
                try std.mem.print(&canon, "bytes {d}-{d}/*", .{ g.start, g.end })
            else
                try std.mem.print(&canon, "bytes {d}-{d}/{d}", .{ g.start, g.end, g.complete });
            const reparsed = parseContentRange(rt) orelse return error.ContentRangeRoundTripFailed;
            try std.testing.expectEqual(g.start, reparsed.start);
            try std.testing.expectEqual(g.end, reparsed.end);
            try std.testing.expectEqual(g.complete, reparsed.complete);
        } else try std.testing.expect(got == null);
    }

    // First match wins on both extraction layers, spelled out because the
    // reply-side allocation sizes ride exactly the first Content-Length a
    // peer sends. Synthesis needs a name/key free of frame bytes; hostile
    // spellings stay covered by the oracle legs above.
    const clean = struct {
        fn frame(s: []const u8) bool {
            for (s) |ch| {
                if (ch == '\r' or ch == '\n' or ch == ':' or ch == '&' or ch == '=') return false;
            }
            return s.len > 0;
        }
    }.frame;
    if (clean(name)) {
        var dup_head: [256]u8 = undefined;
        const dup = try std.mem.print(&dup_head, "S\r\n{s}: first\r\n{s}: last\r\n\r\n", .{ name, name });
        try std.testing.expectEqualStrings("first", headerGet(dup, name).?);
    }
    if (clean(name)) {
        var dup_target: [256]u8 = undefined;
        const dup = try std.mem.print(&dup_target, "/x?{s}=2&{s}=1", .{ name, name });
        try std.testing.expectEqualStrings("2", queryGet(dup, name).?);
    }

    // Drawn after the five framed slices so existing corpus entries keep
    // their field mapping; 200/206/404 already ran on the status line.
    {
        const status_end = std.mem.find(u8, head, "\r\n") orelse head.len;
        const drawn: u16 = @truncate(smith.value(u64));
        try std.testing.expectEqual(refHttpStatusIs(head[0..status_end], drawn), httpStatusIs(head[0..status_end], drawn));
    }
}

test "fuzz header query range content-range and status-line extraction match an independent scan" {
    try std.testing.fuzz({}, fuzzExtractorsOne, .{ .corpus = &fuzz_extract_corpus });
}
