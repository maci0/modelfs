//! `modelfs update`: checks latest GitHub release and replaces the executable
//! only after SHA-256 verification against the release's `SHA256SUMS` and ELF
//! hardening verification. Pure decision logic is isolated from network/fs I/O
//! so unit tests run hermetically.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const sys = @import("sys.zig");
const httpfetch = @import("httpfetch.zig");
const elf_check = @import("elf_check.zig");
const c = @import("c.zig").c;

pub const default_repo = "maci0/modelfs";
pub const tool_name = "modelfs";
pub const token_env = "GITHUB_TOKEN";

pub const max_json_bytes: usize = 1 << 20; // 1 MiB
pub const max_sums_bytes: usize = 64 << 10; // 64 KiB
pub const max_asset_bytes: usize = 100 << 20; // 100 MiB

/// Base wall timeout for `fetchUrl` (30s, matching `peer.sock_timeout_ms` in
/// `src/peer.zig`); `std.http.Client` has no built-in timeout in 0.17.1.
/// Larger downloads scale via `assetFetchTimeout`.
pub const fetch_timeout_ms: i64 = 30_000;

/// Cap on `assetFetchTimeout` (7 days, matching `hf.downloadTimeout` in
/// `src/hf.zig`).
pub const max_fetch_timeout_ms: i64 = 7 * 24 * 60 * 60 * 1000;

/// Download timeout for a fetch capped at `max_bytes`: 30s base plus 1s per
/// MiB, capped at `max_fetch_timeout_ms` so an absurd cap saturates at the
/// ceiling instead of `i64` max.
pub fn assetFetchTimeout(max_bytes: usize) std.Io.Timeout {
    const mib = @divFloor(max_bytes, 1024 * 1024);
    // Cap MiB count before multiplying so `base + capped_mib * 1000` hits cap exactly.
    const extra_cap_mib: u64 = @intCast(@divFloor(max_fetch_timeout_ms - fetch_timeout_ms, 1_000));
    const extra = @as(i64, @intCast(@min(mib, extra_cap_mib))) *| 1_000;
    return .{ .duration = .{ .raw = .fromMilliseconds(fetch_timeout_ms +| extra), .clock = .awake } };
}

pub const Verdict = enum {
    current,
    /// Running build is newer than `latest`; refuse to downgrade (distinct from `current`).
    ahead,
    unsupported_target,
    missing_asset,
    missing_checksums,
    checksum_not_found,
    untrusted_url,
    checksum_mismatch,
    replaced,
};

pub const Inputs = struct {
    running: []const u8,
    tag: []const u8,
    asset_name: ?[]const u8 = null,
    asset_url: ?[]const u8 = null,
    asset_bytes: ?[]const u8 = null,
    sums_url: ?[]const u8 = null,
    sums_bytes: ?[]const u8 = null,
};

pub const ListedAsset = struct {
    name: []const u8,
    url: []const u8,
};

pub const Release = struct {
    tag: []const u8,
    page: []const u8,
    assets: []const ListedAsset,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *Release) void {
        self.arena.deinit();
    }
};

/// One leading `v` on the tag, then exact equality. `v0.18.0` is `0.18.0`.
pub fn sameRelease(running: []const u8, tag: []const u8) bool {
    const bare = bareTag(tag);
    return std.mem.eql(u8, running, bare);
}

/// Strips at most one leading `v` from `tag`.
fn bareTag(tag: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, tag, "v")) tag[1..] else tag;
}

/// True when `running` > `tag` by semver precedence, preventing accidental
/// downgrade of dev/backport builds during `modelfs update`. Returns false if
/// either side fails semver parsing (preserves legacy behavior on non-semver tags;
/// `build_options.version` is verified semver in `src/main.zig`).
pub fn runningIsNewer(running: []const u8, tag: []const u8) bool {
    const r = std.SemanticVersion.parse(running) catch return false;
    const t = std.SemanticVersion.parse(bareTag(tag)) catch return false;
    return std.SemanticVersion.order(r, t) == .gt;
}

/// Shipped release asset names:
///   x86_64: modelfs-x86_64-linux-musl (static musl binary runs on glibc and musl)
///   aarch64: modelfs-aarch64-linux-gnu (for glibc / sparks fleet) or modelfs-aarch64-linux-musl
pub fn releaseAssetName(arch: std.Target.Cpu.Arch, abi: std.Target.Abi) ?[]const u8 {
    return switch (arch) {
        .x86_64 => "modelfs-x86_64-linux-musl",
        .aarch64 => switch (abi) {
            .gnu => "modelfs-aarch64-linux-gnu",
            else => "modelfs-aarch64-linux-musl",
        },
        else => null,
    };
}

pub fn thisAssetName() ?[]const u8 {
    return releaseAssetName(builtin.target.cpu.arch, builtin.target.abi);
}

fn repoPartOk(part: []const u8) bool {
    if (part.len == 0 or part.len > 100) return false;
    if (std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    for (part) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '.' or ch == '-')) return false;
    }
    return true;
}

/// `owner/name` only. A URL, a second slash, or an empty side is not a repo.
pub fn validRepo(text: []const u8) bool {
    if (std.mem.find(u8, text, "://") != null) return false;
    const slash = std.mem.findScalar(u8, text, '/') orelse return false;
    const owner = text[0..slash];
    const name = text[slash + 1 ..];
    if (std.mem.findScalar(u8, name, '/') != null) return false;
    return repoPartOk(owner) and repoPartOk(name);
}

/// The release API URL. A repo that is not `owner/name` fails here.
pub fn releaseApiUrl(buf: []u8, repo: []const u8) error{ BadRepo, NameTooLong }![]const u8 {
    if (!validRepo(repo)) return error.BadRepo;
    return std.mem.print(buf, "https://api.github.com/repos/{s}/releases/latest", .{repo}) catch
        return error.NameTooLong;
}

fn hostTrusted(host: []const u8) bool {
    var lower: [253]u8 = undefined;
    if (host.len == 0 or host.len > lower.len) return false;
    for (host, 0..) |ch, i| lower[i] = std.ascii.toLower(ch);
    const h = lower[0..host.len];
    if (std.mem.eql(u8, h, "github.com")) return true;
    if (std.mem.endsWith(u8, h, ".github.com")) return true;
    if (std.mem.endsWith(u8, h, ".githubusercontent.com")) return true;
    return false;
}

/// https, and the host is `github.com`, `*.github.com`, or `*.githubusercontent.com`.
/// Userinfo and lookalikes such as `github.com.evil.com` are refused.
pub fn trustedGithubUrl(url: []const u8) bool {
    const prefix = "https://";
    if (url.len < prefix.len) return false;
    for (prefix, 0..) |pc, i| {
        if (std.ascii.toLower(url[i]) != pc) return false;
    }
    const rest = url[prefix.len..];
    if (std.mem.findAny(u8, rest, "@\\ \t\r\n") != null) return false;
    const slash = std.mem.findScalar(u8, rest, '/') orelse rest.len;
    var host = rest[0..slash];
    if (std.mem.findScalar(u8, host, ':')) |colon| {
        const port = host[colon + 1 ..];
        if (port.len == 0) return false;
        for (port) |ch| if (!std.ascii.isDigit(ch)) return false;
        host = host[0..colon];
    }
    return hostTrusted(host);
}

/// Extracts the 64-character SHA-256 hex checksum for `asset_name` from SHA256SUMS text.
pub fn parseChecksum(sums_text: []const u8, asset_name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, sums_text, '\n');
    while (it.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r \t");
        if (line.len < 66) continue;
        const hex = line[0..64];
        var is_hex = true;
        for (hex) |ch| {
            if (!std.ascii.isHex(ch)) {
                is_hex = false;
                break;
            }
        }
        if (!is_hex) continue;
        const sep = line[64..66];
        if (!std.mem.eql(u8, sep, "  ") and !std.mem.eql(u8, sep, " *")) continue;
        const file = line[66..];
        if (std.mem.eql(u8, file, asset_name)) {
            return hex;
        }
    }
    return null;
}

/// Matches SHA-256 of `asset_bytes` against `expected_hex`.
pub fn checksumMatches(asset_bytes: []const u8, expected_hex: []const u8) bool {
    if (expected_hex.len != 64) return false;
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(asset_bytes, &digest, .{});
    const got = std.fmt.bytesToHex(digest, .lower);
    for (expected_hex, 0..) |ch, i| {
        if (std.ascii.toLower(ch) != got[i]) return false;
    }
    return true;
}

pub fn decide(in: Inputs) Verdict {
    if (sameRelease(in.running, in.tag)) return .current;
    // Check version order before downloading assets to prevent downgrades.
    if (runningIsNewer(in.running, in.tag)) return .ahead;
    const name = in.asset_name orelse return .unsupported_target;
    const a_url = in.asset_url orelse return .missing_asset;
    if (!trustedGithubUrl(a_url)) return .untrusted_url;
    const s_url = in.sums_url orelse return .missing_checksums;
    if (!trustedGithubUrl(s_url)) return .untrusted_url;
    const bytes = in.asset_bytes orelse return .missing_asset;
    const sums = in.sums_bytes orelse return .missing_checksums;
    const expected_hex = parseChecksum(sums, name) orelse return .checksum_not_found;
    if (!checksumMatches(bytes, expected_hex)) return .checksum_mismatch;
    return .replaced;
}

pub fn formatCurrent(buf: []u8, tool: []const u8, running: []const u8, tag: []const u8) ![]const u8 {
    return std.mem.print(buf, "{s} {s} is current (latest release: {s})", .{ tool, running, tag });
}

/// Message for `.ahead` (distinct from `formatCurrent`: release is behind running build).
pub fn formatAhead(buf: []u8, tool: []const u8, running: []const u8, tag: []const u8) ![]const u8 {
    return std.mem.print(buf, "{s} {s} is newer than the latest release ({s}); not downgrading", .{ tool, running, tag });
}

pub fn formatNewRelease(buf: []u8, tag: []const u8, running: []const u8) ![]const u8 {
    return std.mem.print(buf, "New release: {s} (running {s})", .{ tag, running });
}

pub fn formatInstalled(buf: []u8, tag: []const u8, path: []const u8) ![]const u8 {
    return std.mem.print(buf, "Installed {s} to {s}", .{ tag, path });
}

const RawAsset = struct {
    name: []const u8 = "",
    browser_download_url: []const u8 = "",
};

const RawRelease = struct {
    tag_name: []const u8 = "",
    html_url: []const u8 = "",
    assets: []const RawAsset = &.{},
};

pub fn parseRelease(gpa: std.mem.Allocator, body: []const u8) !Release {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const parsed = std.json.parseFromSlice(RawRelease, a, body, .{ .ignore_unknown_fields = true }) catch
        return error.MalformedRelease;

    if (parsed.value.tag_name.len == 0 or parsed.value.html_url.len == 0) {
        return error.MalformedRelease;
    }

    var list: std.ArrayList(ListedAsset) = .empty;
    for (parsed.value.assets) |asset| {
        if (asset.name.len > 0 and asset.browser_download_url.len > 0) {
            try list.append(a, .{
                .name = asset.name,
                .url = asset.browser_download_url,
            });
        }
    }

    return .{
        .tag = parsed.value.tag_name,
        .page = parsed.value.html_url,
        .assets = try list.toOwnedSlice(a),
        .arena = arena,
    };
}

pub fn assetUrl(rel: Release, name: []const u8) ?[]const u8 {
    for (rel.assets) |asset| {
        if (std.mem.eql(u8, asset.name, name)) return asset.url;
    }
    return null;
}

/// `GITHUB_TOKEN` byte cap (matches `hf.max_token_bytes`).
pub const max_token_bytes: usize = 4096;

/// Builds `Bearer <GITHUB_TOKEN>` or returns null if unset/whitespace-only.
/// Errors on oversized or CR/LF-containing tokens rather than silently falling back
/// to anonymous requests.
pub fn githubBearer(buf: []u8, environ: ?*const std.process.Environ.Map) error{ TokenTooLarge, TokenNotHeaderSafe, NameTooLong }!?[]const u8 {
    const map = environ orelse return null;
    const raw = map.get(token_env) orelse return null;
    const tok = std.mem.trim(u8, raw, " \t\r\n");
    if (tok.len == 0) return null;
    for (tok) |ch| {
        if (ch == '\r' or ch == '\n') return error.TokenNotHeaderSafe;
    }
    if (tok.len > max_token_bytes) return error.TokenTooLarge;
    return std.mem.print(buf, "Bearer {s}", .{tok}) catch error.NameTooLong;
}

/// Maps non-200 GitHub HTTP statuses to actionable errors (401/403 -> `HttpDenied`,
/// 404 -> `HttpNotFound`, 429 -> `HttpRateLimited`, else `HttpStatus`), matching
/// `hf.listingError`/`hf.downloadError` (`src/hf.zig`).
pub fn statusError(status: std.http.Status) error{ HttpDenied, HttpNotFound, HttpRateLimited, HttpStatus } {
    return switch (status) {
        .unauthorized, .forbidden => error.HttpDenied,
        .not_found => error.HttpNotFound,
        .too_many_requests => error.HttpRateLimited,
        else => error.HttpStatus,
    };
}

pub fn fetchUrl(
    io: std.Io,
    gpa: std.mem.Allocator,
    url: []const u8,
    bearer: ?[]const u8,
    environ: ?*const std.process.Environ.Map,
    max_bytes: usize,
) ![]u8 {
    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    if (environ) |env| httpfetch.seedCaBundleFromEnv(io, gpa, &client, env, .{ .nanoseconds = @as(i96, sys.nowSec(io)) * std.time.ns_per_s }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.CaBundleUnreadable,
    };

    var auth_store: [1]std.http.Header = undefined;
    const auth: []const std.http.Header = if (bearer) |b| blk: {
        auth_store[0] = .{ .name = "authorization", .value = b };
        break :blk auth_store[0..1];
    } else &.{};

    const buf = try gpa.alloc(u8, max_bytes);
    errdefer gpa.free(buf);

    var writer = std.Io.Writer.fixed(buf);
    var head_buf: [16 << 10]u8 = undefined;

    const res = httpfetch.fetchWithTimeout(io, &client, .{
        .location = .{ .url = url },
        .headers = .{
            .user_agent = .{ .override = tool_name ++ "/" ++ build_options.version },
        },
        .privileged_headers = auth,
        .redirect_buffer = &head_buf,
        .response_writer = &writer,
    }, assetFetchTimeout(max_bytes)) catch |err| switch (err) {
        error.WriteFailed => if (writer.end >= max_bytes) return error.BodyTooLarge else return error.NetworkError,
        error.Timeout => return error.FetchTimeout,
        else => return error.NetworkError,
    };

    if (res.status != .ok) {
        return statusError(res.status);
    }
    const written = writer.end;
    const out = try gpa.alloc(u8, written);
    @memcpy(out, buf[0..written]);
    gpa.free(buf);
    return out;
}

pub fn replaceVerifiedPath(io: std.Io, dest_path: []const u8, asset_bytes: []const u8) !void {
    var dest_z: [c.PATH_MAX + 1]u8 = undefined;
    const dest_z_slice = try sys.toZ(&dest_z, dest_path);

    var ext_buf: [32]u8 = undefined;
    const ext = std.mem.print(&ext_buf, ".tmp.{d}", .{sys.pidSelf()}) catch return error.NameTooLong;
    var stage_buf: [c.PATH_MAX]u8 = undefined;
    const staged = sys.appendExt(&stage_buf, dest_z_slice, ext) catch return error.NameTooLong;

    // Create exclusively (`O_EXCL | O_NOFOLLOW`) so a pre-planted staged file
    // cannot be truncated or swapped before verify/rename.
    const sfd = sys.open(staged, c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_NOFOLLOW | c.O_NONBLOCK, 0o755);
    if (sfd < 0) return error.WriteFailed;
    defer sys.close(sfd);
    if (c.fchmod(sfd, 0o755) != 0) {
        _ = sys.unlink(staged);
        return error.WriteFailed;
    }
    if (sys.writeAll(sfd, asset_bytes) < 0) {
        _ = sys.unlink(staged);
        return error.WriteFailed;
    }
    if (sys.fsync(sfd) != 0) {
        _ = sys.unlink(staged);
        return error.WriteFailed;
    }
    // Enforce build-time ELF hardening (`verifyHardenedElf`: PIE, full RELRO/BIND_NOW,
    // RW GNU_STACK, no RPATH/RUNPATH) before rename, defending against compromised
    // release artifacts or non-ELF payloads even with matching `SHA256SUMS`.
    const fd = sys.open(staged, c.O_RDONLY | c.O_NOFOLLOW, 0);
    if (fd < 0) {
        _ = sys.unlink(staged);
        return error.UnverifiedElf;
    }
    defer sys.close(fd);
    const file = std.Io.File{ .handle = fd, .flags = .{ .nonblocking = false } };
    elf_check.verifyHardenedElf(io, file) catch {
        _ = sys.unlink(staged);
        return error.UnverifiedElf;
    };

    if (sys.rename(staged, dest_z_slice) != 0) {
        _ = sys.unlink(staged);
        return error.RenameFailed;
    }
}

pub fn replaceExecutable(io: std.Io, gpa: std.mem.Allocator, asset_bytes: []const u8) ![]u8 {
    var exe_buf: [c.PATH_MAX]u8 = undefined;
    const exe = try sys.selfExe(io, &exe_buf);
    try replaceVerifiedPath(io, exe, asset_bytes);
    return try gpa.dupe(u8, exe);
}

test "sameRelease compares tags accurately" {
    try std.testing.expect(sameRelease("0.18.0", "v0.18.0"));
    try std.testing.expect(sameRelease("0.18.0", "0.18.0"));
    try std.testing.expect(!sameRelease("0.18.0", "v0.18.1"));
    try std.testing.expect(!sameRelease("0.18.1", "v0.18.10"));
    try std.testing.expect(!sameRelease("0.18.0", "v0.19.0"));
    // Strip at most one leading `v`.
    try std.testing.expect(!sameRelease("0.18.0", "vv0.18.0"));
}

test "runningIsNewer orders versions, not just compares them" {
    try std.testing.expect(runningIsNewer("0.19.0", "v0.18.0"));
    try std.testing.expect(runningIsNewer("1.0.0", "v0.99.99"));
    try std.testing.expect(runningIsNewer("0.18.10", "v0.18.9"));
    try std.testing.expect(runningIsNewer("0.18.1", "v0.18.0"));
    try std.testing.expect(runningIsNewer("0.18.0", "v0.18.0-rc.1"));
    // Equal or older returns false.
    try std.testing.expect(!runningIsNewer("0.18.0", "v0.18.0"));
    try std.testing.expect(!runningIsNewer("0.18.0", "v0.18.0+build"));
    try std.testing.expect(!runningIsNewer("0.17.9", "v0.18.0"));
    try std.testing.expect(!runningIsNewer("0.18.0", "v0.18.10"));
    // Non-semver inputs return false.
    try std.testing.expect(!runningIsNewer("0.18.0", "nightly"));
    try std.testing.expect(!runningIsNewer("dev", "v0.18.0"));
}

test "releaseAssetName maps architecture and abi to correct asset" {
    try std.testing.expectEqualStrings("modelfs-x86_64-linux-musl", releaseAssetName(.x86_64, .musl).?);
    try std.testing.expectEqualStrings("modelfs-x86_64-linux-musl", releaseAssetName(.x86_64, .gnu).?);
    try std.testing.expectEqualStrings("modelfs-aarch64-linux-gnu", releaseAssetName(.aarch64, .gnu).?);
    try std.testing.expectEqualStrings("modelfs-aarch64-linux-musl", releaseAssetName(.aarch64, .musl).?);
    try std.testing.expect(releaseAssetName(.riscv64, .gnu) == null);
}

test "thisAssetName names the running target's release asset" {
    // Verify target-to-asset mapping stays exact (wrong ABI asset would still pass SHA256SUMS).
    const expected = releaseAssetName(@import("builtin").target.cpu.arch, @import("builtin").target.abi);
    try std.testing.expectEqual(expected, thisAssetName());
    // Supported Linux targets must yield a trusted `modelfs-*` asset URL.
    if (expected) |name| {
        try std.testing.expect(std.mem.startsWith(u8, name, "modelfs-"));
        var url_buf: [256]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "https://github.com/maci0/modelfs/releases/download/v0.0.0/{s}", .{name});
        try std.testing.expect(trustedGithubUrl(url));
    }
}

test "validRepo validates owner/name syntax" {
    try std.testing.expect(validRepo("maci0/modelfs"));
    try std.testing.expect(validRepo("foo-bar/baz_qux"));
    try std.testing.expect(!validRepo("https://github.com/maci0/modelfs"));
    try std.testing.expect(!validRepo("maci0"));
    try std.testing.expect(!validRepo("a/b/c"));
    try std.testing.expect(!validRepo("/modelfs"));
    try std.testing.expect(!validRepo("maci0/"));
    try std.testing.expect(!validRepo("./modelfs"));
    try std.testing.expect(!validRepo("maci0/.."));
    // 100-byte per-part cap is inclusive.
    var part100: [100]u8 = @splat('a');
    try std.testing.expect(validRepo("maci0/" ++ &part100));
    try std.testing.expect(validRepo(&part100 ++ "/modelfs"));
    var part101: [101]u8 = @splat('a');
    try std.testing.expect(!validRepo("maci0/" ++ &part101));
    try std.testing.expect(!validRepo(&part101 ++ "/modelfs"));
}

test "releaseApiUrl formats endpoint" {
    var buf: [128]u8 = undefined;
    const url = try releaseApiUrl(&buf, "maci0/modelfs");
    try std.testing.expectEqualStrings("https://api.github.com/repos/maci0/modelfs/releases/latest", url);
    try std.testing.expectError(error.BadRepo, releaseApiUrl(&buf, "invalid"));
}

test "trustedGithubUrl validates host and scheme" {
    try std.testing.expect(trustedGithubUrl("https://api.github.com/repos/maci0/modelfs/releases/latest"));
    try std.testing.expect(trustedGithubUrl("https://github.com/maci0/modelfs/releases/download/v0.18.0/SHA256SUMS"));
    try std.testing.expect(trustedGithubUrl("https://objects.githubusercontent.com/github-production-release-asset-2e65be/1234"));
    try std.testing.expect(!trustedGithubUrl("http://api.github.com/repos/maci0/modelfs"));
    try std.testing.expect(!trustedGithubUrl("https://github.com.attacker.com/fake"));
    try std.testing.expect(!trustedGithubUrl("https://evil@github.com/fake"));
    try std.testing.expect(!trustedGithubUrl("ftp://github.com/file"));
    // Case-insensitive scheme/host; valid numeric port stripped; invalid ports/chars/empty host fail closed.
    try std.testing.expect(trustedGithubUrl("HTTPS://GitHub.COM/maci0/modelfs"));
    try std.testing.expect(trustedGithubUrl("https://github.com:443/maci0/modelfs"));
    try std.testing.expect(!trustedGithubUrl("https://github.com:abc/maci0/modelfs"));
    try std.testing.expect(!trustedGithubUrl("https://github.com:/maci0/modelfs"));
    try std.testing.expect(!trustedGithubUrl("https://github.com\\evil/maci0/modelfs"));
    try std.testing.expect(!trustedGithubUrl("https://github.com /maci0/modelfs"));
    try std.testing.expect(!trustedGithubUrl("https:///maci0/modelfs"));
}

test "parseChecksum extracts expected checksum line" {
    const sample =
        \\6fbba5989fb5c29547732d963a69cfd60fa43137ed79658eceeb45b925b97c94  modelfs-aarch64-linux-gnu
        \\282fca174c956af78b5e7b98d3359db092043ccdafd3a863ac44a20a7aaa4328  modelfs-aarch64-linux-musl
        \\91d7ed45e20ca953753631f1f18794a267bfe605de031ae4540d6db97cc7311e  modelfs-licenses.tar.gz
        \\951ec8daf1bff678130b40e4fe51722a1e6d1d003005f039bfea97b5a1471261 *modelfs-x86_64-linux-musl
        \\
    ;
    try std.testing.expectEqualStrings(
        "6fbba5989fb5c29547732d963a69cfd60fa43137ed79658eceeb45b925b97c94",
        parseChecksum(sample, "modelfs-aarch64-linux-gnu").?,
    );
    try std.testing.expectEqualStrings(
        "951ec8daf1bff678130b40e4fe51722a1e6d1d003005f039bfea97b5a1471261",
        parseChecksum(sample, "modelfs-x86_64-linux-musl").?,
    );
    try std.testing.expect(parseChecksum(sample, "nonexistent") == null);
    // Boundary cases: CRLF trimmed, short/non-hex digests rejected, exact filename match required.
    try std.testing.expectEqualStrings(
        "6fbba5989fb5c29547732d963a69cfd60fa43137ed79658eceeb45b925b97c94",
        parseChecksum("6fbba5989fb5c29547732d963a69cfd60fa43137ed79658eceeb45b925b97c94  modelfs-aarch64-linux-gnu\r\n", "modelfs-aarch64-linux-gnu").?,
    );
    try std.testing.expect(parseChecksum("abc  modelfs-aarch64-linux-gnu\n", "modelfs-aarch64-linux-gnu") == null);
    try std.testing.expect(parseChecksum("zzba5989fb5c29547732d963a69cfd60fa43137ed79658eceeb45b925b97c94  modelfs-aarch64-linux-gnu\n", "modelfs-aarch64-linux-gnu") == null);
    try std.testing.expect(parseChecksum(sample, "modelfs-aarch64-linux-gnu.bak") == null);
}

test "checksumMatches checks sha256 bytes" {
    const data = "abc";
    // NIST standard test vector sha256("abc"):
    const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const expected_upper = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    try std.testing.expect(checksumMatches(data, expected));
    try std.testing.expect(checksumMatches(data, expected_upper));
    try std.testing.expect(!checksumMatches("wrong", expected));
    // Exact 64-char hex length required.
    try std.testing.expect(!checksumMatches(data, expected[0..63]));
    try std.testing.expect(!checksumMatches(data, expected ++ "0"));
    try std.testing.expect(!checksumMatches(data, "short"));
    try std.testing.expect(!checksumMatches(data, expected[0..63] ++ "g"));
}

test "decide evaluates release inputs correctly" {
    const data = "abc";
    const sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  modelfs-x86_64-linux-musl\n";

    try std.testing.expectEqual(Verdict.current, decide(.{
        .running = "0.18.0",
        .tag = "v0.18.0",
    }));

    try std.testing.expectEqual(Verdict.unsupported_target, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = null,
    }));

    try std.testing.expectEqual(Verdict.missing_asset, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = null,
    }));

    try std.testing.expectEqual(Verdict.untrusted_url, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "http://evil.com/asset",
        .sums_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
        .asset_bytes = data,
        .sums_bytes = sums,
    }));

    try std.testing.expectEqual(Verdict.checksum_mismatch, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-x86_64-linux-musl",
        .sums_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
        .asset_bytes = "tampered bytes",
        .sums_bytes = sums,
    }));

    try std.testing.expectEqual(Verdict.checksum_not_found, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-aarch64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-aarch64-linux-musl",
        .sums_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
        .asset_bytes = data,
        .sums_bytes = sums,
    }));

    try std.testing.expectEqual(Verdict.replaced, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-x86_64-linux-musl",
        .sums_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
        .asset_bytes = data,
        .sums_bytes = sums,
    }));
    // Missing sums URL, untrusted sums URL, missing asset bytes, and missing sums bytes keep distinct verdicts.
    try std.testing.expectEqual(Verdict.missing_checksums, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-x86_64-linux-musl",
    }));
    try std.testing.expectEqual(Verdict.untrusted_url, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-x86_64-linux-musl",
        .sums_url = "http://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
        .asset_bytes = data,
        .sums_bytes = sums,
    }));
    try std.testing.expectEqual(Verdict.missing_asset, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-x86_64-linux-musl",
        .sums_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
        .sums_bytes = sums,
    }));
    try std.testing.expectEqual(Verdict.missing_checksums, decide(.{
        .running = "0.18.0",
        .tag = "v0.19.0",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-x86_64-linux-musl",
        .sums_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
        .asset_bytes = data,
    }));
}

test "decide refuses to downgrade a build ahead of the published release" {
    // Valid/verified inputs still return `.ahead` when running > tag.
    const data = "abc";
    const sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  modelfs-x86_64-linux-musl\n";
    const inputs = [_]struct { running: []const u8, tag: []const u8 }{
        .{ .running = "0.19.0", .tag = "v0.18.0" },
        .{ .running = "0.18.1", .tag = "v0.18.0" },
        .{ .running = "0.18.10", .tag = "v0.18.9" },
        // Prerelease is older than release.
        .{ .running = "0.19.0", .tag = "v0.19.0-rc.1" },
    };
    inline for (inputs) |in| {
        try std.testing.expectEqual(Verdict.ahead, decide(.{
            .running = in.running,
            .tag = in.tag,
            .asset_name = "modelfs-x86_64-linux-musl",
            .asset_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/modelfs-x86_64-linux-musl",
            .sums_url = "https://github.com/maci0/modelfs/releases/download/v0.19.0/SHA256SUMS",
            .asset_bytes = data,
            .sums_bytes = sums,
        }));
    }
    // Unparseable tags fall through to `.replaced`.
    try std.testing.expectEqual(Verdict.replaced, decide(.{
        .running = "0.18.0",
        .tag = "nightly",
        .asset_name = "modelfs-x86_64-linux-musl",
        .asset_url = "https://github.com/maci0/modelfs/releases/download/nightly/modelfs-x86_64-linux-musl",
        .sums_url = "https://github.com/maci0/modelfs/releases/download/nightly/SHA256SUMS",
        .asset_bytes = data,
        .sums_bytes = sums,
    }));
}

test "formatAhead says the release is behind, not that the build is current" {
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings(
        "modelfs 0.19.0 is newer than the latest release (v0.18.0); not downgrading",
        try formatAhead(&buf, tool_name, "0.19.0", "v0.18.0"),
    );
    // Distinct from `formatAhead`.
    try std.testing.expectEqualStrings(
        "modelfs 0.19.0 is current (latest release: v0.19.0)",
        try formatCurrent(&buf, tool_name, "0.19.0", "v0.19.0"),
    );
    // Verify argument order (tag before running; tag before path).
    try std.testing.expectEqualStrings(
        "New release: v0.19.0 (running 0.18.0)",
        try formatNewRelease(&buf, "v0.19.0", "0.18.0"),
    );
    try std.testing.expectEqualStrings(
        "Installed v0.19.0 to /usr/local/bin/modelfs",
        try formatInstalled(&buf, "v0.19.0", "/usr/local/bin/modelfs"),
    );
}

test "parseRelease extracts metadata and assets from json" {
    const json =
        \\{
        \\  "tag_name": "v0.17.0",
        \\  "html_url": "https://github.com/maci0/modelfs/releases/tag/v0.17.0",
        \\  "assets": [
        \\    {
        \\      "name": "modelfs-x86_64-linux-musl",
        \\      "browser_download_url": "https://github.com/maci0/modelfs/releases/download/v0.17.0/modelfs-x86_64-linux-musl"
        \\    },
        \\    {
        \\      "name": "SHA256SUMS",
        \\      "browser_download_url": "https://github.com/maci0/modelfs/releases/download/v0.17.0/SHA256SUMS"
        \\    }
        \\  ]
        \\}
    ;
    var rel = try parseRelease(std.testing.allocator, json);
    defer rel.deinit();

    try std.testing.expectEqualStrings("v0.17.0", rel.tag);
    try std.testing.expectEqualStrings("https://github.com/maci0/modelfs/releases/tag/v0.17.0", rel.page);
    try std.testing.expectEqual(@as(usize, 2), rel.assets.len);
    try std.testing.expectEqualStrings(
        "https://github.com/maci0/modelfs/releases/download/v0.17.0/SHA256SUMS",
        assetUrl(rel, "SHA256SUMS").?,
    );
    try std.testing.expect(assetUrl(rel, "missing") == null);
}

test "githubBearer names a token the request cannot carry" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    var buf: [max_token_bytes + "Bearer ".len]u8 = undefined;

    try std.testing.expect((try githubBearer(&buf, null)) == null);
    try std.testing.expect((try githubBearer(&buf, &environ)) == null);
    try environ.put(token_env, "  \t\r\n");
    try std.testing.expect((try githubBearer(&buf, &environ)) == null);

    try environ.put(token_env, "  ghp_example  ");
    try std.testing.expectEqualStrings("Bearer ghp_example", (try githubBearer(&buf, &environ)).?);

    // Unusable tokens must error rather than degrade to null.
    const over_max: [max_token_bytes + 1]u8 = @splat('x');
    try environ.put(token_env, &over_max);
    try std.testing.expectError(error.TokenTooLarge, githubBearer(&buf, &environ));
    try environ.put(token_env, "ghp_line\nbreak");
    try std.testing.expectError(error.TokenNotHeaderSafe, githubBearer(&buf, &environ));

    // Exact max length succeeds.
    const exact_max: *const [max_token_bytes]u8 = &@as([max_token_bytes]u8, @splat('x'));
    try environ.put(token_env, exact_max);
    try std.testing.expectEqualStrings("Bearer " ++ exact_max, (try githubBearer(&buf, &environ)).?);
}

test "statusError names the refusals an operator can act on" {
    try std.testing.expectEqual(error.HttpDenied, statusError(.unauthorized));
    try std.testing.expectEqual(error.HttpDenied, statusError(.forbidden));
    try std.testing.expectEqual(error.HttpNotFound, statusError(.not_found));
    try std.testing.expectEqual(error.HttpRateLimited, statusError(.too_many_requests));
    // Unclassified errors map to `HttpStatus`.
    try std.testing.expectEqual(error.HttpStatus, statusError(.internal_server_error));
    try std.testing.expectEqual(error.HttpStatus, statusError(.not_implemented));
    try std.testing.expectEqual(error.HttpStatus, statusError(.bad_gateway));
}

test "fetch timeouts scale with the read cap" {
    // 30s base + 1s/MiB cap: 1 MiB -> 31s, 100 MiB -> 130s.
    const small = assetFetchTimeout(max_json_bytes);
    try std.testing.expectEqual(@as(i64, 31_000), @divTrunc(small.duration.raw.nanoseconds, std.time.ns_per_ms));
    const asset = assetFetchTimeout(max_asset_bytes);
    try std.testing.expectEqual(@as(i64, 130_000), @divTrunc(asset.duration.raw.nanoseconds, std.time.ns_per_ms));
    // Absurd cap saturates at the 7-day ceiling, not i64 max.
    const huge = assetFetchTimeout(std.math.maxInt(usize));
    try std.testing.expectEqual(max_fetch_timeout_ms, @divTrunc(huge.duration.raw.nanoseconds, std.time.ns_per_ms));
    // Exact boundary hits `max_fetch_timeout_ms`.
    const at_cap = assetFetchTimeout(@as(usize, @intCast(@divFloor(max_fetch_timeout_ms - fetch_timeout_ms, 1_000))) * 1024 * 1024);
    try std.testing.expectEqual(max_fetch_timeout_ms, @divTrunc(at_cap.duration.raw.nanoseconds, std.time.ns_per_ms));
}

/// Minimal hardened ELF fixture accepted by `verifyHardenedElf` (PIE, RELRO, RW stack, BIND_NOW/DF_1_PIE, no RPATH).
fn hardenedAssetBytes(gpa: std.mem.Allocator) ![]u8 {
    const elf = std.elf;
    var phdrs: std.ArrayList(elf.Elf64.Phdr) = .empty;
    defer phdrs.deinit(gpa);
    try phdrs.append(gpa, .{ .type = elf.PT.GNU_RELRO, .flags = .{ .R = true }, .offset = 0, .vaddr = 0, .paddr = 0, .filesz = 0, .memsz = 0, .@"align" = 1 });
    try phdrs.append(gpa, .{ .type = elf.PT.GNU_STACK, .flags = .{ .R = true, .W = true }, .offset = 0, .vaddr = 0, .paddr = 0, .filesz = 0, .memsz = 0, .@"align" = 16 });
    const phoff: u64 = @sizeOf(elf.Elf64.Ehdr);
    const total_phdrs: u16 = @intCast(phdrs.items.len + 1);
    const dyn_off: u64 = phoff + @as(u64, total_phdrs) * @sizeOf(elf.Elf64.Phdr);
    try phdrs.append(gpa, .{ .type = .DYNAMIC, .flags = .{ .R = true, .W = true }, .offset = dyn_off, .vaddr = dyn_off, .paddr = dyn_off, .filesz = 3 * 16, .memsz = 3 * 16, .@"align" = 8 });
    const dyn_entries = [3][2]u64{ .{ elf.DT_FLAGS, elf.DF_BIND_NOW }, .{ elf.DT_FLAGS_1, elf.DF_1_NOW | elf.DF_1_PIE }, .{ elf.DT_NULL, 0 } };
    const buf = try gpa.alloc(u8, @intCast(dyn_off + 3 * 16));
    @memset(buf, 0);
    const ehdr: elf.Elf64.Ehdr = .{ .ident = .{ .class = .@"64", .data = .@"2LSB", .version = 1, .osabi = .NONE, .abiversion = 0 }, .type = .DYN, .machine = .X86_64, .version = 1, .entry = 0, .phoff = phoff, .shoff = 0, .flags = .{ .int = 0 }, .ehsize = @sizeOf(elf.Elf64.Ehdr), .phentsize = @sizeOf(elf.Elf64.Phdr), .phnum = total_phdrs, .shentsize = 0, .shnum = 0, .shstrndx = 0 };
    @memcpy(buf[0..@sizeOf(elf.Elf64.Ehdr)], std.mem.asBytes(&ehdr));
    var pos: usize = @intCast(phoff);
    for (phdrs.items) |ph| {
        @memcpy(buf[pos..][0..@sizeOf(elf.Elf64.Phdr)], std.mem.asBytes(&ph));
        pos += @sizeOf(elf.Elf64.Phdr);
    }
    for (dyn_entries) |ent| {
        std.mem.writeInt(u64, buf[pos..][0..8], ent[0], .little);
        std.mem.writeInt(u64, buf[pos + 8 ..][0..8], ent[1], .little);
        pos += 16;
    }
    return buf;
}

test "replaceVerifiedPath atomically installs binary with 0755 permissions" {
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&db, "modelfs-replace-bin");
    defer sys.deleteTree(std.testing.io, scratch);
    var pb: [192]u8 = undefined;
    const bin_path = try std.mem.printSentinel(&pb, "{s}/target_bin", .{scratch}, 0);

    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(bin_path, "old_version"));

    const new_bin_data = try hardenedAssetBytes(gpa);
    defer gpa.free(new_bin_data);
    try replaceVerifiedPath(std.testing.io, bin_path, new_bin_data);

    var rbuf: [512]u8 = undefined;
    const read = try sys.readFileBuf(&rbuf, bin_path);
    try std.testing.expectEqualStrings(new_bin_data, read);

    var st: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(bin_path, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o755), st.st_mode & 0o777);
}

test "replaceVerifiedPath refuses non-ELF and script asset bytes" {
    var db: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&db, "modelfs-replace-refuse");
    defer sys.deleteTree(std.testing.io, scratch);
    var pb: [192]u8 = undefined;
    const bin_path = try std.mem.printSentinel(&pb, "{s}/target_bin", .{scratch}, 0);

    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(bin_path, "old_version"));

    try std.testing.expectError(error.UnverifiedElf, replaceVerifiedPath(std.testing.io, bin_path, "#!/bin/sh\necho updated\n"));
    try std.testing.expectError(error.UnverifiedElf, replaceVerifiedPath(std.testing.io, bin_path, "not an elf at all"));

    var rbuf: [64]u8 = undefined;
    const read = try sys.readFileBuf(&rbuf, bin_path);
    try std.testing.expectEqualStrings("old_version", read);
}

test "replaceVerifiedPath refuses a pre-planted staged file" {
    // Pre-existing `<dest>.tmp.<pid>` must fail closed via O_EXCL.
    const io = std.testing.io;
    var ob: [128]u8 = undefined;
    const dir = try sys.scratchDir(&ob, "modelfs-oexcl-stage");
    defer sys.deleteTree(io, dir);
    var dest_buf: [256]u8 = undefined;
    const dest = try std.fmt.bufPrint(&dest_buf, "{s}/modelfs", .{dir});
    var dest_z: [256:0]u8 = undefined;
    const dest_zs = try sys.toZ(&dest_z, dest);
    // Plant target staged path.
    var ext_buf: [32]u8 = undefined;
    const ext = try std.fmt.bufPrint(&ext_buf, ".tmp.{d}", .{sys.pidSelf()});
    var stage_buf: [256]u8 = undefined;
    const staged = try sys.appendExt(&stage_buf, dest_zs, ext);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileExec(staged, "planted"));
    // O_EXCL rejects at open (`WriteFailed`) before ELF verification (`UnverifiedElf`).
    const err = replaceVerifiedPath(io, dest, "x");
    try std.testing.expectError(error.WriteFailed, err);
    // Pre-planted file remains untouched.
    var st: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(staged, &st));
}
