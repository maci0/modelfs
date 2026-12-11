//! Hugging Face model pulls for `modelfs pull`: repo/revision validation, listing
//! and download endpoints, and NFS origin staging. CLI-only over HTTPS with the
//! platform trust store; the mount daemon never contacts external hosts.
const std = @import("std");
const proto = @import("proto.zig");
const sys = @import("sys.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const httpfetch = @import("httpfetch.zig");
const c = @import("c.zig").c;

pub const host = "huggingface.co";
pub const default_revision = "main";

/// Listing wall budget: 30s (matching `peer.sock_timeout_ms` in `src/peer.zig`),
/// enforced via `src/httpfetch.zig` because 0.17.1 `std.http.Client` has no timeout.
/// File downloads scale from listed size via `downloadTimeout`.
pub const listing_timeout_ms: i64 = 30_000;
pub const listing_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(listing_timeout_ms), .clock = .awake } };

/// File download timeout: 30s base + 1s/MiB of endpoint-declared `size`, capped
/// at `max_download_timeout_ms` (7 days, covering ~604 GiB at 1 MiB/s) so absurd
/// listings (`u64` max) cannot disable the timeout.
pub const max_download_timeout_ms: i64 = 7 * 24 * 60 * 60 * 1000;
pub fn downloadTimeout(size: u64) std.Io.Timeout {
    const mib = @divFloor(size, 1024 * 1024);
    // Cap MiB count before multiplying so `base + capped_mib * 1000` hits cap exactly.
    const extra_cap_mib: u64 = @intCast(@divFloor(max_download_timeout_ms - listing_timeout_ms, 1_000));
    const extra = @as(i64, @intCast(@min(mib, extra_cap_mib))) *| 1_000;
    return .{ .duration = .{ .raw = .fromMilliseconds(listing_timeout_ms +| extra), .clock = .awake } };
}

/// Repo listing JSON cap (8 MiB) bounding untrusted endpoint allocations.
const max_listing_bytes: usize = 8 << 20;

/// Staging suffix renamed away on completion so interrupted pulls never look complete.
const partial_ext = ".part";

/// Pulled origin file mode: 0600 (matches `cache_data_mode`), enforced via `fchmod`
/// regardless of umask or pre-existing files. Origin dirs stay 0755 for peer mounts.
const pull_file_mode: c.mode_t = 0o600;

/// Token sources (never CLI flags -- `/proc/<pid>/cmdline` is world-readable):
/// `HF_TOKEN`, else `$HF_HOME/token`, else `$XDG_CACHE_HOME/huggingface/token`,
/// else `$HOME/.cache/huggingface/token`.
pub const token_env = "HF_TOKEN";
const home_env = "HF_HOME";
const xdg_cache_env = "XDG_CACHE_HOME";
const token_under_home = "token";
const token_under_cache = ".cache/huggingface/token";
const token_under_xdg_cache = "huggingface/token";

/// Token file byte cap (matches `proto.max_psk_bytes`).
pub const max_token_bytes: usize = 4096;

/// URL buffer bounds (HF caps ids at 96 chars per part).
const max_repo_bytes: usize = 200;
const max_revision_bytes: usize = 200;

/// RFC 3986 unreserved set; all other path bytes are percent-encoded so `?`/`#` cannot inject URL syntax.
fn unreserved(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or ch == '-' or ch == '.' or ch == '_' or ch == '~';
}

/// Validates URL-interpolated ids/refs against unreserved chars plus `extra`.
fn idOk(s: []const u8, max: usize, extra: []const u8) bool {
    if (s.len == 0 or s.len > max) return false;
    for (s) |ch| {
        if (unreserved(ch)) continue;
        if (std.mem.findScalar(u8, extra, ch) != null) continue;
        return false;
    }
    return true;
}

/// True when every `/`-separated segment is non-empty and not `.` or `..`.
fn segmentsOk(s: []const u8) bool {
    var it = std.mem.splitScalar(u8, s, '/');
    while (it.next()) |seg| {
        if (seg.len == 0) return false;
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

/// `owner/name`, the only shape the model endpoints take.
pub fn repoOk(repo: []const u8) bool {
    if (!idOk(repo, max_repo_bytes, "/")) return false;
    if (!segmentsOk(repo)) return false;
    const slash = std.mem.findScalar(u8, repo, '/') orelse return false;
    return std.mem.findScalarLast(u8, repo, '/').? == slash;
}

/// A branch, a tag, or a commit sha. Branches may hold '/'.
pub fn revisionOk(rev: []const u8) bool {
    if (!idOk(rev, max_revision_bytes, "/")) return false;
    return segmentsOk(rev);
}

/// Percent-encodes bytes outside unreserved (preserving `/` only when `keep_slash`
/// is true; revisions like `refs/pr/3` encode `/` as `%2F` to stay one URL segment).
fn appendEncoded(w: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8, keep_slash: bool) !void {
    const hex = "0123456789ABCDEF";
    for (s) |ch| {
        if (unreserved(ch) or (keep_slash and ch == '/')) {
            try w.append(gpa, ch);
            continue;
        }
        try w.append(gpa, '%');
        try w.append(gpa, hex[ch >> 4]);
        try w.append(gpa, hex[ch & 0xf]);
    }
}

/// Recursive revision listing URL (type, path, size). Caller frees.
fn treeUrl(gpa: std.mem.Allocator, repo: []const u8, revision: []const u8) ![]u8 {
    if (!repoOk(repo)) return error.BadRepo;
    if (!revisionOk(revision)) return error.BadRevision;
    var w: std.ArrayList(u8) = .empty;
    errdefer w.deinit(gpa);
    try w.appendSlice(gpa, "https://" ++ host ++ "/api/models/");
    try w.appendSlice(gpa, repo);
    try w.appendSlice(gpa, "/tree/");
    try appendEncoded(&w, gpa, revision, false);
    try w.appendSlice(gpa, "?recursive=1");
    return w.toOwnedSlice(gpa);
}

/// One file's bytes at that revision. Caller frees.
fn fileUrl(gpa: std.mem.Allocator, repo: []const u8, revision: []const u8, path: []const u8) ![]u8 {
    if (!repoOk(repo)) return error.BadRepo;
    if (!revisionOk(revision)) return error.BadRevision;
    var w: std.ArrayList(u8) = .empty;
    errdefer w.deinit(gpa);
    try w.appendSlice(gpa, "https://" ++ host ++ "/");
    try w.appendSlice(gpa, repo);
    try w.appendSlice(gpa, "/resolve/");
    try appendEncoded(&w, gpa, revision, false);
    try w.append(gpa, '/');
    try appendEncoded(&w, gpa, path, true);
    return w.toOwnedSlice(gpa);
}

pub const Entry = struct { path: []const u8, size: u64, sha256: ?[64]u8 = null };

/// Maps non-200 listing HTTP statuses to actionable errors (401/403 -> `ListingDenied`,
/// 404 -> `RepoNotFound`, 429 -> `ListingRateLimited`, else `ListingFailed`), matching
/// `update.statusError` (`src/update.zig`).
fn listingError(status: std.http.Status) error{ ListingDenied, RepoNotFound, ListingRateLimited, ListingFailed } {
    return switch (status) {
        .unauthorized, .forbidden => error.ListingDenied,
        .not_found => error.RepoNotFound,
        .too_many_requests => error.ListingRateLimited,
        else => error.ListingFailed,
    };
}

/// Maps non-200 download HTTP statuses (401/403 -> `DownloadDenied`, 429 ->
/// `DownloadRateLimited`, 404 and others -> `DownloadFailed`, since listed files
/// missing at resolve are uncompletable pulls, not mistyped repos).
fn downloadError(status: std.http.Status) error{ DownloadDenied, DownloadRateLimited, DownloadFailed } {
    return switch (status) {
        .unauthorized, .forbidden => error.DownloadDenied,
        .too_many_requests => error.DownloadRateLimited,
        else => error.DownloadFailed,
    };
}

pub const Listing = struct {
    entries: []Entry,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *Listing) void {
        self.arena.deinit();
    }
};

const TreeItem = struct {
    type: []const u8 = "",
    path: []const u8 = "",
    size: u64 = 0,
    lfs: ?struct { oid: []const u8 = "" } = null,
};

/// Extracts LFS `oid` if 64 hex chars (lowercased); otherwise null.
fn listedSha256(item: TreeItem) ?[64]u8 {
    const oid = (item.lfs orelse return null).oid;
    if (oid.len != 64) return null;
    var out: [64]u8 = undefined;
    for (oid, 0..) |ch, i| {
        if (!std.ascii.isHex(ch)) return null;
        out[i] = std.ascii.toLower(ch);
    }
    return out;
}

/// Parses repo tree JSON, keeping files only and rejecting any path that escapes
/// `dest`, names `.cluster`, or carries control bytes.
fn parseTree(gpa: std.mem.Allocator, json: []const u8, dest: []const u8) !Listing {
    const parsed = std.json.parseFromSlice([]TreeItem, gpa, json, .{ .ignore_unknown_fields = true }) catch return error.BadListing;
    defer parsed.deinit();

    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    var list: std.ArrayList(Entry) = .empty;
    for (parsed.value) |item| {
        if (!std.mem.eql(u8, item.type, "file")) continue;
        if (!proto.relOk(item.path)) return error.BadEntryPath;
        var rel_buf: [c.PATH_MAX]u8 = undefined;
        const rel = joinRel(&rel_buf, dest, item.path) catch return error.BadEntryPath;
        if (!proto.relOk(rel) or proto.relIsCluster(rel)) return error.BadEntryPath;
        try list.append(a, .{ .path = try a.dupe(u8, item.path), .size = item.size, .sha256 = listedSha256(item) });
    }
    return .{ .entries = try list.toOwnedSlice(a), .arena = arena };
}

/// `dest/path`, or just `path` when the destination is the origin root.
fn joinRel(buf: []u8, dest: []const u8, path: []const u8) ![]const u8 {
    if (dest.len == 0) {
        if (path.len > buf.len) return error.NameTooLong;
        @memcpy(buf[0..path.len], path);
        return buf[0..path.len];
    }
    // Checked add (matching `sys.joinZ`) prevents wrap-around on untrusted lengths.
    const total = std.math.add(usize, dest.len, path.len) catch return error.NameTooLong;
    if (total + 1 > buf.len) return error.NameTooLong;
    @memcpy(buf[0..dest.len], dest);
    buf[dest.len] = '/';
    @memcpy(buf[dest.len + 1 ..][0..path.len], path);
    return buf[0 .. dest.len + 1 + path.len];
}

/// Loads access token (`HF_TOKEN`, then `$HF_HOME/token`, absolute
/// `$XDG_CACHE_HOME/huggingface/token`, `$HOME/.cache/huggingface/token`), or null.
/// Caller frees.
pub fn loadToken(gpa: std.mem.Allocator, environ: *const std.process.Environ.Map) !?[]u8 {
    if (environ.get(token_env)) |raw| {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        // Whitespace-only counts as unset (falls through to token file).
        if (trimmed.len != 0) {
            // Enforce cap matching token file and bearer buffer limit.
            if (trimmed.len > max_token_bytes) return error.TokenTooLarge;
            for (trimmed) |ch| {
                if (ch == '\r' or ch == '\n') return error.TokenNotHeaderSafe;
            }
            return try gpa.dupe(u8, trimmed);
        }
    }
    var path_buf: [c.PATH_MAX]u8 = undefined;
    const path = blk: {
        if (environ.get(home_env)) |raw_home| {
            const hf_home = std.mem.trim(u8, raw_home, " \t\r\n");
            if (hf_home.len != 0) break :blk sys.joinZ(&path_buf, hf_home, token_under_home) catch return error.TokenPathTooLong;
        }
        // Honor `XDG_CACHE_HOME` like `huggingface_hub`; ignore relative paths per XDG spec.
        if (environ.get(xdg_cache_env)) |raw_xdg| {
            const xdg = std.mem.trim(u8, raw_xdg, " \t\r\n");
            if (xdg.len != 0 and xdg[0] == '/') break :blk sys.joinZ(&path_buf, xdg, token_under_xdg_cache) catch return error.TokenPathTooLong;
        }
        const raw_home = environ.get("HOME") orelse return null;
        const home = std.mem.trim(u8, raw_home, " \t\r\n");
        if (home.len == 0) return null;
        break :blk sys.joinZ(&path_buf, home, token_under_cache) catch return error.TokenPathTooLong;
    };
    var open_errno: i32 = 0;
    const blob = sys.readFileAllocOpenErrno(gpa, path, max_token_bytes, &open_errno, null) catch |err| switch (err) {
        error.OpenFailed => if (open_errno == c.ENOENT) return null else return error.TokenFileUnreadable,
        error.FileTooBig => return error.TokenTooLarge,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.TokenFileUnreadable,
    };
    defer {
        std.crypto.secureZero(u8, blob);
        gpa.free(blob);
    }
    const trimmed = std.mem.trim(u8, blob, " \t\r\n");
    if (trimmed.len == 0) return null;
    for (trimmed) |ch| {
        if (ch == '\r' or ch == '\n') return error.TokenNotHeaderSafe;
    }
    return try gpa.dupe(u8, trimmed);
}

pub const Report = struct {
    pulled: u32 = 0,
    skipped: u32 = 0,
    bytes: u64 = 0,

    /// Saturating byte tally (endpoint-declared `size` must not overflow/wrap u64).
    pub fn addBytes(self: *Report, size: u64) void {
        self.bytes +|= size;
    }

    /// Saturating file counts (prevents u32 wrap on large listings).
    pub fn addPulled(self: *Report) void {
        self.pulled +|= 1;
    }

    pub fn addSkipped(self: *Report) void {
        self.skipped +|= 1;
    }
};

/// Streaming head/body buffers (files stream to disk, never buffered whole).
const head_buffer_bytes: usize = 16 << 10;
const body_buffer_bytes: usize = 1 << 20;

/// Downloads `repo@revision` into `origin/dest`, skipping regular files already at
/// listed size; stops on first failure with `report` updated for resume. HTTP and
/// short-write errors return silently (`cmdPull` reports them); local mkdir/open errors log.
pub fn pull(
    gpa: std.mem.Allocator,
    io: std.Io,
    client: *std.http.Client,
    origin: []const u8,
    dest: []const u8,
    repo: []const u8,
    revision: []const u8,
    token: ?[]const u8,
    report: *Report,
) !void {
    var auth_buf: [max_token_bytes + "Bearer ".len]u8 = undefined;
    defer std.crypto.secureZero(u8, &auth_buf);
    var auth_store: [1]std.http.Header = undefined;
    // Sent on hop 1 only; `fetchNoRedirectLeak` strips it before CDN redirects.
    const auth: []const std.http.Header = if (token) |t| blk: {
        auth_store[0] = .{ .name = "authorization", .value = try std.mem.print(&auth_buf, "Bearer {s}", .{t}) };
        break :blk auth_store[0..1];
    } else &.{};

    const listing_url = try treeUrl(gpa, repo, revision);
    defer gpa.free(listing_url);
    // Fixed-size writer caps memory mid-stream; overflow fails with `WriteFailed`.
    const listing_buf = try gpa.alloc(u8, max_listing_bytes);
    defer gpa.free(listing_buf);
    var listing_writer = std.Io.Writer.fixed(listing_buf);
    const listing_res = httpfetch.fetchWithTimeout(io, client, .{
        .location = .{ .url = listing_url },
        .privileged_headers = auth,
        .response_writer = &listing_writer,
    }, listing_timeout) catch |err| switch (err) {
        // Distinguish fixed-writer overflow (`end >= len`) from request send failure.
        error.WriteFailed => {
            if (listing_writer.end >= listing_buf.len) return error.ListingTooLarge;
            return error.ListingFailed;
        },
        error.Timeout => return error.ListingTimeout,
        else => return error.ListingFailed,
    };
    if (listing_res.status != .ok) {
        return listingError(listing_res.status);
    }

    var listing = try parseTree(gpa, listing_writer.buffered(), dest);
    defer listing.deinit();
    if (listing.entries.len == 0) return error.EmptyRevision;

    const body_buf = try gpa.alloc(u8, body_buffer_bytes);
    defer gpa.free(body_buf);

    for (listing.entries) |entry| {
        var rel_buf: [c.PATH_MAX]u8 = undefined;
        const rel = try joinRel(&rel_buf, dest, entry.path);
        var path_buf: [c.PATH_MAX]u8 = undefined;
        const path = try sys.joinZ(&path_buf, origin, rel);

        var st: c.struct_stat = undefined;
        // Use `lstat` and require `S_IFREG`: a planted symlink is never treated as
        // present and gets atomically replaced by `.part` rename below. A rerun
        // skips only when size matches and, for LFS entries, the listed SHA-256
        // also matches the bytes on disk; a same-size corrupt/foreign file is
        // refetched instead of being certified by size alone.
        if (sys.intermediatesOk(origin, rel) == 0 and sys.lstatPath(path, &st) == 0) {
            const regular = (st.st_mode & c.S_IFMT) == c.S_IFREG;
            const have = sys.sizeFromStatSaturating(st.st_size);
            if (regular and have == entry.size and presentMatchesListed(path, entry, body_buf)) {
                report.addSkipped();
                continue;
            }
        }
        try fetchOne(gpa, io, client, origin, rel, path, repo, revision, entry, auth, body_buf);
        report.addPulled();
        report.addBytes(entry.size);
        std.log.info("pulled {s} ({d} bytes)", .{ rel, entry.size });
    }
}

/// True when the file at `path` may be skipped on a rerun: always true without a
/// listed digest (size already matched by the caller); with one, true only when
/// the on-disk SHA-256 equals it. Open/read failures refuse the skip so `fetchOne`
/// refetches (and surfaces any real origin error) instead of trusting the bytes.
// ponytail: full rehash on every verified rerun trades bandwidth for local reads;
// keep size-only skip only when no digest is listed.
fn presentMatchesListed(path: [*:0]const u8, entry: Entry, buf: []u8) bool {
    const want = entry.sha256 orelse return true;
    if (buf.len == 0) return false;
    const fd = sys.open(path, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
    if (fd < 0) return false;
    defer sys.close(fd);
    var fst: c.struct_stat = undefined;
    if (sys.fstat(fd, &fst) != 0) return false;
    if ((fst.st_mode & c.S_IFMT) != c.S_IFREG) return false;
    if (sys.sizeFromStatSaturating(fst.st_size) != entry.size) return false;
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var off: u64 = 0;
    while (off < entry.size) {
        const take: usize = @intCast(@min(@as(u64, buf.len), entry.size - off));
        const n = sys.preadAll(fd, buf[0..take], off);
        if (n != @as(isize, @intCast(take))) return false;
        hasher.update(buf[0..take]);
        off += take;
    }
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    hasher.final(&digest);
    const got = std.fmt.bytesToHex(digest, .lower);
    return std.mem.eql(u8, &got, &want);
}

fn fetchOne(
    gpa: std.mem.Allocator,
    io: std.Io,
    client: *std.http.Client,
    origin: []const u8,
    rel: []const u8,
    path: [*:0]const u8,
    repo: []const u8,
    revision: []const u8,
    entry: Entry,
    auth: []const std.http.Header,
    body_buf: []u8,
) !void {
    // Refuse planted intermediate symlink components under the origin before
    // `mkdirAll`/`.part` open/`rename` below follow them outside `origin`.
    const irc = sys.intermediatesOk(origin, rel);
    if (irc != 0 and irc != -sys.c.ENOENT) {
        std.log.err("refusing symlink intermediate for {s} on the origin (errno {d})", .{ rel, -irc });
        return error.MakeDirFailed;
    }
    const parent = sys.parentOf(rel);
    // Refuse a planted intermediate symlink: `mkdirAll` follows ancestor
    // links and the `.part` open/rename would land outside the origin.
    // A missing parent (`-ENOENT`) is not a refusal: `mkdirAll` creates it.
    const irc = sys.intermediatesOk(origin, rel);
    if (irc != 0 and irc != -c.ENOENT) return error.MakeDirFailed;
    // "." means top-level under `origin`; no parent directory to create.
    if (!std.mem.eql(u8, parent, ".")) {
        var dir_buf: [c.PATH_MAX]u8 = undefined;
        const dir = try sys.joinZ(&dir_buf, origin, parent);
        const rc = sys.mkdirAll(std.mem.span(dir), 0o755);
        if (rc != 0) {
            std.log.err("cannot create {s} on the origin (errno {d})", .{ parent, -rc });
            return error.MakeDirFailed;
        }
    }

    var part_buf: [c.PATH_MAX]u8 = undefined;
    const part = try sys.appendExt(&part_buf, path, partial_ext);
    const fd = try openPartial(rel, part);
    var closed = false;
    errdefer {
        if (!closed) {
            sys.close(fd);
            _ = sys.unlink(part);
        }
    }

    const url = try fileUrl(gpa, repo, revision, entry.path);
    defer gpa.free(url);
    var file_writer = (std.Io.File{ .handle = fd, .flags = .{ .nonblocking = false } }).writerStreaming(io, body_buf);
    // Hash inline while streaming to disk; avoids re-reading the full file from
    // origin storage for SHA-256 verification (a 100 GiB pull previously paid a
    // second full read pass). `Hashed` needs unbuffered output: give it a tiny
    // buffer so `writeSplatHeader` passes chunks straight to the file writer.
    var hash_buf: [512]u8 = undefined;
    var hashed_writer = std.Io.Writer.Hashed(std.crypto.hash.sha2.Sha256).initHasher(&file_writer.interface, std.crypto.hash.sha2.Sha256.init(.{}), &hash_buf);
    var head_buf: [head_buffer_bytes]u8 = undefined;
    const res = httpfetch.fetchWithTimeout(io, client, .{
        .location = .{ .url = url },
        .privileged_headers = auth,
        .redirect_buffer = &head_buf,
        .response_writer = &hashed_writer.writer,
    }, downloadTimeout(entry.size)) catch |err| switch (err) {
        error.Timeout => return error.DownloadTimeout,
        else => return error.DownloadFailed,
    };
    if (res.status != .ok) {
        return downloadError(res.status);
    }
    hashed_writer.writer.flush() catch return error.WriteFailed;
    file_writer.interface.flush() catch return error.WriteFailed;
    // Verify LFS SHA-256 (`lfs.oid`) before rename so corrupted/tampered bytes never publish.
    if (entry.sha256) |want| {
        var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        hashed_writer.hasher.final(&digest);
        const got = std.fmt.bytesToHex(digest, .lower);
        if (!std.mem.eql(u8, &got, &want)) return error.DownloadFailed;
    }
    // Verify landed size matches listed size before publishing.
    var done: c.struct_stat = undefined;
    if (sys.fstat(fd, &done) != 0) return error.WriteFailed;
    const wrote = sys.sizeFromStat(done.st_size) orelse return error.WriteFailed;
    if (wrote != entry.size) {
        return error.DownloadFailed;
    }

    closed = true;
    if (sys.closeWrite(fd) != 0) {
        return error.WriteFailed;
    }
    if (sys.intermediatesOk(origin, rel) != 0) {
        _ = sys.unlink(part);
        return error.RenameFailed;
    }
    // Atomic publish only after size/hash verification and `closeWrite`.
    if (sys.rename(part, path) != 0) {
        return error.RenameFailed;
    }
}

fn openPartial(rel: []const u8, part: [*:0]const u8) !std.c.fd_t {
    return stagePartial(part) catch |err| {
        if (err == error.OpenFailed) {
            std.log.err("cannot open {s}{s} on the origin (errno {d})", .{ rel, partial_ext, -sys.negErrno() });
        }
        return err;
    };
}

test "presentMatchesListed refuses a same-size file with wrong bytes and accepts exact bytes" {
    var dir_buf: [128]u8 = undefined;
    const origin = try sys.scratchDir(&dir_buf, "modelfs-hf-present");
    defer sys.deleteTree(std.testing.io, origin);
    var path_buf: [c.PATH_MAX]u8 = undefined;
    const path = try sys.joinZ(&path_buf, origin, "model.bin");
    const good = "0123456789abcdef0123456789abcdef";
    const bad = "fedcba9876543210fedcba9876543210";
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(good, &digest, .{});
    const want = std.fmt.bytesToHex(digest, .lower);
    var sha: [64]u8 = undefined;
    @memcpy(&sha, &want);
    const entry = Entry{ .path = "model.bin", .size = good.len, .sha256 = sha };
    var buf: [8]u8 = undefined;
    try std.testing.expect(presentMatchesListed(path, .{ .path = "model.bin", .size = good.len }, &buf));
    const fd = try stagePartial(path);
    defer sys.close(fd);
    try std.testing.expect(!presentMatchesListed(path, entry, &buf));
    try std.testing.expectEqual(@as(isize, @intCast(bad.len)), sys.pwriteAll(fd, bad, 0));
    try std.testing.expect(!presentMatchesListed(path, entry, &buf));
    try std.testing.expectEqual(@as(isize, @intCast(good.len)), sys.pwriteAll(fd, good, 0));
    try std.testing.expect(presentMatchesListed(path, entry, &buf));
}

/// Opens `.part` with `O_NOFOLLOW | O_NONBLOCK | O_TRUNC`, enforces 0600 via
/// `fchmod`, verifies `S_IFREG`, and clears `O_NONBLOCK` for streaming writes.
/// Caller closes (and unlinks on failure).
fn stagePartial(part: [*:0]const u8) !std.c.fd_t {
    const fd = sys.open(part, c.O_CREAT | c.O_WRONLY | c.O_TRUNC | c.O_NOFOLLOW | c.O_NONBLOCK, pull_file_mode);
    if (fd < 0) return error.OpenFailed;
    errdefer sys.close(fd);
    if (c.fchmod(fd, pull_file_mode) != 0) return error.OpenFailed;
    // Verify regular file before restoring blocking mode for the writer.
    var fst: c.struct_stat = undefined;
    if (sys.fstat(fd, &fst) != 0) return error.OpenFailed;
    if ((fst.st_mode & c.S_IFMT) != c.S_IFREG) return error.NotRegular;
    if (sys.setNonblocking(fd, false) != 0) return error.OpenFailed;
    return fd;
}

test "stagePartial lands a part file at 0600 under a permissive umask and tightens a leftover" {
    var dir_buf: [128]u8 = undefined;
    const origin = try sys.scratchDir(&dir_buf, "modelfs-hf-stage");
    defer sys.deleteTree(std.testing.io, origin);

    var path_buf: [c.PATH_MAX]u8 = undefined;
    const path = try sys.joinZ(&path_buf, origin, "sub/model.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(std.mem.span(path)), 0o755));

    var part_buf: [c.PATH_MAX]u8 = undefined;
    const part = try sys.appendExt(&part_buf, path, partial_ext);
    const saved = c.umask(0);
    defer _ = c.umask(saved);
    const fd = try stagePartial(part);
    sys.close(fd);
    var st: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(part, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), st.st_mode & 0o777);
    try std.testing.expect((st.st_mode & c.S_IFMT) == c.S_IFREG);

    // Leftover world-readable `.part` is tightened to 0600 on reopen.
    try std.testing.expectEqual(@as(i32, 0), c.chmod(part, 0o644));
    const again = try stagePartial(part);
    sys.close(again);
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(part, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), st.st_mode & 0o777);
}

test "intermediatesOk gate names the pull staging refusal" {
    // `fetchOne` refuses a planted intermediate symlink under the origin
    // before `mkdirAll`/`.part` open follows it; pin the errno mapping via
    // the shared `sys.intermediatesOk` core it calls.
    var dir_buf: [128]u8 = undefined;
    const origin = try sys.scratchDir(&dir_buf, "modelfs-hf-intok");
    defer sys.deleteTree(std.testing.io, origin);
    var zb: [256]u8 = undefined;
    var oz: [256]u8 = undefined;
    const link = try sys.toZ(&oz, try std.mem.print(&zb, "{s}/sub", .{origin}));
    try std.testing.expectEqual(@as(i32, 0), sys.c.symlink("/tmp", link));
    const irc = sys.intermediatesOk(origin, "sub/model.bin");
    try std.testing.expectEqual(@as(i32, -sys.c.ELOOP), irc);
    // Top-level and not-yet-created parents pass the gate (mkdirAll runs next).
    try std.testing.expectEqual(@as(i32, 0), sys.intermediatesOk(origin, "model.bin"));
    try std.testing.expectEqual(@as(i32, -sys.c.ENOENT), sys.intermediatesOk(origin, "fresh/model.bin"));
}

test "revision slashes are encoded as one URL segment" {
    const gpa = std.testing.allocator;
    const tree = try treeUrl(gpa, "a/b", "refs/pr/3");
    defer gpa.free(tree);
    try std.testing.expectEqualStrings("https://huggingface.co/api/models/a/b/tree/refs%2Fpr%2F3?recursive=1", tree);

    const file = try fileUrl(gpa, "a/b", "refs/pr/3", "sub/model.gguf");
    defer gpa.free(file);
    try std.testing.expectEqualStrings("https://huggingface.co/a/b/resolve/refs%2Fpr%2F3/sub/model.gguf", file);
}

test "repo and revision ids take only what goes into a URL as written" {
    try std.testing.expect(repoOk("meta-llama/Llama-3.1-8B"));
    try std.testing.expect(repoOk("a/b"));
    try std.testing.expect(!repoOk("no-slash"));
    try std.testing.expect(!repoOk("/leading"));
    try std.testing.expect(!repoOk("trailing/"));
    try std.testing.expect(!repoOk("too/many/slashes"));
    try std.testing.expect(!repoOk(""));
    // Reject URL syntax-injecting characters.
    try std.testing.expect(!repoOk("owner/name?x=1"));
    try std.testing.expect(!repoOk("owner/name#frag"));
    try std.testing.expect(!repoOk("owner/na me"));
    // Reject dot segments that URL normalization collapses.
    try std.testing.expect(!repoOk("owner/.."));
    try std.testing.expect(!repoOk("owner/."));
    try std.testing.expect(!revisionOk("refs/../main"));
    try std.testing.expect(!revisionOk(".."));

    try std.testing.expect(revisionOk("main"));
    try std.testing.expect(revisionOk("refs/pr/3"));
    try std.testing.expect(revisionOk("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"));
    try std.testing.expect(!revisionOk(""));
    try std.testing.expect(!revisionOk("/main"));
    try std.testing.expect(!revisionOk("main/"));
    try std.testing.expect(!revisionOk("main?x"));
}

test "fileUrl percent-encodes a repo file name and treeUrl asks for the whole tree" {
    const gpa = std.testing.allocator;
    const tree = try treeUrl(gpa, "meta-llama/Llama-3.1-8B", "main");
    defer gpa.free(tree);
    try std.testing.expectEqualStrings(
        "https://huggingface.co/api/models/meta-llama/Llama-3.1-8B/tree/main?recursive=1",
        tree,
    );

    const plain = try fileUrl(gpa, "a/b", "main", "sub/model.gguf");
    defer gpa.free(plain);
    try std.testing.expectEqualStrings("https://huggingface.co/a/b/resolve/main/sub/model.gguf", plain);

    // Percent-encode spaces, `?`, and `#` in file paths.
    const odd = try fileUrl(gpa, "a/b", "main", "we ird/name?x#y.bin");
    defer gpa.free(odd);
    try std.testing.expectEqualStrings("https://huggingface.co/a/b/resolve/main/we%20ird/name%3Fx%23y.bin", odd);

    try std.testing.expectError(error.BadRepo, treeUrl(gpa, "nope", "main"));
    try std.testing.expectError(error.BadRevision, fileUrl(gpa, "a/b", "ma in", "x"));
}

test "parseTree keeps files, drops directories, and refuses an escaping path" {
    const gpa = std.testing.allocator;
    const doc =
        \\[{"type":"directory","path":"sub","size":0},
        \\ {"type":"file","path":"config.json","size":614},
        \\ {"type":"file","path":"sub/model.safetensors","size":16060522496,"lfs":{"size":16060522496}}]
    ;
    var listing = try parseTree(gpa, doc, "meta/llama");
    defer listing.deinit();
    try std.testing.expectEqual(@as(usize, 2), listing.entries.len);
    try std.testing.expectEqualStrings("config.json", listing.entries[0].path);
    try std.testing.expectEqual(@as(u64, 614), listing.entries[0].size);
    try std.testing.expectEqualStrings("sub/model.safetensors", listing.entries[1].path);
    try std.testing.expectEqual(@as(u64, 16060522496), listing.entries[1].size);

    // Untrusted endpoint paths cannot escape `dest` or target `.cluster`.
    try std.testing.expectError(error.BadEntryPath, parseTree(gpa, "[{\"type\":\"file\",\"path\":\"../escape\",\"size\":1}]", "d"));
    try std.testing.expectError(error.BadEntryPath, parseTree(gpa, "[{\"type\":\"file\",\"path\":\"/abs\",\"size\":1}]", "d"));
    try std.testing.expectError(error.BadEntryPath, parseTree(gpa, "[{\"type\":\"file\",\"path\":\"a\\nb\",\"size\":1}]", "d"));
    // `.cluster` is forbidden at origin root, allowed nested under a non-empty `dest`.
    try std.testing.expectError(error.BadEntryPath, parseTree(gpa, "[{\"type\":\"file\",\"path\":\".cluster/x.json\",\"size\":1}]", ""));
    {
        var ok = try parseTree(gpa, "[{\"type\":\"file\",\"path\":\".cluster/x.json\",\"size\":1}]", "d");
        defer ok.deinit();
        try std.testing.expectEqual(@as(usize, 1), ok.entries.len);
    }
    try std.testing.expectError(error.BadListing, parseTree(gpa, "{not json", "d"));
}

test "parseTree carries a well-formed LFS oid and drops a malformed one" {
    const gpa = std.testing.allocator;
    const oid = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    var buf: [256]u8 = undefined;
    const doc = try std.fmt.bufPrint(&buf, "[{{\"type\":\"file\",\"path\":\"m.bin\",\"size\":3,\"lfs\":{{\"oid\":\"{s}\",\"size\":3}}}}]", .{oid});
    var listing = try parseTree(gpa, doc, "");
    defer listing.deinit();
    try std.testing.expectEqual(@as(usize, 1), listing.entries.len);
    try std.testing.expectEqualStrings(oid, &(listing.entries[0].sha256 orelse return error.TestUnexpectedResult));
    var bad = try parseTree(gpa, "[{\"type\":\"file\",\"path\":\"m.bin\",\"size\":3,\"lfs\":{\"oid\":\"zz\",\"size\":3}}]", "");
    defer bad.deinit();
    try std.testing.expect(bad.entries[0].sha256 == null);
    var plain = try parseTree(gpa, "[{\"type\":\"file\",\"path\":\"m.bin\",\"size\":3}]", "");
    defer plain.deinit();
    try std.testing.expect(plain.entries[0].sha256 == null);
}

test "Report.addBytes saturates instead of wrapping endpoint sizes" {
    // Endpoint-declared sizes saturate at `u64` max instead of wrapping/panicking.
    var report: Report = .{};
    report.addBytes(41);
    try std.testing.expectEqual(@as(u64, 41), report.bytes);
    report.bytes = std.math.maxInt(u64) - 5;
    report.addBytes(10);
    try std.testing.expectEqual(std.math.maxInt(u64), report.bytes);
    report.addBytes(1);
    try std.testing.expectEqual(std.math.maxInt(u64), report.bytes);
}

test "joinRel joins under a destination and passes a bare path through" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("d/a/b.bin", try joinRel(&buf, "d", "a/b.bin"));
    try std.testing.expectEqualStrings("a/b.bin", try joinRel(&buf, "", "a/b.bin"));
    var tiny: [4]u8 = undefined;
    try std.testing.expectError(error.NameTooLong, joinRel(&tiny, "dest", "path"));
}

test "loadToken prefers the environment and never needs a flag" {
    const gpa = std.testing.allocator;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    try std.testing.expectEqual(@as(?[]u8, null), try loadToken(gpa, &env));

    try env.put(token_env, "  hf_fromenv \n");
    const from_env = (try loadToken(gpa, &env)).?;
    defer gpa.free(from_env);
    try std.testing.expectEqualStrings("hf_fromenv", from_env);

    // Whitespace-only `HF_TOKEN` counts as unset and falls through to token file.
    try env.put(token_env, "   ");
    var dir_buf: [128]u8 = undefined;
    const home = try sys.scratchDir(&dir_buf, "modelfs-hf-token");
    defer sys.deleteTree(std.testing.io, home);
    var path_buf: [256]u8 = undefined;
    const path = try sys.joinZ(&path_buf, home, token_under_home);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, "hf_fromfile\n"));
    try env.put(home_env, home);
    const from_file = (try loadToken(gpa, &env)).?;
    defer gpa.free(from_file);
    try std.testing.expectEqualStrings("hf_fromfile", from_file);

    // Whitespace-only `HF_HOME` falls through to `HOME`.
    var cache_home_buf: [256]u8 = undefined;
    const cache_path = try sys.joinZ(&cache_home_buf, home, token_under_cache);
    const cache_dir = std.Io.Dir.path.dirname(std.mem.span(cache_path)) orelse return error.TestUnexpectedValue;
    _ = sys.mkdirAll(cache_dir, 0o755);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(cache_path, "hf_from_home_cache\n"));
    try env.put(home_env, "   ");
    try env.put("HOME", home);
    const from_home = (try loadToken(gpa, &env)).?;
    defer gpa.free(from_home);
    try std.testing.expectEqualStrings("hf_from_home_cache", from_home);
    _ = env.orderedRemove("HOME");
    try env.put(home_env, home);

    // Absolute `XDG_CACHE_HOME` outranks `HOME/.cache`; relative falls through.
    var xdg_buf: [256]u8 = undefined;
    const xdg_path = try sys.joinZ(&xdg_buf, home, token_under_xdg_cache);
    const xdg_dir = std.Io.Dir.path.dirname(std.mem.span(xdg_path)) orelse return error.TestUnexpectedValue;
    _ = sys.mkdirAll(xdg_dir, 0o755);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(xdg_path, "hf_from_xdg\n"));
    _ = env.orderedRemove(home_env);
    const xdg_home = try sys.realpathAlloc(std.testing.io, gpa, home);
    defer gpa.free(xdg_home);
    try env.put(xdg_cache_env, xdg_home);
    const from_xdg = (try loadToken(gpa, &env)).?;
    defer gpa.free(from_xdg);
    try std.testing.expectEqualStrings("hf_from_xdg", from_xdg);
    try env.put(xdg_cache_env, "relative/cache");
    try env.put("HOME", home);
    const from_home_rel = (try loadToken(gpa, &env)).?;
    defer gpa.free(from_home_rel);
    try std.testing.expectEqualStrings("hf_from_home_cache", from_home_rel);
    _ = env.orderedRemove(xdg_cache_env);
    _ = env.orderedRemove("HOME");
    try env.put(home_env, home);

    // Interior CR/LF would split HTTP headers; reject.
    try env.put(token_env, "hf_\nfromenv");
    try std.testing.expectError(error.TokenNotHeaderSafe, loadToken(gpa, &env));

    try env.put(token_env, "   ");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, "hf_\r\nfromfile\n"));
    try std.testing.expectError(error.TokenNotHeaderSafe, loadToken(gpa, &env));
}

test "loadToken distinguishes missing files from invalid token configuration" {
    const gpa = std.testing.allocator;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var dir_buf: [128]u8 = undefined;
    const home = try sys.scratchDir(&dir_buf, "modelfs-hf-token-errors");
    defer sys.deleteTree(std.testing.io, home);
    try env.put(home_env, home);
    try std.testing.expectEqual(@as(?[]u8, null), try loadToken(gpa, &env));

    var path_buf: [256]u8 = undefined;
    const path = try sys.joinZ(&path_buf, home, token_under_home);
    const over_max: [max_token_bytes + 1]u8 = @splat('x');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, &over_max));
    try std.testing.expectError(error.TokenTooLarge, loadToken(gpa, &env));

    try env.put(token_env, "hf_override");
    const override = (try loadToken(gpa, &env)).?;
    defer gpa.free(override);
    try std.testing.expectEqualStrings("hf_override", override);
    _ = env.orderedRemove(token_env);

    const exact_max: [max_token_bytes]u8 = @splat('x');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, &exact_max));
    const maximum = (try loadToken(gpa, &env)).?;
    defer gpa.free(maximum);
    try std.testing.expectEqualStrings(&exact_max, maximum);

    try env.put(home_env, std.mem.span(path));
    try std.testing.expectError(error.TokenFileUnreadable, loadToken(gpa, &env));
    const path_max: [c.PATH_MAX]u8 = @splat('x');
    try env.put(home_env, &path_max);
    try std.testing.expectError(error.TokenPathTooLong, loadToken(gpa, &env));
    _ = env.orderedRemove(home_env);
    try env.put("HOME", &path_max);
    try std.testing.expectError(error.TokenPathTooLong, loadToken(gpa, &env));
}

test "loadToken propagates token file allocation failures" {
    const gpa = std.testing.allocator;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var dir_buf: [128]u8 = undefined;
    const home = try sys.scratchDir(&dir_buf, "modelfs-hf-token-oom");
    defer sys.deleteTree(std.testing.io, home);
    var path_buf: [256]u8 = undefined;
    const path = try sys.joinZ(&path_buf, home, token_under_home);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, "hf_fromfile\n"));
    try env.put(home_env, home);

    const Runner = struct {
        fn run(allocator: std.mem.Allocator, environ: *const std.process.Environ.Map) !void {
            const token = (try loadToken(allocator, environ)) orelse return error.TestUnexpectedResult;
            defer allocator.free(token);
            try std.testing.expectEqualStrings("hf_fromfile", token);
        }
    };
    try std.testing.checkAllAllocationFailures(gpa, Runner.run, .{&env});
}

const seed_tree_ok = fuzzcorpus.entry(
    \\[{"type":"directory","path":"sub","size":0},
    \\ {"type":"file","path":"config.json","size":614},
    \\ {"type":"file","path":"sub/model.safetensors","size":16060522496,"lfs":{"size":16060522496}}]
);
const seed_tree_empty = fuzzcorpus.entry("[]");
const seed_tree_escape = fuzzcorpus.entry("[{\"type\":\"file\",\"path\":\"../escape.bin\",\"size\":1}]");
const seed_tree_abs = fuzzcorpus.entry("[{\"type\":\"file\",\"path\":\"/abs.bin\",\"size\":1}]");
const seed_tree_cluster = fuzzcorpus.entry("[{\"type\":\"file\",\"path\":\".cluster/lease.json\",\"size\":1}]");
const seed_tree_control = fuzzcorpus.entry("[{\"type\":\"file\",\"path\":\"a\\nb\",\"size\":1}]");
const seed_tree_bad_json = fuzzcorpus.entry("{not json");
const seed_tree_truncated = fuzzcorpus.entry("[{\"type\":\"file\",\"path\":\"m");
const seed_tree_dir_only = fuzzcorpus.entry("[{\"type\":\"directory\",\"path\":\"dir\",\"size\":0}]");
const seed_tree_extra_fields = fuzzcorpus.entry("[{\"type\":\"file\",\"path\":\"model.gguf\",\"size\":1024,\"oid\":\"abcdef\",\"lfs\":{\"size\":1024}}]");
const seed_tree_unicode = fuzzcorpus.entry("[{\"type\":\"file\",\"path\":\"模型/model.bin\",\"size\":2048}]");

const fuzz_tree_corpus = [_][]const u8{
    &seed_tree_ok,
    &seed_tree_empty,
    &seed_tree_escape,
    &seed_tree_abs,
    &seed_tree_cluster,
    &seed_tree_control,
    &seed_tree_bad_json,
    &seed_tree_truncated,
    &seed_tree_dir_only,
    &seed_tree_extra_fields,
    &seed_tree_unicode,
};

/// Fuzzes `parseTree` on untrusted HF JSON: fail-closed, deterministic, and every
/// accepted path is origin-relative and non-`.cluster`.
fn fuzzTreeParseOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var doc_buf: [2048]u8 = undefined;
    const json = doc_buf[0..smith.slice(&doc_buf)];

    // 1. Parse against empty destination (origin root: .cluster/ is forbidden)
    if (parseTree(gpa, json, "")) |root_listing| {
        var mut_root = root_listing;
        defer mut_root.deinit();

        for (mut_root.entries) |item| {
            try std.testing.expect(proto.relOk(item.path));
            try std.testing.expect(!proto.relIsCluster(item.path));
        }

        // Determinism: parsing again produces identical entries
        var again = try parseTree(gpa, json, "");
        defer again.deinit();
        try std.testing.expectEqual(mut_root.entries.len, again.entries.len);
        for (mut_root.entries, again.entries) |a, b| {
            try std.testing.expectEqualStrings(a.path, b.path);
            try std.testing.expectEqual(a.size, b.size);
        }
    } else |_| {}

    // 2. Parse against nested destination
    if (parseTree(gpa, json, "models/dest")) |dest_listing| {
        var mut_dest = dest_listing;
        defer mut_dest.deinit();

        for (mut_dest.entries) |item| {
            try std.testing.expect(proto.relOk(item.path));
            var rel_buf: [c.PATH_MAX]u8 = undefined;
            const rel = try joinRel(&rel_buf, "models/dest", item.path);
            try std.testing.expect(proto.relOk(rel));
            try std.testing.expect(!proto.relIsCluster(rel));
        }

        var again_dest = try parseTree(gpa, json, "models/dest");
        defer again_dest.deinit();
        try std.testing.expectEqual(mut_dest.entries.len, again_dest.entries.len);
        for (mut_dest.entries, again_dest.entries) |a, b| {
            try std.testing.expectEqualStrings(a.path, b.path);
            try std.testing.expectEqual(a.size, b.size);
        }
    } else |_| {}
}

test "fuzz parseTree fails closed and enforces path safety" {
    try std.testing.fuzz({}, fuzzTreeParseOne, .{ .corpus = &fuzz_tree_corpus });
}

const seed_repo_ok = fuzzcorpus.entry("meta-llama/Llama-3.1-8B");
const seed_repo_simple = fuzzcorpus.entry("owner/model");
const seed_repo_no_slash = fuzzcorpus.entry("no-slash");
const seed_repo_multi_slash = fuzzcorpus.entry("a/b/c");
const seed_repo_dotdot = fuzzcorpus.entry("owner/..");
const seed_repo_dot = fuzzcorpus.entry("owner/.");
const seed_repo_query = fuzzcorpus.entry("owner/name?x=1");
const seed_repo_hash = fuzzcorpus.entry("owner/name#frag");
const seed_repo_space = fuzzcorpus.entry("owner/na me");
const seed_repo_empty = fuzzcorpus.entry("");
const seed_rev_branch = fuzzcorpus.entry("refs/pr/3");
const seed_rev_sha = fuzzcorpus.entry("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0");
const seed_rev_dotdot = fuzzcorpus.entry("refs/../main");

const fuzz_url_corpus = [_][]const u8{
    &seed_repo_ok,
    &seed_repo_simple,
    &seed_repo_no_slash,
    &seed_repo_multi_slash,
    &seed_repo_dotdot,
    &seed_repo_dot,
    &seed_repo_query,
    &seed_repo_hash,
    &seed_repo_space,
    &seed_repo_empty,
    &seed_rev_branch,
    &seed_rev_sha,
    &seed_rev_dotdot,
};

/// Fuzzes `repoOk`/`revisionOk` gates and verifies `treeUrl`/`fileUrl` encoding invariants.
fn fuzzUrlGenOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var buf: [256]u8 = undefined;
    const s = buf[0..smith.slice(&buf)];

    const is_repo = repoOk(s);
    if (is_repo) {
        try std.testing.expect(s.len > 0 and s.len <= max_repo_bytes);
        const slash = std.mem.findScalar(u8, s, '/').?;
        try std.testing.expect(std.mem.findScalarLast(u8, s, '/').? == slash);
        try std.testing.expect(slash > 0 and slash < s.len - 1);
        for (s) |ch| {
            try std.testing.expect(unreserved(ch) or ch == '/');
        }
    }

    const is_rev = revisionOk(s);
    if (is_rev) {
        try std.testing.expect(s.len > 0 and s.len <= max_revision_bytes);
        for (s) |ch| {
            try std.testing.expect(unreserved(ch) or ch == '/');
        }
    }

    if (is_repo and is_rev) {
        const turl = try treeUrl(gpa, s, s);
        defer gpa.free(turl);
        try std.testing.expect(std.mem.startsWith(u8, turl, "https://" ++ host ++ "/api/models/"));
        try std.testing.expect(std.mem.endsWith(u8, turl, "?recursive=1"));

        const furl = try fileUrl(gpa, s, s, "model.gguf");
        defer gpa.free(furl);
        try std.testing.expect(std.mem.startsWith(u8, furl, "https://" ++ host ++ "/"));
        try std.testing.expect(std.mem.find(u8, furl, "/resolve/") != null);
    } else {
        if (!is_repo) {
            try std.testing.expectError(error.BadRepo, treeUrl(gpa, s, "main"));
            try std.testing.expectError(error.BadRepo, fileUrl(gpa, s, "main", "model.gguf"));
        }
        if (!is_rev) {
            try std.testing.expectError(error.BadRevision, treeUrl(gpa, "owner/name", s));
            try std.testing.expectError(error.BadRevision, fileUrl(gpa, "owner/name", s, "model.gguf"));
        }
    }

    if (is_repo) {
        const encoded_furl = try fileUrl(gpa, s, "main", s);
        defer gpa.free(encoded_furl);
        const resolve_idx = std.mem.find(u8, encoded_furl, "/resolve/main/").?;
        const path_part = encoded_furl[resolve_idx + "/resolve/main/".len ..];
        var i: usize = 0;
        while (i < path_part.len) {
            const ch = path_part[i];
            if (unreserved(ch) or ch == '/') {
                i += 1;
            } else if (ch == '%') {
                try std.testing.expect(i + 2 < path_part.len);
                _ = try std.fmt.parseInt(u8, path_part[i + 1 .. i + 3], 16);
                i += 3;
            } else {
                try std.testing.expect(false);
            }
        }
    }
}

test "fuzz repo and revision validation gates URL construction" {
    try std.testing.fuzz({}, fuzzUrlGenOne, .{ .corpus = &fuzz_url_corpus });
}

test "a non-200 answer is classified into the three refusals an operator can act on" {
    // Actionable listing errors (401/403, 404, 429) stay distinct like `update.statusError`.
    try std.testing.expectEqual(error.ListingDenied, listingError(.unauthorized));
    try std.testing.expectEqual(error.ListingDenied, listingError(.forbidden));
    try std.testing.expectEqual(error.RepoNotFound, listingError(.not_found));
    try std.testing.expectEqual(error.ListingRateLimited, listingError(.too_many_requests));
    // Other statuses collapse to `ListingFailed`.
    try std.testing.expectEqual(error.ListingFailed, listingError(.internal_server_error));
    try std.testing.expectEqual(error.ListingFailed, listingError(.bad_gateway));
    try std.testing.expectEqual(error.ListingFailed, listingError(.service_unavailable));
    try std.testing.expectEqual(error.ListingFailed, listingError(.bad_request));
}

test "a per-file download classifies a status like the listing it followed" {
    // 401/403 and 429 stay distinct; 404 on a listed file is `DownloadFailed`.
    try std.testing.expectEqual(error.DownloadDenied, downloadError(.unauthorized));
    try std.testing.expectEqual(error.DownloadDenied, downloadError(.forbidden));
    try std.testing.expectEqual(error.DownloadRateLimited, downloadError(.too_many_requests));
    try std.testing.expectEqual(error.DownloadFailed, downloadError(.not_found));
    try std.testing.expectEqual(error.DownloadFailed, downloadError(.internal_server_error));
    try std.testing.expectEqual(error.DownloadFailed, downloadError(.bad_gateway));
}

test "download timeout scales with the listed size" {
    const small = downloadTimeout(1024);
    try std.testing.expectEqual(@as(i64, 30_000), @divTrunc(small.duration.raw.nanoseconds, std.time.ns_per_ms));
    const big = downloadTimeout(2 << 30);
    try std.testing.expectEqual(@as(i64, 30_000 + 2048 * 1_000), @divTrunc(big.duration.raw.nanoseconds, std.time.ns_per_ms));
    // Absurd endpoint size saturates at the 7-day cap, not i64 max.
    const huge = downloadTimeout(std.math.maxInt(u64));
    try std.testing.expectEqual(max_download_timeout_ms, @divTrunc(huge.duration.raw.nanoseconds, std.time.ns_per_ms));
    // Exact boundary hits `max_download_timeout_ms`.
    const at_cap = downloadTimeout(@as(u64, @intCast(@divFloor(max_download_timeout_ms - listing_timeout_ms, 1000))) * 1024 * 1024);
    try std.testing.expectEqual(max_download_timeout_ms, @divTrunc(at_cap.duration.raw.nanoseconds, std.time.ns_per_ms));
}

test "inline hashed writer digests exactly the streamed bytes" {
    // `fetchOne` hashes via `Writer.Hashed` while writing to disk (no re-read).
    // Pin that the chain digests the full payload across multiple writes,
    // including a write larger than the hash buffer.
    var sink_buf: [8192]u8 = undefined;
    var sink = std.Io.Writer.fixed(&sink_buf);
    var hash_buf: [512]u8 = undefined;
    var hashed = std.Io.Writer.Hashed(std.crypto.hash.sha2.Sha256).initHasher(&sink, std.crypto.hash.sha2.Sha256.init(.{}), &hash_buf);
    const pattern = "modelfs-pull-inline-hash-0123456789abcdef";
    try hashed.writer.writeAll(pattern);
    try hashed.writer.writeAll(pattern);
    var big: [4096]u8 = undefined;
    @memset(&big, 'x');
    try hashed.writer.writeAll(&big);
    try hashed.writer.flush();
    try sink.flush();
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    hashed.hasher.final(&digest);
    var want_hasher = std.crypto.hash.sha2.Sha256.init(.{});
    want_hasher.update(pattern);
    want_hasher.update(pattern);
    want_hasher.update(&big);
    var want: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    want_hasher.final(&want);
    try std.testing.expectEqual(want, digest);
    // Sink received byte-identical payload (hashing must not drop or reorder).
    try std.testing.expectEqual(@as(usize, pattern.len * 2 + big.len), sink.end);
    try std.testing.expectEqualStrings(pattern, sink_buf[0..pattern.len]);
    try std.testing.expectEqualStrings(pattern, sink_buf[pattern.len .. pattern.len * 2]);
    for (sink_buf[pattern.len * 2 .. pattern.len * 2 + big.len]) |b| try std.testing.expectEqual(@as(u8, 'x'), b);
}

test "Report counts saturate instead of wrapping" {
    var report: Report = .{ .pulled = std.math.maxInt(u32), .skipped = std.math.maxInt(u32), .bytes = std.math.maxInt(u64) };
    report.addPulled();
    report.addSkipped();
    report.addBytes(1);
    try std.testing.expectEqual(std.math.maxInt(u32), report.pulled);
    try std.testing.expectEqual(std.math.maxInt(u32), report.skipped);
    try std.testing.expectEqual(std.math.maxInt(u64), report.bytes);
}
