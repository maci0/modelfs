//! Hugging Face model pulls for `modelfs pull`: repo/revision validation,
//! the listing and download endpoints, and the loop that lands a revision's
//! files on the NFS origin. CLI-only, over HTTPS with the platform trust
//! store; the daemon itself never speaks to anything but its peers.
const std = @import("std");
const proto = @import("proto.zig");
const sys = @import("sys.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const httpfetch = @import("httpfetch.zig");

pub const host = "huggingface.co";
pub const default_revision = "main";

/// Wall budget for one listing request. The HTTP client fetch takes no
/// timeout in 0.17.1, so the request runs through the timed fetch in
/// src/httpfetch.zig raced against a sleep on the injected clock. 30 s
/// matches the peer socket timeout (`peer.sock_timeout_ms` in
/// src/peer.zig); the listing is small (capped at `max_listing_bytes`)
/// next to a multi-GiB weight download. File downloads size their own
/// budget from the listed size (`downloadTimeout`), since a flat cap
/// would kill a slow-but-healthy multi-GiB pull.
pub const listing_timeout_ms: i64 = 30_000;
pub const listing_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(listing_timeout_ms), .clock = .awake } };

/// Timeout for one file download: the 30 s listing base grants the
/// connection and headers, then 1 MiB/s of the listed size keeps a large
/// download from owning the CLI indefinitely while tolerating a slow link.
/// The budget saturates at `max_download_timeout_ms`, not at i64 range:
/// `size` is endpoint-declared (TreeItem.size), so an absurd listing
/// (2^64-1) previously produced a ~558,000-year timeout -- effectively no
/// timeout -- instead of merely a generous one. 7 days covers a 604 GiB
/// file at the 1 MiB/s rate; anything larger is declared, not real.
pub const max_download_timeout_ms: i64 = 7 * 24 * 60 * 60 * 1000;
pub fn downloadTimeout(size: u64) std.Io.Timeout {
    const mib = @divTrunc(size, 1024 * 1024);
    // Cap the MiB count, not the milliseconds: at 1 s per MiB the MiB cap
    // is (max - base) / 1000, so base + capped_mib * 1000 lands on the cap.
    const extra_cap_mib: u64 = @intCast(@divTrunc(max_download_timeout_ms - listing_timeout_ms, 1_000));
    const extra = @as(i64, @intCast(@min(mib, extra_cap_mib))) *| 1_000;
    return .{ .duration = .{ .raw = .fromMilliseconds(listing_timeout_ms +| extra), .clock = .awake } };
}

/// Cap on a repo listing. The largest model repos list a few thousand
/// files; 8 MiB of JSON is well past any of them and keeps a broken or
/// hostile endpoint from driving an unbounded allocation.
const max_listing_bytes: usize = 8 << 20;

/// Suffix a download carries until its bytes are complete. A pull that dies
/// mid-file leaves this behind rather than a short file at the real name
/// that a later pull would count as already done.
const partial_ext = ".part";

/// Pulled weights land on the shared origin. 0600, matching the cache's
/// `cache_data_mode`: the origin is the authoritative copy and an NFS
/// export that admits other uids must not hand them out. The mode is
/// fchmod'd onto the fd, so the caller's umask and a leftover 0644 name
/// cannot widen it. Directories stay 0755: the origin is the tree every
/// mount reads, and owner-only directories would hide the weights from
/// the daemon's own peers.
const pull_file_mode: sys.c.mode_t = 0o600;

/// Where the access token comes from. Never a flag: argv is world-readable
/// through /proc/<pid>/cmdline, the same reason `--psk-value` does not
/// exist. `HF_TOKEN` first, then the file `huggingface-cli login` writes.
pub const token_env = "HF_TOKEN";
const home_env = "HF_HOME";
const xdg_cache_env = "XDG_CACHE_HOME";
const token_under_home = "token";
const token_under_cache = ".cache/huggingface/token";
const token_under_xdg_cache = "huggingface/token";

/// Cap on the token file, matching `proto.max_psk_bytes` for the other
/// secret this tree reads off disk. A larger file is a wrong file.
pub const max_token_bytes: usize = 4096;

/// Hugging Face caps ids at 96 characters per part; this bounds the URL
/// buffers rather than restating their rule.
const max_repo_bytes: usize = 200;
const max_revision_bytes: usize = 200;

/// Unreserved characters (RFC 3986). Anything else in a repo file name is
/// percent-encoded before it reaches a URL, so a name holding '?' or '#'
/// cannot end the path early or graft on a query string.
fn unreserved(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or ch == '-' or ch == '.' or ch == '_' or ch == '~';
}

/// Ids and refs are spliced into URLs as written, so they are held to the
/// unreserved set plus the separators their own syntax needs. A repo id or
/// ref outside it is a typo, not something to encode around.
fn idOk(s: []const u8, max: usize, extra: []const u8) bool {
    if (s.len == 0 or s.len > max) return false;
    for (s) |ch| {
        if (unreserved(ch)) continue;
        if (std.mem.findScalar(u8, extra, ch) != null) continue;
        return false;
    }
    return true;
}

/// True when every "/"-separated part is non-empty and is not "." or "..",
/// which a URL-normalizing client would collapse into a different endpoint.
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

/// Percent-encodes `s` byte by byte: every byte outside the unreserved set
/// becomes `%XX`, except `/` when `keep_slash` is set. A revision is a single
/// segment even when it names a ref with slashes in it, so `refs/pr/3` has to
/// reach the API as one `refs%2Fpr%2F3` rather than three path segments; a repo
/// file path keeps `/` as the separator.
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

/// The recursive file listing for one revision: type, path, and size per
/// entry. Caller frees.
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

/// The failure one non-200 answer from this host becomes. 401 and 403 are a
/// credential the API would not take, 404 is a repo or file it does not
/// publish (or will not show an anonymous caller), and 429 is the documented
/// rate limit; those three are what an operator can act on, so they are
/// named rather than collapsed into one status error. Same split
/// `update.statusError` makes of a GitHub answer (src/update.zig), so the
/// two CLI network paths classify an HTTP status identically.
fn listingError(status: std.http.Status) error{ ListingDenied, RepoNotFound, ListingRateLimited, ListingFailed } {
    return switch (status) {
        .unauthorized, .forbidden => error.ListingDenied,
        .not_found => error.RepoNotFound,
        .too_many_requests => error.ListingRateLimited,
        else => error.ListingFailed,
    };
}

/// The same split for a single file download, which is a second request
/// against the same host with the same credential: a `resolve` that answers
/// 401 (token rejected mid-run) or 429 (the anonymous limit the listing
/// already consumed) is not the same operator problem as a truncated
/// transfer, so it keeps its own name instead of becoming DownloadFailed.
/// 404 stays DownloadFailed: a file the listing named and the endpoint will
/// not serve is a pull that cannot be completed, not a mistyped repo.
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

/// The endpoint's LFS object id, gated to 64 hex chars; anything else
/// is treated as untracked rather than compared against as text.
fn listedSha256(item: TreeItem) ?[64]u8 {
    const oid = (item.lfs orelse return null).oid;
    if (oid.len != 64) return null;
    var out: [64]u8 = undefined;
    for (oid, 0..) |c, i| {
        if (!std.ascii.isHex(c)) return null;
        out[i] = std.ascii.toLower(c);
    }
    return out;
}

/// Files in the listing, directories dropped. Every path is endpoint input:
/// one that would escape the destination, name the cluster control dir, or
/// carry control bytes is refused here, before any of it reaches a join
/// against the origin.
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
        var rel_buf: [sys.c.PATH_MAX]u8 = undefined;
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
    // checked, matching sys.joinZ: dest is operator-supplied and path is
    // endpoint input, and the two lengths must not be able to wrap past the
    // bound check below and into the copies.
    const total = std.math.add(usize, dest.len, path.len) catch return error.NameTooLong;
    if (total + 1 > buf.len) return error.NameTooLong;
    @memcpy(buf[0..dest.len], dest);
    buf[dest.len] = '/';
    @memcpy(buf[dest.len + 1 ..][0..path.len], path);
    return buf[0 .. dest.len + 1 + path.len];
}

/// The access token, or null when the host has none configured. Caller
/// frees.
pub fn loadToken(gpa: std.mem.Allocator, environ: *const std.process.Environ.Map) !?[]u8 {
    if (environ.get(token_env)) |raw| {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        // A whitespace-only value counts as unset (fall through to the token
        // file), like every other secret this tree reads.
        if (trimmed.len != 0) {
            // Same wrong-file rule as the token file: past the cap it is not
            // a token, and the bearer buffer below cannot name it anyway.
            if (trimmed.len > max_token_bytes) return error.TokenTooLarge;
            for (trimmed) |ch| {
                if (ch == '\r' or ch == '\n') return error.TokenNotHeaderSafe;
            }
            return try gpa.dupe(u8, trimmed);
        }
    }
    var path_buf: [sys.c.PATH_MAX]u8 = undefined;
    const path = blk: {
        if (environ.get(home_env)) |raw_home| {
            const hf_home = std.mem.trim(u8, raw_home, " \t\r\n");
            if (hf_home.len != 0) break :blk sys.joinZ(&path_buf, hf_home, token_under_home) catch return error.TokenPathTooLong;
        }
        // XDG_CACHE_HOME names the cache root huggingface_hub itself
        // honors; a relative value is invalid per the XDG basedir spec and
        // counts as unset, so it cannot redirect the lookup into cwd.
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
        error.OpenFailed => if (open_errno == sys.c.ENOENT) return null else return error.TokenFileUnreadable,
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

    /// Saturating pulled-bytes tally: `size` is endpoint-declared, so a
    /// plain `+=` panics in safe builds and wraps in ReleaseFast once the
    /// running total passes u64. Saturating at maxInt(u64) keeps the
    /// diagnostic total pinned instead of flipping a huge pull to a small
    /// one (or crashing the CLI after the bytes already landed).
    pub fn addBytes(self: *Report, size: u64) void {
        self.bytes +|= size;
    }

    /// Saturating file counts, same reason as addBytes: a listing is
    /// capped at 8 MiB in bytes but can still name >2^32 entries in
    /// principle, and a plain `+=` would panic/wrap the CLI's JSON total.
    pub fn addPulled(self: *Report) void {
        self.pulled +|= 1;
    }

    pub fn addSkipped(self: *Report) void {
        self.skipped +|= 1;
    }
};

/// Streaming buffers. One request head and one body chunk at a time: a
/// model file is gigabytes and never lands in memory whole.
const head_buffer_bytes: usize = 16 << 10;
const body_buffer_bytes: usize = 1 << 20;

/// Downloads every file of `repo` at `revision` under `origin/dest`, skipping
/// what is already there at the listed size. Returns on the first failure
/// with `report` describing what did land, so a rerun resumes. HTTP-status
/// and short-write failures are not logged here: the caller (cmdPull)
/// reports the one failure line, so this module stays silent on them in
/// every output mode. Local origin failures (mkdir/open) still log.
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
    // The privileged set: `fetchWithTimeout` sends it only on the first
    // request, because a `resolve` URL redirects to a signed CDN host and
    // the token must not follow it there (see `fetchNoRedirectLeak`).
    const auth: []const std.http.Header = if (token) |t| blk: {
        auth_store[0] = .{ .name = "authorization", .value = try std.mem.print(&auth_buf, "Bearer {s}", .{t}) };
        break :blk auth_store[0..1];
    } else &.{};

    const listing_url = try treeUrl(gpa, repo, revision);
    defer gpa.free(listing_url);
    // Fixed bound, not a growing buffer: the cap must hold while the body
    // streams, not only once it has landed, or a broken or hostile endpoint
    // drives an unbounded allocation before any check runs. A body past the
    // bound fails the fixed writer mid-stream as WriteFailed.
    const listing_buf = try gpa.alloc(u8, max_listing_bytes);
    defer gpa.free(listing_buf);
    var listing_writer = std.Io.Writer.fixed(listing_buf);
    const listing_res = httpfetch.fetchWithTimeout(io, client, .{
        .location = .{ .url = listing_url },
        .privileged_headers = auth,
        .response_writer = &listing_writer,
    }, listing_timeout) catch |err| switch (err) {
        // WriteFailed is ambiguous: the fixed writer overflowing is the
        // too-large case, but a connection dropped while the request head
        // was still being sent surfaces the same error. A writer overflow
        // always fills the buffer to exactly its cap; a send failure leaves
        // it short.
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
        var rel_buf: [sys.c.PATH_MAX]u8 = undefined;
        const rel = try joinRel(&rel_buf, dest, entry.path);
        var path_buf: [sys.c.PATH_MAX]u8 = undefined;
        const path = try sys.joinZ(&path_buf, origin, rel);

        var st: sys.c.struct_stat = undefined;
        // lstat, not stat, and only a regular file counts as present: the
        // write side opens O_NOFOLLOW and lands through the .part rename,
        // so a symlink planted at this name is never the file. A stat here
        // would let a planted link of the right length report "already
        // here" and leave a name every O_NOFOLLOW reader then fails on;
        // lstat sees it and the fetch below replaces it.
        if (sys.lstatPath(path, &st) == 0) {
            const regular = (st.st_mode & sys.c.S_IFMT) == sys.c.S_IFREG;
            const have = sys.sizeFromStatSaturating(st.st_size);
            if (regular and have == entry.size) {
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
    const parent = sys.parentOf(rel);
    // "." is parentOf's answer for a name with no directory part: the file
    // lands straight under the origin and there is nothing to create.
    if (!std.mem.eql(u8, parent, ".")) {
        var dir_buf: [sys.c.PATH_MAX]u8 = undefined;
        const dir = try sys.joinZ(&dir_buf, origin, parent);
        const rc = sys.mkdirAll(std.mem.span(dir), 0o755);
        if (rc != 0) {
            std.log.err("cannot create {s} on the origin (errno {d})", .{ parent, -rc });
            return error.MakeDirFailed;
        }
    }

    var part_buf: [sys.c.PATH_MAX]u8 = undefined;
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
    var head_buf: [head_buffer_bytes]u8 = undefined;
    const res = httpfetch.fetchWithTimeout(io, client, .{
        .location = .{ .url = url },
        .privileged_headers = auth,
        .redirect_buffer = &head_buf,
        .response_writer = &file_writer.interface,
    }, downloadTimeout(entry.size)) catch |err| switch (err) {
        error.Timeout => return error.DownloadTimeout,
        else => return error.DownloadFailed,
    };
    if (res.status != .ok) {
        return downloadError(res.status);
    }
    file_writer.interface.flush() catch return error.WriteFailed;
    // The endpoint's `lfs.oid` is the content hash HF itself tracks, so
    // a body whose size matches but whose bytes differ (compromised
    // mirror/CDN, truncated-then-padded transfer) is refused before
    // the rename instead of serving wrong weights as the real name.
    if (entry.sha256) |want| {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var off: u64 = 0;
        while (off < entry.size) {
            const take: usize = @intCast(@min(@as(u64, body_buf.len), entry.size - off));
            const n = sys.preadAll(fd, body_buf[0..take], off);
            if (n != @as(isize, @intCast(take))) return error.DownloadFailed;
            hasher.update(body_buf[0..take]);
            off += take;
        }
        var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        hasher.final(&digest);
        const got = std.fmt.bytesToHex(digest, .lower);
        if (!std.mem.eql(u8, &got, &want)) return error.DownloadFailed;
    }
    // A 200 whose body stopped short (or ran long) must not take the real
    // name: the skip check above compares listed size, so the next run
    // would count the mismatched file as already there -- or serve a
    // truncated model. Compare against the bytes that actually landed.
    var done: sys.c.struct_stat = undefined;
    if (sys.fstat(fd, &done) != 0) return error.WriteFailed;
    const wrote = sys.sizeFromStat(done.st_size) orelse return error.WriteFailed;
    if (wrote != entry.size) {
        return error.DownloadFailed;
    }

    closed = true;
    if (sys.closeWrite(fd) != 0) {
        return error.WriteFailed;
    }
    // Only now does the file take its real name: a pull that dies mid-body
    // must not leave a short file the next run counts as already there.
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

/// stagePartial opens the part path and returns the fd at 0600.
/// O_NOFOLLOW so a symlink staged at the name cannot redirect the
/// download; O_TRUNC because a leftover part from a dead pull is not
/// resumable. O_CREAT's mode is ignored when the name already exists and
/// umask strips bits from a new file, so the fd is fchmod'd: a leftover
/// 0644 part and a permissive umask both end at 0600, and the completing
/// rename keeps that mode. Caller closes (and unlinks on failure).
fn stagePartial(part: [*:0]const u8) !std.c.fd_t {
    const fd = sys.open(part, sys.c.O_CREAT | sys.c.O_WRONLY | sys.c.O_TRUNC | sys.c.O_NOFOLLOW | sys.c.O_NONBLOCK, pull_file_mode);
    if (fd < 0) return error.OpenFailed;
    errdefer sys.close(fd);
    if (sys.c.fchmod(fd, pull_file_mode) != 0) return error.OpenFailed;
    // O_NONBLOCK did its job at open time; the writer expects a blocking
    // fd, and a regular file has nothing to poll for anyway.
    var fst: sys.c.struct_stat = undefined;
    if (sys.fstat(fd, &fst) != 0) return error.OpenFailed;
    if ((fst.st_mode & sys.c.S_IFMT) != sys.c.S_IFREG) return error.NotRegular;
    if (sys.setNonblocking(fd, false) != 0) return error.OpenFailed;
    return fd;
}

test "stagePartial lands a part file at 0600 under a permissive umask and tightens a leftover" {
    var dir_buf: [128]u8 = undefined;
    const origin = try sys.scratchDir(&dir_buf, "modelfs-hf-stage");
    defer sys.deleteTree(std.testing.io, origin);

    var path_buf: [sys.c.PATH_MAX]u8 = undefined;
    const path = try sys.joinZ(&path_buf, origin, "sub/model.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(std.mem.span(path)), 0o755));

    var part_buf: [sys.c.PATH_MAX]u8 = undefined;
    const part = try sys.appendExt(&part_buf, path, partial_ext);
    const saved = sys.c.umask(0);
    defer _ = sys.c.umask(saved);
    const fd = try stagePartial(part);
    sys.close(fd);
    var st: sys.c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(part, &st));
    try std.testing.expectEqual(@as(sys.c.mode_t, 0o600), st.st_mode & 0o777);
    try std.testing.expect((st.st_mode & sys.c.S_IFMT) == sys.c.S_IFREG);

    // A leftover world-readable part from an older pull is tightened on
    // the fd that will be written, not left at whatever mode it had.
    try std.testing.expectEqual(@as(i32, 0), sys.c.chmod(part, 0o644));
    const again = try stagePartial(part);
    sys.close(again);
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(part, &st));
    try std.testing.expectEqual(@as(sys.c.mode_t, 0o600), st.st_mode & 0o777);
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
    // Anything that would change the meaning of the URL it is pasted into.
    try std.testing.expect(!repoOk("owner/name?x=1"));
    try std.testing.expect(!repoOk("owner/name#frag"));
    try std.testing.expect(!repoOk("owner/na me"));
    // A URL-normalizing client collapses these into a different endpoint.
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

    // A name that would otherwise open a query string or cut the path short.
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

    // Endpoint input is a trust boundary: a listing may not write outside
    // the destination or plant a lease file.
    try std.testing.expectError(error.BadEntryPath, parseTree(gpa, "[{\"type\":\"file\",\"path\":\"../escape\",\"size\":1}]", "d"));
    try std.testing.expectError(error.BadEntryPath, parseTree(gpa, "[{\"type\":\"file\",\"path\":\"/abs\",\"size\":1}]", "d"));
    try std.testing.expectError(error.BadEntryPath, parseTree(gpa, "[{\"type\":\"file\",\"path\":\"a\\nb\",\"size\":1}]", "d"));
    // The same name is fine below a destination but not at the origin root,
    // where it would be the cluster control dir.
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
    // Sizes are endpoint-declared u64s: maxInt + 1 must pin at maxInt, not
    // wrap to 0 (ReleaseFast) or panic (safe builds) after the pull landed.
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

    // A whitespace-only value counts as unset, like every other secret this
    // tree reads, so a stray newline in an EnvironmentFile cannot become
    // the token and 401 the whole pull.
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

    // A whitespace-only HF_HOME counts as unset and falls through to HOME.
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

    // XDG_CACHE_HOME outranks HOME/.cache the way huggingface_hub honors
    // it, and a relative value is invalid XDG so it falls through.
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

    // Line breaks inside the token would split HTTP request headers; refuse them.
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
    const path_max: [sys.c.PATH_MAX]u8 = @splat('x');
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

/// parseTree consumes untrusted JSON from the Hugging Face tree API.
/// It must fail closed on malformed JSON or any path escaping the destination /
/// naming cluster control directories, enforce deterministic parsing, and
/// ensure all returned entries are valid origin-relative paths.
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
            var rel_buf: [sys.c.PATH_MAX]u8 = undefined;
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

/// repoOk and revisionOk gate external input before URL interpolation.
/// The harness verifies bounds, character constraints, and that treeUrl /
/// fileUrl never produce malformed or unencoded URLs when inputs pass the gates.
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
    // The listing is the request that decides whether a repo exists and
    // whether the token was accepted, so its statuses are named rather than
    // collapsed. 429 is here for the same reason update.statusError names
    // it: an anonymous pull is exactly the case that runs into the limit.
    try std.testing.expectEqual(error.ListingDenied, listingError(.unauthorized));
    try std.testing.expectEqual(error.ListingDenied, listingError(.forbidden));
    try std.testing.expectEqual(error.RepoNotFound, listingError(.not_found));
    try std.testing.expectEqual(error.ListingRateLimited, listingError(.too_many_requests));
    // Everything else is one reachability failure, as before.
    try std.testing.expectEqual(error.ListingFailed, listingError(.internal_server_error));
    try std.testing.expectEqual(error.ListingFailed, listingError(.bad_gateway));
    try std.testing.expectEqual(error.ListingFailed, listingError(.service_unavailable));
    try std.testing.expectEqual(error.ListingFailed, listingError(.bad_request));
}

test "a per-file download classifies a status like the listing it followed" {
    // Two requests, one host, one credential: a 401 or a 429 on the second
    // is the same operator problem as on the first and keeps the same name.
    // 404 does not: the listing already named the file, so a missing one is
    // a pull that cannot complete, not a mistyped repo.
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
    // Endpoint-declared absurd size saturates at the 7-day cap, not at
    // i64 range (~558,000 years for u64 max): a hostile listing must not
    // turn the per-file timeout into no timeout.
    const huge = downloadTimeout(std.math.maxInt(u64));
    try std.testing.expectEqual(max_download_timeout_ms, @divTrunc(huge.duration.raw.nanoseconds, std.time.ns_per_ms));
    // Exactly at the cap: base + (cap-base)/1000 MiB earns the full cap.
    const at_cap = downloadTimeout(@as(u64, @intCast(@divTrunc(max_download_timeout_ms - listing_timeout_ms, 1000))) * 1024 * 1024);
    try std.testing.expectEqual(max_download_timeout_ms, @divTrunc(at_cap.duration.raw.nanoseconds, std.time.ns_per_ms));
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
