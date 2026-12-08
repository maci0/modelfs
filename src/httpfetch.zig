//! Timed HTTP fetch shared by the two CLI paths that reach a host outside
//! the cluster: `modelfs pull` (src/hf.zig) and `modelfs update`
//! (src/update.zig). Neither path owns the deadline race, so hf does not
//! import update's release logic and update does not import hf's pull
//! logic; both import this leaf, which imports no project module.
const std = @import("std");

/// One HTTP fetch under a wall-clock timeout. The fetch itself takes no
/// timeout, so the call runs as an Io task raced against a sleep on the
/// same injected clock; the loser is canceled, which the fetch connection
/// I/O observes at its next cancelation point. A task whose fetch ignores
/// cancelation still finishes here only after cancel joins it, so the
/// timeout bounds the wait plus one cancelation drain, never less than
/// the fetch needs to unwind. When the fetch wins the race its result
/// (including a real error) is returned unchanged; Timeout is reported
/// only when the sleep wins. The client must outlive the call, which
/// every caller guarantees by owning it for the whole request.
pub fn fetchWithTimeout(
    io: std.Io,
    client: *std.http.Client,
    options: std.http.Client.FetchOptions,
    timeout: std.Io.Timeout,
) !std.http.Client.FetchResult {
    if (timeout == .none) return fetchNoRedirectLeak(client, options);
    const Fetched = struct { res: anyerror!std.http.Client.FetchResult };
    const Outcome = union(enum) { fetched: Fetched, slept: void };
    var buffer: [2]Outcome = undefined;
    var select = std.Io.Select(Outcome).init(io, &buffer);
    select.async(.fetched, struct {
        fn run(c: *std.http.Client, o: std.http.Client.FetchOptions) Fetched {
            return .{ .res = fetchNoRedirectLeak(c, o) };
        }
    }.run, .{ client, options });
    select.async(.slept, struct {
        fn nap(t: std.Io.Timeout, i: std.Io) void {
            t.sleep(i) catch {};
        }
    }.nap, .{ timeout, io });
    const first = select.await() catch |err| {
        select.cancelDiscard();
        return err;
    };
    switch (first) {
        .fetched => |f| {
            select.cancelDiscard();
            return f.res;
        },
        .slept => {
            select.cancelDiscard();
            return error.Timeout;
        },
    }
}

/// Redirect hops followed before giving up, matching the stdlib default
/// (`fetch` follows three when no behavior is named).
const max_redirects: usize = 3;

/// True when `url` parses with the given scheme (case-insensitive).
/// An https first hop never follows a downgrade to http: the hop would
/// cross the network in cleartext and, for `modelfs update`, feed
/// attacker-controlled bytes into the SHA256SUMS-verified install path
/// after a plaintext leg. The privileged-header strip does not cover
/// that downgrade.
pub fn uriSchemeIs(url: []const u8, want: []const u8) bool {
    const uri = std.Uri.parse(url) catch return false;
    return std.ascii.eqlIgnoreCase(uri.scheme, want);
}

/// Perform a fetch without ever letting a privileged header ride a
/// redirect, and actually send it on the first hop. Two stdlib facts
/// force the manual loop:
///
/// - `sendHead` in 0.17.1 never emits `privileged_headers` at all (it is
///   plumbed and stripped on redirect, but no emit loop writes it), so a
///   token passed that way silently never reaches the host and private
///   repos and token-authenticated release checks answer anonymous.
/// - Where the strip does apply, it keeps the header on any same-scheme
///   redirect inside the parent domain (`sameParentDomain`: equal host
///   or a subdomain of it), so `huggingface.co` → `*.huggingface.co`
///   would carry the token to a host these callers never named.
///
/// These two callers need the opposite rule on both counts: the token
/// rides the first request only (as an ordinary extra header, dropped
/// from every redirect hop whatever host it names — the CDN URLs these
/// hosts issue are pre-signed and need none), and no hop after the
/// first carries it. Requests with a payload keep the stdlib
/// `unhandled` behavior, since a bodied redirect cannot be replayed
/// here anyway; no caller sends one. (The payload path therefore keeps
/// the stdlib's never-emitted privileged header — pre-existing, and
/// unreachable from hf/update today.)
fn fetchNoRedirectLeak(
    client: *std.http.Client,
    options: std.http.Client.FetchOptions,
) !std.http.Client.FetchResult {
    const uri = switch (options.location) {
        .url => |u| try std.Uri.parse(u),
        .uri => |u| u,
    };
    const method: std.http.Method = options.method orelse
        if (options.payload != null) .POST else .GET;
    if (options.payload != null) {
        var opts = options;
        opts.redirect_behavior = .unhandled;
        return client.fetch(opts);
    }
    const redirect_buffer: []u8 = options.redirect_buffer orelse
        try client.allocator.alloc(u8, 8 * 1024);
    defer if (options.redirect_buffer == null) client.allocator.free(redirect_buffer);
    var scratch = redirect_buffer;
    var cur_uri = uri;
    var redirects_left: usize = max_redirects;
    // First hop only: extra headers plus the privileged set (the stdlib
    // never emits the latter itself; see above). Both sets are usually
    // disjoint in size — one side empty — and only the both-present case
    // allocates a joined slice for the first request.
    const first_extra: []const std.http.Header = blk: {
        if (options.privileged_headers.len == 0) break :blk options.extra_headers;
        if (options.extra_headers.len == 0) break :blk options.privileged_headers;
        const joined = try client.allocator.alloc(std.http.Header, options.extra_headers.len + options.privileged_headers.len);
        @memcpy(joined[0..options.extra_headers.len], options.extra_headers);
        @memcpy(joined[options.extra_headers.len..], options.privileged_headers);
        break :blk joined;
    };
    defer if (first_extra.ptr != options.extra_headers.ptr and first_extra.ptr != options.privileged_headers.ptr)
        client.allocator.free(first_extra);
    var extra = first_extra;
    cur: while (true) {
        var req = try client.request(method, cur_uri, .{
            .redirect_behavior = .unhandled,
            .headers = options.headers,
            .extra_headers = extra,
            .keep_alive = options.keep_alive,
        });
        defer req.deinit();
        try req.sendBodiless();
        var response = try req.receiveHead(scratch);
        const status = response.head.status;
        if (status.class() != .redirect) {
            const writer = options.response_writer orelse {
                const reader = response.reader(&.{});
                _ = reader.discardRemaining() catch |err| switch (err) {
                    error.ReadFailed => return response.bodyErr().?,
                };
                return .{ .status = status };
            };
            const decompress_buffer: []u8 = switch (response.head.content_encoding) {
                .identity => &.{},
                .zstd => options.decompress_buffer orelse try client.allocator.alloc(u8, std.compress.zstd.default_window_len),
                .deflate, .gzip => options.decompress_buffer orelse try client.allocator.alloc(u8, std.compress.flate.max_window_len),
                .compress => return error.UnsupportedCompressionMethod,
            };
            defer if (options.decompress_buffer == null) client.allocator.free(decompress_buffer);
            var transfer_buffer: [64]u8 = undefined;
            var decompress: std.http.Decompress = undefined;
            const reader = response.readerDecompressing(&transfer_buffer, &decompress, decompress_buffer);
            _ = reader.streamRemaining(writer) catch |err| switch (err) {
                error.ReadFailed => return response.bodyErr().?,
                else => |e| return e,
            };
            return .{ .status = status };
        }
        if (redirects_left == 0) return error.TooManyHttpRedirects;
        redirects_left -= 1;
        const location = response.head.location orelse return error.HttpRedirectLocationMissing;
        if (location.len > scratch.len) return error.HttpRedirectLocationOversize;
        // Copy the target out before the request is torn down: draining
        // the redirect body (what deinit does on a keep-alive connection)
        // invalidates slices into the head buffer. `scratch` stops
        // aliasing the head once the copy lands at its front.
        const loc_copy = scratch[0..location.len];
        @memcpy(loc_copy, location);
        // `resolveInPlace` reads the new text from the front of the aux
        // slice and advances it past what it consumed, so the aux slice
        // starts at the copy, exactly as the stdlib redirect path hands
        // it the buffer its head copy landed in.
        var aux: []u8 = scratch;
        const new_uri = cur_uri.resolveInPlace(loc_copy.len, &aux) catch |err| switch (err) {
            error.UnexpectedCharacter => return error.HttpRedirectLocationInvalid,
            error.InvalidFormat => return error.HttpRedirectLocationInvalid,
            error.InvalidPort => return error.HttpRedirectLocationInvalid,
            error.InvalidHostName => return error.HttpRedirectLocationInvalid,
            error.NoSpaceLeft => return error.HttpRedirectLocationOversize,
        };
        // No-downgrade: an https first hop (`cur_uri` at loop entry for
        // hop 1 is the caller's URL; later hops keep the scheme just
        // checked) never follows a cleartext hop. `want` is the scheme
        // of the URL being redirected from, captured before overwrite.
        if (!std.ascii.eqlIgnoreCase(cur_uri.scheme, "http") and
            std.ascii.eqlIgnoreCase(new_uri.scheme, "http"))
        {
            return error.HttpRedirectLocationInvalid;
        }
        // From here on, no hop carries the token, whatever host it names.
        extra = options.extra_headers;
        cur_uri = new_uri;
        scratch = aux;
        continue :cur;
    }
}

test "fetchWithTimeout with no deadline fetches directly" {
    // The `.none` arm is the only arm reachable without a live server:
    // it must not spawn the race. A fetch with nowhere to go fails fast
    // with its own error, never Timeout, proving the direct path ran.
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer client.deinit();
    var head_buf: [1024]u8 = undefined;
    const res = fetchWithTimeout(std.testing.io, &client, .{
        .location = .{ .url = "http://127.0.0.1:1/unreachable" },
        .redirect_buffer = &head_buf,
    }, .none);
    try std.testing.expectError(error.ConnectionRefused, res);
}

/// A loopback server that accepts and then says nothing: the fetch hangs
/// in its head read until the deadline race cancels it. Holds the socket
/// in short sleeps so the thread always exits promptly after join.
fn serveSilentHead(server: *std.Io.net.Server, io: std.Io) void {
    const stream = server.accept(io) catch return;
    defer stream.close(io);
    var held: u32 = 0;
    while (held < 200) : (held += 1) {
        std.Io.sleep(io, .fromMilliseconds(10), .awake) catch return;
    }
}

test "fetchWithTimeout reports Timeout when the deadline wins" {
    // The deadline arm was previously untested: only the `.none` direct
    // arm had a test, so a regression that dropped the race (or returned
    // the canceled fetch's error instead of Timeout) passed silently.
    // A silent loopback server makes the sleep win deterministically;
    // without the race the fetch would hang ~2s until the server closes
    // and surface a connection error, never Timeout.
    const io = std.testing.io;
    const listen_addr = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
    var server = try listen_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = switch (server.socket.address) {
        .ip4 => |a4| a4.port,
        else => unreachable,
    };
    try std.testing.expect(port > 0);
    const thread = try std.Thread.spawn(.{}, serveSilentHead, .{ &server, io });
    defer thread.join();

    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/hang", .{port});
    var head_buf: [1024]u8 = undefined;
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } };
    try std.testing.expectError(error.Timeout, fetchWithTimeout(io, &client, .{
        .location = .{ .url = url },
        .redirect_buffer = &head_buf,
    }, timeout));
}

/// One loopback redirector's view of a request head: whether the bearer
/// token rode it. Written by the server thread, read after the fetch
/// returns (the join orders the read).
const RedirectProbe = struct {
    first_had_token: bool = false,
    second_had_token: bool = true,
    second_body_seen: bool = false,
};

fn serveRedirectProbe(server: *std.Io.net.Server, io: std.Io, port: u16, probe: *RedirectProbe) void {
    var loc_buf: [128]u8 = undefined;
    const location = std.fmt.bufPrint(&loc_buf, "http://127.0.0.1:{d}/final", .{port}) catch return;
    var n: usize = 0;
    while (n < 2) : (n += 1) {
        const stream = server.accept(io) catch return;
        defer stream.close(io);
        var rbuf: [2048]u8 = undefined;
        var reader = stream.reader(io, &rbuf);
        var head: [2048]u8 = undefined;
        var hn: usize = 0;
        while (hn < head.len and std.mem.indexOf(u8, head[0..hn], "\r\n\r\n") == null) {
            const chunk = reader.interface.peek(1) catch break;
            if (chunk.len == 0) break;
            const take = @min(chunk.len, head.len - hn);
            @memcpy(head[hn..][0..take], chunk[0..take]);
            reader.interface.toss(take);
            hn += take;
        }
        const text = head[0..hn];
        const had_token = std.mem.indexOf(u8, text, "Bearer test-secret") != null;
        var wbuf: [512]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        if (n == 0) {
            probe.first_had_token = had_token;
            var resp_buf: [256]u8 = undefined;
            const resp = std.fmt.bufPrint(&resp_buf, "HTTP/1.1 302 Found\r\nLocation: {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{location}) catch return;
            writer.interface.writeAll(resp) catch {};
            writer.interface.flush() catch {};
        } else {
            probe.second_had_token = had_token;
            probe.second_body_seen = std.mem.indexOf(u8, text, "/final") != null;
            writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody") catch {};
            writer.interface.flush() catch {};
        }
    }
}

test "a redirect hop is followed without the privileged header" {
    // The two shapes these callers actually meet: the first answer
    // redirects (302 with an absolute Location), the second answers 200.
    // The first request must carry the privileged header and the second
    // must not — in a single `client.fetch` the stdlib keeps it because
    // the hosts are equal (or subdomain-related).
    const io = std.testing.io;
    const listen_addr = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
    var server = try listen_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = switch (server.socket.address) {
        .ip4 => |a4| a4.port,
        else => unreachable,
    };
    try std.testing.expect(port > 0);
    var probe = RedirectProbe{};
    const thread = try std.Thread.spawn(.{}, serveRedirectProbe, .{ &server, io, port, &probe });
    defer thread.join();

    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = io };
    defer client.deinit();
    const auth = [_]std.http.Header{.{ .name = "authorization", .value = "Bearer test-secret" }};
    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/start", .{port});
    var body_buf: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&body_buf);
    var head_buf: [16 * 1024]u8 = undefined;
    const res = try fetchWithTimeout(io, &client, .{
        .location = .{ .url = url },
        .privileged_headers = &auth,
        .redirect_buffer = &head_buf,
        .response_writer = &writer,
    }, .none);
    try std.testing.expectEqual(std.http.Status.ok, res.status);
    try std.testing.expectEqualStrings("body", writer.buffered());
    try std.testing.expect(probe.first_had_token);
    try std.testing.expect(!probe.second_had_token);
    try std.testing.expect(probe.second_body_seen);
}

test "uriSchemeIs matches case-insensitively and fails closed" {
    try std.testing.expect(uriSchemeIs("https://github.com/x", "https"));
    try std.testing.expect(uriSchemeIs("HTTPS://github.com/x", "https"));
    try std.testing.expect(!uriSchemeIs("http://github.com/x", "https"));
    try std.testing.expect(!uriSchemeIs("not a url", "https"));
    try std.testing.expect(!uriSchemeIs("/relative", "https"));
}
