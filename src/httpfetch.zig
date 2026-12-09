//! Timed HTTP fetch leaf shared by `modelfs pull` (`src/hf.zig`) and `modelfs update`
//! (`src/update.zig`); imports no project modules.
const std = @import("std");

/// Runs one HTTP fetch raced against `timeout` on the injected `io` clock; cancels
/// the loser and waits for unwind. Returns the fetch result/error if fetch wins, or
/// `error.Timeout` if the sleep wins. Caller owns `client` for the full call.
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

/// Max redirect hops (matches stdlib `fetch` default of 3).
const max_redirects: usize = 3;

/// Case-insensitive URI scheme check (returns false on parse error).
/// Used to enforce no-downgrade from https to cleartext http on redirects.
pub fn uriSchemeIs(url: []const u8, want: []const u8) bool {
    const uri = std.Uri.parse(url) catch return false;
    return std.ascii.eqlIgnoreCase(uri.scheme, want);
}

/// Fetches with manual redirect handling so `privileged_headers` are emitted on
/// hop 1 only and stripped on every redirect (regardless of host/subdomain; CDN
/// targets are pre-signed). Works around Zig 0.17.1 stdlib issues: `sendHead`
/// never emits `privileged_headers`, and stdlib redirect stripping keeps them on
/// `sameParentDomain` redirects. Payload requests delegate to `client.fetch` with
/// `.unhandled` redirects (unreachable from `hf`/`update` today).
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
    // Hop 1 sends extra + privileged headers; allocates only when both are non-empty.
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
        // Copy Location to front of `scratch` before `req.deinit()` invalidates head slices.
        const loc_copy = scratch[0..location.len];
        @memcpy(loc_copy, location);
        // `resolveInPlace` consumes `loc_copy` from the front of `aux` and advances it.
        var aux: []u8 = scratch;
        const new_uri = cur_uri.resolveInPlace(loc_copy.len, &aux) catch |err| switch (err) {
            error.UnexpectedCharacter => return error.HttpRedirectLocationInvalid,
            error.InvalidFormat => return error.HttpRedirectLocationInvalid,
            error.InvalidPort => return error.HttpRedirectLocationInvalid,
            error.InvalidHostName => return error.HttpRedirectLocationInvalid,
            error.NoSpaceLeft => return error.HttpRedirectLocationOversize,
        };
        // Refuse downgrade from non-http (e.g. https) to cleartext http.
        if (!std.ascii.eqlIgnoreCase(cur_uri.scheme, "http") and
            std.ascii.eqlIgnoreCase(new_uri.scheme, "http"))
        {
            return error.HttpRedirectLocationInvalid;
        }
        // Drop privileged headers on all redirect hops.
        extra = options.extra_headers;
        cur_uri = new_uri;
        scratch = aux;
        continue :cur;
    }
}

test "fetchWithTimeout with no deadline fetches directly" {
    // `.none` bypasses the race and surfaces the direct connection error.
    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer client.deinit();
    var head_buf: [1024]u8 = undefined;
    const res = fetchWithTimeout(std.testing.io, &client, .{
        .location = .{ .url = "http://127.0.0.1:1/unreachable" },
        .redirect_buffer = &head_buf,
    }, .none);
    try std.testing.expectError(error.ConnectionRefused, res);
}

/// Silent loopback server: accepts and sleeps (~2s in 10ms steps) so the race timeout wins.
fn serveSilentHead(server: *std.Io.net.Server, io: std.Io) void {
    const stream = server.accept(io) catch return;
    defer stream.close(io);
    var held: u32 = 0;
    while (held < 200) : (held += 1) {
        std.Io.sleep(io, .fromMilliseconds(10), .awake) catch return;
    }
}

test "fetchWithTimeout reports Timeout when the deadline wins" {
    // Silent server guarantees the 150ms sleep wins over the ~2s close, returning Timeout.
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

/// Server-recorded probe of bearer-token presence across redirect hops (read after join).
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
    // Hop 1 gets 302 to same host; token must ride hop 1 only and be stripped on hop 2
    // (stdlib `client.fetch` would retain it on same-host redirects).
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
