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
    if (timeout == .none) return client.fetch(options);
    const Fetched = struct { res: anyerror!std.http.Client.FetchResult };
    const Outcome = union(enum) { fetched: Fetched, slept: void };
    var buffer: [2]Outcome = undefined;
    var select = std.Io.Select(Outcome).init(io, &buffer);
    select.async(.fetched, struct {
        fn run(c: *std.http.Client, o: std.http.Client.FetchOptions) Fetched {
            return .{ .res = c.fetch(o) };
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
