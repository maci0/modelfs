//! CLI entry point: argument parsing, command dispatch (mount/status/peers/
//! pin/unpin/verify/dupes/config/pull/update/schema, plus help and version), and
//! mount wiring into State.init / fuse_fs.run.
const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");

/// The effective log ceiling, moved by MODELFS_LOG (parseArgs) before any
/// command runs. Default info keeps the steady-state daemon quiet while the
/// mount/tick/pin lines stay answerable from the journal.
var active_log_level: std.log.Level = .info;

pub const std_options: std.Options = .{
    // The compile-time gate stays fully open so every level reaches
    // logFilter; the runtime ceiling above decides what actually prints.
    // Without the indirection, raising or lowering verbosity would need a
    // rebuild instead of an environment variable.
    .log_level = .debug,
    .logFn = logFilter,
};

fn logFilter(
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    if (@backingInt(level) > @backingInt(active_log_level)) return;
    std.log.defaultLog(level, scope, format, args);
}

const piece = @import("piece.zig");
const proto = @import("proto.zig");
const sys = @import("sys.zig");
const store_mod = @import("store.zig");
const discover = @import("discover.zig");
const fuse_fs = @import("fuse_fs.zig");
const cull = @import("cull.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const handover = @import("handover.zig");
const hf = @import("hf.zig");
const update_mod = @import("update.zig");
const clispec = @import("clispec.zig");

const usage =
    \\modelfs: POSIX mount for model files. Local NVMe, then peers, then NFS.
    \\
    \\Usage:
    \\  modelfs mount <dir> --origin PATH [options]
    \\  modelfs status [--cache PATH]
    \\  modelfs peers --origin PATH
    \\  modelfs pin <relpath> --origin PATH [--cache PATH]
    \\  modelfs pins [--cache PATH]
    \\  modelfs unpin <relpath> --origin PATH [--cache PATH]
    \\  modelfs verify <relpath> --origin PATH [--cache PATH]
    \\  modelfs dupes <relpath>... --origin PATH
    \\  modelfs dupes --all --origin PATH
    \\  modelfs pull <owner/repo> --origin PATH [--revision REF] [--dest REL]
    \\  modelfs update [--check] [--repo owner/name] [--reload] [--cache PATH]
    \\  modelfs config [mount options]
    \\  modelfs schema [command]
    \\  modelfs version
    \\  modelfs help [command]
    \\
    \\config prints the knobs a mount would run with, one per line as
    \\"key = value (source)", where source is the flag, the variable, or
    \\(default). The inline PSK is reported as set, never printed. It takes
    \\the mount options, so a value can be checked before it is committed
    \\to, and it touches neither the daemon nor the origin.
    \\
    \\verify checks cached pieces against trusted hashes and clears mismatched
    \\cache marks so later reads refill them. Mismatches exit 1, even after
    \\clearing. Exit 0 can mean nothing was checked: inspect the piece count
    \\in the summary. Pieces without trusted hashes are skipped.
    \\
    \\mount options:
    \\  --origin PATH         Existing NFS/dir origin (required). Writes go here.
    \\  --cache PATH          Local piece cache (default /var/cache/modelfs)
    \\  --id NAME             Override node id (default: short hostname)
    \\  --listen [IP:]PORT    Peer HTTP port (default {d}, 1-65535); binds all interfaces
    \\  --advertise ADDRS     Lease addresses IP[:PORT], comma separated, repeatable
    \\                        (replaces auto-detect; a defaulted port follows
    \\                        --listen; default: every local IPv4 except
    \\                        loopback and 169.254; none -> 127.0.0.1;
    \\                        0.0.0.0 and 255.255.255.255 are refused)
    \\  --psk FILE            Shared secret file (default /etc/modelfs.psk, mode 0600)
    \\  --seed HOST[:PORT]    Peer seed while origin/.cluster has no live lease; repeatable
    \\  --piece SIZE          Piece size (default 8M); positive multiple of the
    \\                        cache filesystem block size
    \\  --direct-io           FUSE direct_io (default; skips kernel cache)
    \\  --kernel-cache        Allow kernel page cache (uses UMA RAM, can OOM)
    \\  --brun N              Stop culling above N% free (default 10)
    \\  --bcull N             Start culling at N% free (default 7)
    \\  --bstop N             Cull hard below N% free (default 3)
    \\  --allow-other         -o allow_other (needs user_allow_other)
    \\  --detach              Background after mount
    \\  -f, --foreground      Stay in the foreground (default)
    \\
    \\pull options:
    \\  --revision REF        Hugging Face branch, tag, or commit (default main)
    \\  --dest REL            Where under --origin the files land (default: the
    \\                        repo id, so owner/repo lands at origin/owner/repo)
    \\
    \\update options:
    \\  --check               Check for a newer release without installing
    \\  --repo OWNER/REPO     GitHub repository to check (default maci0/modelfs)
    \\  --reload              Request live daemon image replacement without checking releases
    \\
    \\mount/config/status/peers/pin/pins/unpin/verify/dupes/pull/update/schema:
    \\  --log LEVEL           Journal ceiling: err, warn, info (default), or debug
    \\  -o, --output FORMAT   auto (default), text, or json. auto is a text
    \\                        table on a terminal and JSON when stdout is not
    \\                        a terminal. An explicit value wins, including
    \\                        -o text on a pipe. Place it before the command
    \\                        or after it; the last one wins.
    \\
    \\status and peers print a table on a terminal and JSON when piped:
    \\status is one document, peers is one JSON object per lease. -o text
    \\keeps the table on a pipe. pin, unpin, and pull JSON includes changed
    \\(false when the requested state was already in place, exit 0).
    \\pins lists every pin marker under the cache (one relpath per line, or
    \\one JSON object per pin), the capture a cache-loss rebuild replays
    \\through `pin` (docs/recovery.md section A); it needs no origin and
    \\never creates cache layout.
    \\dupes --all streams one aggregate JSON object: the scan is not paged,
    \\because manifests are keyed by digest and cannot be named.
    \\schema prints the clispec 0.4 document and reads no config or token.
    \\
    \\status/peers/pin/pins/unpin/verify/dupes/pull/update/schema take only the flags
    \\shown on their Usage line plus the shared --origin/--cache/--psk/--log
    \\and -o/--output values; config takes the mount options. dupes --all scans
    \\every manifest on the origin and refuses a path list; mount-only options
    \\are refused on the rest. Every command also
    \\accepts -h/--help and -V/--version. "--" ends flag parsing: later
    \\arguments are taken literally (paths starting with '-'). Long options
    \\accept --name VALUE or --name=VALUE. Usage errors exit 2 with one
    \\named line on stderr; an unknown command names the closest one.
    \\In JSON mode that line is {{"error":{{"kind","message","hint"}}}} and it
    \\is the last line on stderr. Other failures exit 1 (kind failed).
    \\Help, version, and command results print on stdout.
    \\
    \\Env: MODELFS_ORIGIN MODELFS_CACHE MODELFS_PSK MODELFS_PSK_VALUE
    \\MODELFS_ID (mount and config, like --id) MODELFS_LOG set the same values
    \\as their flags; an explicit flag wins. MODELFS_PSK_VALUE cannot be
    \\combined with --psk or MODELFS_PSK on mount. Every MODELFS_* value
    \\is trimmed of surrounding whitespace. An empty or whitespace-only
    \\value counts as unset (defaults apply), except a whitespace-only
    \\MODELFS_PSK_VALUE which is refused as empty. pull reads its Hugging
    \\Face token from HF_TOKEN, else $HF_HOME/token, else
    \\$XDG_CACHE_HOME/huggingface/token, else ~/.cache/huggingface/token; there is no token flag, because argv is
    \\world-readable through /proc. Without one, only public repos pull.
    \\
    \\Examples:
    \\  modelfs mount /models --origin /net/192.168.0.100/models
    \\  modelfs status | jq -r .id
    \\  modelfs pin gguf/foo.gguf --origin /net/192.168.0.100/models
    \\  modelfs verify gguf/foo.gguf --origin /net/192.168.0.100/models
    \\  modelfs dupes gguf/a.gguf gguf/b.gguf --origin /net/192.168.0.100/models
    \\  modelfs dupes --all --origin /net/192.168.0.100/models
    \\  modelfs pull unsloth/Qwen3-8B-GGUF --origin /net/192.168.0.100/models
    \\  modelfs config --origin /net/192.168.0.100/models
    \\
    \\Cluster leases live on the origin at .cluster/<id>.json, not under the
    \\FUSE mount. Same PSK on every node. Desktop can stay on plain NFS.
    \\
;

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    var it = std.process.Args.Iterator.init(init.minimal.args);
    _ = it.next(); // argv0
    while (it.next()) |a| try argv.append(gpa, a);
    return cli(init.io, gpa, init.environ_map, argv.items, &init);
}

/// `init` is null when a test drives the entry point without a process
/// Init. mount and the internal handover need the real one.
fn cli(
    io: std.Io,
    gpa: std.mem.Allocator,
    environ: *const std.process.Environ.Map,
    args: []const []const u8,
    init: ?*const std.process.Init,
) !u8 {
    clispec.bindIo(io);
    // JSON error mode from the start: a bare invocation and a malformed
    // leading -o are already structured errors when stdout is piped, so
    // they cannot wait for peelOutput to succeed before the mode is set.
    clispec.setErrorMode(.auto);
    defer clispec.errors_as_json = false;
    if (args.len == 0) {
        // Same one-line usage channel as a missing operand or unknown
        // command: dumping the help blob here made `modelfs` with no args
        // the only usage error that printed the full text instead of
        // naming what was missing.
        diagUsage("missing command (want {s})\n", .{commandList()});
        return 2;
    }
    const peeled = peelOutput(args) catch return 2;
    clispec.setErrorMode(peeled.output);
    if (peeled.args.len == 0) {
        diagUsage("missing command (want {s})\n", .{commandList()});
        return 2;
    }
    // Bare global forms live at position 0, where parseArgs sees a command
    // name, so they are answered here alongside their subcommand spellings.
    // Extra arguments are refused unless they are themselves those global
    // flags: `modelfs version --help` must match the documented "every
    // command also accepts -h/--help" instead of dying as a positional error.
    if (std.mem.eql(u8, peeled.args[0], handover.internal_cmd)) {
        const real = init orelse {
            diagFailed("modelfs: handover is only available from a running process\n", .{});
            return 1;
        };
        return cmdHandover(real.*, peeled.args);
    }
    switch (classifyMeta(peeled.args)) {
        .none => {},
        .help => return if (printOut(io, gpa, usage, .{proto.default_port})) 0 else 1,
        .version => return if (printOut(io, gpa, "modelfs {s}\n", .{build_options.version})) 0 else 1,
        .bad => {
            const what: []const u8 = if (isHelpTok(peeled.args[0])) "help" else "version";
            diagUsage("{s} takes no arguments (see 'modelfs help')\n", .{what});
            return 2;
        },
        .bad_output => {
            const raw = metaBadOutput(peeled.args);
            if (std.mem.eql(u8, raw, "-o") or std.mem.eql(u8, raw, "--output")) {
                diagUsage("{s} needs a value (see 'modelfs help')\n", .{raw});
            } else {
                diagUsage("--output must be auto, text, or json (got {s})\n", .{proto.displayName(raw)});
            }
            return 2;
        },
    }
    const parsed = parseArgs(gpa, environ, peeled.args) catch |err| switch (err) {
        error.Help => return if (printOut(io, gpa, usage, .{proto.default_port})) 0 else 1,
        error.Version => return if (printOut(io, gpa, "modelfs {s}\n", .{build_options.version})) 0 else 1,
        // Usage errors exit 2, like every other bad invocation in this CLI
        // (missing subcommand argument, unknown command). Each one is named
        // at its own flag site inside parseArgs. Allocation failure is not a
        // bad invocation: monitors treat exit 2 as "fix the flags", so OOM
        // must not look like a usage error.
        else => {
            if (err == error.OutOfMemory) {
                diagFailed("out of memory parsing arguments\n", .{});
                return 1;
            }
            return 2;
        },
    };
    defer freeParsed(parsed, gpa);
    var opts = parsed.opts;
    if (!opts.output_set) opts.output = peeled.output;
    clispec.setErrorMode(opts.output);
    // Positional shapes follow the Usage lines exactly; extra arguments were
    // silently dropped before, so e.g. `status junk` and `mount a b` both
    // looked like they succeeded with the extras meaning something.
    if (std.mem.eql(u8, parsed.cmd, "mount")) {
        if (parsed.rest.len != 1) {
            diagUsage("mount takes exactly one directory argument (see 'modelfs help')\n", .{});
            return 2;
        }
        const real = init orelse {
            diagFailed("modelfs: mount is only available from a running process\n", .{});
            return 1;
        };
        return cmdMount(real.*, opts, parsed.rest[0]);
    }
    if (std.mem.eql(u8, parsed.cmd, "status")) {
        if (parsed.rest.len != 0) {
            diagUsage("status takes no arguments (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdStatus(io, gpa, opts);
    }
    if (std.mem.eql(u8, parsed.cmd, "peers")) {
        if (parsed.rest.len != 0) {
            diagUsage("peers takes no arguments (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdPeers(io, gpa, opts);
    }
    if (std.mem.eql(u8, parsed.cmd, "pin") or std.mem.eql(u8, parsed.cmd, "unpin")) {
        if (parsed.rest.len != 1) {
            diagUsage("{s} takes exactly one path relative to the mount (see 'modelfs help')\n", .{parsed.cmd});
            return 2;
        }
        return cmdPin(io, gpa, opts, parsed.rest[0], std.mem.eql(u8, parsed.cmd, "pin"));
    }
    if (std.mem.eql(u8, parsed.cmd, "pins")) {
        if (parsed.rest.len != 0) {
            diagUsage("pins takes no arguments (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdPins(io, gpa, opts);
    }
    if (std.mem.eql(u8, parsed.cmd, "verify")) {
        if (parsed.rest.len != 1) {
            diagUsage("verify takes exactly one path relative to the mount (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdVerify(io, gpa, opts, parsed.rest[0]);
    }
    if (std.mem.eql(u8, parsed.cmd, "dupes")) {
        if (opts.all) {
            if (parsed.rest.len != 0) {
                diagUsage("dupes --all takes no paths (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdDupesAll(io, gpa, opts);
        }
        if (parsed.rest.len == 0) {
            diagUsage("dupes takes at least one path relative to the mount (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdDupes(io, gpa, opts, parsed.rest);
    }
    if (std.mem.eql(u8, parsed.cmd, "pull")) {
        if (parsed.rest.len != 1) {
            diagUsage("pull takes exactly one owner/repo (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdPull(io, gpa, environ, opts, parsed.rest[0]);
    }
    if (std.mem.eql(u8, parsed.cmd, "update")) {
        if (parsed.rest.len != 0) {
            diagUsage("update takes no arguments (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdUpdate(io, gpa, environ, opts);
    }
    if (std.mem.eql(u8, parsed.cmd, "config")) {
        if (parsed.rest.len != 0) {
            diagUsage("config takes no arguments (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdConfig(io, gpa, opts);
    }
    if (std.mem.eql(u8, parsed.cmd, "schema")) {
        if (parsed.rest.len > 1) {
            diagUsage("schema takes at most one command path (see 'modelfs help')\n", .{});
            return 2;
        }
        return cmdSchema(io, gpa, if (parsed.rest.len == 1) parsed.rest[0] else null);
    }
    // parseArgs refuses anything outside the commands dispatched above, so
    // this point is unreachable unless the knownCommand list and this
    // dispatch drift apart; failing loudly here surfaces that immediately.
    unreachable;
}

/// `-o` / `--output` before the command. Later copies inside parseArgs win.
fn peelOutput(args: []const []const u8) !struct { output: clispec.Output, args: []const []const u8 } {
    var output: clispec.Output = .auto;
    var i: usize = 0;
    while (i < args.len) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--output")) {
            if (i + 1 >= args.len) {
                diagUsage("{s} needs a value (see 'modelfs help')\n", .{a});
                return error.MissingValue;
            }
            output = clispec.parseOutput(args[i + 1]) orelse {
                diagUsage("--output must be auto, text, or json (got {s})\n", .{args[i + 1]});
                return error.BadOutput;
            };
            clispec.errors_as_json = clispec.asJson(output, false);
            i += 2;
            continue;
        }
        const split = splitFlag(a);
        if (std.mem.eql(u8, split.name, "--output")) {
            const raw = split.value orelse "";
            output = clispec.parseOutput(raw) orelse {
                diagUsage("--output must be auto, text, or json (got {s})\n", .{raw});
                return error.BadOutput;
            };
            clispec.errors_as_json = clispec.asJson(output, false);
            i += 1;
            continue;
        }
        if (std.mem.startsWith(u8, a, "-o=")) {
            const raw = a["-o=".len..];
            output = clispec.parseOutput(raw) orelse {
                diagUsage("--output must be auto, text, or json (got {s})\n", .{raw});
                return error.BadOutput;
            };
            clispec.errors_as_json = clispec.asJson(output, false);
            i += 1;
            continue;
        }
        break;
    }
    return .{ .output = output, .args = args[i..] };
}

/// Data output (help text, status JSON, lease listings, pin confirmations)
/// goes to stdout so pipes and redirections see only results; diagnostics
/// stay on stderr via std.log/std.debug.print. False means the write
/// failed: the runtime ignores SIGPIPE, so a closed pipe, a full disk,
/// and EIO all surface as WriteFailed. Callers exit 1 so a monitor that
/// redirected `status` onto a full filesystem cannot read the command as
/// healthy after the JSON never landed.
fn writeOut(io: std.Io, bytes: []const u8) bool {
    // Under test, stdout is the runner's IPC channel (--listen=-): raw data
    // written there corrupts the protocol and wedges the run. A test that
    // needs the operator-facing bytes installs a buffer on captured_stdout.
    if (builtin.is_test) {
        if (captured_stdout) |buf| {
            buf.appendSlice(std.testing.allocator, bytes) catch return false;
        }
        return true;
    }
    std.Io.File.stdout().writeStreamingAll(io, bytes) catch return false;
    return true;
}

var captured_stdout: ?*std.ArrayList(u8) = null;
var captured_stderr: ?*std.ArrayList(u8) = null;

/// Writes one operator-facing line to stderr, truncated to 512 bytes on a
/// stack buffer: a rendered line longer than that is printed unformatted
/// instead, so no diagnostic is lost to a length cap. Under test the bytes
/// go to `captured_stderr`; an append failure there is swallowed, because
/// that buffer belongs to the installing test and the line it drops is a
/// stderr diagnostic no assertion reads.
fn printErr(comptime fmt: []const u8, args: anytype) void {
    diagKind("failed", "", fmt, args);
}

/// Usage diagnostic. Text mode is the human line. JSON mode (explicit, or
/// auto when stdout is not a terminal) writes one error object and nothing
/// else, so that object is the last stderr line. Under test the bytes go to
/// `captured_stderr` and stay off the runner's log.
fn diagKind(kind: []const u8, hint: []const u8, comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    const line = std.mem.print(&buf, fmt, args) catch {
        if (clispec.errors_as_json) {
            writeErrorJson(kind, "modelfs: error", hint);
        } else if (builtin.is_test) {
            if (captured_stderr) |b| b.appendSlice(std.testing.allocator, "modelfs: error\n") catch {};
        } else {
            std.debug.print(fmt, args);
        }
        return;
    };
    if (clispec.errors_as_json) {
        writeErrorJson(kind, std.mem.trimEnd(u8, line, "\n"), hint);
        return;
    }
    if (builtin.is_test) {
        if (captured_stderr) |b| b.appendSlice(std.testing.allocator, line) catch {};
        return;
    }
    std.debug.print("{s}", .{line});
}

fn diagUsage(comptime fmt: []const u8, args: anytype) void {
    diagKind("usage", "see 'modelfs help'", fmt, args);
}

fn diagFailed(comptime fmt: []const u8, args: anytype) void {
    diagKind("failed", "", fmt, args);
}

/// Failure with an actionable hint. Text mode stays the one human line
/// (hint folded in by the caller when it matters there); JSON mode carries
/// the hint in its own field so the structured error stays one object.
fn diagFailedHint(hint: []const u8, comptime fmt: []const u8, args: anytype) void {
    diagKind("failed", hint, fmt, args);
}

/// True when `message` survives std.json encoding as valid UTF-8 JSON.
/// Stringify copies bytes verbatim (including invalid UTF-8 such as a raw
/// 0xFF from argv), which strict JSON consumers reject outright; an
/// invalid message degrades to the fixed fallback below instead.
fn jsonMessageClean(message: []const u8) bool {
    return std.unicode.utf8ValidateSlice(message);
}

fn writeErrorJson(kind: []const u8, message: []const u8, hint: []const u8) void {
    if (!jsonMessageClean(message) or !jsonMessageClean(kind)) {
        const fallback = "{\"error\":{\"kind\":\"failed\",\"message\":\"failed to encode error\"}}\n";
        if (builtin.is_test) {
            if (captured_stderr) |b| b.appendSlice(std.testing.allocator, fallback) catch {};
        } else {
            std.debug.print("{s}", .{fallback});
        }
        return;
    }
    const Body = struct {
        kind: []const u8,
        message: []const u8,
        hint: ?[]const u8 = null,
    };
    const hint_opt: ?[]const u8 = if (hint.len == 0) null else hint;
    var raw: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&raw);
    var sty = std.json.Stringify{
        .writer = &w,
        .options = .{ .emit_null_optional_fields = false },
    };
    sty.write(.{ .@"error" = Body{ .kind = kind, .message = message, .hint = hint_opt } }) catch {
        const fallback = "{\"error\":{\"kind\":\"failed\",\"message\":\"failed to encode error\"}}\n";
        if (builtin.is_test) {
            if (captured_stderr) |b| b.appendSlice(std.testing.allocator, fallback) catch {};
        } else {
            std.debug.print("{s}", .{fallback});
        }
        return;
    };
    w.writeByte('\n') catch {};
    const bytes = w.buffered();
    if (builtin.is_test) {
        if (captured_stderr) |b| b.appendSlice(std.testing.allocator, bytes) catch {};
        return;
    }
    std.debug.print("{s}", .{bytes});
}

/// JSON string form of arbitrary path bytes: valid UTF-8 passes through
/// with only JSON-required escapes (via std.json), invalid bytes become
/// \u00XX escapes so the output stays a string a strict parser accepts
/// instead of std.json's byte-array degradation for `[]const u8`.
fn jsonStringBytes(gpa: std.mem.Allocator, s: []const u8) ![]u8 {
    if (std.unicode.utf8ValidateSlice(s)) {
        return std.json.Stringify.valueAlloc(gpa, s, .{});
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.append(gpa, '"');
    const hex = "0123456789abcdef";
    for (s) |b| {
        switch (b) {
            '"' => try out.appendSlice(gpa, "\\\""),
            '\\' => try out.appendSlice(gpa, "\\\\"),
            0x08 => try out.appendSlice(gpa, "\\b"),
            0x0c => try out.appendSlice(gpa, "\\f"),
            '\n' => try out.appendSlice(gpa, "\\n"),
            '\r' => try out.appendSlice(gpa, "\\r"),
            '\t' => try out.appendSlice(gpa, "\\t"),
            0x00...0x07, 0x0b, 0x0e...0x1f => {
                try out.appendSlice(gpa, "\\u00");
                try out.append(gpa, hex[b >> 4]);
                try out.append(gpa, hex[b & 0x0f]);
            },
            else => {
                // Only reached for invalid UTF-8 input (the valid case
                // returns above), so any byte >= 0x80 is part of a broken
                // sequence: escape it as \u00XX so no raw invalid UTF-8
                // reaches the wire. ASCII neighbours stay literal.
                if (b >= 0x80) {
                    try out.appendSlice(gpa, "\\u00");
                    try out.append(gpa, hex[b >> 4]);
                    try out.append(gpa, hex[b & 0x0f]);
                } else {
                    try out.append(gpa, b);
                }
            },
        }
    }
    try out.append(gpa, '"');
    return out.toOwnedSlice(gpa);
}

fn writeJson(io: std.Io, gpa: std.mem.Allocator, value: anytype) bool {
    const bytes = std.json.Stringify.valueAlloc(gpa, value, .{ .emit_null_optional_fields = false }) catch return false;
    defer gpa.free(bytes);
    if (!writeOut(io, bytes)) return false;
    return writeOut(io, "\n");
}

/// Writes one JSON line whose string fields may carry arbitrary path
/// bytes: the string values are emitted through jsonStringBytes instead
/// of Stringify's byte-array form. `parts` alternates literal JSON text
/// and string values; numbers and booleans ride in the literals.
fn writeJsonParts(io: std.Io, gpa: std.mem.Allocator, parts: []const []const u8) bool {
    for (parts, 0..) |part, i| {
        if (i % 2 == 0) {
            if (!writeOut(io, part)) return false;
        } else {
            const esc = jsonStringBytes(gpa, part) catch return false;
            defer gpa.free(esc);
            if (!writeOut(io, esc)) return false;
        }
    }
    return writeOut(io, "\n");
}

fn printOut(io: std.Io, gpa: std.mem.Allocator, comptime fmt: []const u8, args: anytype) bool {
    var buf: [4096]u8 = undefined;
    const line = std.mem.print(&buf, fmt, args) catch {
        // A rendered line can outgrow the stack buffer: a lease id comes off
        // other nodes' JSON bounded by the read cap, not by validId, and a
        // pin relpath is whatever argv carried. Dropping the line would hide
        // a real result behind exit 0, so fall back to the heap instead.
        const heap = gpa.print(fmt, args) catch return false;
        defer gpa.free(heap);
        return writeOut(io, heap);
    };
    return writeOut(io, line);
}

const Opts = struct {
    origin: ?[]const u8 = null,
    cache: []const u8 = "/var/cache/modelfs",
    /// Resolved by `-o` / `--output`. auto keeps each command's historical
    /// bytes under `zig build test` and follows the terminal at runtime.
    output: clispec.Output = .auto,
    output_set: bool = false,
    /// dupes-only: scan every manifest under origin/.cluster/manifests
    /// instead of a positional rel list (aggregate duplicate telemetry).
    all: bool = false,
    /// pull-only: the Hugging Face ref to pull, and where under the origin
    /// its files land (default: the repo id itself).
    revision: []const u8 = hf.default_revision,
    dest: ?[]const u8 = null,
    /// update-only: check for updates without installing, target repo override,
    /// or skip release check to request daemon process-image handover directly.
    update_check: bool = false,
    update_repo: ?[]const u8 = null,
    update_reload: bool = false,
    id: ?[]const u8 = null,
    psk_file: []const u8 = "/etc/modelfs.psk",
    psk_value: ?[]const u8 = null,
    log_level: std.log.Level = .info,
    piece: u32 = piece.default_size,
    water: cull.Water = .{},
    direct_io: bool = true,
    allow_other: bool = false,
    detach: bool = false,
    listen_port: ?u16 = null,
    advertise: std.ArrayList(proto.AdvertiseAddr) = .empty,
    seed: std.ArrayList([]const u8) = .empty,
    /// Which knobs the environment filled, and which an explicit flag
    /// supplied. The value alone cannot say: a resolved origin looks the
    /// same whether it came from MODELFS_ORIGIN, --origin, or the default,
    /// and "an explicit flag wins" is only checkable if the winner is
    /// named. `config` reports it; nothing else reads these.
    from_env: KnobSet = .{},
    from_flag: KnobSet = .{},
};

/// One bit per knob `config` reports. A knob has exactly three sources, in
/// precedence order: an explicit flag, its MODELFS_ variable, the default.
const KnobSet = packed struct {
    origin: bool = false,
    cache: bool = false,
    psk_file: bool = false,
    psk_value: bool = false,
    id: bool = false,
    log: bool = false,
    piece: bool = false,
    brun: bool = false,
    bcull: bool = false,
    bstop: bool = false,
    direct_io: bool = false,
    allow_other: bool = false,
    detach: bool = false,
    listen: bool = false,
    advertise: bool = false,
    seed: bool = false,
};

/// The source a resolved knob came from, in the documented precedence order:
/// the flag first, then the variable, then the default. A flag and its
/// variable can both be set (the flag wins), and only this order reports
/// that correctly. `env_field` is null for the mount-only knobs, which have
/// no variable: nothing reads from_env for them, so a name would only
/// advertise a knob that does not exist. The variable's name comes from
/// env_knobs, the one list the parser applies and the refusal accepts, so
/// `config` cannot name a variable the daemon does not read.
fn knobSource(env_field: ?EnvField, from_flag: bool, flag_name: []const u8) []const u8 {
    if (from_flag) return flag_name;
    if (env_field) |f| return envName(f);
    return "default";
}

/// "--listen [IP:]PORT": only the port is consumed (binding is always
/// wildcard), so a bare numeric value is a port and any HOST:PORT form is
/// honored for its explicit port. A bare word or empty value names no port
/// at all; defaulting it would silently mount on 18080 while the caller
/// believes their spec took effect, so it is refused where the flag is
/// parsed, like every other malformed flag value. Port 0 would bind an
/// ephemeral kernel port while the lease still advertised 0, so peers
/// could never dial this node: refused here instead of at first fetch.
fn listenPort(spec: []const u8) !u16 {
    const port = if (std.mem.findScalarLast(u8, spec, ':')) |i|
        try proto.parseStrictUint(u16, spec[i + 1 ..])
    else
        try proto.parseStrictUint(u16, spec);
    if (port == 0) return error.ZeroPort;
    return port;
}

/// CLI size values ("16M", "512", "3 MB") for --piece: plain byte counts or
/// a 1024-based K/M/G suffix. Exactly one unit character may remain;
/// anything else is trailing garbage ("16Mi", "1KB2") that must fail, not
/// silently parse as the prefix's value.
fn parseSize(s: []const u8) !u64 {
    if (s.len == 0) return error.BadSize;
    var i: usize = 0;
    var n: u64 = 0;
    while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {
        const digit = s[i] - '0';
        n = std.math.mul(u64, n, 10) catch return error.BadSize;
        n = std.math.add(u64, n, digit) catch return error.BadSize;
    }
    if (i == 0) return error.BadSize;
    var rest = std.mem.trim(u8, s[i..], " \t");
    if (rest.len > 0 and (rest[rest.len - 1] == 'B' or rest[rest.len - 1] == 'b')) rest = rest[0 .. rest.len - 1];
    if (rest.len == 0) return n;
    if (rest.len != 1) return error.BadSize;
    const mul: u64 = switch (rest[0]) {
        'K', 'k' => 1024,
        'M', 'm' => 1024 * 1024,
        'G', 'g' => 1024 * 1024 * 1024,
        else => return error.BadSize,
    };
    return std.math.mul(u64, n, mul) catch return error.BadSize;
}

/// GNU long-option attached values: `--origin=/nas/models` is the same as
/// `--origin /nas/models`. Short flags (`-f`, `-h`, `-V`) have no attached
/// form here, so `-f=x` stays a single unknown token.
fn splitFlag(a: []const u8) struct { name: []const u8, value: ?[]const u8 } {
    if (a.len >= 3 and a[0] == '-' and a[1] == '-') {
        if (std.mem.findScalar(u8, a, '=')) |eq| {
            return .{ .name = a[0..eq], .value = a[eq + 1 ..] };
        }
    }
    return .{ .name = a, .value = null };
}

fn rejectInlineValue(flag: []const u8, inline_val: ?[]const u8) !void {
    if (inline_val != null) {
        diagUsage("{s} does not take a value (see 'modelfs help')\n", .{flag});
        return error.UnexpectedValue;
    }
}

/// Consumes the value after a flag, or the attached `--name=VALUE` payload.
/// Names the flag when a separate value is missing.
fn takeValue(args: []const []const u8, flag: []const u8, i: *usize, inline_val: ?[]const u8) ![]const u8 {
    if (inline_val) |v| return v;
    i.* += 1;
    if (i.* >= args.len) {
        diagUsage("{s} needs a value (see 'modelfs help')\n", .{flag});
        return error.MissingValue;
    }
    return args[i.*];
}

/// Empty --origin/--cache/--psk would otherwise surface later as a confusing
/// "not reachable" or open-failed path. Same named missing-value refusal as
/// a flag with no argument at all. Surrounding whitespace is not trimmed:
/// it is part of the argv value as typed, and a whitespace-only path is as
/// unusable as an empty one, so it takes the same refusal instead of
/// reaching `config` (or a later realpath) as a usable path.
fn refuseEmpty(flag: []const u8, value: []const u8) !void {
    if (std.mem.trim(u8, value, " \t\r\n").len == 0) {
        diagUsage("{s} needs a value (see 'modelfs help')\n", .{flag});
        return error.MissingValue;
    }
}

fn isHelpTok(s: []const u8) bool {
    return std.mem.eql(u8, s, "help") or
        std.mem.eql(u8, s, "-h") or
        std.mem.eql(u8, s, "--help");
}

fn isVersionTok(s: []const u8) bool {
    return std.mem.eql(u8, s, "version") or
        std.mem.eql(u8, s, "-V") or
        std.mem.eql(u8, s, "--version");
}

/// help/version (and their flag spellings) are answered before parseArgs.
/// Extra arguments are refused unless they are themselves those global flags,
/// so `modelfs version --help` shows help instead of dying as a positional
/// error, matching the documented "every command also accepts -h/--help".
/// `-o`/`--output` is the other documented global ("before or after the
/// command"), so a trailing copy is consumed here too, value validated
/// like peelOutput's; a bad or missing value is `bad_output`, not `bad`,
/// so the refusal names the output value instead of the meta command.
fn classifyMeta(args: []const []const u8) enum { none, help, version, bad, bad_output } {
    if (args.len == 0) return .none;
    const first_help = isHelpTok(args[0]);
    const first_ver = isVersionTok(args[0]);
    if (!first_help and !first_ver) return .none;
    var help = first_help;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isHelpTok(a)) {
            help = true;
            continue;
        }
        // `help <command>` names the topic of the one help document:
        // every command's usage line lives there, so a known command
        // word is consumed like the global flags. An unknown word is
        // still a bad extra, named by the caller as a usage error.
        if (first_help and knownCommand(a)) continue;
        if (isVersionTok(a)) continue;
        if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--output")) {
            if (i + 1 >= args.len) return .bad_output;
            if (clispec.parseOutput(args[i + 1]) == null) return .bad_output;
            i += 1;
            continue;
        }
        const split = splitFlag(a);
        if (std.mem.eql(u8, split.name, "--output") or std.mem.startsWith(u8, a, "-o=")) {
            const raw = split.value orelse a["-o=".len..];
            if (clispec.parseOutput(raw) == null) return .bad_output;
            continue;
        }
        return .bad;
    }
    return if (help) .help else .version;
}

/// The offending trailing `--output` on a `bad_output` meta invocation:
/// the raw value when one was supplied and rejected, otherwise the flag
/// token itself when its value is missing, so cli can name either refusal.
fn metaBadOutput(args: []const []const u8) []const u8 {
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--output")) {
            if (i + 1 >= args.len) return a;
            if (clispec.parseOutput(args[i + 1]) == null) return args[i + 1];
            i += 1;
            continue;
        }
        const split = splitFlag(a);
        if (std.mem.eql(u8, split.name, "--output") or std.mem.startsWith(u8, a, "-o=")) {
            const raw = split.value orelse a["-o=".len..];
            if (clispec.parseOutput(raw) == null) return raw;
        }
    }
    return "";
}

/// An exported-but-empty variable ("export MODELFS_CACHE=" left behind by a
/// script, a systemd Environment= line with no value) names no configuration:
/// it falls through to the default like an unset variable instead of
/// replacing a usable path with "" or bricking every mount with BadId on a
/// value that never appears anywhere. Explicit empty flags keep their
/// meaning -- `--id ""` is still refused. Surrounding whitespace is not
/// part of the value (EnvironmentFile trailing space, a copied path with a
/// newline): trimmed first, and a whitespace-only remainder counts as unset
/// the same way. MODELFS_PSK_VALUE is the exception -- a whitespace-only
/// secret still reaches loadPsk so it can refuse EmptyPsk rather than
/// falling through to the PSK file.
fn envValue(environ: *const std.process.Environ.Map, name: []const u8) ?[]const u8 {
    const v = environ.get(name) orelse return null;
    const trimmed = std.mem.trim(u8, v, " \t\r\n");
    return if (trimmed.len == 0) null else trimmed;
}

/// MODELFS_LOG / --log values name a std.log.Level exactly; anything else
/// ("Info", "warning", "verbose") is refused by the caller instead of
/// silently leaving the default ceiling in force.
fn parseLogLevel(s: []const u8) ?std.log.Level {
    inline for (std.enums.values(std.log.Level)) |v| {
        if (std.mem.eql(u8, s, @tagName(v))) return v;
    }
    return null;
}

/// Named refusal for a log-ceiling value that parseLogLevel rejects.
/// `source` is `--log` or `MODELFS_LOG` so the operator sees which knob
/// was wrong.
fn takeLogLevel(source: []const u8, raw: []const u8) !std.log.Level {
    return parseLogLevel(raw) orelse {
        diagUsage("{s} {s}: want err, warn, info, or debug\n", .{ source, proto.displayName(raw) });
        return error.BadLogLevel;
    };
}

/// Refusal line for a MODELFS_-prefixed variable no flag answers to. The
/// name goes through proto.displayName, never verbatim: like MODELFS_ID,
/// it arrives from whatever composed this process's environment (a systemd
/// Environment= line, CI wrapper, remote shell), and a name holding ESC,
/// CR/LF, or their UTF-8 C1 spellings must refuse without injecting terminal
/// escapes or forging log lines. Names longer than the staging buffer render
/// as the generic line; the refusal itself is the point and stays
/// unconditional either way.
fn unknownEnvLine(buf: []u8, name: []const u8) []const u8 {
    return std.mem.print(buf, "unknown environment variable {s} (see 'modelfs help')\n", .{proto.displayName(name)}) catch "unknown environment variable (see 'modelfs help')\n";
}

/// Which `Opts` field an environment knob feeds.
const EnvField = enum { origin, cache, psk_file, psk_value, id, log };

/// The whole `MODELFS_` namespace, in one list. `checkKnownEnv` refuses
/// every name outside it and `parseArgs` applies every name in it, so an
/// accepted variable can never go unread: a name listed but never applied
/// would be silently ignored, which is the misspelling failure the refusal
/// exists to prevent. Adding a knob is one entry here plus one switch arm.
const env_knobs = [_]struct { name: []const u8, field: EnvField }{
    .{ .name = "MODELFS_ORIGIN", .field = .origin },
    .{ .name = "MODELFS_CACHE", .field = .cache },
    .{ .name = "MODELFS_PSK", .field = .psk_file },
    .{ .name = "MODELFS_PSK_VALUE", .field = .psk_value },
    .{ .name = "MODELFS_ID", .field = .id },
    .{ .name = "MODELFS_LOG", .field = .log },
};

/// The environment variable feeding `field`.
fn envName(field: EnvField) []const u8 {
    for (env_knobs) |k| {
        if (k.field == field) return k.name;
    }
    unreachable;
}

/// First unknown `MODELFS_*` name in the environment, or null. The name
/// aliases the map. HashMap iteration must not choose which typo is
/// reported when several exist: the refusal is a function of the name set.
fn unknownEnvName(environ: *const std.process.Environ.Map) ?[]const u8 {
    var best: ?[]const u8 = null;
    var it = environ.iterator();
    while (it.next()) |e| {
        const name = e.key_ptr.*;
        if (!std.mem.startsWith(u8, name, "MODELFS_")) continue;
        for (env_knobs) |k| {
            if (std.mem.eql(u8, name, k.name)) break;
        } else {
            if (best == null or std.mem.order(u8, name, best.?) == .lt) best = name;
        }
    }
    return best;
}

/// The MODELFS_ prefix is this CLI's environment namespace; anything under
/// it that no flag answers to is a misspelling, not a foreign variable.
/// Variables outside the namespace are never this binary's business and
/// pass untouched.
fn checkKnownEnv(environ: *const std.process.Environ.Map) !void {
    const name = unknownEnvName(environ) orelse return;
    var lbuf: [512]u8 = undefined;
    diagUsage("{s}", .{unknownEnvLine(&lbuf, name)});
    return error.UnknownEnv;
}

/// True when sub lies beneath dir (component-wise). Both sides are
/// realpaths, so a leading run of components is containment: "/a/bc" does
/// not start with "/a/b/" and stays outside, while everything sits within
/// "/" (the one realpath that ends in a slash).
fn pathWithin(sub: []const u8, dir: []const u8) bool {
    if (!std.mem.startsWith(u8, sub, dir)) return false;
    if (dir.len > 0 and dir[dir.len - 1] == '/') return true;
    return sub.len > dir.len and sub[dir.len] == '/';
}

/// Equal or one contains the other. Any such pair between the mountpoint
/// and its origin or cache makes the daemon serve or fill through its own
/// mount, so cmdMount refuses it before any socket is bound.
fn pathsOverlap(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b) or pathWithin(a, b) or pathWithin(b, a);
}

/// True when the (already realpathed) path names an existing directory.
/// Every --origin consumer gates on this right after their reachability
/// check: a regular file realpaths fine, but leases can never live under
/// it (.cluster creation fails every tick) and joined relpath reads all
/// die ENOTDIR behind the NFS fallback, so accepting it would trade one
/// named refusal now for a silently dead origin (or, for dupes --all, an
/// empty scan that exits 0).
fn pathIsDir(zp: [*:0]const u8) bool {
    var st: sys.c.struct_stat = undefined;
    return sys.statPath(zp, &st) == 0 and (st.st_mode & sys.c.S_IFMT) == sys.c.S_IFDIR;
}

/// Realpath of an --origin that exists as a directory. Unreachable paths
/// and regular files fail with the same named messages mount already used,
/// so peers/verify/dupes cannot read a typo or a file as an empty cluster
/// or an empty duplicate scan.
fn resolveOriginDir(io: std.Io, gpa: std.mem.Allocator, origin: []const u8) ![]u8 {
    const real = sys.realpathAlloc(io, gpa, origin) catch {
        // Scriptable commands must end on the structured error in JSON
        // mode, so this goes through diagFailed like cmdPeers' lease walk,
        // never std.log (which prefixes bare text even when piped).
        diagFailed("origin {s} is not reachable\n", .{origin});
        return error.BadPath;
    };
    errdefer gpa.free(real);
    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    if (!if (sys.toZ(&zbuf, real)) |z| pathIsDir(z) else |_| false) {
        diagFailed("origin {s} is not a directory\n", .{origin});
        return error.NotDir;
    }
    return real;
}

/// Refuses mount-only knobs on the other commands, as the help text promises
/// (the non-mount commands "take only the flags shown on their Usage line
/// plus the shared --origin/--cache/--psk/--log values"):
/// accepted-and-ignored they would silently do nothing (a `status --detach`,
/// a `pin --piece 4M` that changes no piece grid), leaving the caller to
/// believe an option took effect.
/// A flag only one non-mount command understands. Accepted-and-ignored is
/// the failure to avoid: it reads as a working knob.
fn rejectOutsideCommand(cmd: []const u8, want: []const u8, flag: []const u8) !void {
    if (!std.mem.eql(u8, cmd, want)) {
        diagUsage("{s} only applies to modelfs {s}\n", .{ flag, want });
        return error.FlagOutsideCommand;
    }
}

fn rejectOutsideMount(cmd: []const u8, flag: []const u8) !void {
    if (!mountScope(cmd)) {
        diagUsage("{s} only applies to modelfs mount\n", .{flag});
        return error.FlagOutsideMount;
    }
}

/// True for the commands whose configuration is the mount's: mount itself,
/// and config, which reports exactly the knobs a mount would run with and
/// therefore accepts and resolves the same mount options. Everywhere else a
/// mount-only option is refused rather than read and ignored.
fn mountScope(cmd: []const u8) bool {
    return std.mem.eql(u8, cmd, "mount") or std.mem.eql(u8, cmd, "config");
}

/// Refusal line for an --id/MODELFS_ID value failing discover.validId. The
/// offending text goes through proto.displayName, never verbatim: the id
/// can arrive from the environment (a systemd Environment= line, CI wrapper,
/// remote shell), and this is the same echo policy discover.hostname answers
/// to -- an id holding ESC, CR/LF, or their UTF-8 C1 spellings must refuse
/// without injecting terminal escapes or forging log lines. Ids longer than
/// the staging buffer render as the generic line; the refusal itself is the
/// point and stays unconditional either way.
fn badIdLine(buf: []u8, id: []const u8) []const u8 {
    return std.mem.print(buf, "--id \"{s}\": must be 1..{d} bytes of printable ASCII without / \\ \" or a leading dot\n", .{ proto.displayName(id), discover.max_id_bytes }) catch "--id unusable as cluster id (see 'modelfs help')\n";
}

/// Watermark percentages: parse failures name the flag instead of surfacing
/// as a bare InvalidCharacter.
fn parsePercent(flag: []const u8, raw: []const u8) !u32 {
    const pct = proto.parseStrictUint(u32, raw) catch {
        diagUsage("{s} {s}: not a percentage\n", .{ flag, raw });
        return error.BadWatermark;
    };
    // freePercent clamps to 0..100, so an out-of-range watermark would pin
    // the phase decision permanently (bstop=101 culls hard on every tick no
    // matter how full the cache fs is) instead of tracking it.
    if (pct > 100) {
        diagUsage("{s} {s}: percentage must be 0..100\n", .{ flag, raw });
        return error.BadWatermark;
    }
    return pct;
}

/// The command words main() dispatches on, plus the two bare global forms,
/// in the order the unknown-command diagnostic lists them. knownCommand reads
/// the dispatched subset, and every "want ..." message renders this list, so
/// one list keeps the refusal and its help text from drifting.
const all_commands = [_][]const u8{
    "mount", "status", "peers",  "pin",    "pins",   "unpin",   "verify",
    "dupes", "pull",   "update", "config", "schema", "version", "help",
};

const dispatched_commands = all_commands[0 .. all_commands.len - 2];

/// The command words main() dispatches on; the bare help/version forms are
/// answered before parseArgs ever runs. Keeping one list means a newly added
/// command missing from it fails loudly everywhere instead of slipping past
/// this gate into the help answer below.
fn knownCommand(cmd: []const u8) bool {
    for (dispatched_commands) |c| {
        if (std.mem.eql(u8, cmd, c)) return true;
    }
    return false;
}

/// The `want a, b, c ...` tail shared by every missing/unknown-command line.
/// Derived from `all_commands` at comptime so a new command cannot be
/// dispatched but absent from its own refusal line.
fn commandList() []const u8 {
    const total = comptime blk: {
        var n: usize = 0;
        for (all_commands, 0..) |c, i| {
            if (i != 0) n += 2;
            n += c.len;
        }
        break :blk n;
    };
    const buf = comptime blk: {
        var out: [total]u8 = undefined;
        var n: usize = 0;
        for (all_commands, 0..) |c, i| {
            if (i != 0) {
                out[n] = ',';
                n += 1;
                out[n] = ' ';
                n += 1;
            }
            @memcpy(out[n .. n + c.len], c);
            n += c.len;
        }
        break :blk out;
    };
    return &buf;
}

/// The one command word within a typo of `typed`, or null when nothing is
/// close enough to be worth naming. A truncated word is a typo before an edit
/// is: `modelfs stat` is two edits from `status` but unambiguously meant it,
/// and edit distance alone answers neither it nor `modelfs verif`.
fn closestCommand(typed: []const u8) ?[]const u8 {
    if (typed.len == 0) return null;
    // An exact command word resolves to itself before the prefix rule,
    // which would otherwise answer `pin` with `pins` (pin is a prefix of
    // pins and comes first in the list).
    for (all_commands) |c| {
        if (std.mem.eql(u8, c, typed)) return c;
    }
    // Three characters is the shortest prefix that cannot be a word of its
    // own here, so a short word never drags the suggestion to one command.
    if (typed.len >= 3) {
        for (all_commands) |c| {
            if (c.len > typed.len and std.mem.startsWith(u8, c, typed)) return c;
        }
    }
    // One edit per three typed characters, floor 1: a short word needs an
    // exact-length neighbour, a longer one still absorbs a slip.
    const budget = @max(typed.len / 3, 1);
    var best: ?[]const u8 = null;
    var best_d: usize = std.math.maxInt(usize);
    for (all_commands) |c| {
        const d = editDistance(typed, c);
        if (d <= budget and d < best_d) {
            best = c;
            best_d = d;
        }
    }
    return best;
}

/// Levenshtein distance over bytes, with unit cost for insert, delete, and
/// substitute. Two rows, so a long typo costs no more stack than a short one.
fn editDistance(a: []const u8, b: []const u8) usize {
    if (a.len == 0) return b.len;
    if (b.len == 0) return a.len;
    var prev: [64]usize = undefined;
    var cur: [64]usize = undefined;
    if (b.len + 1 > prev.len) return std.math.maxInt(usize);
    for (0..b.len + 1) |j| prev[j] = j;
    for (a, 0..) |ca, i| {
        cur[0] = i + 1;
        for (b, 0..) |cb, j| {
            const cost: usize = if (ca == cb) 0 else 1;
            cur[j + 1] = @min(@min(cur[j] + 1, prev[j + 1] + 1), prev[j] + cost);
        }
        @memcpy(prev[0 .. b.len + 1], cur[0 .. b.len + 1]);
    }
    return prev[b.len];
}

/// The unknown-command diagnostic. One line on stderr, exit 2, naming the
/// word that was typed; a leading '-' means the operator typed a flag where
/// the command goes, and saying "unknown flag" is what they can act on, and
/// a bare "--" is the end-of-flags marker with no command behind it.
fn reportUnknownCommand(cmd: []const u8) void {
    if (std.mem.eql(u8, cmd, "--")) {
        diagUsage("missing command (want {s})\n", .{commandList()});
        return;
    }
    // The typed word goes through the displayName echo gate, never verbatim:
    // a command word carrying \n or terminal escapes would otherwise forge
    // a second diagnostic line, and one carrying invisible format controls
    // would spoof the displayed identity.
    const shown = proto.displayName(cmd);
    if (cmd.len > 1 and cmd[0] == '-') {
        diagUsage("unknown flag {s} (see 'modelfs help')\n", .{shown});
        return;
    }
    if (closestCommand(cmd)) |near| {
        diagUsage("unknown command \"{s}\" (did you mean {s}? want {s})\n", .{ shown, near, commandList() });
    } else {
        diagUsage("unknown command \"{s}\" (want {s})\n", .{ shown, commandList() });
    }
}

fn parseArgs(gpa: std.mem.Allocator, environ: *const std.process.Environ.Map, args: []const []const u8) !struct { cmd: []const u8, opts: Opts, rest: []const []const u8 } {
    if (args.len == 0) return error.Help;
    const cmd = args[0];
    // Refuse an unknown command word before any flag scanning: otherwise
    // `modelfs typo-cmd -h` answered with the help text and exit 0, because
    // -h preempted dispatch, so a script's misspelled invocation read as a
    // success. Same verdict as the post-parse refusal this replaces, just
    // reached before -h/-V get their turn.
    if (!knownCommand(cmd)) {
        reportUnknownCommand(cmd);
        return error.UnknownCommand;
    }
    var opts = Opts{};
    // Schema prints the document with no config read: an ambient typo'd
    // MODELFS_* line or a bad MODELFS_LOG must not keep the document from
    // a consumer that has no daemon configuration at all (the flag forms
    // below still validate). Every other command keeps the strict gate.
    const read_env = !std.mem.eql(u8, cmd, "schema");
    // A MODELFS_* variable outside the documented set is a typo'd knob
    // (MODELFS_CACHEE, MODELFS_ORIGN): applied-and-ignored it would silently
    // drop the operator's setting (mount onto /var/cache/modelfs instead of
    // the intended cache, wrong origin) and surface only as a later
    // incident. Refused here like every unknown flag.
    if (read_env) try checkKnownEnv(environ);
    // Environment variables are only reachable via the main function's
    // process.Init; the map is threaded in instead of reading global environ.
    // Every knob comes from env_knobs, the same list checkKnownEnv accepts
    // above, so a name inside the namespace can neither be refused as a typo
    // nor accepted and left unread.
    //
    // An explicit file source (env or --psk) plus MODELFS_PSK_VALUE would
    // otherwise silently prefer the inline secret in loadPsk; tracked so
    // mount can refuse the pair instead of picking one.
    var psk_file_set = false;
    for (env_knobs) |knob| {
        if (!read_env) continue;
        switch (knob.field) {
            .origin => if (envValue(environ, knob.name)) |v| {
                opts.origin = v;
                opts.from_env.origin = true;
            },
            .cache => if (envValue(environ, knob.name)) |v| {
                opts.cache = v;
                opts.from_env.cache = true;
            },
            .psk_file => if (envValue(environ, knob.name)) |v| {
                opts.psk_file = v;
                opts.from_env.psk_file = true;
                psk_file_set = true;
            },
            // The only inline-secret spelling: no flag carries the secret,
            // because argv is world-readable through /proc/<pid>/cmdline
            // while the environment block is readable only by the process
            // owner and root. For scripted mounts that cannot place a PSK
            // file. Trimmed like the file form, but a whitespace-only value
            // stays set so loadPsk can refuse EmptyPsk instead of envValue
            // treating it as unset and falling through to /etc/modelfs.psk.
            .psk_value => if (environ.get(knob.name)) |raw| {
                if (raw.len != 0) {
                    opts.psk_value = std.mem.trim(u8, raw, " \t\r\n");
                    opts.from_env.psk_value = true;
                }
            },
            // MODELFS_ID follows the --id flag's mount-only scope:
            // status/peers/pin/unpin never read the id, so an ambient
            // shell-wide variable must neither leak into them nor fail them
            // with BadId the way the explicit flag is refused by
            // rejectOutsideMount. config is mount's own view of the knobs
            // it would run with, so it reads the id too.
            .id => if (mountScope(cmd)) {
                if (envValue(environ, knob.name)) |v| {
                    opts.id = v;
                    opts.from_env.id = true;
                }
            },
            // The journal is the only configuration observability this
            // daemon has, so the ceiling is movable per environment:
            // MODELFS_LOG=err quiets a cron'd status loop, debug aids a
            // misbehaving mount. Applied after the flag scan below, on every
            // command, so an explicit --log wins even over an invalid
            // environment value; a value outside the documented set is
            // refused there like any other malformed knob, because silently
            // keeping the default would leave the operator believing
            // verbosity changed.
            .log => {},
        }
    }
    var log_set = false;

    var i: usize = 1;
    var rest: std.ArrayList([]const u8) = .empty;
    // Callers only reach their cleanup defer on success (the result struct
    // never gets assigned on error), so parseArgs must release its own lists.
    errdefer {
        rest.deinit(gpa);
        opts.advertise.deinit(gpa);
        opts.seed.deinit(gpa);
    }
    while (i < args.len) : (i += 1) {
        const a = args[i];
        // POSIX end-of-options: everything after "--" is positional, so
        // pin/unpin relpaths and mount dirs that begin with "-" stay
        // reachable instead of dying as unknown flags. Checked before
        // --name=VALUE splitting so a literal "--" cannot be an attached form.
        if (std.mem.eql(u8, a, "--")) {
            try rest.appendSlice(gpa, args[i + 1 ..]);
            break;
        }
        if (std.mem.startsWith(u8, a, "-o=")) {
            const raw = a["-o=".len..];
            opts.output = clispec.parseOutput(raw) orelse {
                diagUsage("--output must be auto, text, or json (got {s})\n", .{raw});
                return error.BadOutput;
            };
            opts.output_set = true;
            clispec.setErrorMode(opts.output);
            continue;
        }
        const split = splitFlag(a);
        const flag = split.name;
        const inline_val = split.value;
        if (std.mem.eql(u8, flag, "-h") or std.mem.eql(u8, flag, "--help")) {
            try rejectInlineValue(flag, inline_val);
            return error.Help;
        }
        if (std.mem.eql(u8, flag, "-V") or std.mem.eql(u8, flag, "--version")) {
            try rejectInlineValue(flag, inline_val);
            return error.Version;
        }
        if (std.mem.eql(u8, flag, "--log")) {
            const raw = try takeValue(args, flag, &i, inline_val);
            opts.log_level = try takeLogLevel(flag, raw);
            opts.from_flag.log = true;
            log_set = true;
        } else if (std.mem.eql(u8, flag, "-o") or std.mem.eql(u8, flag, "--output")) {
            const raw = try takeValue(args, flag, &i, inline_val);
            opts.output = clispec.parseOutput(raw) orelse {
                diagUsage("--output must be auto, text, or json (got {s})\n", .{raw});
                return error.BadOutput;
            };
            opts.output_set = true;
            clispec.setErrorMode(opts.output);
        } else if (std.mem.eql(u8, flag, "--origin")) {
            opts.origin = try takeValue(args, flag, &i, inline_val);
            opts.from_flag.origin = true;
        } else if (std.mem.eql(u8, flag, "--cache")) {
            opts.cache = try takeValue(args, flag, &i, inline_val);
            opts.from_flag.cache = true;
        } else if (std.mem.eql(u8, flag, "--all")) {
            // dupes-only: the other commands have no whole-store scan, and
            // an accepted-and-ignored --all would read as a working knob.
            try rejectOutsideCommand(cmd, "dupes", flag);
            try rejectInlineValue(flag, inline_val);
            opts.all = true;
        } else if (std.mem.eql(u8, flag, "--revision")) {
            try rejectOutsideCommand(cmd, "pull", flag);
            opts.revision = try takeValue(args, flag, &i, inline_val);
        } else if (std.mem.eql(u8, flag, "--dest")) {
            try rejectOutsideCommand(cmd, "pull", flag);
            opts.dest = try takeValue(args, flag, &i, inline_val);
        } else if (std.mem.eql(u8, flag, "--check")) {
            try rejectOutsideCommand(cmd, "update", flag);
            try rejectInlineValue(flag, inline_val);
            opts.update_check = true;
        } else if (std.mem.eql(u8, flag, "--reload")) {
            try rejectOutsideCommand(cmd, "update", flag);
            try rejectInlineValue(flag, inline_val);
            opts.update_reload = true;
        } else if (std.mem.eql(u8, flag, "--repo")) {
            try rejectOutsideCommand(cmd, "update", flag);
            opts.update_repo = try takeValue(args, flag, &i, inline_val);
        } else if (std.mem.eql(u8, flag, "--id")) {
            try rejectOutsideMount(cmd, flag);
            opts.id = try takeValue(args, flag, &i, inline_val);
            opts.from_flag.id = true;
        } else if (std.mem.eql(u8, flag, "--psk")) {
            opts.psk_file = try takeValue(args, flag, &i, inline_val);
            opts.from_flag.psk_file = true;
            psk_file_set = true;
        } else if (std.mem.eql(u8, flag, "--piece")) {
            try rejectOutsideMount(cmd, flag);
            const raw = try takeValue(args, flag, &i, inline_val);
            const psz = parseSize(raw) catch {
                diagUsage("--piece {s}: bad size (want e.g. 16M)\n", .{raw});
                return error.BadSize;
            };
            if (psz > std.math.maxInt(u32)) {
                diagUsage("--piece {s}: too large (max 4294967295)\n", .{raw});
                return error.ValueTooLarge;
            }
            // A zero piece makes piece.cover() empty: reads would serve hole
            // zeros forever and nothing would ever hydrate.
            if (psz == 0) {
                diagUsage("--piece {s}: must be above zero\n", .{raw});
                return error.ZeroPieceSize;
            }
            opts.piece = @intCast(psz);
            opts.from_flag.piece = true;
        } else if (std.mem.eql(u8, flag, "--brun")) {
            try rejectOutsideMount(cmd, flag);
            opts.water.brun = try parsePercent(flag, try takeValue(args, flag, &i, inline_val));
            opts.from_flag.brun = true;
        } else if (std.mem.eql(u8, flag, "--bcull")) {
            try rejectOutsideMount(cmd, flag);
            opts.water.bcull = try parsePercent(flag, try takeValue(args, flag, &i, inline_val));
            opts.from_flag.bcull = true;
        } else if (std.mem.eql(u8, flag, "--bstop")) {
            try rejectOutsideMount(cmd, flag);
            opts.water.bstop = try parsePercent(flag, try takeValue(args, flag, &i, inline_val));
            opts.from_flag.bstop = true;
        } else if (std.mem.eql(u8, flag, "--direct-io")) {
            try rejectOutsideMount(cmd, flag);
            try rejectInlineValue(flag, inline_val);
            opts.direct_io = true;
            opts.from_flag.direct_io = true;
        } else if (std.mem.eql(u8, flag, "--kernel-cache")) {
            try rejectOutsideMount(cmd, flag);
            try rejectInlineValue(flag, inline_val);
            opts.direct_io = false;
            opts.from_flag.direct_io = true;
        } else if (std.mem.eql(u8, flag, "--allow-other")) {
            try rejectOutsideMount(cmd, flag);
            try rejectInlineValue(flag, inline_val);
            opts.allow_other = true;
            opts.from_flag.allow_other = true;
        } else if (std.mem.eql(u8, flag, "--detach")) {
            try rejectOutsideMount(cmd, flag);
            try rejectInlineValue(flag, inline_val);
            opts.detach = true;
            opts.from_flag.detach = true;
        } else if (std.mem.eql(u8, flag, "-f") or std.mem.eql(u8, flag, "--foreground")) {
            try rejectOutsideMount(cmd, flag);
            try rejectInlineValue(flag, inline_val);
            opts.detach = false;
            opts.from_flag.detach = true;
        } else if (std.mem.eql(u8, flag, "--listen")) {
            try rejectOutsideMount(cmd, flag);
            const raw = try takeValue(args, flag, &i, inline_val);
            opts.from_flag.listen = true;
            opts.listen_port = listenPort(raw) catch |err| {
                if (err == error.ZeroPort)
                    diagUsage("--listen {s}: port 0 is not a listen port (want 1-65535)\n", .{raw})
                else
                    diagUsage("--listen {s}: bad endpoint (want [IP:]PORT)\n", .{raw});
                return error.BadListen;
            };
        } else if (std.mem.eql(u8, flag, "--advertise")) {
            try rejectOutsideMount(cmd, flag);
            const v = try takeValue(args, flag, &i, inline_val);
            var it = std.mem.splitScalar(u8, v, ',');
            while (it.next()) |one| {
                // Comma-separated lists are commonly written with a space
                // after each comma; a leading/trailing space is not part of
                // the address and would fail parseV4 as a host name.
                const tok = std.mem.trim(u8, one, " \t");
                const hp = proto.parseHostPort(tok) catch |err| {
                    if (err == error.ZeroPort)
                        diagUsage("--advertise {s}: port 0 is not a peer port (want 1-65535)\n", .{v})
                    else
                        diagUsage("--advertise {s}: bad address (want IP[:PORT])\n", .{v});
                    return error.BadHostPort;
                };
                // Same contract --seed resolves for: every lease consumer
                // (peer dial, hops scoring) inet_pton's the ip field, so a
                // name here would publish an address no peer can ever dial,
                // silently dead-ending this node's P2P routes. Unlike a seed
                // it names our own interface, so there is nothing to resolve:
                // require the dotted quad where the flag is parsed.
                var quad: [4]u8 = undefined;
                if (!sys.parseV4(hp.ip, &quad)) {
                    diagUsage("--advertise {s}: {s} is not an IPv4 address (peers dial dotted quads only)\n", .{ v, hp.ip });
                    return error.BadAdvertiseIp;
                }
                if (!sys.isDialableHost(&quad)) {
                    diagUsage("--advertise {s}: {s} is not a dialable peer address\n", .{ v, hp.ip });
                    return error.UndialableIp;
                }
                try opts.advertise.append(gpa, .{
                    .ip = hp.ip,
                    .port = if (std.mem.findScalar(u8, tok, ':') != null) hp.port else null,
                });
                opts.from_flag.advertise = true;
            }
        } else if (std.mem.eql(u8, flag, "--seed")) {
            try rejectOutsideMount(cmd, flag);
            // Same surrounding-space trim --advertise applies to each
            // comma-separated token: a quoted " 10.0.0.9" is the address,
            // not a hostname proto.parseHostPort would then reject.
            const s = std.mem.trim(u8, try takeValue(args, flag, &i, inline_val), " \t");
            // Validate now with a named message instead of failing later in
            // mount setup with a bare parseInt error.
            const hp = proto.parseHostPort(s) catch |err| {
                if (err == error.ZeroPort)
                    diagUsage("--seed {s}: port 0 is not a peer port (want 1-65535)\n", .{s})
                else
                    diagUsage("--seed {s}: bad address (want HOST[:PORT])\n", .{s});
                return error.BadHostPort;
            };
            // Numeric form is gated here; a hostname that resolves to
            // 0.0.0.0 is refused in buildSeeds after DNS, same message.
            var seed_quad: [4]u8 = undefined;
            if (sys.parseV4(hp.ip, &seed_quad) and !sys.isDialablePeerIp(hp.ip)) {
                diagUsage("--seed {s}: {s} is not a dialable peer address\n", .{ s, hp.ip });
                return error.UndialableIp;
            }
            try opts.seed.append(gpa, s);
            opts.from_flag.seed = true;
        } else if (flag.len > 0 and flag[0] == '-') {
            // Plain print, like every other usage error in this loop; the
            // logger's level prefix is noise for a one-shot CLI failure.
            // Echo the original token so `--nope=x` still names what was typed.
            diagUsage("unknown flag {s} (see 'modelfs help')\n", .{a});
            return error.UnknownFlag;
        } else {
            try rest.append(gpa, a);
        }
    }
    if (read_env and !log_set) {
        if (envValue(environ, envName(.log))) |v| {
            opts.log_level = try takeLogLevel(envName(.log), v);
            opts.from_env.log = true;
        }
    }
    // Flag and env sources share one gate: an empty id makes this node
    // publish the same lease file as every other empty-id node and
    // overwrite each other, and an id that cannot ride in the lease file
    // name or JSON document (separator, quote, control byte, leading dot)
    // makes every peer's parser refuse the lease -- either way this node
    // drops out of discovery while NFS fallback hides why. Same rules
    // discover.hostname answers to.
    if (opts.id) |id| {
        if (!discover.validId(id)) {
            var lbuf: [512]u8 = undefined;
            diagUsage("{s}", .{badIdLine(&lbuf, id)});
            return error.BadId;
        }
    }
    // Cross-field gate on the cull watermarks: each value is individually a
    // percentage (parsePercent), but only the strict ordering brun > bcull >
    // bstop gives phase() working hysteresis. Out of order, the daemon
    // hard-culls far above the intended floor (bstop >= bcull) or punches
    // candidates every tick in the run/cull flap band (brun <= bcull).
    if (!cull.ordered(opts.water)) {
        diagUsage("watermarks out of order (brun {d}, bcull {d}, bstop {d}): need brun > bcull > bstop\n", .{ opts.water.brun, opts.water.bcull, opts.water.bstop });
        return error.BadWatermarks;
    }
    // Empty path flags would fail later as "not reachable" / missing PSK
    // with no mention of the flag; refuse them at parse like a missing
    // argument. Empty env values already count as unset (defaults apply).
    if (opts.origin) |o| try refuseEmpty("--origin", o);
    try refuseEmpty("--cache", opts.cache);
    try refuseEmpty("--psk", opts.psk_file);
    // loadPsk prefers MODELFS_PSK_VALUE over the file. Both set on mount
    // would start with the env secret while the operator believed --psk
    // (or MODELFS_PSK) won, matching the documented "explicit flag wins"
    // for every other pair. status/peers/pin/unpin never load the secret, so a
    // shell-wide inline value must not fail those commands the way the
    // e2e suites pass --psk to them. `config` shares mount's scope (it
    // reports exactly the knobs a mount would run with), so it refuses the
    // same pair: accepting it there would print a resolved psk_file beside
    // a set psk_value that mount would never start with.
    if (mountScope(cmd) and opts.psk_value != null and psk_file_set) {
        diagUsage("MODELFS_PSK_VALUE cannot be combined with --psk or MODELFS_PSK; pick one\n", .{});
        return error.ConflictingPsk;
    }
    // Empty positional after flags (`mount ""`) is the same missing
    // directory as omitting the argument; refuse it here so cmdMount never
    // sees a zero-length path that would fail later as "not reachable".
    if (std.mem.eql(u8, cmd, "mount")) {
        for (rest.items) |r| {
            if (r.len == 0) {
                diagUsage("mount takes exactly one directory argument (see 'modelfs help')\n", .{});
                return error.MissingValue;
            }
        }
    }
    // Applied once the parse succeeded so a later usage error does not
    // leave a half-applied ceiling. Under test the process-wide logger
    // stays at the runner default; callers assert opts.log_level.
    if (!builtin.is_test) active_log_level = opts.log_level;
    return .{ .cmd = cmd, .opts = opts, .rest = try rest.toOwnedSlice(gpa) };
}

const max_psk_file_bytes = proto.max_psk_bytes + "\r\n".len;

fn loadPsk(gpa: std.mem.Allocator, opts: Opts) ![]u8 {
    // An empty shared secret would authenticate every "Bearer " request;
    // refuse it before any socket is bound.
    if (opts.psk_value) |v| {
        // Same surrounding-whitespace trim as the file form: openssl-rand
        // files and systemd EnvironmentFile lines carry a trailing newline,
        // and a leading/trailing space would start the daemon then 401 every
        // peer (bearerOk trims the received token but hashes `want`
        // verbatim, so "secret " never equals the wire form "secret").
        const trimmed = std.mem.trim(u8, v, " \t\r\n");
        if (trimmed.len == 0) {
            diagFailed("MODELFS_PSK_VALUE is empty; refusing to serve unauthenticated\n", .{});
            return error.EmptyPsk;
        }
        // Cap the token that actually rides the wire, after trim: a
        // max-size secret plus a trailing newline is still one legal token.
        if (trimmed.len > proto.max_psk_bytes) {
            diagFailed("MODELFS_PSK_VALUE is longer than {d} bytes; refusing\n", .{proto.max_psk_bytes});
            return error.PskTooLarge;
        }
        // Floor, like the cap above: the peer port answers guesses at
        // line rate, so a short secret is online-brute-forceable.
        if (trimmed.len < proto.min_psk_bytes) {
            diagFailed("MODELFS_PSK_VALUE is shorter than {d} bytes; refusing a guessable shared secret (generate one: umask 077; openssl rand -hex 32)\n", .{proto.min_psk_bytes});
            return error.PskTooShort;
        }
        return dupeHeaderSafePsk(gpa, trimmed);
    }
    var z: [sys.c.PATH_MAX]u8 = undefined;
    const p = try sys.toZ(&z, opts.psk_file);
    var open_errno: i32 = 0;
    var file_mode: sys.c.mode_t = 0;
    const raw = sys.readFileAllocOpenErrno(gpa, p, max_psk_file_bytes, &open_errno, &file_mode) catch |err| switch (err) {
        // Remediation output for operators, like every other usage print in
        // this file: suppressed under test so the named errors stay
        // assertable without tripping the runner's error-log counter. A
        // present-but-unreadable file (EACCES, EISDIR) must not be reported
        // as "missing" -- the operator would be told to recreate a file that
        // actually needs its permissions fixed.
        error.OpenFailed => {
            if (open_errno != sys.c.ENOENT) {
                diagFailed("cannot read PSK at {s} (errno {d}); check the file's permissions\n", .{ opts.psk_file, open_errno });
                return error.PskUnreadable;
            }
            diagFailed("missing PSK at {s} (mode 0600). create one: umask 077; openssl rand -hex 32 > {s}\n", .{ opts.psk_file, opts.psk_file });
            return error.MissingPsk;
        },
        else => {
            diagFailed("cannot read PSK at {s}: {t}\n", .{ opts.psk_file, err });
            return error.PskUnreadable;
        },
    };
    defer {
        std.crypto.secureZero(u8, raw);
        gpa.free(raw);
    }
    // Mode of the fd we just read, not a later path-stat: swapping the
    // file between read and chmod-check would otherwise let a world-readable
    // secret through. Other bits mean any local user can steal the cluster
    // credential; group bits are a warning (a dedicated group is a valid
    // deployment).
    if ((file_mode & 0o007) != 0) {
        diagFailed("PSK file {s} is world-readable; chmod 600 {s} and remount\n", .{ opts.psk_file, opts.psk_file });
        return error.PskWorldReadable;
    }
    if ((file_mode & 0o070) != 0) {
        std.log.warn("PSK file {s} is readable by group; run: chmod 600 {s}", .{ opts.psk_file, opts.psk_file });
    }
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) {
        diagFailed("PSK at {s} is empty; refusing to serve unauthenticated\n", .{opts.psk_file});
        return error.EmptyPsk;
    }
    if (trimmed.len > proto.max_psk_bytes) {
        diagFailed("PSK at {s} is longer than {d} bytes after trimming; refusing\n", .{ opts.psk_file, proto.max_psk_bytes });
        return error.PskTooLarge;
    }
    // Floor, like the cap above: the peer port answers guesses at
    // line rate, so a short secret is online-brute-forceable.
    if (trimmed.len < proto.min_psk_bytes) {
        diagFailed("PSK at {s} is shorter than {d} bytes; refusing a guessable shared secret (regenerate: umask 077; openssl rand -hex 32 > {s})\n", .{ opts.psk_file, proto.min_psk_bytes, opts.psk_file });
        return error.PskTooShort;
    }
    return dupeHeaderSafePsk(gpa, trimmed);
}

/// Copies the shared secret, refusing CR or LF anywhere inside it. The
/// secret is embedded verbatim in the peer protocol's "Authorization" header
/// (peer.zig sendRequest) and compared byte-exact there (proto.bearerOk), so
/// a line break would split one node's request head mid-token: every fetch
/// between two such nodes fails 401 with only probe_err counting the storm.
/// Spaces and tabs ride fine (both sides trim only the token's ends); any
/// other byte, non-ASCII included, passes through the slice-based head parser
/// untouched. Failing at load names the cause instead of leaving the operator
/// a cluster that reads as PSK-drifted.
fn dupeHeaderSafePsk(gpa: std.mem.Allocator, secret: []const u8) ![]u8 {
    for (secret) |ch| {
        if (ch == '\r' or ch == '\n') {
            diagFailed("shared secret contains a line break; it would corrupt the peer request head -- regenerate it (umask 077; openssl rand -hex 32)\n", .{});
            return error.PskNotHeaderSafe;
        }
    }
    return gpa.dupe(u8, secret);
}

/// realpath of path, creating the directory first when missing. label names
/// the directory ("mountpoint", "cache") in failure messages.
fn ensureDirReal(io: std.Io, gpa: std.mem.Allocator, path: []const u8, label: []const u8) ![]u8 {
    const abs = sys.realpathAlloc(io, gpa, path) catch blk: {
        const rc = sys.mkdirAll(path, 0o755);
        if (rc != 0) {
            diagFailed("cannot create {s} {s} (errno {d})\n", .{ label, path, -rc });
            return error.MkdirFailed;
        }
        break :blk sys.realpathAlloc(io, gpa, path) catch {
            diagFailed("{s} {s} is not reachable\n", .{ label, path });
            return error.BadPath;
        };
    };
    // realpath succeeds for a regular file; mkdir under it then fails as
    // a bare ENOTDIR from ensureLayout. Same named refusal origin uses.
    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    if (!if (sys.toZ(&zbuf, abs)) |z| pathIsDir(z) else |_| false) {
        diagFailed("{s} {s} is not a directory\n", .{ label, path });
        gpa.free(abs);
        return error.NotDir;
    }
    return abs;
}

/// Seed addresses for Catalog: "--seed HOST[:PORT]" entries. HOST is
/// documented to work, but peer dials only accept dotted quads (inet_pton),
/// so a name must be resolved exactly once here at mount setup, where an
/// unresolvable host can fail the mount loudly instead of silently dead-
/// seeding every discovery tick's dial.
const SeedList = struct {
    addrs: std.ArrayList(proto.LeaseAddr) = .empty,
    /// Backing storage for names resolved at startup; the Catalog borrows
    /// `addrs` for the process lifetime and frees nothing.
    owned_ips: std.ArrayList([]u8) = .empty,

    fn deinit(self: *SeedList, gpa: std.mem.Allocator) void {
        for (self.owned_ips.items) |ip| gpa.free(ip);
        self.owned_ips.deinit(gpa);
        self.addrs.deinit(gpa);
    }
};

fn buildSeeds(gpa: std.mem.Allocator, specs: []const []const u8) !SeedList {
    var out: SeedList = .{};
    errdefer out.deinit(gpa);
    for (specs) |s| {
        const hp = try proto.parseHostPort(s);
        var quad: [4]u8 = undefined;
        if (sys.parseV4(hp.ip, &quad)) {
            if (!sys.isDialableHost(&quad)) {
                diagUsage("--seed {s}: {s} is not a dialable peer address\n", .{ s, hp.ip });
                return error.SeedUndialable;
            }
            try out.addrs.append(gpa, hp);
            continue;
        }
        var rb: [64]u8 = undefined;
        const rip = sys.resolveIpv4(hp.ip, &rb) orelse {
            diagUsage("--seed {s}: host {s} does not resolve to an IPv4 address\n", .{ s, hp.ip });
            return error.SeedUnresolved;
        };
        var resolved: [4]u8 = undefined;
        if (!sys.parseV4(rip, &resolved) or !sys.isDialableHost(&resolved)) {
            diagUsage("--seed {s}: host {s} resolved to {s}, which is not a dialable peer address\n", .{ s, hp.ip, rip });
            return error.SeedUndialable;
        }
        const owned = try gpa.dupe(u8, rip);
        errdefer gpa.free(owned);
        // owned_ips is the ownership record; addrs borrows its bytes for the
        // daemon's lifetime, so the record entry must exist before the
        // borrow is published and be unwound if the borrow append fails.
        try out.owned_ips.append(gpa, owned);
        errdefer _ = out.owned_ips.pop();
        try out.addrs.append(gpa, .{ .ip = owned, .port = hp.port, .mbps = 0 });
    }
    return out;
}

fn checkCachePieceSize(piece_size: u32, block_size: u64) !void {
    if (piece_size == 0 or block_size == 0 or piece_size % block_size != 0)
        return error.BadCachePieceSize;
}

/// `what` names where the grid came from, so a refusal reads as the
/// operator's flag or as the artifact that recorded it. Every grid the
/// daemon can write passes through here, whether the operator named it or a
/// sidecar header did.
fn validateCachePieceSize(store: *const store_mod.Store, piece_size: u32, what: []const u8) !void {
    var buf: [sys.c.PATH_MAX]u8 = undefined;
    const path = try store.cacheDataPath(&buf, "");
    var fs: sys.c.struct_statfs = undefined;
    const rc = sys.statfsNoFollow(path, &fs);
    if (rc != 0) {
        diagFailed("cannot inspect cache filesystem {s} (errno {d})\n", .{ path, -rc });
        return error.CacheStatfs;
    }
    const block_size = sys.fsCount(fs.f_bsize);
    checkCachePieceSize(piece_size, block_size) catch |err| {
        diagFailed("{s} {d} must be a positive multiple of cache filesystem block size {d}\n", .{ what, piece_size, block_size });
        return err;
    };
}

test "cache piece size must align to the filesystem block size" {
    try checkCachePieceSize(4096, 4096);
    try checkCachePieceSize(65536, 65536);
    try checkCachePieceSize(piece.default_size, 65536);
    try std.testing.expectError(error.BadCachePieceSize, checkCachePieceSize(4096, 65536));
    try std.testing.expectError(error.BadCachePieceSize, checkCachePieceSize(65537, 65536));
    try std.testing.expectError(error.BadCachePieceSize, checkCachePieceSize(0, 4096));
    try std.testing.expectError(error.BadCachePieceSize, checkCachePieceSize(4096, 0));
    try std.testing.expectError(error.BadCachePieceSize, checkCachePieceSize(std.math.maxInt(u32), 65536));
}

test "cache piece size validation probes the data filesystem" {
    var buf: [128]u8 = undefined;
    const cache = try sys.scratchDir(&buf, "modelfs-cache-geometry");
    defer sys.deleteTree(std.testing.io, cache);
    var store = store_mod.Store.init(std.testing.allocator, std.testing.io, "/unused", cache, piece.default_size);
    defer store.deinit();
    try std.testing.expectError(error.CacheStatfs, validateCachePieceSize(&store, piece.default_size, "--piece"));

    try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
    var path_buf: [sys.c.PATH_MAX]u8 = undefined;
    const data = try store.cacheDataPath(&path_buf, "");
    var fs: sys.c.struct_statfs = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statfsNoFollow(data, &fs));
    const block_size = std.math.cast(u32, fs.f_bsize) orelse return error.TestUnexpectedResult;
    try std.testing.expect(block_size > 1);
    try validateCachePieceSize(&store, block_size, "--piece");
    try std.testing.expectError(error.BadCachePieceSize, validateCachePieceSize(&store, block_size - 1, "--piece"));
    try std.testing.expectError(error.BadCachePieceSize, validateCachePieceSize(&store, block_size + 1, "--piece"));
}

fn cmdMount(init: std.process.Init, opts: Opts, mount: []const u8) !u8 {
    const gpa = init.gpa;
    const origin_raw = opts.origin orelse {
        diagUsage("mount needs --origin (the NFS path, e.g. /mnt/nas/models; or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    const origin = resolveOriginDir(init.io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);

    const mount_abs = ensureDirReal(init.io, gpa, mount, "mountpoint") catch return 1;
    defer gpa.free(mount_abs);

    const cache = ensureDirReal(init.io, gpa, opts.cache, "cache") catch return 1;
    defer gpa.free(cache);

    // Dependent-path gate: the kernel routes by mount, so origin preads or
    // cache piece writes under the mountpoint would come back through this
    // daemon's own FUSE handlers, each nesting another request until the
    // handler threads exhaust and the mount wedges. Origin overlapping the
    // cache would write piece files onto the shared store (every node's
    // data/meta/pin landing in the origin, stomping each other). Both
    // sides are already realpaths, so symlinks cannot smuggle the overlap
    // past this check.
    if (pathsOverlap(origin, mount_abs)) {
        diagFailed("mountpoint {s} equals or contains origin {s}; mount outside the origin\n", .{ mount_abs, origin });
        return 1;
    }
    if (pathsOverlap(cache, mount_abs)) {
        diagFailed("mountpoint {s} equals or contains cache {s}; keep the cache outside the mountpoint\n", .{ mount_abs, cache });
        return 1;
    }
    if (pathsOverlap(origin, cache)) {
        diagFailed("origin {s} equals or overlaps cache {s}; keep the cache off the origin\n", .{ origin, cache });
        return 1;
    }

    // MissingPsk/EmptyPsk/PskUnreadable are already reported with remediation
    // steps inside loadPsk; anything else still needs a one-line cause before
    // the clean exit.
    const psk = loadPsk(gpa, opts) catch |err| {
        if (err != error.MissingPsk and err != error.EmptyPsk and err != error.PskUnreadable and err != error.PskWorldReadable and err != error.PskTooLarge and err != error.PskTooShort and err != error.PskNotHeaderSafe)
            diagFailed("load PSK: {t}\n", .{err});
        return 1;
    };
    defer {
        std.crypto.secureZero(u8, psk);
        gpa.free(psk);
    }
    // The secret is in memory from here: refuse cores so a crash cannot
    // spill it, and drop MODELFS_PSK_VALUE so fuse_main's auto_unmount
    // helper cannot inherit it through the environment block.
    disableCoreDumps() catch {
        diagFailed("cannot disable core dumps; refusing to start with the PSK in a dumpable process\n", .{});
        return 1;
    };
    scrubPskEnv();

    var id_buf: [256]u8 = undefined;
    const id = try gpa.dupe(u8, opts.id orelse discover.hostname(&id_buf));
    defer gpa.free(id);

    const local_ips = discover.localIpv4(gpa) catch |err| blk: {
        std.log.warn("cannot enumerate local IPv4 ({t}); advertise may be empty", .{err});
        break :blk @as([][]const u8, &.{});
    };
    defer {
        if (local_ips.len > 0) {
            for (local_ips) |s| gpa.free(s);
            gpa.free(local_ips);
        }
    }
    if (local_ips.len == 0) std.log.warn("no non-loopback IPv4; advertise may be empty", .{});

    const eff_port: u16 = opts.listen_port orelse proto.default_port;

    var addrs = try discover.leaseAddrs(gpa, opts.advertise.items, local_ips, eff_port);
    defer addrs.deinit(gpa);
    for (addrs.items) |a| {
        std.log.info("advertise {s}:{d}", .{ a.ip, a.port });
    }

    var seed_list = buildSeeds(gpa, opts.seed.items) catch |err| switch (err) {
        // Already reported with the offending flag inside buildSeeds.
        error.SeedUnresolved, error.SeedUndialable => return 1,
        else => {
            diagFailed("build seeds: {t}\n", .{err});
            return 1;
        },
    };
    defer seed_list.deinit(gpa);
    for (seed_list.addrs.items) |s| {
        std.log.info("seed {s}:{d}", .{ s.ip, s.port });
    }

    const st = try gpa.create(fuse_fs.State);
    st.init(gpa, init.io, origin, cache, opts.piece, opts.water, id, addrs.items, local_ips, seed_list.addrs.items, psk, opts.direct_io);
    st.mountpoint = mount_abs;
    st.allow_other = opts.allow_other;
    st.detach = opts.detach;
    st.log_level = opts.log_level;
    st.listen_port = eff_port;
    // From here every error return owns st. Without this, an allocation
    // failure while building the fuse argv escaped without teardown,
    // leaking the bound listen fds and skipping the shutdown path that
    // every named failure below takes.
    errdefer teardownMount(st);
    sys.requireKernelFloor() catch {
        teardownMount(st);
        return 1;
    };
    const layout_rc = st.store.ensureLayout();
    if (layout_rc != 0) {
        diagFailed("cannot create cache dirs under {s} (errno {d})\n", .{ cache, -layout_rc });
        teardownMount(st);
        return 1;
    }
    validateCachePieceSize(&st.store, opts.piece, "--piece") catch {
        teardownMount(st);
        return 1;
    };
    // One wall-clock instant for both lease steps, like every discovery tick
    // (discLoop): publish's until stamp and refresh's expiry filter decide
    // against the same sample instead of two reads drifting across startup,
    // which could persist a lease a same-tick refresh would call expired.
    const cluster_now = sys.nowSec(init.io);
    fuse_fs.tickCluster(st, cluster_now);
    st.server.bindAll(addrs.items) catch |err| {
        std.log.err("bind peer http: {t}", .{err});
        teardownMount(st);
        return 1;
    };

    // The whole effective configuration in one line: a cull/listen/io
    // misconfiguration must be diagnosable from the journal alone, without
    // reconstructing which flag or env var won. Secrets never appear here.
    std.log.info("mount {s} origin={s} cache={s} id={s} piece={d} listen=:{d} io={s} water={d}/{d}/{d} allow_other={}", .{
        mount_abs,                                  origin,           cache,
        id,                                         opts.piece,       eff_port,
        if (opts.direct_io) "direct" else "kernel", opts.water.brun,  opts.water.bcull,
        opts.water.bstop,                           opts.allow_other,
    });

    const rc = fuse_fs.run(st);
    // Lifecycle closure next to the startup "mount" line: when this node
    // later shows up with an expired lease in `modelfs peers`, the journal
    // distinguishes a cleanly stopped daemon from one that crashed or was
    // killed by the absence of this line. A nonzero rc means the mount never
    // served; libfuse already narrated the failure on stderr.
    return teardownMountAfterRun(st, rc, mount_abs);
}

/// Heap-State counterpart of `State.deinit`: the mount path allocates
/// State with gpa.create, so teardown has to destroy it too. Used on
/// pre-serve setup failure paths where no peer workers have started.
fn teardownMount(st: *fuse_fs.State) void {
    st.deinit();
    if (st.leaked) return;
    st.gpa.destroy(st);
}

/// Post-serve teardown for `cmdMount` and `cmdHandover`. If a stuck peer
/// worker outlived `State.deinit`'s drain (`st.leaked == true`), terminates
/// the process directly via `_exit` so caller `defer` blocks do not zero/free
/// slices borrowed by `State` (`origin`, `cache`, `psk`, `local_ips`, etc.)
/// or tear down the allocator while that worker is still alive.
fn teardownMountAfterRun(st: *fuse_fs.State, rc: c_int, log_unmount: ?[]const u8) u8 {
    st.deinit();
    if (rc == 0) {
        if (log_unmount) |mp| std.log.info("unmounted {s}", .{mp});
    }
    const code: u8 = @intCast(@min(if (rc < 0) 1 else rc, 255));
    if (st.leaked) std.c._exit(code);
    st.gpa.destroy(st);
    return code;
}

/// Refuse core dumps for this process. The cluster PSK lives in daemon
/// memory for the mount lifetime; a crash would otherwise write it
/// wherever kernel.core_pattern points (often a world-readable file).
/// Both soft and hard limits go to zero so a later setrlimit in this
/// process cannot raise them without CAP_SYS_RESOURCE. Failure is
/// returned so mount can refuse to keep the secret in a dumpable process.
/// Lives here (mount-time process policy), not in sys.zig (syscall
/// wrappers: EINTR retry, CLOEXEC, nofollow, owner-only writes).
fn disableCoreDumps() !void {
    std.posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch |err| {
        std.log.err("cannot disable core dumps ({t}); a crash may write the cluster PSK", .{err});
        return err;
    };
}

/// Drops MODELFS_PSK_VALUE from the process environment so the
/// auto_unmount fusermount helper (spawned from fuse_main) and
/// /proc/<pid>/environ cannot inherit the inline secret. The daemon
/// already holds its own copy from loadPsk.
///
/// The value is blanked in place rather than c.unsetenv'd: start.zig hands
/// std an Environ.Block that ALIASES the libc environ array, and libc
/// compacts that array in place on unsetenv, parking its NULL terminator
/// inside a slot std still counts as live -- the first std.log after this
/// scrub then unwrapped that NULL on musl static builds (and the trace
/// printer deadlocked re-entering the environ lock mid-scan). Blank the
/// value bytes instead: the array keeps its shape, children inherit the
/// known knob with a meaningless name, and the env block's copy of the
/// secret is destroyed, which unsetenv never did (it only dropped the
/// pointer). The startup heap dupe in the environ map still lives until
/// process exit, exactly like the daemon's own loadPsk copy does.
fn scrubPskEnv() void {
    const prefix = "MODELFS_PSK_VALUE=";
    var i: usize = 0;
    while (std.c.environ[i]) |entry| : (i += 1) {
        const str = std.mem.span(entry);
        if (std.mem.startsWith(u8, str, prefix)) {
            // X-fill only the value: the entry must keep its '='. std's
            // Environ.scan slices the value as entry[key_end + 1 .. nul],
            // and an entry with no '=' at all (start > end) is a panic in
            // safe builds and UB in release -- this exact crash shipped in
            // 0.10.0 when the scrub X-filled the whole entry. Children
            // inherit a meaningless all-X value instead of the secret.
            @memset(str[prefix.len..], 'X');
        }
    }
}

/// Only liveness fields matter here; every other status.json field is
/// ignored (and validated by whoever consumes the full document). now_s and
/// mono_s are optional so artifacts from older builds keep parsing: without
/// a stamp the staleness gate below simply cannot fire.
const StatusLiveness = struct { pid: i64, now_s: ?i64 = null, mono_s: ?i64 = null, boot_s: ?i64 = null };

/// How long a status.json may go unrefreshed before `status` stops serving
/// it as evidence of a working mount. The discovery tick rewrites the
/// artifact every 10s, so a daemon that stops after writing it is still
/// served for twelve ticks; a daemon wedged inside a hung origin call or a
/// stuck worker leaves the file aging past it while its pid lives on, which
/// the pid check alone cannot catch.
const max_status_age_secs: i64 = 120;

/// Seconds since the heartbeat was written. Prefer `boot_s` (CLOCK_BOOTTIME,
/// comparable across processes on this machine and still advancing across a
/// suspend), then `mono_s` for artifacts from builds that predate it, so an
/// NTP step or admin clock set cannot make a wedged daemon look fresh or a
/// healthy one look dead. Fall back to wall-clock `now_s` for artifacts from
/// older builds. Saturating subtract so a hostile i64-min stamp cannot
/// overflow the subtraction in safe builds. A monotonic stamp ahead of now is
/// a previous-boot leftover or a hostile future stamp: both clocks reset on
/// reboot, and `now -| stamp` would read as age 0, so the gap is taken the
/// other way. The wall-clock fallback takes the same symmetric gap: a
/// future `now_s` (a VM restored with its RTC ahead, then corrected back,
/// leaving a leftover whose pid was reused) must not saturate to age 0 and
/// serve forever. A small future gap inside the freshness window still
/// serves, exactly as the monotonic arms do.
fn statusAgeSecs(io: std.Io, doc: StatusLiveness) ?i64 {
    if (doc.boot_s) |stamp| {
        const now = sys.bootSec(io);
        return if (stamp > now) stamp -| now else now -| stamp;
    }
    if (doc.mono_s) |stamp| {
        const now = sys.monoSec(io);
        return if (stamp > now) stamp -| now else now -| stamp;
    }
    if (doc.now_s) |stamp| {
        const now = sys.nowSec(io);
        return if (stamp > now) stamp -| now else now -| stamp;
    }
    return null;
}

/// Same pid + 120s heartbeat gates `status` and `update` use. On success
/// `blob_out` owns the document (caller frees). Failures print a named
/// line through printErr and return error.NotLive.
fn liveDaemon(io: std.Io, gpa: std.mem.Allocator, cache: []const u8, blob_out: *?[]u8) error{ NotLive, OutOfMemory }!i64 {
    blob_out.* = null;
    var z: [sys.c.PATH_MAX]u8 = undefined;
    const p = store_mod.Store.cacheStatusPath(cache, &z) catch {
        printErr("modelfs: cache path too long to name {s}/{s}\n", .{ cache, store_mod.status_file });
        return error.NotLive;
    };
    var open_errno: i32 = 0;
    // The writer's derived widest-document bound, not a private guess: a cap
    // below it rejects a healthy daemon's document as unreadable, and `status`
    // would report a running mount as down.
    const blob = sys.readFileAllocNoFollowOpenErrno(gpa, p, fuse_fs.status_doc_max_bytes, &open_errno, null) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        // A file past the widest document the daemon can publish is not the
        // daemon's own output; saying "no status.json" sends the operator
        // looking for a mount that never came up instead of for the file
        // that is there.
        if (err == error.FileTooBig)
            printErr("modelfs: not running ({s}/{s} is larger than any document the daemon writes)\n", .{ cache, store_mod.status_file })
        else if (err == error.OpenFailed and open_errno != sys.c.ENOENT)
            printErr("modelfs: cannot read {s}/{s} (errno {d}); cannot tell whether the daemon is running\n", .{ cache, store_mod.status_file, open_errno })
        else
            printErr("modelfs: not running (no {s}/{s})\n", .{ cache, store_mod.status_file });
        return error.NotLive;
    };
    const doc = std.json.parseFromSlice(StatusLiveness, gpa, blob, .{ .ignore_unknown_fields = true }) catch {
        printErr("modelfs: not running ({s}/{s} is unreadable)\n", .{ cache, store_mod.status_file });
        gpa.free(blob);
        return error.NotLive;
    };
    defer doc.deinit();
    if (!sys.pidAlive(doc.value.pid)) {
        printErr("modelfs: not running (stale status.json names exited pid {d})\n", .{doc.value.pid});
        gpa.free(blob);
        return error.NotLive;
    }
    if (statusAgeSecs(io, doc.value)) |age| {
        // A monotonic stamp ahead of the reader's is a pre-reboot leftover
        // or a hostile future stamp; statusAgeSecs reports its size as an
        // age, so the same value has to fail the gate here.
        const future_mono = if (doc.value.boot_s) |stamp|
            stamp > sys.bootSec(io)
        else if (doc.value.mono_s) |stamp|
            stamp > sys.monoSec(io)
        else
            false;
        if (age > max_status_age_secs or future_mono) {
            printErr("modelfs: not serving ({s}/{s} is {d}s stale; the daemon stopped ticking)\n", .{ cache, store_mod.status_file, age });
            gpa.free(blob);
            return error.NotLive;
        }
    }
    blob_out.* = blob;
    return doc.value.pid;
}

fn cmdSchema(io: std.Io, gpa: std.mem.Allocator, path: ?[]const u8) !u8 {
    const bytes = clispec.schemaJson(gpa, build_options.version, path) catch |err| switch (err) {
        error.UnknownCommand => {
            diagUsage("schema: unknown command (see 'modelfs schema')\n", .{});
            return 2;
        },
        else => return err,
    };
    defer gpa.free(bytes);
    if (!writeOut(io, bytes)) return 1;
    if (!writeOut(io, "\n")) return 1;
    return 0;
}

fn cmdStatus(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    var blob: ?[]u8 = null;
    _ = liveDaemon(io, gpa, opts.cache, &blob) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotLive => return 1,
    };
    defer if (blob) |b| gpa.free(b);
    if (clispec.asTextTable(opts.output)) return if (writeStatusTable(io, gpa, blob.?)) 0 else 1;
    return if (writeOut(io, blob.?)) 0 else 1;
}

fn writeStatusTable(io: std.Io, gpa: std.mem.Allocator, blob: []const u8) bool {
    const parsed = std.json.parseFromSlice(std.json.Value, gpa, blob, .{}) catch return false;
    defer parsed.deinit();
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return false,
    };
    if (!printOut(io, gpa, "{s:<16} {s}\n", .{ "field", "value" })) return false;
    var it = obj.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.* == .object and std.mem.eql(u8, entry.key_ptr.*, "stats")) {
            var sit = entry.value_ptr.object.iterator();
            while (sit.next()) |stat| {
                var name: [96]u8 = undefined;
                const label = std.mem.print(&name, "stats.{s}", .{stat.key_ptr.*}) catch "stats";
                if (!printStatusCell(io, gpa, label, stat.value_ptr.*)) return false;
            }
            continue;
        }
        if (!printStatusCell(io, gpa, entry.key_ptr.*, entry.value_ptr.*)) return false;
    }
    return true;
}

fn printStatusCell(io: std.Io, gpa: std.mem.Allocator, key: []const u8, value: std.json.Value) bool {
    var buf: [128]u8 = undefined;
    const shown = switch (value) {
        .null => "null",
        .bool => |b| if (b) "true" else "false",
        .integer => |n| std.mem.print(&buf, "{d}", .{n}) catch return false,
        .float => |n| std.mem.print(&buf, "{d}", .{n}) catch return false,
        .number_string => |s| proto.displayName(s),
        .string => |s| proto.displayName(s),
        .array, .object => std.json.Stringify.valueAlloc(gpa, value, .{}) catch return false,
    };
    const owned = switch (value) {
        .array, .object => true,
        else => false,
    };
    defer if (owned) gpa.free(shown);
    return printOut(io, gpa, "{s:<16} {s}\n", .{ proto.displayName(key), shown });
}

test "json string bytes escape non-UTF-8 paths as strings" {
    // Bug pinned: a legal Linux filename with a raw 0xff byte passed
    // relOk byte-exact, but --output=json emitted Stringify's byte-array
    // form (`[97,255,98]`) for the path field, a valid-JSON wrong type
    // no strict consumer accepts as the path. The escaped form must
    // parse back as a string and carry the byte as ﻿.
    const gpa = std.testing.allocator;
    const esc = try jsonStringBytes(gpa, "a\xffb");
    defer gpa.free(esc);
    try std.testing.expectEqualStrings("\"a\\u00ffb\"", esc);
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, esc, .{});
    defer parsed.deinit();
    // \u00ff is code point U+00FF, so a JSON parser yields its UTF-8
    // encoding: the byte identity is not recoverable from JSON text,
    // but the value stays a string instead of collapsing to an array.
    try std.testing.expectEqualStrings("a\xc3\xbfb", parsed.value.string);
    const utf8 = try jsonStringBytes(gpa, "café");
    defer gpa.free(utf8);
    try std.testing.expectEqualStrings("\"café\"", utf8);
}

test "status text table withholds control bytes in keys and values" {
    // Bug pinned: the table echoed status.json keys and string values
    // verbatim, so a forged newline printed a second fake field line.
    // peers text already gates its id through displayName; status is the
    // sibling surface over the same kind of file and must gate too. The
    // JSON passthrough is unchanged (the writer escapes controls).
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expect(writeStatusTable(std.testing.io, gpa, "{\"id\":\"n\\nforged\",\"pid\":1,\"stats\":{\"ok\":1}}"));
    try std.testing.expect(std.mem.find(u8, out.items, "forged") == null);
    try std.testing.expect(std.mem.find(u8, out.items, "<name withheld: control bytes>") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "stats.ok") != null);
}

const update_wait_ms: u32 = 30_000;
const update_poll_ms: u32 = 50;

/// Copies the handover request token for the ack the replacement image
/// writes once it is serving (`fuse_fs.State.update_token`). Null means the
/// copy failed and no ack will be written, so the caller logs it like the
/// sibling read/decode failures: a silent null here leaves the waiting CLI
/// polling for the full `update_wait_ms` against a mount that already
/// swapped, with no line saying why no ack came.
fn adoptUpdateToken(st: *fuse_fs.State, token: []const u8) ?[]const u8 {
    return st.gpa.dupe(u8, token) catch null;
}

test "adoptUpdateToken copies on success and reports allocation failure as null" {
    const gpa = std.testing.allocator;
    var st: fuse_fs.State = undefined;
    st.gpa = gpa;
    const tok = adoptUpdateToken(&st, "0123456789abcdef0123456789abcdef") orelse return error.TestUnexpectedResult;
    defer gpa.free(tok);
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", tok);
    var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    st.gpa = failing.allocator();
    try std.testing.expect(adoptUpdateToken(&st, "token") == null);
    try std.testing.expect(failing.has_induced_failure);
}

/// Publishes the update request into the cache by writing a per-pid staging
/// file and renaming it onto update.req. Every arm that does not publish
/// drops the stage: nothing sweeps the cache tree, so an abandoned
/// update.req.tmp.<pid> would sit there for every later run that lands on
/// the same pid.
fn publishReqStaged(cache: []const u8, req: []const u8) !void {
    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
    const req_path = sys.joinZ(&pbuf, cache, handover.req_file) catch return error.StageNameTooLong;
    var sbuf: [32]u8 = undefined;
    const ext = std.mem.print(&sbuf, ".tmp.{d}", .{sys.pidSelf()}) catch return error.StageNameTooLong;
    var tbuf: [sys.c.PATH_MAX]u8 = undefined;
    const staged = sys.appendExt(&tbuf, req_path, ext) catch return error.StageNameTooLong;
    if (sys.writeFileOwnerOnlyDurable(staged, req) != 0) {
        _ = sys.unlink(staged);
        return error.StageWriteFailed;
    }
    if (sys.rename(staged, req_path) != 0) {
        _ = sys.unlink(staged);
        return error.StageRenameFailed;
    }
}

fn cmdReload(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    var blob: ?[]u8 = null;
    const pid = liveDaemon(io, gpa, opts.cache, &blob) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotLive => return 1,
    };
    defer if (blob) |b| gpa.free(b);

    var exe_buf: [sys.c.PATH_MAX]u8 = undefined;
    const bin = sys.selfExe(io, &exe_buf) catch {
        printErr("modelfs: cannot resolve this binary via /proc/self/exe\n", .{});
        return 1;
    };
    var tok: [handover.token_bytes * 2]u8 = undefined;
    handover.randomToken(io, &tok) catch {
        printErr("modelfs: cannot read random bytes for the update handshake token\n", .{});
        return 1;
    };
    const req = handover.encodeReq(gpa, bin, &tok) catch return 1;
    defer gpa.free(req);
    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
    const req_path = sys.joinZ(&pbuf, opts.cache, handover.req_file) catch {
        printErr("modelfs: cache path too long to name {s}/{s}\n", .{ opts.cache, handover.req_file });
        return 1;
    };
    // Staged, not written onto the name: the exec'd image reads update.req
    // after the SIGUSR2, and a second `modelfs update` running against the
    // same cache opened the fixed name O_TRUNC, so that read could land on
    // a truncated blob. decodeReq then fails, the session has already been
    // exited, and the mount is gone. A rename publishes the request whole,
    // so the daemon reads either the previous request or this one.
    publishReqStaged(opts.cache, req) catch |err| {
        switch (err) {
            error.StageNameTooLong => printErr("modelfs: cache path too long to stage {s}/{s}\n", .{ opts.cache, handover.req_file }),
            error.StageWriteFailed => printErr("modelfs: cannot write {s}/{s}\n", .{ opts.cache, handover.req_file }),
            error.StageRenameFailed => printErr("modelfs: cannot publish {s}/{s}\n", .{ opts.cache, handover.req_file }),
        }
        return 1;
    };
    std.posix.kill(@intCast(pid), .USR2) catch {
        printErr("modelfs: cannot signal pid {d} to replace its image\n", .{pid});
        _ = sys.unlink(req_path);
        return 1;
    };

    var ack_buf: [sys.c.PATH_MAX]u8 = undefined;
    const ack_path = sys.joinZ(&ack_buf, opts.cache, handover.ack_file) catch {
        printErr("modelfs: cache path too long to name {s}/{s}\n", .{ opts.cache, handover.ack_file });
        return 1;
    };
    var waited: u32 = 0;
    while (waited < update_wait_ms) : (waited += update_poll_ms) {
        var open_errno: i32 = 0;
        const ack_blob = sys.readFileAllocNoFollowOpenErrno(gpa, ack_path, handover.req_max_bytes, &open_errno, null) catch {
            sys.sleepMs(io, update_poll_ms);
            continue;
        };
        // Block scope, not defer: a stale ack from a previous update keeps
        // this polling for the full 30s, and a function-scoped defer would
        // hold every one of those blobs and parse arenas until the wait ends.
        const matched = blk: {
            defer gpa.free(ack_blob);
            const ack = handover.decodeAck(gpa, ack_blob) catch break :blk false;
            defer ack.deinit();
            break :blk std.mem.eql(u8, ack.value.token, &tok);
        };
        if (matched) {
            _ = sys.unlink(ack_path);
            if (!printOut(io, gpa, "updated pid {d}\n", .{pid})) return 1;
            return 0;
        }
        sys.sleepMs(io, update_poll_ms);
    }
    printErr("modelfs: update timed out waiting for pid {d} to replace its image\n", .{pid});
    // Same consumed-so-it-cannot-replay rule cmdHandover applies after a
    // read: a leftover req would let a later SIGUSR2 re-exec to the stale
    // binary path and ack a token nobody waits on.
    _ = sys.unlink(req_path);
    _ = sys.unlink(ack_path);
    return 1;
}

/// What one failed `update_mod.fetchUrl` call reports. The three answers
/// an operator can act on are named: a 404 is a repository the API will
/// not show, a 401 or 403 is a credential it would not take, and a 429 is
/// the rate limit. Everything else is the reachability failure the message
/// used to claim for all of them.
fn updateFetchHint(err: anyerror) []const u8 {
    return switch (err) {
        error.HttpNotFound => "GitHub has no such repository, or it is private",
        error.HttpDenied => "GitHub refused the request; check GITHUB_TOKEN",
        error.HttpRateLimited => "GitHub rate-limited this host; retry later",
        error.HttpStatus => "the GitHub API answered an error status",
        error.BodyTooLarge => "the answer was past the read cap",
        error.FetchTimeout => "GitHub did not answer in time; retry or check the network",
        else => "could not reach GitHub",
    };
}

/// What one failed `hf.pull` call reports, on the same terms
/// `updateFetchHint` uses for the GitHub API: a 404 is a repo the hub will
/// not show, a 401 or 403 is a credential it would not take, and a 429 is
/// the rate limit an anonymous fleet behind one address runs into. Null for
/// every other failure, which the error name already names and the "rerun
/// to resume" line already covers. A fetch timeout names the stall so the
/// operator can tell a hung host from a refused one.
fn pullFetchHint(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.RepoNotFound => "Hugging Face has no such repository, or it is private",
        error.ListingDenied, error.DownloadDenied => "Hugging Face refused the request; check HF_TOKEN",
        error.ListingRateLimited, error.DownloadRateLimited => "Hugging Face rate-limited this host; retry later",
        error.ListingTimeout, error.DownloadTimeout => "Hugging Face did not answer in time; retry or check the network",
        else => null,
    };
}

fn cmdUpdate(io: std.Io, gpa: std.mem.Allocator, environ: ?*const std.process.Environ.Map, opts: Opts) !u8 {
    if (opts.update_check and opts.update_reload) {
        diagUsage("--check and --reload cannot be combined; --check only reports releases, --reload replaces the running daemon's image\n", .{});
        return 2;
    }
    if (opts.update_reload or (builtin.is_test and !opts.update_check and opts.update_repo == null)) {
        return cmdReload(io, gpa, opts);
    }

    const repo = opts.update_repo orelse update_mod.default_repo;
    var api_buf: [240]u8 = undefined;
    const api = update_mod.releaseApiUrl(&api_buf, repo) catch {
        const shown = repo[0..@min(repo.len, 80)];
        diagUsage("want owner/repo, not a URL (got '{s}')\n", .{proto.displayName(shown)});
        return 2;
    };

    var bearer_buf: [update_mod.max_token_bytes + "Bearer ".len]u8 = undefined;
    defer std.crypto.secureZero(u8, &bearer_buf);
    const bearer = blk: {
        const b = update_mod.githubBearer(&bearer_buf, environ) catch |err| {
            switch (err) {
                error.TokenTooLarge => printErr("error: {s} exceeds {d} bytes\n", .{ update_mod.token_env, update_mod.max_token_bytes }),
                error.TokenNotHeaderSafe => printErr("error: {s} holds a line break\n", .{update_mod.token_env}),
                error.NameTooLong => printErr("error: {s} does not fit the request head\n", .{update_mod.token_env}),
            }
            return 1;
        };
        // A token in memory must not reach a core dump, the same gate
        // cmdPull applies to the HF token and cmdMount to the PSK. Refuse
        // rather than fetch unauthenticated: the operator set a token and
        // a silent drop would read as an anonymous rate limit.
        if (b != null) {
            disableCoreDumps() catch {
                printErr("error: cannot disable core dumps; refusing to update with a token in a dumpable process\n", .{});
                return 1;
            };
        }
        break :blk b;
    };

    const rel_json = update_mod.fetchUrl(io, gpa, api, bearer, update_mod.max_json_bytes) catch |err| {
        printErr("error: {s} ({s})\n", .{ updateFetchHint(err), repo });
        return 1;
    };
    defer gpa.free(rel_json);

    var rel = update_mod.parseRelease(gpa, rel_json) catch {
        printErr("error: the latest release could not be read\n", .{});
        return 1;
    };
    defer rel.deinit();

    if (!update_mod.trustedGithubUrl(rel.page)) {
        printErr("error: refusing to install unverified binary\n", .{});
        return 1;
    }

    var line_buf: [256]u8 = undefined;
    // The version order answers this before anything is downloaded, and
    // `decide` re-asks it below: an announcement of a release this build is
    // already past is the same downgrade defect one step earlier. Both sites
    // read `update_mod.runningIsNewer` so they cannot disagree about what
    // "newer" means.
    const is_current = update_mod.sameRelease(build_options.version, rel.tag);
    if (is_current or update_mod.runningIsNewer(build_options.version, rel.tag)) {
        const rendered = if (is_current)
            update_mod.formatCurrent(&line_buf, update_mod.tool_name, build_options.version, rel.tag)
        else
            update_mod.formatAhead(&line_buf, update_mod.tool_name, build_options.version, rel.tag);
        const line = rendered catch {
            printErr("error: could not format the version comparison\n", .{});
            return 1;
        };
        // Success outcome, not an error: in JSON mode this must not become
        // a kind=failed object on stderr (exit is still 0). Text mode keeps
        // the line on stderr beside the optional release page on stdout.
        if (clispec.errors_as_json) {
            if (!printOut(io, gpa, "{s}\n", .{line})) return 1;
        } else {
            std.debug.print("{s}\n", .{line});
        }
        // `--check` still names the release page: the operator asked where
        // the channel is, and that answer does not depend on this build.
        if (opts.update_check) {
            if (!printOut(io, gpa, "{s}\n", .{rel.page})) return 1;
        }
        return 0;
    }

    const line = update_mod.formatNewRelease(&line_buf, rel.tag, build_options.version) catch {
        printErr("error: could not format the version comparison\n", .{});
        return 1;
    };
    if (clispec.errors_as_json) {
        if (!printOut(io, gpa, "{s}\n", .{line})) return 1;
    } else {
        std.debug.print("{s}\n", .{line});
    }

    if (opts.update_check) {
        if (!printOut(io, gpa, "{s}\n", .{rel.page})) return 1;
        return 0;
    }

    const target_asset = update_mod.thisAssetName() orelse {
        printErr("error: unsupported platform for prebuilt releases\n", .{});
        return 1;
    };

    const a_url = update_mod.assetUrl(rel, target_asset) orelse {
        printErr("error: missing release asset {s}; the binary was not replaced\n", .{target_asset});
        return 1;
    };

    const s_url = update_mod.assetUrl(rel, "SHA256SUMS") orelse {
        printErr("error: missing checksum sidecar; the binary was not replaced\n", .{});
        return 1;
    };

    if (!update_mod.trustedGithubUrl(a_url) or !update_mod.trustedGithubUrl(s_url)) {
        printErr("error: refusing to install unverified binary\n", .{});
        return 1;
    }

    const sums_bytes = update_mod.fetchUrl(io, gpa, s_url, bearer, update_mod.max_sums_bytes) catch |err| {
        printErr("error: could not download the checksum sidecar: {s}; the binary was not replaced\n", .{updateFetchHint(err)});
        return 1;
    };
    defer gpa.free(sums_bytes);

    const asset_bytes = update_mod.fetchUrl(io, gpa, a_url, bearer, update_mod.max_asset_bytes) catch |err| {
        printErr("error: could not download {s}: {s}; the binary was not replaced\n", .{ target_asset, updateFetchHint(err) });
        return 1;
    };
    defer gpa.free(asset_bytes);

    const verdict = update_mod.decide(.{
        .running = build_options.version,
        .tag = rel.tag,
        .asset_name = target_asset,
        .asset_url = a_url,
        .asset_bytes = asset_bytes,
        .sums_url = s_url,
        .sums_bytes = sums_bytes,
    });

    switch (verdict) {
        .replaced => {},
        .checksum_mismatch => {
            printErr("error: checksum mismatch; refusing to install unverified binary\n", .{});
            return 1;
        },
        .checksum_not_found, .missing_checksums => {
            printErr("error: missing checksum sidecar; the binary was not replaced\n", .{});
            return 1;
        },
        .missing_asset => {
            printErr("error: missing release asset; the binary was not replaced\n", .{});
            return 1;
        },
        .untrusted_url => {
            printErr("error: refusing to install unverified binary\n", .{});
            return 1;
        },
        .unsupported_target => {
            printErr("error: unsupported platform for prebuilt releases\n", .{});
            return 1;
        },
        .current, .ahead => return 0,
    }

    const installed_path = update_mod.replaceExecutable(io, gpa, asset_bytes) catch |err| {
        printErr("error: could not replace the binary ({s})\n", .{@errorName(err)});
        return 1;
    };
    defer gpa.free(installed_path);

    const installed_line = update_mod.formatInstalled(&line_buf, rel.tag, installed_path) catch {
        printErr("error: could not format the install line\n", .{});
        return 1;
    };
    if (!printOut(io, gpa, "{s}\n", .{installed_line})) return 1;

    var blob: ?[]u8 = null;
    if (liveDaemon(io, gpa, opts.cache, &blob)) |_| {
        defer if (blob) |b| gpa.free(b);
        return cmdReload(io, gpa, opts);
    } else |_| {
        return 0;
    }
}

/// The knobs a mount would run with, one `key = value (source)` line each.
/// The source is what an operator cannot otherwise see: a resolved origin
/// reads the same whether it came from MODELFS_ORIGIN, --origin, or the
/// default, so the documented "an explicit flag wins" is only checkable
/// when the winner is named. `diff` between two hosts answers "what
/// differs between these nodes".
///
/// The inline PSK is named by its variable and never printed; a file PSK is
/// named by path, which is configuration. No value here is validated twice:
/// parseArgs ran the same gates mount runs, so a bad knob is refused before
/// anything is written.
fn cmdConfig(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const w = &aw.writer;

    if (opts.origin) |v| {
        try w.print("origin = {s} ({s})\n", .{ v, knobSource(if (opts.from_env.origin) .origin else null, opts.from_flag.origin, "--origin") });
    } else {
        try w.print("origin = (unset: modelfs mount needs --origin or MODELFS_ORIGIN) (default)\n", .{});
    }
    try w.print("cache = {s} ({s})\n", .{ opts.cache, knobSource(if (opts.from_env.cache) .cache else null, opts.from_flag.cache, "--cache") });
    if (opts.id) |v| {
        try w.print("id = {s} ({s})\n", .{ v, knobSource(if (opts.from_env.id) .id else null, opts.from_flag.id, "--id") });
    } else {
        try w.print("id = (unset: mount uses the short hostname) (default)\n", .{});
    }
    try w.print("psk_file = {s} ({s})\n", .{ opts.psk_file, knobSource(if (opts.from_env.psk_file) .psk_file else null, opts.from_flag.psk_file, "--psk") });
    if (opts.psk_value != null) {
        // The secret itself never reaches this line: a config dump lands in
        // a terminal scrollback, a CI job log, and a paste. MODELFS_PSK_VALUE
        // is the only source: no flag carries the secret, so the knobSource
        // precedence does not apply to it.
        try w.print("psk_value = set, value not shown (MODELFS_PSK_VALUE)\n", .{});
    } else {
        try w.print("psk_value = (unset) (default)\n", .{});
    }
    try w.print("log = {s} ({s})\n", .{ @tagName(opts.log_level), knobSource(if (opts.from_env.log) .log else null, opts.from_flag.log, "--log") });
    try w.print("piece = {d} ({s})\n", .{ opts.piece, knobSource(null, opts.from_flag.piece, "--piece") });
    try w.print("brun = {d} ({s})\n", .{ opts.water.brun, knobSource(null, opts.from_flag.brun, "--brun") });
    try w.print("bcull = {d} ({s})\n", .{ opts.water.bcull, knobSource(null, opts.from_flag.bcull, "--bcull") });
    try w.print("bstop = {d} ({s})\n", .{ opts.water.bstop, knobSource(null, opts.from_flag.bstop, "--bstop") });
    try w.print("listen = {d} ({s})\n", .{ opts.listen_port orelse proto.default_port, knobSource(null, opts.from_flag.listen, "--listen") });
    if (opts.advertise.items.len == 0) {
        try w.print("advertise = (auto-detect) (default)\n", .{});
    } else {
        try w.print("advertise = ", .{});
        for (opts.advertise.items, 0..) |a, i| {
            if (i != 0) try w.writeAll(",");
            try w.print("{s}:{d}", .{ a.ip, a.port orelse (opts.listen_port orelse proto.default_port) });
        }
        try w.print(" ({s})\n", .{knobSource(null, opts.from_flag.advertise, "--advertise")});
    }
    if (opts.seed.items.len == 0) {
        try w.print("seed = (none) (default)\n", .{});
    } else {
        try w.print("seed = ", .{});
        for (opts.seed.items, 0..) |s, i| {
            if (i != 0) try w.writeAll(",");
            try w.print("{s}", .{s});
        }
        try w.print(" ({s})\n", .{knobSource(null, opts.from_flag.seed, "--seed")});
    }
    try w.print("direct_io = {s} ({s})\n", .{ if (opts.direct_io) "on" else "off", knobSource(null, opts.from_flag.direct_io, "--direct-io/--kernel-cache") });
    try w.print("allow_other = {s} ({s})\n", .{ if (opts.allow_other) "on" else "off", knobSource(null, opts.from_flag.allow_other, "--allow-other") });
    try w.print("detach = {s} ({s})\n", .{ if (opts.detach) "on" else "off", knobSource(null, opts.from_flag.detach, "--detach/-f") });

    return if (writeOut(io, aw.written())) 0 else 1;
}

/// Pulls one Hugging Face model revision onto the origin. No daemon and no
/// PSK: this writes the NFS export the cluster reads from, and every node's
/// mount then serves what landed. Files already present at the listed size
/// are left alone, so a rerun after a failure finishes the job.
fn cmdPull(io: std.Io, gpa: std.mem.Allocator, environ: *const std.process.Environ.Map, opts: Opts, repo: []const u8) !u8 {
    const origin_raw = opts.origin orelse {
        diagUsage("pull needs --origin (or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    if (!hf.repoOk(repo)) {
        diagUsage("modelfs: {s} is not a Hugging Face owner/repo id\n", .{proto.displayName(repo)});
        return 2;
    }
    if (!hf.revisionOk(opts.revision)) {
        diagUsage("modelfs: --revision {s} is not a branch, tag, or commit\n", .{proto.displayName(opts.revision)});
        return 2;
    }
    // Default destination is the repo id, so two models never collide and
    // the mount path reads like the model card it came from.
    const dest = opts.dest orelse repo;
    // An explicit `--dest ""` names the origin root: relOk refuses empty
    // (an empty dest would pass the len!=0 guard and skip the gate), and
    // publishing at the root puts listed paths beside .cluster where any
    // name above the control dir is refused. Refuse it like every other
    // malformed destination instead of silently changing where files land.
    if (dest.len == 0 or !proto.relOk(dest) or proto.relIsCluster(dest)) {
        diagUsage("modelfs: --dest {s} is not a path under the origin\n", .{proto.displayName(dest)});
        return 2;
    }

    const origin = resolveOriginDir(io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);

    // Only a genuine read miss falls back to anonymous: an OOM must not
    // masquerade as "no token" and 401 against a private repo, and an
    // oversized HF_TOKEN is a wrong value worth reporting.
    const token: ?[]u8 = hf.loadToken(gpa, environ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TokenTooLarge => {
            printErr("modelfs: Hugging Face token exceeds {d} bytes; check HF_TOKEN or the token file\n", .{hf.max_token_bytes});
            return 1;
        },
        error.TokenPathTooLong => {
            printErr("modelfs: Hugging Face token path is too long; check HF_HOME, XDG_CACHE_HOME, or HOME\n", .{});
            return 1;
        },
        error.TokenFileUnreadable => {
            printErr("modelfs: cannot read Hugging Face token file; check HF_HOME/token, XDG_CACHE_HOME/huggingface/token, or HOME/.cache/huggingface/token and its permissions\n", .{});
            return 1;
        },
        error.TokenNotHeaderSafe => {
            printErr("modelfs: token contains a line break; refusing header-unsafe token\n", .{});
            return 1;
        },
    };
    defer if (token) |t| {
        std.crypto.secureZero(u8, t);
        gpa.free(t);
    };
    // A token is a bearer credential for a private repo; core dumps of this
    // process must not carry it, the same gate mount applies to the PSK.
    if (token != null) {
        disableCoreDumps() catch {
            printErr("modelfs: cannot disable core dumps; refusing to pull with a token in a dumpable process\n", .{});
            return 1;
        };
    }

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    var report: hf.Report = .{};
    hf.pull(gpa, io, &client, origin, dest, repo, opts.revision, token, &report) catch |err| {
        // One error, one line: JSON mode carries the hint in the object's
        // hint field and emits no second object; text mode folds the hint
        // into the same sentence. Two printErr calls here left a script
        // parsing the first object as the result and a bare `error:` log
        // line ahead of both.
        if (pullFetchHint(err)) |hint| {
            if (clispec.errors_as_json) {
                diagFailedHint(hint, "modelfs: pull {s}@{s} failed ({t}) after {d} file(s); rerun to resume\n", .{
                    proto.displayName(repo), proto.displayName(opts.revision), err, report.pulled,
                });
            } else {
                diagFailed("modelfs: pull {s}@{s} failed ({t}) after {d} file(s); rerun to resume ({s})\n", .{
                    proto.displayName(repo), proto.displayName(opts.revision), err, report.pulled, hint,
                });
            }
        } else {
            diagFailed("modelfs: pull {s}@{s} failed ({t}) after {d} file(s); rerun to resume\n", .{
                proto.displayName(repo), proto.displayName(opts.revision), err, report.pulled,
            });
        }
        return 1;
    };
    if (clispec.asJson(opts.output, false)) {
        var tail_buf: [256]u8 = undefined;
        const tail = std.mem.print(&tail_buf, ",\"pulled\":{d},\"bytes\":{d},\"skipped\":{d},\"changed\":{}}}", .{ report.pulled, report.bytes, report.skipped, report.pulled != 0 }) catch return 1;
        return if (writeJsonParts(io, gpa, &.{ "{\"repo\":", repo, ",\"revision\":", opts.revision, ",\"dest\":", dest, tail })) 0 else 1;
    }
    if (!printOut(io, gpa, "pulled {d} file(s), {d} bytes; {d} already present\n", .{
        report.pulled, report.bytes, report.skipped,
    })) return 1;
    return 0;
}

/// Re-applies cmdMount's dependent-path gate to a handover blob, on
/// realpathed spellings: the outgoing daemon resolved origin/cache/mount
/// at start, but a symlink repoint (or an origin replaced by a file)
/// between the two images can make the carried spellings overlap the
/// mount or stop naming directories. Serving through its own mount
/// wedges the handler threads; a cache on the origin writes node-local
/// layout onto the shared store. refused_overlap_names names which pair
/// overlapped, or null when the three paths are disjoint directories.
fn refused_overlap_names(io: std.Io, gpa: std.mem.Allocator, origin: []const u8, cache: []const u8, mount: []const u8) ?[]const u8 {
    const r_origin = ensureDirReal(io, gpa, origin, "origin") catch return "origin";
    defer gpa.free(r_origin);
    const r_cache = ensureDirReal(io, gpa, cache, "cache") catch return "cache";
    defer gpa.free(r_cache);
    const r_mount = ensureDirReal(io, gpa, mount, "mountpoint") catch return "mountpoint";
    defer gpa.free(r_mount);
    if (pathsOverlap(r_origin, r_mount)) return "mountpoint/origin";
    if (pathsOverlap(r_cache, r_mount)) return "mountpoint/cache";
    if (pathsOverlap(r_origin, r_cache)) return "origin/cache";
    return null;
}

fn cmdHandover(init: std.process.Init, args: []const []const u8) !u8 {
    const gpa = init.gpa;
    const handoff = handover.parseHandoffArgs(args) catch {
        printErr("modelfs: _handover needs --state-fd N MOUNTPOINT\n", .{});
        return 1;
    };
    var owned = handover.readStateFd(gpa, @intCast(handoff.state_fd)) catch |err| {
        sys.close(handoff.state_fd);
        printErr("modelfs: cannot read handover state fd {d} ({t})\n", .{ handoff.state_fd, err });
        return 1;
    };
    // The memfd carries the raw PSK: close it as soon as the state is read
    // so it does not sit in /proc/<pid>/fd for the daemon's whole lifetime.
    sys.close(handoff.state_fd);
    defer {
        std.crypto.secureZero(u8, owned.psk);
        owned.deinit();
    }
    active_log_level = owned.log_level;
    // argv and the state blob name the same mount or this is not the
    // handover the exec intended.
    if (!std.mem.eql(u8, handoff.mount, owned.mount)) {
        printErr("modelfs: handover state names {s} but argv names {s}\n", .{ owned.mount, handoff.mount });
        return 1;
    }
    disableCoreDumps() catch {
        printErr("modelfs: cannot disable core dumps; refusing handover with the PSK in a dumpable process\n", .{});
        return 1;
    };
    scrubPskEnv();

    // The carried spellings were gated at the outgoing mount; re-gate on
    // current realpaths so a repointed symlink cannot put the replacement
    // serving (or filling) through its own mount. ensureLayout below
    // would only name a bare errno for a replaced cache/origin.
    if (refused_overlap_names(init.io, gpa, owned.origin, owned.cache, owned.mount)) |pair| {
        printErr("modelfs: handover state {s} now overlap; refusing to serve\n", .{pair});
        return 1;
    }

    const local_ips = discover.localIpv4(gpa) catch @as([][]const u8, &.{});
    defer {
        if (local_ips.len > 0) {
            for (local_ips) |s| gpa.free(s);
            gpa.free(local_ips);
        }
    }

    const st = try gpa.create(fuse_fs.State);
    st.init(gpa, init.io, owned.origin, owned.cache, owned.piece, owned.water, owned.id, owned.advertise, local_ips, owned.seeds, owned.psk, owned.direct_io);
    st.mountpoint = owned.mount;
    st.allow_other = owned.allow_other;
    st.log_level = owned.log_level;
    st.listen_port = owned.listen;
    st.setInitRequest(owned.init) catch {
        printErr("modelfs: handover state carries no usable FUSE_INIT request\n", .{});
        teardownMount(st);
        return 1;
    };
    errdefer teardownMount(st);
    sys.requireKernelFloor() catch {
        teardownMount(st);
        return 1;
    };
    fuse_fs.restoreMaps(st, &owned) catch {
        printErr("modelfs: cannot restore the inode and open-file tables after handover\n", .{});
        teardownMount(st);
        return 1;
    };
    const layout_rc = st.store.ensureLayout();
    if (layout_rc != 0) {
        diagFailed("cannot create cache dirs under {s} (errno {d})\n", .{ owned.cache, -layout_rc });
        teardownMount(st);
        return 1;
    }
    validateCachePieceSize(&st.store, owned.piece, "--piece") catch {
        teardownMount(st);
        return 1;
    };
    for (owned.listen_fds) |fd| {
        st.server.adoptListenFd(@intCast(fd)) catch |err| {
            std.log.err("adopt listen fd {d}: {t}", .{ fd, err });
            teardownMount(st);
            return 1;
        };
    }
    // The request that triggered this exec carries the token the waiting
    // CLI matches against the ack. It is consumed here so a leftover cannot
    // make a later SIGUSR2 replay an update nobody asked for. A missing file
    // is the SIGUSR2 replay case and stays quiet; a read or decode that
    // fails on a file that is there leaves the CLI polling for an ack that
    // will never come, so it is logged rather than swallowed.
    {
        var pbuf: [sys.c.PATH_MAX]u8 = undefined;
        if (sys.joinZ(&pbuf, owned.cache, handover.req_file)) |rp| {
            var open_errno: i32 = 0;
            if (sys.readFileAllocNoFollowOpenErrno(gpa, rp, handover.req_max_bytes, &open_errno, null)) |req_blob| {
                defer gpa.free(req_blob);
                if (handover.decodeReq(gpa, req_blob)) |parsed| {
                    defer parsed.deinit();
                    if (adoptUpdateToken(st, parsed.value.token)) |tok| {
                        st.update_token = tok;
                    } else {
                        printErr("modelfs: cannot copy update token from {s} (out of memory); no ack, waiting CLI will time out\n", .{rp});
                    }
                } else |err| {
                    printErr("modelfs: cannot decode {s} ({t}); no update token, no ack\n", .{ rp, err });
                }
            } else |err| {
                if (err != error.OpenFailed or open_errno != sys.c.ENOENT)
                    printErr("modelfs: cannot read {s} ({t} errno {d}); no update token, no ack\n", .{ rp, err, open_errno });
            }
            _ = sys.unlink(rp);
        } else |_| {}
    }
    // The new image's counterpart to the outgoing one, and the first line it
    // can write: attach() runs the session until the mount goes away, so
    // anything logged after it is a shutdown line. Together the two lines
    // are what makes an update readable in the journal, including the
    // restored inode and open-handle counts a held fd across the swap.
    std.log.info("handover: serving {s} origin={s} cache={s} id={s} piece={d} listen=:{d} nodes={d} opens={d}", .{
        owned.mount,
        owned.origin,
        owned.cache,
        owned.id,
        owned.piece,
        owned.listen,
        owned.nodes.len,
        owned.opens.len,
    });
    const rc = fuse_fs.attach(st, owned.fuse_fd);
    return teardownMountAfterRun(st, rc, null);
}

fn cmdPeers(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    const origin = opts.origin orelse {
        diagUsage("peers needs --origin (or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    // Same reachability and directory gate mount applies: a typo'd path or
    // a regular file must fail loudly instead of listing as an empty cluster.
    const real = resolveOriginDir(io, gpa, origin) catch return 1;
    defer gpa.free(real);

    // Collect before printing: readdir order is filesystem-dependent (and
    // the origin is NFS), so sorting by lease file name keeps the listing a
    // function of the directory's contents alone and run-to-run diffable.
    // Each row's addrs are sorted the same way the published lease is
    // (addrTieLess), so a mixed-fleet document that still carries getifaddrs
    // order cannot change the listing. walkLeases's parsed value aliases a
    // stack buffer, so every string printed below is copied here.
    const Addr = struct {
        ip: []u8,
        port: u16,
        mbps: u32,
    };
    const Row = struct {
        name: []u8,
        id: []u8,
        until: i64,
        addrs: []Addr,
    };
    const Acc = struct {
        gpa: std.mem.Allocator,
        rows: *std.ArrayList(Row),

        // Every arm of the deep copy below unwinds the same partial Row, so
        // the free list lives in one defer instead of one restatement per
        // allocation site (four of them, growing by one entry each). `n`
        // bounds how much of `addrs` is initialized, since a half-filled
        // slice has no valid tail to free.
        pub fn visit(acc: *@This(), name: []const u8, parsed: std.json.Parsed(proto.Lease)) void {
            const lease = parsed.value;
            // Same id gate Catalog.refresh applies to incoming leases: an id
            // failing validId (a planted non-ASCII `caféte`, an astral emoji,
            // a control-bearing string) is never a peer, so it must not list
            // as one either -- shownOr would still echo the printable
            // non-ASCII spellings verbatim onto a line that reads as a live
            // node the daemon will never dial.
            if (!discover.validId(lease.id)) return;
            var owned_name: ?[]u8 = null;
            var owned_id: ?[]u8 = null;
            var addrs: ?[]Addr = null;
            var n: usize = 0;
            defer {
                if (addrs) |a| {
                    for (a[0..n]) |x| acc.gpa.free(x.ip);
                    acc.gpa.free(a);
                }
                if (owned_name) |s| acc.gpa.free(s);
                if (owned_id) |s| acc.gpa.free(s);
            }
            owned_name = acc.gpa.dupe(u8, name) catch return;
            owned_id = acc.gpa.dupe(u8, lease.id) catch return;
            // PushPath's dialable gate, applied at the copy: an address field
            // that is not a dotted quad (planted hostname, non-ASCII string),
            // a port 0, or an undialable host (0.0.0.0) can never be dialed,
            // and shownOr would echo the printable spellings while JSON mode
            // emitted them raw. Count first so the copy allocates exactly
            // the addresses it keeps.
            var quad: [4]u8 = undefined;
            var kept: usize = 0;
            for (lease.addrs) |a| {
                if (a.port != 0 and sys.parseV4(a.ip, &quad) and sys.isDialableHost(&quad)) kept += 1;
            }
            addrs = acc.gpa.alloc(Addr, kept) catch return;
            for (lease.addrs) |a| {
                if (a.port == 0 or !sys.parseV4(a.ip, &quad) or !sys.isDialableHost(&quad)) continue;
                addrs.?[n] = .{
                    .ip = acc.gpa.dupe(u8, a.ip) catch return,
                    .port = a.port,
                    .mbps = a.mbps,
                };
                n += 1;
            }
            acc.rows.append(acc.gpa, .{
                .name = owned_name.?,
                .id = owned_id.?,
                .until = lease.until,
                .addrs = addrs.?,
            }) catch return;
            // The list owns every block now; the unwind above must not run.
            owned_name = null;
            owned_id = null;
            addrs = null;
        }
    };

    var rows: std.ArrayList(Row) = .empty;
    defer {
        for (rows.items) |r| {
            for (r.addrs) |a| gpa.free(a.ip);
            gpa.free(r.addrs);
            gpa.free(r.name);
            gpa.free(r.id);
        }
        rows.deinit(gpa);
    }
    var acc: Acc = .{ .gpa = gpa, .rows = &rows };
    switch (discover.walkLeases(gpa, origin, &acc)) {
        .ok => {},
        .path_too_long => {
            diagFailed("origin path too long to name {s}/{s}\n", .{ origin, proto.cluster_dir });
            return 1;
        },
        .missing_dir => {
            // The origin itself was verified reachable above, so a missing
            // .cluster dir here is a fresh/empty cluster, not an error.
            // JSON is an empty stream (no record). Text names the directory.
            if (clispec.asJson(opts.output, false)) return 0;
            return if (printOut(io, gpa, "no cluster leases at {s}/{s}\n", .{ origin, proto.cluster_dir })) 0 else 1;
        },
        .io_err => |e| {
            // EIO/ENOTDIR/EACCES: the origin is there but .cluster cannot
            // be listed. Printing the empty-cluster line would look like a
            // healthy fleet of zero, which is the wrong incident start.
            // The reason belongs on stderr, like status's "cannot read" /
            // "not running" lines.
            diagFailed("cannot read cluster leases at {s}/{s} (errno {d})\n", .{ origin, proto.cluster_dir, e });
            return 1;
        },
    }

    std.mem.sort(Row, rows.items, {}, struct {
        fn lessThan(_: void, a: Row, b: Row) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lessThan);
    for (rows.items) |*r| {
        std.mem.sort(Addr, r.addrs, {}, struct {
            fn lessThan(_: void, a: Addr, b: Addr) bool {
                return discover.addrTieLess(a.ip, a.port, b.ip, b.port);
            }
        }.lessThan);
    }

    const now = sys.nowSec(io);
    if (clispec.asJson(opts.output, false)) {
        for (rows.items) |r| {
            // id/ip come off shared storage as other nodes' JSON: a
            // non-UTF-8 byte there must stay a string (escaped), not
            // Stringify's byte-array form. Addrs ride as literals built
            // from the validated numeric fields plus escaped ip strings.
            var head_buf: [256]u8 = undefined;
            const head = std.mem.print(&head_buf, "{{\"id\":", .{}) catch return 1;
            var mid_buf: [256]u8 = undefined;
            const mid = std.mem.print(&mid_buf, ",\"until\":{d},\"live\":{},\"addrs\":[", .{ r.until, discover.leaseLive(r.until, now) }) catch return 1;
            // Build the whole line in parts: head, id, mid, then per-addr
            // ip strings interleaved with numeric literals.
            if (!writeOut(io, head)) return 1;
            const id_esc = jsonStringBytes(gpa, r.id) catch return 1;
            defer gpa.free(id_esc);
            if (!writeOut(io, id_esc)) return 1;
            if (!writeOut(io, mid)) return 1;
            for (r.addrs, 0..) |a, ai| {
                if (ai != 0) {
                    if (!writeOut(io, ",")) return 1;
                }
                var abuf: [256]u8 = undefined;
                const ahead = std.mem.print(&abuf, "{{\"ip\":", .{}) catch return 1;
                if (!writeOut(io, ahead)) return 1;
                const ip_esc = jsonStringBytes(gpa, a.ip) catch return 1;
                defer gpa.free(ip_esc);
                if (!writeOut(io, ip_esc)) return 1;
                var atbuf: [256]u8 = undefined;
                const atail = std.mem.print(&atbuf, ",\"port\":{d},\"mbps\":{d}}}", .{ a.port, a.mbps }) catch return 1;
                if (!writeOut(io, atail)) return 1;
            }
            if (!writeOut(io, "]}\n")) return 1;
        }
        return 0;
    }
    if (clispec.asTextTable(opts.output)) return writePeersTable(io, gpa, rows.items, now);
    for (rows.items) |r| {
        const live = discover.leaseLive(r.until, now);
        const status_str = if (live) "live" else "expired";
        // Lease ids and addresses come off shared storage as other nodes'
        // JSON; echo them only when free of control bytes so `modelfs peers`
        // cannot be turned into a terminal-injection vector.
        const id_shown = proto.shownOr(r.id, "<id withheld: control bytes>");
        if (!printOut(io, gpa, "{s} (until={d}, {s})\n", .{ id_shown, r.until, status_str })) return 1;
        for (r.addrs) |a| {
            const ip_shown = proto.shownOr(a.ip, "<ip withheld>");
            if (!printOut(io, gpa, "  -> {s}:{d} (speed={d}mbps)\n", .{ ip_shown, a.port, a.mbps })) return 1;
        }
    }
    if (rows.items.len == 0) return if (printOut(io, gpa, "no leases\n", .{})) 0 else 1;
    return 0;
}

fn writePeersTable(io: std.Io, gpa: std.mem.Allocator, rows: anytype, now: i64) !u8 {
    if (rows.len == 0) return if (printOut(io, gpa, "no leases\n", .{})) 0 else 1;
    if (!printOut(io, gpa, "{s:<24} {s:<12} {s}\n", .{ "id", "until", "state" })) return 1;
    for (rows) |r| {
        const id_shown = proto.shownOr(r.id, "<id withheld: control bytes>");
        var until_buf: [24]u8 = undefined;
        const until = std.mem.print(&until_buf, "{d}", .{r.until}) catch return 1;
        const state = if (discover.leaseLive(r.until, now)) "live" else "expired";
        if (!printOut(io, gpa, "{s:<24} {s:<12} {s}\n", .{ id_shown, until, state })) return 1;
        for (r.addrs) |a| {
            const ip_shown = proto.shownOr(a.ip, "<ip withheld>");
            if (!printOut(io, gpa, "  {s}:{d}  {d} mbps\n", .{ ip_shown, a.port, a.mbps })) return 1;
        }
    }
    return 0;
}

/// Strip the `/models/` convenience prefix operators paste from the default
/// mountpoint, then a leftover leading slash. The result is origin-relative;
/// callers still run `relOk` / `relIsCluster`.
fn mountRel(path: []const u8) []const u8 {
    var rel = path;
    if (std.mem.startsWith(u8, rel, "/models/")) rel = rel["/models/".len..];
    // The bare mountpoint, not a sibling: "/models" is the root refuseCliRel
    // names, and without this case the leading-slash strip turned it into
    // the origin-root file "models", which relOk accepts.
    if (std.mem.eql(u8, rel, "/models")) rel = "";
    if (rel.len > 0 and rel[0] == '/') rel = rel[1..];
    return rel;
}

/// True when `rel` is refused at a CLI trust boundary (pin/verify/dupes).
/// Prints the same refusal those commands used to inline. Call before any
/// cache or origin I/O so a refused path cannot create dirs or read.
fn refuseCliRel(cmd: []const u8, rel: []const u8) bool {
    // A refused relpath is a usage error like pull's bad owner/repo: the
    // operator named a path no command may touch, and nothing was
    // attempted. Callers return 2 on the same verdict.
    if (!proto.relOk(rel)) {
        // `/models/` strips to empty (the prefix convenience for the default
        // mountpoint) and `..` would write outside the tree: name which.
        if (rel.len == 0)
            diagUsage("{s}: empty path (need a path relative to the mount, not /models itself)\n", .{cmd})
        else
            diagUsage("{s}: refusing path outside the mount root\n", .{cmd});
        return true;
    }
    // Same control-plane hide FUSE and peer HTTP apply.
    if (proto.relIsCluster(rel)) {
        diagUsage("{s}: refusing cluster control path\n", .{cmd});
        return true;
    }
    return false;
}

fn cmdPin(io: std.Io, gpa: std.mem.Allocator, opts: Opts, path: []const u8, on: bool) !u8 {
    // The origin names the mount the relpath is relative to, so a pin
    // written without one is a pin in no mount: the empty string reached
    // Store.init below, the pin file landed under the default cache, and
    // the operator read "pinned" for a file the live mount still culls.
    // Same named refusal pull/peers/verify/dupes give, and the same
    // MODELFS_ORIGIN answer, before any cache dir is created.
    if (opts.origin == null) {
        // Exit 2, the usage code, like every other missing-operand refusal.
        // The captured stderr is where a test reads the line.
        diagUsage("{s} needs --origin (or MODELFS_ORIGIN)\n", .{if (on) "pin" else "unpin"});
        return 2;
    }
    const rel = mountRel(path);
    // Gate before ensureLayout so a refused path cannot create cache dirs.
    if (refuseCliRel(if (on) "pin" else "unpin", rel)) return 2;
    // Same process Io the daemon and cmdDupes use: Store recency and mutex
    // waits stay on the injected clock, not a second Threaded wall clock.
    var store = store_mod.Store.init(gpa, io, opts.origin.?, opts.cache, opts.piece);
    defer store.deinit();
    // Same operator trace as cmdMount's mount-time layout check: the errno
    // distinguishes EACCES from ENOSPC, which the remediation differs for.
    const layout_rc = store.ensureLayout();
    if (layout_rc != 0) {
        diagFailed("cannot create cache dirs under {s} (errno {d})\n", .{ opts.cache, -layout_rc });
        return 1;
    }
    const before = store.pinExists(rel);
    const rc = store.setPin(rel, on);
    if (rc != 0) {
        diagFailed("{s} failed errno {d}\n", .{ if (on) "pin" else "unpin", -rc });
        return 1;
    }
    const changed = if (on) !before else before;
    // Audit line beside the stdout confirmation: pins are persistent state
    // that shields a file from culling across restarts, so "why is this file
    // never culled" must be answerable from the journal alone, including
    // when stdout went down a pipe. rel passed relOk, so echoing it cannot
    // forge log lines.
    std.log.info("{s} {s}", .{ if (on) "pinned" else "unpinned", rel });
    if (clispec.asJson(opts.output, false)) {
        var pinned_buf: [128]u8 = undefined;
        const head = std.mem.print(&pinned_buf, "{{\"path\":", .{}) catch return 1;
        var tail_buf: [128]u8 = undefined;
        const tail = std.mem.print(&tail_buf, ",\"pinned\":{},\"changed\":{}}}", .{ on, changed }) catch return 1;
        return if (writeJsonParts(io, gpa, &.{ head, rel, tail })) 0 else 1;
    }
    return if (printOut(io, gpa, "{s} {s}\n", .{ if (on) "pinned" else "unpinned", rel })) 0 else 1;
}

/// List every pin marker under cache/pin/, sorted: the operator state a
/// cache-loss rebuild must replay (docs/recovery.md section A). Read-only
/// and origin-free by design: the capture has to survive the cache it
/// lists, so it runs before and after the wipe, and it never creates
/// layout the way pin does. Text is one relpath per line; JSON streams
/// one object per pin, like peers. An absent pin dir is an empty list.
fn cmdPins(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    var store = store_mod.Store.init(gpa, io, "", opts.cache, opts.piece);
    defer store.deinit();
    const pins = store.listPins(gpa) orelse {
        diagFailed("pins failed: out of memory listing {s}/pin\n", .{opts.cache});
        return 1;
    };
    defer {
        for (pins) |p| gpa.free(p);
        gpa.free(pins);
    }
    if (clispec.asJson(opts.output, false)) {
        for (pins) |rel| {
            // `rel` is on-disk cache state: a planted non-UTF-8 pin name
            // passes `relOk` byte-exact, so emit it through
            // `jsonStringBytes` like pin/pull/peers/dupes instead of
            // std.json's byte-array form (c93d264 missed this command).
            var head_buf: [64]u8 = undefined;
            const head = std.mem.print(&head_buf, "{{\"path\":", .{}) catch return 1;
            if (!writeJsonParts(io, gpa, &.{ head, rel, ",\"pinned\":true}" })) return 1;
        }
        return 0;
    }
    for (pins) |rel| {
        if (!printOut(io, gpa, "{s}\n", .{rel})) return 1;
    }
    if (pins.len == 0 and opts.output == .text) {
        return if (printOut(io, gpa, "no pins\n", .{})) 0 else 1;
    }
    return 0;
}

/// Quiet liveness probe using the same pid + 120s heartbeat rules as
/// `liveDaemon` without emitting "not running" diagnostics. Fails closed
/// (`true`) when `status.json` exists but cannot be read or parsed so
/// out-of-process tools avoid rewriting sidecars from stale snapshots.
fn daemonRunning(io: std.Io, gpa: std.mem.Allocator, cache: []const u8) bool {
    var z: [sys.c.PATH_MAX]u8 = undefined;
    const p = store_mod.Store.cacheStatusPath(cache, &z) catch return true;
    var open_errno: i32 = 0;
    const blob = sys.readFileAllocNoFollowOpenErrno(gpa, p, fuse_fs.status_doc_max_bytes, &open_errno, null) catch |err| {
        return !(err == error.OpenFailed and open_errno == sys.c.ENOENT);
    };
    defer gpa.free(blob);
    const doc = std.json.parseFromSlice(StatusLiveness, gpa, blob, .{ .ignore_unknown_fields = true }) catch return true;
    defer doc.deinit();
    if (!sys.pidAlive(doc.value.pid)) return false;
    if (statusAgeSecs(io, doc.value)) |age| {
        const future_mono = if (doc.value.boot_s) |stamp|
            stamp > sys.bootSec(io)
        else if (doc.value.mono_s) |stamp|
            stamp > sys.monoSec(io)
        else
            false;
        if (age > max_status_age_secs or future_mono) return false;
    }
    return true;
}

fn metaStatSame(a: sys.c.struct_stat, b: sys.c.struct_stat) bool {
    return a.st_dev == b.st_dev and
        a.st_ino == b.st_ino and
        a.st_size == b.st_size and
        a.st_mtim.tv_sec == b.st_mtim.tv_sec and
        a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

/// Verifies the cached pieces of one path against their trusted digests
/// (the origin piece-hash manifest, or hashes learned from origin fills and
/// write-throughs during a live daemon's run): every marked piece is read
/// back from the cache (opened read-only, never creating or truncating
/// `cache/data/<rel>`), rehashed, and compared. A piece whose bytes no
/// longer match (hole zeros from a crashed punch, bit rot, local tamper,
/// or a pre-upgrade poisoned cache) has its mark cleared so it refills from
/// a verified source instead of serving corrupt bytes. Daemon-less, like
/// pin: safe to run while the daemon is down (persists only the cleared
/// bits) and safe alongside a live daemon (opens cache data read-only and
/// unlinks `meta/<rel>.pieces` on mismatch instead of rewriting a stale
/// bitfield snapshot that could resurrect a durably punched bit). The
/// manifest it verifies against is the writer's publication on the origin,
/// so a file with no manifest (written outside modelfs, or a pre-upgrade
/// cache) reports "no trusted hashes" rather than clearing anything:
/// without a reference there is nothing to compare against.
fn cmdVerify(io: std.Io, gpa: std.mem.Allocator, opts: Opts, path: []const u8) !u8 {
    const origin_raw = opts.origin orelse {
        diagUsage("verify needs --origin (or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    const origin = resolveOriginDir(io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);
    const cache = opts.cache;
    if (cache.len == 0) {
        diagUsage("verify needs --cache (or MODELFS_CACHE)\n", .{});
        return 2;
    }
    const rel = mountRel(path);
    if (refuseCliRel("verify", rel)) return 2;
    // Same process Io as cmdPin/cmdDupes: expectedHash retry instants and
    // recency stamps stay on the injected clock.
    var store = store_mod.Store.init(gpa, io, origin, cache, opts.piece);
    defer store.deinit();
    const layout_rc = store.ensureLayout();
    if (layout_rc != 0) {
        diagFailed("cannot create cache dirs under {s} (errno {d})\n", .{ cache, -layout_rc });
        return 1;
    }
    // The piece grid comes from the cache's own sidecar header, not a flag:
    // the daemon that wrote the marks chose the grid, and verifying against
    // a different one would misread every mark (a mismatched grid decodes as
    // an empty field, so verify would report nothing checked). A missing or
    // unreadable sidecar falls back to the flag's grid -- there is nothing
    // cached to verify anyway.
    //
    // A recorded grid is eight bytes read off disk, and everything below
    // sizes itself from it: `piece.count` sizes the bitfield the open
    // allocates, and the verify buffer is a piece_size allocation. The
    // daemon writes only grids that validateCachePieceSize accepted, so one
    // that is not a positive multiple of the cache filesystem block size is
    // not a grid this cache was written on. The sidecar decode cannot catch
    // it: its length and geometry checks run on the bits that follow the
    // header, and a header alone is a legal blob to the loader. Refuse the
    // run rather than size an allocation off it, the same rule the mount
    // path applies to `--piece` before it trusts the same value.
    if (store.sidecarPieceSize(rel)) |ps| {
        var what_buf: [256]u8 = undefined;
        const what = std.mem.print(&what_buf, "cache sidecar for {s}", .{proto.displayName(rel)}) catch "cache sidecar";
        validateCachePieceSize(&store, ps, what) catch return 1;
        store.piece_size = ps;
    }
    const piece_size = store.piece_size;
    // The piece grid and file size come from the same origin stat the daemon
    // reconciles against; a path that is not a regular origin file has no
    // cache identity to verify.
    var st: sys.c.struct_stat = undefined;
    const sstat = store.statOrigin(rel, &st);
    if (sstat != 0) {
        diagFailed("origin stat failed for {s} (errno {d})\n", .{ rel, -sstat });
        return 1;
    }
    if ((st.st_mode & sys.c.S_IFMT) != sys.c.S_IFREG) {
        diagFailed("verify: {s} is not a regular file\n", .{rel});
        return 1;
    }
    const size = sys.sizeFromStat(st.st_size) orelse {
        diagFailed("origin size unusable for {s}\n", .{rel});
        return 1;
    };
    var meta_path_buf: [sys.c.PATH_MAX]u8 = undefined;
    const meta_path: ?[*:0]u8 = store.cacheMetaPath(&meta_path_buf, rel) catch null;
    var meta_st0: sys.c.struct_stat = undefined;
    const meta_st0_ok = if (meta_path) |mp| sys.lstatPath(mp, &meta_st0) == 0 else false;

    const file = store.getIdentifiedReadOnly(rel, size, store_mod.OriginId.fromStat(st), sys.monoSec(io)) catch |err| {
        diagFailed("cache entry open failed for {s} ({t})\n", .{ rel, err });
        return 1;
    };
    defer store.releaseFile(file);

    var checked: u64 = 0;
    var mismatches: u64 = 0;
    var read_failures: u64 = 0;
    const nbits = piece.count(size, piece_size);
    const now_ms = sys.monoMs(io);
    // Walk only marked pieces via word-at-a-time `Bitfield.nextSet`, stream-
    // hashing through a 64 KiB stack chunk (matching `peer.verifyRange`), and
    // persist cleared marks once after the loop instead of rewriting the full
    // sidecar on every mismatch. Open `cache/data/<rel>` read-only so verify
    // never creates or truncates cache data underneath a live daemon.
    var chunk: [64 * 1024]u8 = undefined;
    var cfd: c_int = -1;
    defer if (cfd >= 0) sys.close(cfd);
    var cursor: u64 = 0;
    while (cursor < nbits) {
        file.mu.lockUncancelable(io);
        const next = file.bits.nextSet(@intCast(cursor));
        file.mu.unlock(io);
        const i = next orelse break;
        cursor = @as(u64, i) + 1;
        // expectedHash loads the origin manifest lazily; with no manifest
        // and no hashes learned from a live daemon, there is no reference
        // and nothing to verify (reported in the summary, not an error).
        const expect = store.expectedHash(file, i, now_ms) orelse {
            file.mu.lockUncancelable(io);
            const no_hashes = file.hashes.count() == 0;
            file.mu.unlock(io);
            if (no_hashes) break;
            continue;
        };
        const ln = piece.len(size, i, piece_size);
        if (ln == 0) continue;
        if (cfd < 0) {
            cfd = store.openCacheReadOnly(rel);
            if (cfd < 0) {
                read_failures += 1;
                if (!builtin.is_test) std.log.warn("verify read failed for {s} piece {d}; leaving mark", .{ rel, i });
                break;
            }
        }
        var hasher = std.crypto.hash.Blake3.init(.{});
        var off = piece.offset(i, piece_size);
        var rem: usize = ln;
        var read_ok = true;
        while (rem > 0) {
            const take = @min(rem, chunk.len);
            const n = sys.preadAll(cfd, chunk[0..take], off);
            if (n < 0 or @as(usize, @intCast(n)) != take) {
                if (!builtin.is_test) std.log.warn("verify read failed for {s} piece {d}; leaving mark", .{ rel, i });
                read_failures += 1;
                read_ok = false;
                break;
            }
            hasher.update(chunk[0..take]);
            off += take;
            rem -= take;
        }
        if (!read_ok) continue;
        var h: [piece.digest_len]u8 = undefined;
        hasher.final(&h);
        checked += 1;
        if (piece.digestEql(&h, &expect)) continue;
        mismatches += 1;
        if (!builtin.is_test) std.log.warn("verify mismatch for {s} piece {d}; clearing cached mark", .{ rel, i });
        file.mu.lockUncancelable(io);
        file.bits.clear(i);
        file.mu.unlock(io);
    }
    if (mismatches > 0) {
        var meta_st1: sys.c.struct_stat = undefined;
        const meta_unchanged = meta_st0_ok and (if (meta_path) |mp|
            sys.lstatPath(mp, &meta_st1) == 0 and metaStatSame(meta_st0, meta_st1)
        else
            false);
        if (daemonRunning(io, gpa, cache) or !meta_unchanged) {
            // A live daemon may have durably cleared and hole-punched other
            // pieces while verify hashed this file: unlink the sidecar instead
            // of writing back a stale bitfield snapshot that could resurrect a
            // punched mark.
            store.distrust(rel);
        } else {
            file.mu.lockUncancelable(io);
            _ = store.saveBits(file, false);
            file.mu.unlock(io);
        }
    }
    std.log.info("verified {s}: {d} piece(s) checked, {d} mismatch(es) cleared", .{ rel, checked, mismatches });
    // A marked file with nothing checked because a trusted hash existed
    // but its cached bytes could not be read is an audit failure, not the
    // no-reference case: name the read failure instead of claiming no
    // hashes existed, and exit 1 below so a scripted audit cannot read
    // the unreadable run as success. The no-hashes suffix keeps its
    // meaning for a marked file no reference exists for at all.
    var suffix_buf: [128]u8 = undefined;
    const suffix: []const u8 = if (read_failures > 0)
        std.fmt.bufPrint(&suffix_buf, " (cache read failed for {d} piece(s); marks left)", .{read_failures}) catch " (cache read failed; marks left)"
    else if (checked == 0 and nbits > 0)
        " (no trusted hashes: no manifest or nothing cached)"
    else
        "";
    if (!printOut(io, gpa, "verified {s}: {d} piece(s) checked, {d} mismatch(es) cleared{s}\n", .{ rel, checked, mismatches, suffix })) return 1;
    return if (mismatches == 0 and read_failures == 0) 0 else 1;
}

test "badIdLine renders refused ids through the displayName echo gate" {
    // MODELFS_ID and --id can arrive from environments this process does not
    // control, so the refusal line must never echo the raw value: ESC (OSC
    // title escape) or CR/LF (forged follow-up lines) would inject into the
    // operator's terminal exactly like discover.hostname's own gate warns.
    var buf: [512]u8 = undefined;
    {
        const line = badIdLine(&buf, "\x1b]0;pwned\x07");
        try std.testing.expect(std.mem.find(u8, line, "\x1b") == null);
        try std.testing.expect(std.mem.find(u8, line, "\n2026-08-26 forged") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    // The UTF-8 C1 spellings ride in as 0xC2 0x80..0xC2 0x9F and get the same
    // withholding as their raw C0 counterparts.
    {
        const line = badIdLine(&buf, "\xc2\x9d0;pwned\xc2\x9c");
        try std.testing.expect(std.mem.find(u8, line, "\xc2\x9d") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    // U+2028 splits Unicode-aware terminals; the refusal must not echo it.
    {
        const line = badIdLine(&buf, "spark1\u{2028}ERROR forged");
        try std.testing.expect(std.mem.find(u8, line, "\u{2028}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = badIdLine(&buf, "spark1\u{202e}gnp");
        try std.testing.expect(std.mem.find(u8, line, "\u{202e}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = badIdLine(&buf, "spark1\u{200b}");
        try std.testing.expect(std.mem.find(u8, line, "\u{200b}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = badIdLine(&buf, "spark1\u{ad}");
        try std.testing.expect(std.mem.find(u8, line, "\u{ad}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = badIdLine(&buf, "spark1\u{e0100}");
        try std.testing.expect(std.mem.find(u8, line, "\u{e0100}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    // A printable but invalid id (quote) still names itself verbatim, so the
    // operator sees which value was refused.
    {
        const line = badIdLine(&buf, "a\"b");
        try std.testing.expect(std.mem.find(u8, line, "--id \"a\"b\":") != null);
    }
    // An id that cannot fit the staging buffer degrades to the generic line:
    // the refusal stays unconditional either way.
    const long = badIdLine(buf[0..64], &@as([100]u8, @splat('x')));
    try std.testing.expectEqualStrings("--id unusable as cluster id (see 'modelfs help')\n", long);
}

test "listenPort accepts bare port per --listen [IP:]PORT" {
    // bare port must win, not fall back to the default (regression: it did)
    try std.testing.expectEqual(@as(u16, 19090), try listenPort("19090"));
    try std.testing.expectEqual(@as(u16, 19090), try listenPort("127.0.0.1:19090"));
    // the host part is never consumed (binding is always wildcard), so a
    // name there is tolerated as long as the explicit port rides along
    try std.testing.expectEqual(@as(u16, 19090), try listenPort("spark1:19090"));
    try std.testing.expectEqual(@as(u16, 19090), try listenPort(":19090"));
    // a bare word or empty value names no port: defaulting it would mount on
    // 18080 while the caller believes their spec took effect
    try std.testing.expectError(error.InvalidCharacter, listenPort("spark1"));
    try std.testing.expectError(error.InvalidCharacter, listenPort(""));
    try std.testing.expectError(error.InvalidCharacter, listenPort("spark1:"));
    // numeric garbage must fail loudly, not silently become the default
    try std.testing.expectError(error.Overflow, listenPort("70000"));
    try std.testing.expectError(error.Overflow, listenPort("h:70000"));
    // Port 0 binds an ephemeral kernel port but the lease would still say 0.
    try std.testing.expectError(error.ZeroPort, listenPort("0"));
    try std.testing.expectError(error.ZeroPort, listenPort("127.0.0.1:0"));
    try std.testing.expectError(error.ZeroPort, listenPort(":0"));
}

test "parseSize overflow and invalid" {
    try std.testing.expectError(error.BadSize, parseSize("9999999999999999999999999999999"));
    try std.testing.expectError(error.BadSize, parseSize("18446744073709551615G"));
    // u64 max + 1 is still 20 digits: the overflow is in the mul/add ladder,
    // not the longer 31-nines string above which fails earlier.
    try std.testing.expectError(error.BadSize, parseSize("18446744073709551616"));
    try std.testing.expectError(error.BadSize, parseSize("abc"));
    try std.testing.expectError(error.BadSize, parseSize(""));
    try std.testing.expectError(error.BadSize, parseSize("12x"));
    // trailing garbage after a valid prefix must not parse as the prefix
    try std.testing.expectError(error.BadSize, parseSize("16Mfoo"));
    try std.testing.expectError(error.BadSize, parseSize("1KB2"));
}

test "parseSize accepts plain and suffixed values" {
    try std.testing.expectEqual(@as(u64, 0), try parseSize("0"));
    try std.testing.expectEqual(@as(u64, 512), try parseSize("512"));
    try std.testing.expectEqual(@as(u64, 16 * 1024 * 1024), try parseSize("16M"));
    try std.testing.expectEqual(@as(u64, 4 * 1024 * 1024 * 1024), try parseSize("4G"));
    try std.testing.expectEqual(@as(u64, 2048), try parseSize("2k"));
    try std.testing.expectEqual(@as(u64, 4096), try parseSize("4KB"));
    try std.testing.expectEqual(@as(u64, 3145728), try parseSize("3 MB"));
    // u64 max is exactly representable
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), try parseSize("18446744073709551615"));
}

const seed_argv_plain = fuzzcorpus.entry("512");
const seed_argv_suffixed = fuzzcorpus.entry("16M");
const seed_argv_spaced_unit = fuzzcorpus.entry("3 MB");
const seed_argv_lower_suffix = fuzzcorpus.entry("4kb");
const seed_argv_trailing_b = fuzzcorpus.entry("12 B");
const seed_argv_trailing_garbage = fuzzcorpus.entry("16Mi");
const seed_argv_two_tokens = fuzzcorpus.entry("1KB2");
const seed_argv_leading_space = fuzzcorpus.entry(" 16");
const seed_argv_word = fuzzcorpus.entry("abc");
const seed_argv_empty = fuzzcorpus.entry("");
const seed_argv_digit_run_overflow = fuzzcorpus.entry("99999999999999999999999");
const seed_argv_max_u64 = fuzzcorpus.entry("18446744073709551615");
const seed_argv_suffix_mul_overflow = fuzzcorpus.entry("18446744073709551615G");
const seed_argv_host_port = fuzzcorpus.entry("192.168.0.100:18080");
const seed_argv_host_only = fuzzcorpus.entry("spark9.example");
const seed_argv_colon_only = fuzzcorpus.entry(":18081");
const seed_argv_trailing_colon = fuzzcorpus.entry("spark1:");
const seed_argv_port_zero = fuzzcorpus.entry("10.0.0.9:0");
const seed_argv_port_max = fuzzcorpus.entry("10.0.0.9:65535");
const seed_argv_port_overflow = fuzzcorpus.entry("10.0.0.9:65536");
const seed_argv_double_colon = fuzzcorpus.entry("a:b:19090");
const seed_argv_pct_low = fuzzcorpus.entry("50");
const seed_argv_pct_edge = fuzzcorpus.entry("100");
const seed_argv_pct_over = fuzzcorpus.entry("101");
const seed_argv_pct_negative = fuzzcorpus.entry("-1");
const seed_argv_pct_overflow = fuzzcorpus.entry("99999999999999999999");

const fuzz_argv_corpus = [_][]const u8{
    &seed_argv_plain,
    &seed_argv_suffixed,
    &seed_argv_spaced_unit,
    &seed_argv_lower_suffix,
    &seed_argv_trailing_b,
    &seed_argv_trailing_garbage,
    &seed_argv_two_tokens,
    &seed_argv_leading_space,
    &seed_argv_word,
    &seed_argv_empty,
    &seed_argv_digit_run_overflow,
    &seed_argv_max_u64,
    &seed_argv_suffix_mul_overflow,
    &seed_argv_host_port,
    &seed_argv_host_only,
    &seed_argv_colon_only,
    &seed_argv_trailing_colon,
    &seed_argv_port_zero,
    &seed_argv_port_max,
    &seed_argv_port_overflow,
    &seed_argv_double_colon,
    &seed_argv_pct_low,
    &seed_argv_pct_edge,
    &seed_argv_pct_over,
    &seed_argv_pct_negative,
    &seed_argv_pct_overflow,
};

/// Independent restatement of parseSize's published contract ("plain byte
/// counts or one 1024-based K/M/G suffix; anything else is trailing
/// garbage"), using std.fmt.parseInt's overflow machinery instead of the
/// hand-rolled mul/add ladder so a corrupted ladder cannot self-confirm.
fn refParseSize(s: []const u8) ?u64 {
    var i: usize = 0;
    while (i < s.len and s[i] >= '0' and s[i] <= '9') : (i += 1) {}
    if (i == 0) return null;
    const n = std.fmt.parseInt(u64, s[0..i], 10) catch return null;
    var rest = std.mem.trim(u8, s[i..], " \t");
    if (rest.len > 0 and (rest[rest.len - 1] == 'B' or rest[rest.len - 1] == 'b')) rest = rest[0 .. rest.len - 1];
    if (rest.len == 0) return n;
    if (rest.len != 1) return null;
    const mul: u64 = switch (rest[0]) {
        'K', 'k' => 1024,
        'M', 'm' => 1024 * 1024,
        'G', 'g' => 1024 * 1024 * 1024,
        else => return null,
    };
    return std.math.mul(u64, n, mul) catch null;
}

/// The flag-value parsers are the CLI's untrusted-input boundary: every
/// --piece/--seed/--listen/watermark value is operator or script text that
/// must fail loudly rather than panic, wrap, or silently mean something
/// else. Unit tests pin the documented shapes; this harness walks the whole
/// input space asserting each parser against an independent restatement,
/// the canonical-form reparse (overflow refuses, never wraps into a small
/// accepted size), and the port agreement between --seed and --listen on
/// HOST:PORT specs.
fn fuzzFlagValuesOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [64]u8 = undefined;
    const s = buf[0..smith.slice(&buf)];

    const size: ?u64 = parseSize(s) catch null;
    try std.testing.expectEqual(refParseSize(s), size);
    if (size) |n| {
        var canon_buf: [24]u8 = undefined;
        const canon = try std.mem.print(&canon_buf, "{d}", .{n});
        try std.testing.expectEqual(n, try parseSize(canon));
    }

    // Watermark gate: an unsigned integer 0..100 of ASCII digits only, nothing else.
    const pct_raw: ?u32 = proto.parseStrictUint(u32, s) catch null;
    const want_pct: ?u32 = if (pct_raw) |p| (if (p <= 100) p else null) else null;
    const pct: ?u32 = parsePercent("--brun", s) catch null;
    try std.testing.expectEqual(want_pct, pct);

    // --seed consumes HOST[:PORT]; --listen consumes [IP:]PORT. On any spec
    // both accept as a HOST:PORT form, they must name the same explicit
    // port; on a bare host --seed defaults while --listen only takes a bare
    // numeric port.
    const hp: ?proto.LeaseAddr = proto.parseHostPort(s) catch null;
    const lp: ?u16 = listenPort(s) catch null;
    if (hp) |a| {
        try std.testing.expectEqual(@as(u32, 0), a.mbps);
        if (std.mem.findScalarLast(u8, s, ':')) |ci| {
            try std.testing.expect(ci > 0);
            try std.testing.expectEqual(@as(?u16, a.port), lp);
        } else {
            try std.testing.expectEqualStrings(s, a.ip);
            try std.testing.expectEqual(@as(u16, proto.default_port), a.port);
            // Bare numeric "0" is a --seed host (defaults to 18080) but not
            // a --listen port (port 0 is refused).
            const parsed_port: ?u16 = proto.parseStrictUint(u16, s) catch null;
            const want_lp: ?u16 = if (parsed_port) |p| (if (p == 0) null else p) else null;
            try std.testing.expectEqual(want_lp, lp);
        }
    }
}

test "fuzz cli flag value parsers fail loudly without wrapping or panicking" {
    try std.testing.fuzz({}, fuzzFlagValuesOne, .{ .corpus = &fuzz_argv_corpus });
}

test "handover overlap gate refuses paths that now overlap the mount" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    // Real directories on disk: the gate realpaths, so spellings alone
    // cannot stand in. A cache created under the mountpoint after the
    // outgoing mount accepted disjoint paths must be refused.
    var base = std.testing.tmpDir(.{ .iterate = true });
    defer base.cleanup();
    try base.dir.createDirPath(io, "origin");
    try base.dir.createDirPath(io, "mount/cache");
    try base.dir.createDirPath(io, "cache");
    // Paths relative to the tmp dir root: join the sub_path spelling
    // under the cache parent the way cleanup does, then realpath.
    const cwd_real = try sys.realpathAlloc(io, gpa, ".");
    defer gpa.free(cwd_real);
    const tmp_root = try std.fs.path.join(gpa, &.{ cwd_real, ".zig-cache", "tmp", &base.sub_path });
    defer gpa.free(tmp_root);
    const origin = try std.fs.path.join(gpa, &.{ tmp_root, "origin" });
    defer gpa.free(origin);
    const mount = try std.fs.path.join(gpa, &.{ tmp_root, "mount" });
    defer gpa.free(mount);
    const cache_in_mount = try std.fs.path.join(gpa, &.{ mount, "cache" });
    defer gpa.free(cache_in_mount);
    const cache = try std.fs.path.join(gpa, &.{ tmp_root, "cache" });
    defer gpa.free(cache);
    try std.testing.expectEqualStrings("mountpoint/cache", refused_overlap_names(io, gpa, origin, cache_in_mount, mount).?);
    try std.testing.expect(refused_overlap_names(io, gpa, origin, cache, mount) == null);
}

test "pathsOverlap matches equality and whole-component containment" {
    try std.testing.expect(pathsOverlap("/m", "/m"));
    try std.testing.expect(pathsOverlap("/m/sub/x", "/m"));
    try std.testing.expect(pathsOverlap("/m", "/m/sub/x"));
    // The root contains everything: mounting with origin "/" would shadow
    // the whole filesystem.
    try std.testing.expect(pathsOverlap("/x", "/"));
    // Cache under origin would publish piece files through the shared store.
    try std.testing.expect(pathsOverlap("/net/nas/models", "/net/nas/models/cache"));
    try std.testing.expect(pathsOverlap("/var/cache/modelfs", "/var/cache/modelfs"));
    // A bare string prefix is not containment: /models2 is a sibling of
    // /models, and refusing it would break legitimate layouts.
    try std.testing.expect(!pathsOverlap("/models2/c", "/models"));
    try std.testing.expect(!pathsOverlap("/models", "/models2/c"));
    try std.testing.expect(!pathsOverlap("/a/b", "/a/bc"));
    try std.testing.expect(!pathsOverlap("/other", "/m"));
}

test "parseArgs refuses unknown MODELFS_ variables as typos" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // A misspelled knob must fail loudly instead of silently dropping the
    // operator's setting, on every command that reads configuration.
    try environ.put("MODELFS_CACHEE", "/intended/cache");
    try std.testing.expectError(error.UnknownEnv, parseArgs(gpa, &environ, &.{ "mount", "--origin", "/o" }));
    try std.testing.expectError(error.UnknownEnv, parseArgs(gpa, &environ, &.{"status"}));
    // Variables outside the MODELFS_ namespace are never this CLI's
    // business and stay untouched; documented variables keep applying.
    _ = environ.orderedRemove("MODELFS_CACHEE");
    try environ.put("PATH", "/usr/bin");
    try environ.put("MODELFS_CACHE", "/env/cache");
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--origin", "/o" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/env/cache", parsed.opts.cache);
    }
}

test "every name in the MODELFS_ namespace applies to its option" {
    const gpa = std.testing.allocator;
    // env_knobs is the single list checkKnownEnv accepts against. A name in
    // it that parseArgs never reads would be accepted and silently ignored,
    // the same failure the typo refusal exists to prevent, one directory of
    // trouble further away. This walks the list and asserts the effect.
    for (env_knobs) |knob| {
        var environ = std.process.Environ.Map.init(gpa);
        defer environ.deinit();
        try environ.put("PATH", "/usr/bin");
        try environ.put(knob.name, switch (knob.field) {
            .origin => "/env/origin",
            .cache => "/env/cache",
            .psk_file => "/env/psk",
            .psk_value => "envsecret",
            .id => "env-node",
            .log => "err",
        });
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        switch (knob.field) {
            .origin => try std.testing.expectEqualStrings("/env/origin", parsed.opts.origin.?),
            .cache => try std.testing.expectEqualStrings("/env/cache", parsed.opts.cache),
            .psk_file => try std.testing.expectEqualStrings("/env/psk", parsed.opts.psk_file),
            .psk_value => try std.testing.expectEqualStrings("envsecret", parsed.opts.psk_value.?),
            .id => try std.testing.expectEqualStrings("env-node", parsed.opts.id.?),
            .log => try std.testing.expectEqual(std.log.Level.err, parsed.opts.log_level),
        }
    }
}

test "config reports every resolved knob and the source it came from" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("PATH", "/usr/bin");
    try environ.put("MODELFS_ORIGIN", "/env/origin");
    try environ.put("MODELFS_CACHE", "/env/cache");
    try environ.put("MODELFS_LOG", "err");

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    const parsed = try parseArgs(gpa, &environ, &.{"config"});
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(@as(u8, 0), try cmdConfig(std.testing.io, gpa, parsed.opts));

    // The whole report, in the order cmdConfig prints it. A substring scan
    // stays green when a knob is dropped (brun/bcull/bstop, direct_io) or
    // two lines trade places, and a value without its source cannot be
    // checked: origin reads the same whether the variable or the default
    // set it.
    try std.testing.expectEqualStrings(
        "origin = /env/origin (MODELFS_ORIGIN)\n" ++
            "cache = /env/cache (MODELFS_CACHE)\n" ++
            "id = (unset: mount uses the short hostname) (default)\n" ++
            "psk_file = /etc/modelfs.psk (default)\n" ++
            "psk_value = (unset) (default)\n" ++
            "log = err (MODELFS_LOG)\n" ++
            "piece = 8388608 (default)\n" ++
            "brun = 10 (default)\n" ++
            "bcull = 7 (default)\n" ++
            "bstop = 3 (default)\n" ++
            "listen = 18080 (default)\n" ++
            "advertise = (auto-detect) (default)\n" ++
            "seed = (none) (default)\n" ++
            "direct_io = on (default)\n" ++
            "allow_other = off (default)\n" ++
            "detach = off (default)\n",
        out.items,
    );
}

test "config names the flag that beat its variable and never prints the secret" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("PATH", "/usr/bin");
    try environ.put("MODELFS_ORIGIN", "/env/origin");
    try environ.put("MODELFS_CACHE", "/env/cache");
    try environ.put("MODELFS_PSK_VALUE", "cluster-secret-hex");

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    // --cache beats MODELFS_CACHE, so the reported source must be the flag.
    const parsed = try parseArgs(gpa, &environ, &.{ "config", "--cache", "/flag/cache" });
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(@as(u8, 0), try cmdConfig(std.testing.io, gpa, parsed.opts));
    // --cache beats MODELFS_CACHE and the secret stays off the line. The
    // rest of the report is the default one, so a knob that silently kept
    // the env value (or printed it beside the flag) fails here.
    try std.testing.expectEqualStrings(
        "origin = /env/origin (MODELFS_ORIGIN)\n" ++
            "cache = /flag/cache (--cache)\n" ++
            "id = (unset: mount uses the short hostname) (default)\n" ++
            "psk_file = /etc/modelfs.psk (default)\n" ++
            "psk_value = set, value not shown (MODELFS_PSK_VALUE)\n" ++
            "log = info (default)\n" ++
            "piece = 8388608 (default)\n" ++
            "brun = 10 (default)\n" ++
            "bcull = 7 (default)\n" ++
            "bstop = 3 (default)\n" ++
            "listen = 18080 (default)\n" ++
            "advertise = (auto-detect) (default)\n" ++
            "seed = (none) (default)\n" ++
            "direct_io = on (default)\n" ++
            "allow_other = off (default)\n" ++
            "detach = off (default)\n",
        out.items,
    );
    // The dump lands in a scrollback, a CI log, and a paste: the secret
    // itself must not be in it, including inside a longer line the exact
    // report above would already have rejected.
    try std.testing.expect(std.mem.find(u8, out.items, "cluster-secret-hex") == null);
}

test "config takes the mount options and is refused them nowhere else" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("PATH", "/usr/bin");

    // config is mount's own view of the knobs, so it resolves what mount
    // resolves rather than refusing the very options it reports.
    const parsed = try parseArgs(gpa, &environ, &.{ "config", "--origin", "/o", "--piece", "16M", "--id", "node-a", "--listen", "19091" });
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(@as(u32, 16 << 20), parsed.opts.piece);
    try std.testing.expectEqualStrings("node-a", parsed.opts.id.?);
    try std.testing.expectEqual(@as(u16, 19091), parsed.opts.listen_port.?);

    // MODELFS_ID follows --id's scope, which now includes config.
    try environ.put("MODELFS_ID", "node-b");
    const parsed_env = try parseArgs(gpa, &environ, &.{"config"});
    defer freeParsed(parsed_env, gpa);
    try std.testing.expectEqualStrings("node-b", parsed_env.opts.id.?);
    // A non-mount command still neither reads it nor fails on it.
    const parsed_status = try parseArgs(gpa, &environ, &.{"status"});
    defer freeParsed(parsed_status, gpa);
    try std.testing.expect(parsed_status.opts.id == null);
    // and still refuses the mount-only flags outright.
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--piece", "16M" }));
}

test "unknownEnvName reports the lexicographically first typo" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // Insert Z first so HashMap iteration would otherwise surface it
    // ahead of A. The refusal must name A: the env set, not insertion.
    try environ.put("MODELFS_ZZZ", "1");
    try environ.put("MODELFS_AAA", "1");
    try environ.put("PATH", "/usr/bin");
    try environ.put("MODELFS_CACHE", "/env/cache");
    try std.testing.expectEqualStrings("MODELFS_AAA", unknownEnvName(&environ).?);
    try std.testing.expectError(error.UnknownEnv, parseArgs(gpa, &environ, &.{"status"}));
}

test "unknownEnvLine renders refused names through the displayName echo gate" {
    // An unknown MODELFS_ variable arrives from whatever composed this
    // process's environment (systemd unit, CI wrapper, remote shell), so the
    // refusal must never echo the raw name: ESC (OSC title escape) or CR/LF
    // (forged follow-up lines) would inject into the operator's terminal,
    // exactly the exposure badIdLine's gate closes for MODELFS_ID.
    var buf: [512]u8 = undefined;
    {
        const line = unknownEnvLine(&buf, "MODELFS_\x1b]0;pwned\x07");
        try std.testing.expect(std.mem.find(u8, line, "\x1b") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    // The UTF-8 C1 spellings get the same withholding as their raw C0
    // counterparts.
    {
        const line = unknownEnvLine(&buf, "MODELFS_\xc2\x9d0;pwned\xc2\x9c");
        try std.testing.expect(std.mem.find(u8, line, "\xc2\x9d") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = unknownEnvLine(&buf, "MODELFS_\u{2028}ERROR");
        try std.testing.expect(std.mem.find(u8, line, "\u{2028}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = unknownEnvLine(&buf, "MODELFS_\u{200b}X");
        try std.testing.expect(std.mem.find(u8, line, "\u{200b}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = unknownEnvLine(&buf, "MODELFS_\u{ad}X");
        try std.testing.expect(std.mem.find(u8, line, "\u{ad}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    {
        const line = unknownEnvLine(&buf, "MODELFS_\u{e0100}X");
        try std.testing.expect(std.mem.find(u8, line, "\u{e0100}") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    // A printable misspelling still names itself verbatim, so the operator
    // sees which variable was refused.
    {
        const line = unknownEnvLine(&buf, "MODELFS_CACHEE");
        try std.testing.expect(std.mem.find(u8, line, "unknown environment variable MODELFS_CACHEE") != null);
    }
    // A name that cannot fit the staging buffer degrades to the generic
    // line: the refusal stays unconditional either way.
    const long_name: [160]u8 = comptime blk: {
        const unit = "MODELFS_";
        var out: [unit.len * 20]u8 = undefined;
        for (0..20) |i| @memcpy(out[i * unit.len ..][0..unit.len], unit);
        break :blk out;
    };
    const long = unknownEnvLine(buf[0..64], &long_name);
    try std.testing.expectEqualStrings("unknown environment variable (see 'modelfs help')\n", long);
}

test "cmdStatus rejects a future monotonic stamp inside the heartbeat grace period" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-status-future");
    defer sys.deleteTree(io, cache_d);

    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    const path = try store_mod.Store.cacheStatusPath(cache_d, &zbuf);
    var doc_buf: [192]u8 = undefined;
    const doc = try std.mem.print(&doc_buf, "{{\"pid\":{d},\"now_s\":{d},\"mono_s\":{d}}}\n", .{
        sys.pidSelf(),
        sys.nowSec(io),
        sys.monoSec(io) + @divTrunc(max_status_age_secs, 2),
    });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, doc));

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 1), try cmdStatus(io, gpa, .{ .cache = cache_d }));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "status age prefers the suspend-inclusive stamp" {
    // The heartbeat age is read off the suspend-inclusive clock. A host
    // that suspends leaves boot_s behind mono_s by the slept time, so a
    // document stamped with the awake clock alone would keep reading
    // fresh after the resume and hide a wedged daemon.
    const io = std.testing.io;
    const boot = sys.bootSec(io);
    const mono = sys.monoSec(io);
    try std.testing.expect(boot >= mono);
    // Aged on the boot clock, but the mono stamp is hours old: an
    // age computed from mono_s would call this wedged.
    const doc: StatusLiveness = .{ .pid = 1, .mono_s = mono - 7200, .boot_s = boot - 5 };
    const age = statusAgeSecs(io, doc).?;
    try std.testing.expect(age >= 0 and age <= max_status_age_secs);
    // Without boot_s the older document still ages on the awake clock.
    const legacy: StatusLiveness = .{ .pid = 1, .mono_s = mono - 7200 };
    try std.testing.expect(statusAgeSecs(io, legacy).? >= 7200);
}

test "status age takes a future wall stamp by its gap, not as fresh" {
    // A now_s-only leftover stamped ahead of this host's clock (VM
    // restored with RTC ahead, then corrected back; pid since reused)
    // saturated to age 0 under `now -| stamp`, serving forever. The wall
    // arm now mirrors the monotonic arms: gap is the age.
    const io = std.testing.io;
    const now = sys.nowSec(io);
    const future: StatusLiveness = .{ .pid = 1, .now_s = now + 3600 };
    try std.testing.expect(statusAgeSecs(io, future).? >= 3599);
    // Inside the freshness window the same gap still serves.
    const near: StatusLiveness = .{ .pid = 1, .now_s = now + 5 };
    const near_age = statusAgeSecs(io, near).?;
    try std.testing.expect(near_age <= 5);
}

test "cmdStatus retires a crashed daemon's status.json as not running" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-status-stale");
    defer sys.deleteTree(std.testing.io, cache_d);

    var zbuf: [192]u8 = undefined;
    var pbuf: [160]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/{s}", .{ cache_d, store_mod.status_file });

    // A live writer's document is served verbatim with success.
    var live_buf: [160]u8 = undefined;
    const live_doc = try std.mem.print(&live_buf, "{{\"id\":\"me\",\"pid\":{d},\"uptime_s\":1,\"peers\":0,\"piece\":16,\"inflight\":0,\"stats\":{{}}}}\n", .{sys.pidSelf()});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), live_doc));
    // The live pid must read as running (exit 0) and the document must
    // reach stdout unchanged; the stale-document cases below pin exit 1.
    {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        captured_stdout = &out;
        defer captured_stdout = null;
        try std.testing.expectEqual(@as(u8, 0), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
        try std.testing.expectEqualStrings(live_doc, out.items);
    }

    // The same path after the daemon died without cleanup (crash, kill -9):
    // the leftover names an exited pid and must read as not running, exit 1,
    // like the absent-artifact case -- not as a live node with frozen stats.
    var dead_buf: [96]u8 = undefined;
    const dead_doc = try std.mem.print(&dead_buf, "{{\"id\":\"me\",\"pid\":-3,\"uptime_s\":99}}\n", .{});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), dead_doc));
    try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));

    // A live writer whose artifact has stopped ticking is the wedged daemon:
    // pid alive, discovery tick hung. Past the freshness window the document
    // must read as not serving (exit 1) instead of reporting frozen stats as
    // a healthy node; inside the window it still serves. now_s-only artifacts
    // are the older-build fallback.
    {
        var old_buf: [128]u8 = undefined;
        const old_doc = try std.mem.print(&old_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d}}}\n", .{ sys.pidSelf(), sys.nowSec(std.testing.io) - 121 });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), old_doc));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));

        var fresh_buf: [128]u8 = undefined;
        const fresh_doc = try std.mem.print(&fresh_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d}}}\n", .{ sys.pidSelf(), sys.nowSec(std.testing.io) });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), fresh_doc));
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        captured_stdout = &out;
        defer captured_stdout = null;
        try std.testing.expectEqual(@as(u8, 0), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
        try std.testing.expectEqualStrings(fresh_doc, out.items);
    }

    // NTP step / admin clock set: wall time and monotonic disagree. Prefer
    // mono_s so a forward jump does not retire a ticking daemon and a
    // backward jump does not keep a wedged one looking live.
    {
        var ntp_ok_buf: [192]u8 = undefined;
        const ntp_ok = try std.mem.print(&ntp_ok_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d},\"mono_s\":{d}}}\n", .{
            sys.pidSelf(),
            sys.nowSec(std.testing.io) - 121,
            sys.monoSec(std.testing.io),
        });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), ntp_ok));
        try std.testing.expectEqual(@as(u8, 0), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));

        var ntp_dead_buf: [192]u8 = undefined;
        const ntp_dead = try std.mem.print(&ntp_dead_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d},\"mono_s\":{d}}}\n", .{
            sys.pidSelf(),
            sys.nowSec(std.testing.io),
            sys.monoSec(std.testing.io) - 121,
        });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), ntp_dead));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
    }

    // CLOCK_MONOTONIC resets on reboot. A leftover stamp from the previous
    // boot is larger than now; saturating now-stamp used to read as age 0,
    // so pid reuse (common in the first seconds after boot) served a crash
    // leftover as live. A hostile/future mono_s has the same shape.
    {
        var reboot_buf: [192]u8 = undefined;
        const reboot_doc = try std.mem.print(&reboot_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d},\"mono_s\":{d}}}\n", .{
            sys.pidSelf(),
            sys.nowSec(std.testing.io),
            sys.monoSec(std.testing.io) + 1000,
        });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), reboot_doc));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));

        var max_buf: [192]u8 = undefined;
        const max_doc = try std.mem.print(&max_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d},\"mono_s\":{d}}}\n", .{
            sys.pidSelf(),
            sys.nowSec(std.testing.io),
            std.math.maxInt(i64),
        });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), max_doc));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
    }

    // A hostile/corrupt now_s of i64 min used to overflow the age subtract
    // (panic in safe builds). Saturating treat it as stale, not live.
    {
        var min_buf: [128]u8 = undefined;
        const min_doc = try std.mem.print(&min_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d}}}\n", .{ sys.pidSelf(), std.math.minInt(i64) });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), min_doc));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
    }

    // An unparseable leftover gets the same verdict as an absent one.
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "not json"));
    try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));

    // A status.json that exists but cannot be opened at all (self-referential
    // symlink: ELOOP even under root) is neither running nor plainly absent:
    // same exit-1 verdict, through the cannot-read branch rather than the
    // absent one, so a live daemon whose artifact this user cannot read is
    // not misdiagnosed as "no status.json".
    {
        var sbuf: [192]u8 = undefined;
        try std.testing.expectEqual(@as(i32, 0), sys.c.unlink(try sys.toZ(&zbuf, fp)));
        try std.testing.expectEqual(@as(i32, 0), sys.c.symlink(try sys.toZ(&zbuf, fp), try sys.toZ(&sbuf, fp)));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
    }

    // A planted link to a live-looking document elsewhere must not be
    // served as this cache's status: O_NOFOLLOW fails the open (ELOOP)
    // instead of following and printing the target.
    {
        var live_path_buf: [192]u8 = undefined;
        var sbuf: [192]u8 = undefined;
        const other = try std.mem.print(&live_path_buf, "{s}/other.json", .{cache_d});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, other), live_doc));
        try std.testing.expectEqual(@as(i32, 0), sys.c.unlink(try sys.toZ(&zbuf, fp)));
        // Basename target so a following open would serve other.json as
        // this cache's status; O_NOFOLLOW must fail the open instead.
        try std.testing.expectEqual(@as(i32, 0), sys.c.symlink("other.json", try sys.toZ(&sbuf, fp)));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
    }
}

test "cmdStatus reads a document as wide as the daemon can publish" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-status-wide");
    defer sys.deleteTree(std.testing.io, cache_d);

    var zbuf: [192]u8 = undefined;
    var pbuf: [160]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/{s}", .{ cache_d, store_mod.status_file });

    // The reader's cap is the writer's derived widest-document bound, so a
    // document that fills it exactly (longest id discover.validId accepts,
    // liveness stamps at their widest) is still served. A cap of its own
    // below that bound reports a healthy wide daemon as not running.
    const tail = try gpa.print(",\"pid\":{d},\"boot_s\":{d}}}\n", .{ sys.pidSelf(), sys.bootSec(std.testing.io) });
    defer gpa.free(tail);
    const head = "{\"id\":\"";
    // head, the id, its closing quote, and the tail: the id takes the rest.
    const fixed = head.len + 1 + tail.len;
    try std.testing.expect(fuse_fs.status_doc_max_bytes > fixed);
    var doc: [fuse_fs.status_doc_max_bytes]u8 = undefined;
    @memcpy(doc[0..head.len], head);
    @memset(doc[head.len .. head.len + (doc.len - fixed)], 'i');
    doc[head.len + (doc.len - fixed)] = '"';
    @memcpy(doc[doc.len - tail.len ..], tail);
    try std.testing.expectEqual(doc.len, fuse_fs.status_doc_max_bytes);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), &doc));
    {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        captured_stdout = &out;
        defer captured_stdout = null;
        try std.testing.expectEqual(@as(u8, 0), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
        try std.testing.expectEqualStrings(&doc, out.items);
    }

    // One byte past the widest publishable document is not a document this
    // daemon can have written, and the failure says so instead of claiming
    // there is no status.json.
    {
        var err: std.ArrayList(u8) = .empty;
        defer err.deinit(gpa);
        captured_stderr = &err;
        defer captured_stderr = null;
        var over: [fuse_fs.status_doc_max_bytes + 1]u8 = undefined;
        @memset(&over, 'i');
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), &over));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
        try std.testing.expect(std.mem.find(u8, err.items, "larger than any document") != null);
        var absent: [256]u8 = undefined;
        const absent_msg = try std.mem.print(&absent, "not running (no {s}/{s})", .{ cache_d, store_mod.status_file });
        try std.testing.expect(std.mem.find(u8, err.items, absent_msg) == null);
    }
}

test "cmdUpdate retires missing stale dead and requests handover for live" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-update-live");
    defer sys.deleteTree(std.testing.io, cache_d);

    var zbuf: [192]u8 = undefined;
    var pbuf: [160]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/{s}", .{ cache_d, store_mod.status_file });

    {
        var err: std.ArrayList(u8) = .empty;
        defer err.deinit(gpa);
        captured_stderr = &err;
        defer captured_stderr = null;
        try std.testing.expectEqual(@as(u8, 1), try cmdUpdate(std.testing.io, gpa, null, .{ .cache = cache_d }));
        try std.testing.expect(std.mem.find(u8, err.items, "not running") != null);
    }

    {
        const dead_doc = "{\"id\":\"me\",\"pid\":-3,\"uptime_s\":99}\n";
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), dead_doc));
        var err: std.ArrayList(u8) = .empty;
        defer err.deinit(gpa);
        captured_stderr = &err;
        defer captured_stderr = null;
        try std.testing.expectEqual(@as(u8, 1), try cmdUpdate(std.testing.io, gpa, null, .{ .cache = cache_d }));
        try std.testing.expect(std.mem.find(u8, err.items, "not running") != null);
        try std.testing.expect(std.mem.find(u8, err.items, "exited pid") != null);
    }

    {
        const old_doc = try gpa.print("{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d}}}\n", .{ sys.pidSelf(), sys.nowSec(std.testing.io) - 121 });
        defer gpa.free(old_doc);
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), old_doc));
        var err: std.ArrayList(u8) = .empty;
        defer err.deinit(gpa);
        captured_stderr = &err;
        defer captured_stderr = null;
        try std.testing.expectEqual(@as(u8, 1), try cmdUpdate(std.testing.io, gpa, null, .{ .cache = cache_d }));
        try std.testing.expect(std.mem.find(u8, err.items, "not serving") != null);
        try std.testing.expect(std.mem.find(u8, err.items, "stale") != null);
    }

    const script = try gpa.print(
        \\trap 'cp "{s}/{s}" "{s}/{s}"' USR2
        \\touch "{s}/child.ready"
        \\while [ ! -f "{s}/{s}" ]; do
        \\  if [ -f "{s}/{s}" ]; then cp "{s}/{s}" "{s}/{s}"; break; fi
        \\  sleep 0.05
        \\done
        \\while true; do sleep 3600; done
    , .{
        cache_d,           handover.req_file, cache_d,           handover.ack_file,
        cache_d,           cache_d,           handover.ack_file, cache_d,
        handover.req_file, cache_d,           handover.req_file, cache_d,
        handover.ack_file,
    });
    defer gpa.free(script);
    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{ "sh", "-c", script },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    // std.process.Child.kill signals and reaps, so this is the whole
    // teardown; a second wait trips Child's own `id == null` assert.
    defer child.kill(std.testing.io);

    var ready_buf: [192]u8 = undefined;
    const ready = try std.mem.print(&ready_buf, "{s}/child.ready", .{cache_d});
    var waited: u32 = 0;
    while (waited < 2000) : (waited += 20) {
        var stbuf: sys.c.struct_stat = undefined;
        if (sys.statPath(try sys.toZ(&zbuf, ready), &stbuf) == 0) break;
        sys.sleepMs(std.testing.io, 20);
    }
    const child_pid: i32 = child.id.?;
    const live_doc = try gpa.print("{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d},\"mono_s\":{d}}}\n", .{
        child_pid,
        sys.nowSec(std.testing.io),
        sys.monoSec(std.testing.io),
    });
    defer gpa.free(live_doc);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), live_doc));

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdUpdate(std.testing.io, gpa, null, .{ .cache = cache_d }));
    try std.testing.expect(std.mem.find(u8, out.items, "updated pid") != null);
    var reqp: [192]u8 = undefined;
    const req_path = try std.mem.print(&reqp, "{s}/{s}", .{ cache_d, handover.req_file });
    const req_blob = try sys.readFileAlloc(gpa, try sys.toZ(&zbuf, req_path), 4096);
    defer gpa.free(req_blob);
    try std.testing.expect(std.mem.find(u8, req_blob, "\"bin\"") != null);
    try std.testing.expect(std.mem.find(u8, req_blob, "\"token\"") != null);
}

test "publishReqStaged leaves no staging file on a failed publish and republishes cleanly" {
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-stage-req");
    defer sys.deleteTree(std.testing.io, cache_d);

    var reqp: [256]u8 = undefined;
    const req_path = try std.mem.print(&reqp, "{s}/{s}", .{ cache_d, handover.req_file });
    var req_z: [sys.c.PATH_MAX]u8 = undefined;
    var sbuf: [32]u8 = undefined;
    const ext = try std.mem.print(&sbuf, ".tmp.{d}", .{sys.pidSelf()});
    var spp: [300]u8 = undefined;
    const staged_path = try std.mem.print(&spp, "{s}{s}", .{ req_path, ext });
    var sp_z: [sys.c.PATH_MAX]u8 = undefined;
    const staged_z = try sys.toZ(&sp_z, staged_path);
    var stbuf: sys.c.struct_stat = undefined;

    // A directory on the destination name fails the rename after the staging
    // file is already written. Nothing sweeps the cache tree, so the stage has
    // to be dropped here or a later `modelfs update` on this pid inherits it.
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(req_path, 0o755));
    try std.testing.expectError(error.StageRenameFailed, publishReqStaged(cache_d, "first"));
    try std.testing.expect(sys.statPath(staged_z, &stbuf) != 0);

    // Once the obstruction is gone the same call publishes, and a second one
    // over the same name converges on the same bytes rather than accumulating.
    try std.testing.expectEqual(@as(i32, 0), sys.rmdir(try sys.toZ(&req_z, req_path)));
    try publishReqStaged(cache_d, "first");
    try publishReqStaged(cache_d, "second");
    const blob = try sys.readFileAlloc(std.testing.allocator, try sys.toZ(&req_z, req_path), 4096);
    defer std.testing.allocator.free(blob);
    try std.testing.expectEqualStrings("second", blob);
    try std.testing.expect(sys.statPath(staged_z, &stbuf) != 0);
}

const seed_status_live = fuzzcorpus.entry("{\"id\":\"me\",\"pid\":1,\"uptime_s\":1,\"peers\":0,\"piece\":16,\"inflight\":0,\"now_s\":1710000060,\"mono_s\":100,\"stats\":{}}\n");
const seed_status_pid_only = fuzzcorpus.entry("{\"pid\":1}");
const seed_status_now_only = fuzzcorpus.entry("{\"pid\":1,\"now_s\":1710000060}");
const seed_status_missing_pid = fuzzcorpus.entry("{\"id\":\"me\",\"now_s\":1}");
const seed_status_truncated = fuzzcorpus.entry("{\"pid\":");
const seed_status_not_json = fuzzcorpus.entry("not json at all");
const seed_status_now_min = fuzzcorpus.entry("{\"pid\":1,\"now_s\":-9223372036854775808}");
const seed_status_mono_max = fuzzcorpus.entry("{\"pid\":1,\"now_s\":1,\"mono_s\":9223372036854775807}");
const seed_status_boot_min = fuzzcorpus.entry("{\"pid\":1,\"now_s\":1,\"mono_s\":1,\"boot_s\":-9223372036854775808}");
const seed_status_boot_live = fuzzcorpus.entry("{\"pid\":1,\"now_s\":1710000060,\"mono_s\":100,\"boot_s\":100,\"stats\":{}}\n");
const seed_status_dup_pid = fuzzcorpus.entry("{\"pid\":1,\"pid\":2,\"now_s\":0}");
const seed_status_float_pid = fuzzcorpus.entry("{\"pid\":1.5}");
const seed_status_string_pid = fuzzcorpus.entry("{\"pid\":\"1\"}");
const seed_status_deep_unknown = fuzzcorpus.entry("{\"pid\":1,\"z\":[[[[[[[[]]]]]]]]}");
const seed_status_empty = fuzzcorpus.entry("");
const seed_status_null_stamps = fuzzcorpus.entry("{\"pid\":1,\"now_s\":null,\"mono_s\":null}");

const fuzz_status_corpus = [_][]const u8{
    &seed_status_live,
    &seed_status_pid_only,
    &seed_status_now_only,
    &seed_status_missing_pid,
    &seed_status_truncated,
    &seed_status_not_json,
    &seed_status_now_min,
    &seed_status_mono_max,
    &seed_status_boot_min,
    &seed_status_boot_live,
    &seed_status_dup_pid,
    &seed_status_float_pid,
    &seed_status_string_pid,
    &seed_status_deep_unknown,
    &seed_status_empty,
    &seed_status_null_stamps,
};

/// Leftover status.json is untrusted twice over: a crashed daemon leaves
/// whatever it last published, and a local uid that can write the cache
/// root can plant a document. cmdStatus must fail closed on anything that
/// is not a liveness object, and statusAgeSecs must not overflow on a
/// hostile i64 stamp. The harness asserts fail-closed parsing, determinism
/// across re-reads, and that age is the absolute monotonic gap when
/// boot_s (or mono_s on an older document) is present (the reboot leftover /
/// future-stamp case).
fn fuzzStatusLivenessOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var doc_buf: [512]u8 = undefined;
    const json = doc_buf[0..smith.slice(&doc_buf)];
    const parsed = std.json.parseFromSlice(StatusLiveness, gpa, json, .{ .ignore_unknown_fields = true }) catch return;
    defer parsed.deinit();
    const live = parsed.value;

    {
        const again = try std.json.parseFromSlice(StatusLiveness, gpa, json, .{ .ignore_unknown_fields = true });
        defer again.deinit();
        try std.testing.expectEqual(live.pid, again.value.pid);
        try std.testing.expectEqual(live.now_s, again.value.now_s);
        try std.testing.expectEqual(live.mono_s, again.value.mono_s);
        try std.testing.expectEqual(live.boot_s, again.value.boot_s);
    }

    const age = statusAgeSecs(std.testing.io, live);
    if (live.boot_s) |stamp| {
        const now = sys.bootSec(std.testing.io);
        const want = if (stamp > now) stamp -| now else now -| stamp;
        try std.testing.expectEqual(want, age.?);
        try std.testing.expect(age.? >= 0);
    } else if (live.mono_s) |stamp| {
        const now = sys.monoSec(std.testing.io);
        const want = if (stamp > now) stamp -| now else now -| stamp;
        try std.testing.expectEqual(want, age.?);
        try std.testing.expect(age.? >= 0);
    } else if (live.now_s) |stamp| {
        const now = sys.nowSec(std.testing.io);
        const want = if (stamp > now) stamp -| now else now -| stamp;
        try std.testing.expectEqual(want, age.?);
        try std.testing.expect(age.? >= 0);
    } else {
        try std.testing.expect(age == null);
    }
}

test "fuzz status.json liveness parsing fails closed and ages without overflow" {
    try std.testing.fuzz({}, fuzzStatusLivenessOne, .{ .corpus = &fuzz_status_corpus });
}

test "ensureDirReal creates a missing dir and refuses a file" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const d = try sys.scratchDir(&cb, "modelfs-ensuredir");
    defer sys.deleteTree(std.testing.io, d);

    var zb: [256]u8 = undefined;
    var fb: [160]u8 = undefined;
    const fp = try std.mem.print(&fb, "{s}/regular", .{d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "x"));
    try std.testing.expectError(error.NotDir, ensureDirReal(std.testing.io, gpa, fp, "cache"));

    const existing = try ensureDirReal(std.testing.io, gpa, d, "cache");
    defer gpa.free(existing);
    try std.testing.expect(pathIsDir(try sys.toZ(&zb, existing)));

    var nb: [160]u8 = undefined;
    const missing = try std.mem.print(&nb, "{s}/new-cache", .{d});
    const created = try ensureDirReal(std.testing.io, gpa, missing, "cache");
    defer gpa.free(created);
    try std.testing.expect(pathIsDir(try sys.toZ(&zb, created)));
}

test "pathIsDir separates directories from files and absent paths" {
    var cb: [128]u8 = undefined;
    const d = try sys.scratchDir(&cb, "modelfs-isdir");
    defer sys.deleteTree(std.testing.io, d);

    var zb: [256]u8 = undefined;
    try std.testing.expect(pathIsDir(try sys.toZ(&zb, d)));
    // The --origin gate exists for exactly this case: a regular file passes
    // realpath ("reachable") but must never read as an origin.
    var fb: [160]u8 = undefined;
    const fp = try std.mem.print(&fb, "{s}/regular", .{d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "x"));
    try std.testing.expect(!pathIsDir(try sys.toZ(&zb, fp)));
    var ab: [160]u8 = undefined;
    const ap = try std.mem.print(&ab, "{s}/absent", .{d});
    try std.testing.expect(!pathIsDir(try sys.toZ(&zb, ap)));
}

test "cmdPeers separates unreachable origins from empty clusters" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&cb, "modelfs-peers-empty");
    defer sys.deleteTree(std.testing.io, origin_d);

    // An existing origin with no .cluster dir yet is a fresh cluster:
    // listing succeeds and names the missing dir, never a fabricated peer.
    {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        captured_stdout = &out;
        defer captured_stdout = null;
        try std.testing.expectEqual(@as(u8, 0), try cmdPeers(std.testing.io, gpa, .{ .origin = origin_d }));
        try std.testing.expect(std.mem.find(u8, out.items, "no cluster leases") != null);
        try std.testing.expect(std.mem.find(u8, out.items, proto.cluster_dir) != null);
        try std.testing.expect(std.mem.find(u8, out.items, "spark") == null);
    }

    // A typo'd/unreachable path must not read as "no leases": same exit-1
    // verdict mount gives an unreachable --origin.
    var nb: [160]u8 = undefined;
    const absent = try std.mem.print(&nb, "{s}/does-not-exist", .{origin_d});
    try std.testing.expectEqual(@as(u8, 1), try cmdPeers(std.testing.io, gpa, .{ .origin = absent }));

    // A regular file at --origin is the same verdict: reachable but unable
    // to hold .cluster leases, so it must fail loudly instead of listing as
    // a healthy empty cluster.
    var wb: [256]u8 = undefined;
    var fb: [160]u8 = undefined;
    const file_origin = try std.mem.print(&fb, "{s}/regular", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&wb, file_origin), "x"));
    try std.testing.expectEqual(@as(u8, 1), try cmdPeers(std.testing.io, gpa, .{ .origin = file_origin }));

    // A regular file at origin/.cluster is unreadable, not an empty
    // cluster: listing must fail instead of printing "no cluster leases".
    // The reason is on stderr (operator diagnostic), not stdout (the
    // listing a pipe consumes).
    var zb2: [256]u8 = undefined;
    var fb2: [192]u8 = undefined;
    const cluster_fp = try std.mem.print(&fb2, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb2, cluster_fp), "not-a-dir"));
    var out2: std.ArrayList(u8) = .empty;
    defer out2.deinit(gpa);
    captured_stdout = &out2;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 1), try cmdPeers(std.testing.io, gpa, .{ .origin = origin_d }));
    try std.testing.expectEqual(@as(usize, 0), out2.items.len);
}

test "verify and dupes refuse a file origin instead of scanning empty" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&cb, "modelfs-origin-file");
    defer sys.deleteTree(std.testing.io, scratch);
    var zb: [256]u8 = undefined;
    var fb: [160]u8 = undefined;
    const file_origin = try std.mem.print(&fb, "{s}/regular", .{scratch});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, file_origin), "x"));
    var nb: [160]u8 = undefined;
    const absent = try std.mem.print(&nb, "{s}/does-not-exist", .{scratch});

    // dupes --all used to opendir-fail and print "no manifests to compare"
    // with exit 0, the same reading as a healthy empty origin.
    try std.testing.expectEqual(@as(u8, 1), try cmdDupesAll(std.testing.io, gpa, .{ .origin = file_origin }));
    try std.testing.expectEqual(@as(u8, 1), try cmdDupesAll(std.testing.io, gpa, .{ .origin = absent }));
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, .{ .origin = file_origin }, &.{"a.bin"}));
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, .{ .origin = absent }, &.{"a.bin"}));
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{ .origin = file_origin, .cache = scratch, .piece = 16 }, "m.bin"));
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{ .origin = absent, .cache = scratch, .piece = 16 }, "m.bin"));
}

test "cmdPeers skips leases whose id fails validId and drops non-quad addrs" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&cb, "modelfs-peers-badid");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [256]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    // Planted leases: a non-ASCII id (valid UTF-8 after JSON \u decoding,
    // printable, so shownOr alone would echo it as a live peer the daemon
    // never dials), an astral-emoji id, and a good id carrying one
    // non-quad address beside a dialable one. Catalog.refresh already
    // skips the first two and drops the third's bad address at pushPath;
    // the listing must agree.
    const bad_fp = try std.mem.print(&pbuf, "{s}/badid.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, bad_fp), "{\"id\":\"caf\\u00e9te\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.9\",\"port\":18081,\"mbps\":0}]}"));
    const emoji_fp = try std.mem.print(&pbuf, "{s}/emoji.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, emoji_fp), "{\"id\":\"\\ud83d\\ude00bot\",\"until\":4102444800,\"addrs\":[]}"));
    const good_fp = try std.mem.print(&pbuf, "{s}/good.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, good_fp), "{\"id\":\"good\",\"until\":4102444800,\"addrs\":[{\"ip\":\"caf\\u00e9.local\",\"port\":18081,\"mbps\":0},{\"ip\":\"0.0.0.0\",\"port\":18082,\"mbps\":0},{\"ip\":\"10.0.0.1\",\"port\":0,\"mbps\":0},{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":1}]}"));

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdPeers(std.testing.io, gpa, .{ .origin = origin_d }));
    try std.testing.expectEqualStrings("good (until=4102444800, live)\n  -> 10.0.0.1:18080 (speed=1mbps)\n", out.items);

    // JSON mode carries the same filtered row set.
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cmdPeers(std.testing.io, gpa, .{ .origin = origin_d, .output = .json }));
    try std.testing.expectEqualStrings("{\"id\":\"good\",\"until\":4102444800,\"live\":true,\"addrs\":[{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":1}]}\n", out.items);
}

test "cmdPeers skips an unleasable lease entry instead of failing the listing" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&cb, "modelfs-peers-poison");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    // One poisoned name (self-referential symlink: open fails ELOOP even
    // under root) beside one healthy lease. The listing must degrade to a
    // skipped row -- named by the cannot-open warning -- never abort or hide
    // spark9 behind the one broken entry.
    var zbuf: [192]u8 = undefined;
    var sbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const poison_fp = try std.mem.print(&pbuf, "{s}/poison.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.c.symlink(try sys.toZ(&zbuf, poison_fp), try sys.toZ(&sbuf, poison_fp)));
    const live_fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, live_fp), "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[]}"));
    // Expired leases stay in the listing, marked, so an operator can tell
    // a dead node from a missing one. Sorted by filename, this row leads.
    const old_fp = try std.mem.print(&pbuf, "{s}/old.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, old_fp), "{\"id\":\"old\",\"until\":1,\"addrs\":[]}"));
    // Leading-dot names cannot be a validId lease; the shared walk skips them
    // the way Catalog.refresh already did, so they must not appear here.
    const hidden_fp = try std.mem.print(&pbuf, "{s}/.hidden.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, hidden_fp), "{\"id\":\"hidden\",\"until\":4102444800,\"addrs\":[]}"));

    // Expected-path warning from the cannot-open branch; keep it off the
    // runner's stderr like sibling fault-tolerance tests.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdPeers(std.testing.io, gpa, .{ .origin = origin_d }));
    try std.testing.expectEqualStrings("old (until=1, expired)\nspark9 (until=4102444800, live)\n", out.items);
}

test "cmdPeers lists lease addrs by ip then port, not document order" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&cb, "modelfs-peers-addr-order");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [256]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const live_fp = try std.mem.print(&pbuf, "{s}/spark.json", .{cluster_d});
    // Scrambled addrs: document order is .9:18081 then .1:18080. Listing
    // must still be ip then port, matching the published lease document.
    const live = "{\"id\":\"spark\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.9\",\"port\":18081,\"mbps\":0},{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":1}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, live_fp), live));

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdPeers(std.testing.io, gpa, .{ .origin = origin_d }));
    try std.testing.expectEqualStrings(
        "spark (until=4102444800, live)\n  -> 10.0.0.1:18080 (speed=1mbps)\n  -> 10.0.0.9:18081 (speed=0mbps)\n",
        out.items,
    );
}

test "cmdPeers skips a planted lease symlink instead of ingesting its target" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&cb, "modelfs-peers-leasesym");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var sbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const live = "{\"id\":\"evil\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.9.9.9\",\"port\":18080,\"mbps\":0}]}";
    const outside_fp = try std.mem.print(&pbuf, "{s}/outside.lease", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, outside_fp), live));
    const planted_fp = try std.mem.print(&pbuf, "{s}/evil.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.c.symlink("outside.lease", try sys.toZ(&sbuf, planted_fp)));
    const healthy_fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, healthy_fp), "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[]}"));

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    try std.testing.expectEqual(@as(u8, 0), try cmdPeers(std.testing.io, gpa, .{ .origin = origin_d }));
}

test "mountRel strips the default mount prefix" {
    try std.testing.expectEqualStrings("gguf/a.gguf", mountRel("/models/gguf/a.gguf"));
    try std.testing.expectEqualStrings("gguf/a.gguf", mountRel("gguf/a.gguf"));
    try std.testing.expectEqualStrings("a.bin", mountRel("/a.bin"));
    try std.testing.expectEqualStrings("", mountRel("/models/"));
    try std.testing.expectEqualStrings("", mountRel("/models"));
    try std.testing.expectEqualStrings("models", mountRel("models"));
    try std.testing.expectEqualStrings(".cluster/spark1.json", mountRel("/models/.cluster/spark1.json"));
}

test "cmdPin pins through the /models prefix, refuses escapes, and unpins" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-pin");
    defer sys.deleteTree(std.testing.io, cache_d);
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-pin-origin");
    defer sys.deleteTree(std.testing.io, origin_d);
    const opts = Opts{ .origin = origin_d, .cache = cache_d };

    var zb: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    var stbuf: sys.c.struct_stat = undefined;

    // The mount-root prefix and any leading slash are stripped; the pin
    // artifact lands at cache/pin/<rel>, exactly where punchPiece and
    // reapIdle consult it. This roundtrip is what makes an operator's pin
    // actually protect a file from culling.
    try std.testing.expectEqual(@as(u8, 0), try cmdPin(std.testing.io, gpa, opts, "/models/gguf/big.gguf", true));
    var pin_buf: [192]u8 = undefined;
    const pin_fp = try std.mem.print(&pin_buf, "{s}/pin/gguf/big.gguf", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, pin_fp), &stbuf) == 0);

    // A ".." component would write outside cache/pin: refused with exit 2
    // (usage, nothing attempted), and nothing may be written for it.
    try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts, "../escape.bin", true));
    const escape_fp = try std.mem.print(&pbuf, "{s}/pin/escape.bin", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, escape_fp), &stbuf) != 0);

    // `/models/` is the mount-root prefix strip, not a pinable path: empty
    // after the convenience strip, same exit-2 refusal as an escape.
    try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts, "/models/", true));

    // `.cluster` is the discovery control plane: FUSE and peer HTTP hide it,
    // so pin must not mark those names either. Prefix, not substring.
    try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts, ".cluster/spark1.json", true));
    try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts, "/models/.cluster", true));
    const cluster_pin = try std.mem.print(&pbuf, "{s}/pin/.cluster/spark1.json", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, cluster_pin), &stbuf) != 0);
    try std.testing.expectEqual(@as(u8, 0), try cmdPin(std.testing.io, gpa, opts, ".clusterfoo", true));
    const clusterfoo_pin = try std.mem.print(&pbuf, "{s}/pin/.clusterfoo", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, clusterfoo_pin), &stbuf) == 0);

    // A refused path must not create cache layout.
    {
        var nb: [128]u8 = undefined;
        const cache2 = try sys.scratchDir(&nb, "modelfs-pin-refuse");
        defer sys.deleteTree(std.testing.io, cache2);
        const opts2 = Opts{ .origin = origin_d, .cache = cache2 };
        try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts2, "../escape.bin", true));
        const pin_dir = try std.mem.print(&pbuf, "{s}/pin", .{cache2});
        try std.testing.expect(sys.statPath(try sys.toZ(&zb, pin_dir), &stbuf) != 0);
        try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts2, ".cluster/spark1.json", true));
        try std.testing.expect(sys.statPath(try sys.toZ(&zb, pin_dir), &stbuf) != 0);
    }

    // Unpin removes the artifact so the file becomes cullable again.
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(try sys.toZ(&zb, pin_fp), &stbuf));
    try std.testing.expectEqual(@as(u8, 0), try cmdPin(std.testing.io, gpa, opts, "gguf/big.gguf", false));
    try std.testing.expectEqual(@as(i32, -sys.c.ENOENT), sys.statPath(try sys.toZ(&zb, pin_fp), &stbuf));
    const remaining_pin = try std.mem.print(&pbuf, "{s}/pin/.clusterfoo", .{cache_d});
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(try sys.toZ(&zb, remaining_pin), &stbuf));
}

test "cmdPins lists every pin sorted, skips planted entries, and is origin-free" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-pins");
    defer sys.deleteTree(std.testing.io, cache_d);
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-pins-origin");
    defer sys.deleteTree(std.testing.io, origin_d);

    // Empty cache: listing an absent pin dir is an empty capture, and it
    // creates no layout (the DR capture must be safe before first pin).
    var zb: [224]u8 = undefined;
    var pbuf: [224]u8 = undefined;
    var stbuf: sys.c.struct_stat = undefined;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdPins(std.testing.io, gpa, .{ .cache = cache_d, .output = .text }));
    try std.testing.expectEqualStrings("no pins\n", out.items);
    out.clearRetainingCapacity();
    const pin_dir_empty = try std.mem.print(&pbuf, "{s}/pin", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, pin_dir_empty), &stbuf) != 0);

    const opts = Opts{ .origin = origin_d, .cache = cache_d };
    try std.testing.expectEqual(@as(u8, 0), try cmdPin(std.testing.io, gpa, opts, "gguf/big.gguf", true));
    try std.testing.expectEqual(@as(u8, 0), try cmdPin(std.testing.io, gpa, opts, "a.gguf", true));
    try std.testing.expectEqual(@as(u8, 0), try cmdPin(std.testing.io, gpa, opts, ".clusterfoo", true));
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cmdPins(std.testing.io, gpa, .{ .cache = cache_d, .output = .text }));
    try std.testing.expectEqualStrings(".clusterfoo\na.gguf\ngguf/big.gguf\n", out.items);

    // Planted entries the walk must not report: a .cluster subtree and a
    // symlink to a real pin. A rebuilt host replaying this list through
    // pin must re-pin operator state only.
    const cluster_dir = try std.mem.print(&pbuf, "{s}/pin/.cluster", .{cache_d});
    _ = sys.mkdirAll(cluster_dir, 0o755);
    var zb2: [224]u8 = undefined;
    const cluster_file = try std.mem.print(&pbuf, "{s}/pin/.cluster/spark1.json", .{cache_d});
    _ = sys.writeFileOwnerOnly(try sys.toZ(&zb2, cluster_file), "");
    var zb4: [224]u8 = undefined;
    const link_to = try std.mem.print(&pbuf, "{s}/pin/link.gguf", .{cache_d});
    _ = sys.c.symlink("a.gguf", try sys.toZ(&zb4, link_to));
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cmdPins(std.testing.io, gpa, .{ .cache = cache_d, .output = .text }));
    try std.testing.expectEqualStrings(".clusterfoo\na.gguf\ngguf/big.gguf\n", out.items);
    try std.testing.expect(std.mem.find(u8, out.items, ".cluster/") == null);
    try std.testing.expect(std.mem.find(u8, out.items, "link.gguf") == null);

    // JSON streams one object per pin, like peers.
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cmdPins(std.testing.io, gpa, .{ .cache = cache_d, .output = .json }));
    try std.testing.expect(std.mem.find(u8, out.items, "\"path\":\"a.gguf\"") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "\"path\":\"gguf/big.gguf\"") != null);

    // A planted non-UTF-8 pin name stays a JSON string (escaped), not
    // std.json's byte-array form: relOk admits raw 0xff byte-exact.
    var zb5: [224]u8 = undefined;
    const raw_pin = try std.mem.print(&pbuf, "{s}/pin/a\xffb.gguf", .{cache_d});
    _ = sys.writeFileOwnerOnly(try sys.toZ(&zb5, raw_pin), "");
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cmdPins(std.testing.io, gpa, .{ .cache = cache_d, .output = .json }));
    try std.testing.expect(std.mem.find(u8, out.items, "\"path\":\"a\\u00ffb.gguf\"") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "[97,255,98]") == null);
}

test "resolveOriginDir failures are structured errors in JSON mode" {
    const gpa = std.testing.allocator;
    const prev = clispec.errors_as_json;
    defer clispec.errors_as_json = prev;
    clispec.errors_as_json = true;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;
    try std.testing.expectError(error.BadPath, resolveOriginDir(std.testing.io, gpa, "/nonexistent-modelfs-origin-xyz"));
    try std.testing.expect(std.mem.find(u8, err.items, "\"kind\":\"failed\"") != null);
    try std.testing.expect(std.mem.find(u8, err.items, "origin /nonexistent-modelfs-origin-xyz is not reachable") != null);
    try std.testing.expect(std.mem.find(u8, err.items, "error: origin") == null);
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, std.mem.trimEnd(u8, err.items, "\n"), .{});
    defer parsed.deinit();
    const err_obj = parsed.value.object.get("error").?;
    const kind = err_obj.object.get("kind").?;
    try std.testing.expectEqualStrings("failed", kind.string);
}

test "peelOutput failures are structured errors when piped" {
    const gpa = std.testing.allocator;
    const prev = clispec.errors_as_json;
    defer clispec.errors_as_json = prev;
    const prev_tty = clispec.tty_override;
    defer clispec.tty_override = prev_tty;
    clispec.tty_override = false;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;
    clispec.errors_as_json = clispec.asJson(.auto, false);
    try std.testing.expectError(error.MissingValue, peelOutput(&.{"-o"}));
    try std.testing.expect(std.mem.find(u8, err.items, "\"kind\":\"usage\"") != null);
    try std.testing.expect(std.mem.find(u8, err.items, "-o needs a value") != null);
}

test "cmdPin refuses a missing origin instead of pinning into the default cache" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-pin-noorigin");
    defer sys.deleteTree(std.testing.io, cache_d);
    var zb: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    var stbuf: sys.c.struct_stat = undefined;

    // A relpath is relative to the mount, so without an origin there is no
    // mount to pin in: the pin file would land under the default cache and
    // the operator would read "pinned" for a file the live mount still
    // culls. Exit 2, the usage code, and nothing may be written into the
    // cache either, the same "a refusal creates no layout" rule the path
    // gates keep.
    for ([_]bool{ true, false }) |on| {
        var err: std.ArrayList(u8) = .empty;
        defer err.deinit(gpa);
        captured_stderr = &err;
        defer captured_stderr = null;
        try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, .{ .cache = cache_d }, "gguf/big.gguf", on));
        try std.testing.expect(std.mem.find(u8, err.items, if (on) "pin needs --origin" else "unpin needs --origin") != null);
    }
    const pin_fp = try std.mem.print(&pbuf, "{s}/pin/gguf/big.gguf", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, pin_fp), &stbuf) != 0);
    const pin_dir = try std.mem.print(&pbuf, "{s}/pin", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, pin_dir), &stbuf) != 0);
}

/// Block size of the filesystem holding a store's cache data directory. It
/// is the one grid a shipped daemon will have written there: `--piece` is
/// validated against it at mount, and `cmdVerify` holds the grid a sidecar
/// recorded to the same rule.
fn cacheFsBlockSize(gpa: std.mem.Allocator, origin: []const u8, cache: []const u8) !u32 {
    var store = store_mod.Store.init(gpa, std.testing.io, origin, cache, piece.default_size);
    defer store.deinit();
    try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
    var buf: [sys.c.PATH_MAX]u8 = undefined;
    const path = try store.cacheDataPath(&buf, "");
    var fs: sys.c.struct_statfs = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statfsNoFollow(path, &fs));
    return std.math.cast(u32, fs.f_bsize) orelse error.TestUnexpectedResult;
}

test "cmdVerify checks cached pieces against the origin manifest and clears mismatches" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-verify");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-verify");
    defer sys.deleteTree(std.testing.io, cache_d);

    var zb: [256]u8 = undefined;
    var pbuf: [256]u8 = undefined;
    const origin_fp = try std.mem.print(&pbuf, "{s}/m.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, origin_fp), "0123456789abcdef"));
    // The sidecar this test builds records the grid, so it is written on a
    // grid the mount path would have accepted: the cache filesystem's own
    // block size, which is >= the 16-byte file and leaves it one piece.
    const grid = try cacheFsBlockSize(gpa, origin_d, cache_d);
    try std.testing.expect(grid >= 16);
    const opts = Opts{ .origin = origin_d, .cache = cache_d, .piece = grid };

    // Without a manifest there is no trusted reference: nothing to clear,
    // and the summary reports zero checked pieces (exit 0).
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, opts, "m.bin"));

    // Publish the manifest the way a writer's release does: fill the cache
    // from origin, then publish the learned hashes.
    {
        var store = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, grid);
        defer store.deinit();
        try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
        const f = try store.get("m.bin", 16, sys.monoSec(std.testing.io));
        defer store.releaseFile(f);
        var h: [piece.digest_len]u8 = undefined;
        piece.digest("0123456789abcdef", &h);
        try std.testing.expectEqual(@as(u32, 16), (try store.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
        try std.testing.expectEqual(@as(i32, 0), store.completeFill(f, 0, "0123456789abcdef", h, sys.monoSec(std.testing.io)));
        store.publishManifest(f);
    }

    // Intact cache: verified, zero mismatches, exit 0.
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, opts, "m.bin"));

    // Corrupt the cached piece; verify must find the mismatch, clear the
    // mark, and exit 1 so scripts can react. A mismatched --piece must not
    // decode the sidecar as empty and skip the check: the grid is the
    // daemon's recorded header, not the flag. The flag is still a legal grid
    // here, so this stays the recorded-header case and not a refusal.
    var dpb: [256]u8 = undefined;
    const dp = try std.mem.print(&dpb, "{s}/data/m.bin", .{cache_d});
    const cfd = sys.open(try sys.toZ(&zb, dp), sys.c.O_WRONLY, 0);
    try std.testing.expect(cfd >= 0);
    defer sys.close(cfd);
    const junk: [16]u8 = @splat(0xAA);
    try std.testing.expectEqual(@as(isize, 16), sys.pwriteAll(cfd, &junk, 0));
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid * 2,
    }, "m.bin"));

    // The cleared mark persisted: a second verify finds nothing to check
    // (the piece refills from a verified source on the next read).
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, opts, "m.bin"));

    // Path gates match pin's: escapes and control-plane names are refused
    // before any cache or origin I/O.
    try std.testing.expectEqual(@as(u8, 2), try cmdVerify(std.testing.io, gpa, opts, "../escape.bin"));
    try std.testing.expectEqual(@as(u8, 2), try cmdVerify(std.testing.io, gpa, opts, ".cluster/spark1.json"));
    try std.testing.expectEqual(@as(u8, 2), try cmdVerify(std.testing.io, gpa, .{ .cache = cache_d, .piece = grid }, "m.bin"));
}

test "cmdVerify refuses a sidecar grid the cache filesystem cannot back" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-verify-grid");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-verify-grid");
    defer sys.deleteTree(std.testing.io, cache_d);

    var zb: [256]u8 = undefined;
    var pbuf: [256]u8 = undefined;
    const origin_fp = try std.mem.print(&pbuf, "{s}/m.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, origin_fp), "0123456789abcdef"));
    const grid = try cacheFsBlockSize(gpa, origin_d, cache_d);

    // A bare sidecar header, the shape a torn or hand-edited write leaves:
    // eight bytes naming a grid, no bits behind them. The loader reads it
    // happily (a header alone is a legal blob to the bitfield codec), and
    // `piece.count` would size the bitfield the open allocates off the four
    // bytes after the magic. 1000 is not a multiple of any block size a
    // Linux filesystem reports, so no shipped daemon wrote this cache.
    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const mp = blk: {
        var store = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, piece.default_size);
        defer store.deinit();
        try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
        break :blk try store.cacheMetaPath(&mb, "m.bin");
    };
    var hdr: [8]u8 = undefined;
    @memcpy(hdr[0..4], piece.magic);
    std.mem.writeInt(u32, hdr[4..8], 1000, .little);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(mp, &hdr));

    // Refused before anything is sized off it, and the refusal names the
    // artifact rather than the flag: the operator passed none.
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{ .origin = origin_d, .cache = cache_d, .piece = piece.default_size }, "m.bin"));

    // The same header recording the grid the cache was written on verifies
    // as before, so the refusal reads the grid and not the artifact.
    std.mem.writeInt(u32, hdr[4..8], grid, .little);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(mp, &hdr));
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, .{ .origin = origin_d, .cache = cache_d, .piece = grid }, "m.bin"));
}

test "cmdVerify opens cache read-only and unlinks sidecar on mismatch when a daemon is live" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-verify-live");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-verify-live");
    defer sys.deleteTree(std.testing.io, cache_d);

    const grid = try cacheFsBlockSize(gpa, origin_d, cache_d);
    try std.testing.expect(grid >= 16);
    var zb: [256]u8 = undefined;
    var pbuf: [256]u8 = undefined;
    const origin_fp = try std.mem.print(&pbuf, "{s}/m.bin", .{origin_d});
    // Two-piece file on origin; piece 0 will be corrupted, piece 1 intact.
    const orig = try gpa.alloc(u8, grid + 16);
    defer gpa.free(orig);
    @memset(orig[0..grid], 'A');
    @memset(orig[grid..], 'B');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, origin_fp), orig));

    {
        var store = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, grid);
        defer store.deinit();
        try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
        const f = try store.get("m.bin", orig.len, sys.monoSec(std.testing.io));
        defer store.releaseFile(f);
        var h0: [piece.digest_len]u8 = undefined;
        var h1: [piece.digest_len]u8 = undefined;
        piece.digest(orig[0..grid], &h0);
        piece.digest(orig[grid..], &h1);
        try std.testing.expectEqual(grid, (try store.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
        try std.testing.expectEqual(@as(i32, 0), store.completeFill(f, 0, orig[0..grid], h0, sys.monoSec(std.testing.io)));
        try std.testing.expectEqual(@as(u32, 16), (try store.beginFill(f, 1, sys.monoSec(std.testing.io))).len);
        try std.testing.expectEqual(@as(i32, 0), store.completeFill(f, 1, orig[grid..], h1, sys.monoSec(std.testing.io)));
        store.publishManifest(f);
    }

    // Corrupt piece 0 and extend cache/data/m.bin beyond origin's size
    // (simulating a live daemon that grew the file concurrently).
    var dpb: [256]u8 = undefined;
    const dp = try std.mem.print(&dpb, "{s}/data/m.bin", .{cache_d});
    const dpz = try sys.toZ(&zb, dp);
    const cfd = sys.open(dpz, sys.c.O_RDWR, 0);
    try std.testing.expect(cfd >= 0);
    const junk: [16]u8 = @splat(0x55);
    try std.testing.expectEqual(@as(isize, 16), sys.pwriteAll(cfd, &junk, 0));
    const extended_len: u64 = orig.len + 64;
    try std.testing.expectEqual(@as(i32, 0), sys.ftruncate(cfd, extended_len));
    sys.close(cfd);

    // Plant a live status.json naming our own pid and current monotonic clock.
    var spb: [sys.c.PATH_MAX]u8 = undefined;
    const sp = try store_mod.Store.cacheStatusPath(cache_d, &spb);
    var sdoc: [256]u8 = undefined;
    const doc_slice = try std.mem.print(&sdoc, "{{\"pid\":{d},\"mono_s\":{d},\"boot_s\":{d}}}\n", .{
        sys.c.getpid(),
        sys.monoSec(std.testing.io),
        sys.bootSec(std.testing.io),
    });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(sp, doc_slice));

    // Verify reports the mismatch (exit 1), leaves extended cache/data/m.bin
    // untruncated, and unlinks meta/m.bin.pieces instead of rewriting a stale
    // bitfield snapshot with piece 1 still marked.
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid,
    }, "m.bin"));

    var stbuf: sys.c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(dpz, &stbuf));
    try std.testing.expectEqual(@as(i64, @intCast(extended_len)), stbuf.st_size);

    var mb: [sys.c.PATH_MAX]u8 = undefined;
    var tmp_store = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, grid);
    defer tmp_store.deinit();
    const mp = try tmp_store.cacheMetaPath(&mb, "m.bin");
    try std.testing.expect(sys.lstatPath(mp, &stbuf) != 0);
}

test "cmdVerify leaves trailer-less sidecar untouched on clean verify alongside a live daemon" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-verify-ro");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-verify-ro");
    defer sys.deleteTree(std.testing.io, cache_d);

    const grid = try cacheFsBlockSize(gpa, origin_d, cache_d);
    var zb: [256]u8 = undefined;
    var pbuf: [256]u8 = undefined;
    const origin_fp = try std.mem.print(&pbuf, "{s}/m.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, origin_fp), "0123456789abcdef"));

    var mp_buf: [sys.c.PATH_MAX]u8 = undefined;
    var mp: [*:0]u8 = undefined;
    {
        var store = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, grid);
        defer store.deinit();
        try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
        const f = try store.get("m.bin", 16, sys.monoSec(std.testing.io));
        defer store.releaseFile(f);
        var h: [piece.digest_len]u8 = undefined;
        piece.digest("0123456789abcdef", &h);
        try std.testing.expectEqual(@as(u32, 16), (try store.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
        try std.testing.expectEqual(@as(i32, 0), store.completeFill(f, 0, "0123456789abcdef", h, sys.monoSec(std.testing.io)));
        store.publishManifest(f);

        // Overwrite meta/m.bin.pieces with a legacy trailer-less sidecar (no OriginId).
        mp = try store.cacheMetaPath(&mp_buf, "m.bin");
        var bf = try piece.Bitfield.init(gpa, 1);
        defer bf.deinit(gpa);
        bf.set(0);
        var bbuf: [64]u8 = undefined;
        const blob = try bf.encodeTo(grid, 16, &bbuf);
        try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(mp, blob));
    }

    var spb: [sys.c.PATH_MAX]u8 = undefined;
    const sp = try store_mod.Store.cacheStatusPath(cache_d, &spb);
    var sdoc: [256]u8 = undefined;
    const doc_slice = try std.mem.print(&sdoc, "{{\"pid\":{d},\"mono_s\":{d},\"boot_s\":{d}}}\n", .{
        sys.c.getpid(),
        sys.monoSec(std.testing.io),
        sys.bootSec(std.testing.io),
    });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(sp, doc_slice));

    var st0: sys.c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp, &st0));
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid,
    }, "m.bin"));
    var st1: sys.c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp, &st1));
    try std.testing.expect(metaStatSame(st0, st1));
}

test "cmdVerify exits 1 and leaves the mark when cached bytes cannot be read" {
    // Bug pinned: a marked piece with a trusted manifest hash whose cache
    // data file is missing read-failed, then summarized as "0 checked, 0
    // mismatched (no trusted hashes...)" and exited 0. Both halves lied:
    // a hash existed, and the audit was incomplete. The run must exit 1
    // and leave the mark (nothing was proven corrupt) so a scripted audit
    // after a disk event cannot take the unreadable run for success.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-verify-readfail");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-verify-readfail");
    defer sys.deleteTree(std.testing.io, cache_d);

    const grid = try cacheFsBlockSize(gpa, origin_d, cache_d);
    var zb: [256]u8 = undefined;
    var pbuf: [256]u8 = undefined;
    const origin_fp = try std.mem.print(&pbuf, "{s}/m.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, origin_fp), "0123456789abcdef"));

    var dp_buf: [sys.c.PATH_MAX]u8 = undefined;
    var data_path: [*:0]u8 = undefined;
    {
        var store = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, grid);
        defer store.deinit();
        try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
        const f = try store.get("m.bin", 16, sys.monoSec(std.testing.io));
        defer store.releaseFile(f);
        var h: [piece.digest_len]u8 = undefined;
        piece.digest("0123456789abcdef", &h);
        try std.testing.expectEqual(@as(u32, 16), (try store.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
        try std.testing.expectEqual(@as(i32, 0), store.completeFill(f, 0, "0123456789abcdef", h, sys.monoSec(std.testing.io)));
        store.publishManifest(f);
        const rfd = store.openCacheReadOnly("m.bin");
        try std.testing.expect(rfd >= 0);
        sys.close(rfd);
        data_path = try store.cacheDataPath(&dp_buf, "m.bin");
    }
    // The marked piece has a trusted hash (the published manifest) but no
    // readable cached bytes: openCacheReadOnly fails, the mark stays, and
    // the exit code must say the audit did not complete.
    try std.testing.expectEqual(@as(i32, 0), sys.unlink(data_path));
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid,
    }, "m.bin"));
}

/// Whole-store duplicate telemetry: scans every piece-hash manifest under
/// origin/.cluster/manifests and reports aggregate overlap -- total
/// manifests, total pieces, byte-identical pairs, and pairs sharing any
/// digest. Manifests are keyed by `blake3(rel)` hex, so the scan cannot
/// name the files behind them; the aggregates are what the dedup decision
/// needs, and the per-path form `modelfs dupes
/// <rel>...` names specific pairs. Reads manifests only, never model
/// bytes. A missing manifests dir is an empty scan, not an error; an
/// unreadable one (EIO, ENOTDIR, EACCES) exits 1 like `modelfs peers` on
/// an unreadable `.cluster`.
fn cmdDupesAll(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    const origin_raw = opts.origin orelse {
        diagUsage("dupes needs --origin (or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    const origin = resolveOriginDir(io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);
    var store = store_mod.Store.init(gpa, io, origin, opts.cache, opts.piece);
    defer store.deinit();
    var dbuf: [sys.c.PATH_MAX]u8 = undefined;
    const dirz = store.manifestsDirPath(&dbuf) catch {
        diagFailed("manifest dir path too long at {s}\n", .{origin});
        return 1;
    };
    // O_NOFOLLOW like lease walks: a planted .cluster/manifests symlink
    // must not list or parse names under its target.
    const dir = sys.opendirNoFollow(dirz) orelse {
        const e = sys.errno();
        if (e == sys.c.ENOENT) {
            // Missing manifests dir is a fresh/empty origin, not an error.
            // JSON still emits the one aggregate, with every count at zero.
            if (clispec.asJson(opts.output, false)) {
                return if (writeDupesAllJson(io, gpa, 0, 0, 0, 0)) 0 else 1;
            }
            if (!printOut(io, gpa, "no manifests to compare\n", .{})) return 1;
            return 0;
        }
        // EIO/ENOTDIR/EACCES: the origin is there but manifests cannot be
        // listed. Printing the empty-scan line would look like a healthy
        // store of zero, which is the wrong incident start. Same split
        // walkLeases / cmdPeers apply to origin/.cluster. The reason
        // belongs on stderr.
        diagFailed("cannot read manifests at {s}/{s} (errno {d})\n", .{ origin, proto.manifests_dir, e });
        return 1;
    };
    defer sys.closedir(dir);

    var manifests: std.ArrayList(piece.Manifest) = .empty;
    defer {
        for (manifests.items) |m| gpa.free(m.entries);
        manifests.deinit(gpa);
    }
    var total_pieces: u64 = 0;
    var skipped: usize = 0;
    while (sys.readdir(dir)) |ent| {
        const name = sys.dirName(ent);
        if (name.len != 2 * piece.digest_len or
            std.mem.findNone(u8, name, "0123456789abcdef") != null) continue;
        // Names come off shared NFS storage. Skip-warns go through
        // displayName so a planted CR/LF or terminal escape cannot forge
        // journal lines; lease walks already apply the same gate.
        var fbuf: [sys.c.PATH_MAX]u8 = undefined;
        const fp = sys.joinZ(&fbuf, std.mem.span(dirz), name) catch continue;
        var open_errno: i32 = 0;
        const blob = sys.readFileAllocNoFollowOpenErrno(gpa, fp, store_mod.Store.max_manifest_bytes, &open_errno, null) catch |err| switch (err) {
            error.OpenFailed => {
                if (open_errno != sys.c.ENOENT) {
                    if (!builtin.is_test) std.log.warn("manifest open failed for {s} (errno {d}); skipping", .{ proto.displayName(name), open_errno });
                    skipped += 1;
                }
                continue;
            },
            else => {
                if (!builtin.is_test) std.log.warn("manifest read failed for {s}: {t}; skipping", .{ proto.displayName(name), err });
                skipped += 1;
                continue;
            },
        };
        defer gpa.free(blob);
        const m = piece.manifestDecode(gpa, blob) catch {
            if (!builtin.is_test) std.log.warn("corrupt piece-hash manifest {s}; skipping", .{proto.displayName(name)});
            skipped += 1;
            continue;
        } orelse {
            if (!builtin.is_test) std.log.warn("unusable piece-hash manifest {s}; skipping", .{proto.displayName(name)});
            skipped += 1;
            continue;
        };
        total_pieces += m.entries.len;
        // Same ownership hazard cmdDupes unwinds: until the append lands,
        // m.entries is reachable from nothing.
        manifests.append(gpa, m) catch {
            gpa.free(m.entries);
            return 1;
        };
    }

    if (skipped > 0) {
        // The per-manifest warns above are journal lines at the warn
        // ceiling: at `--log err` they vanish, and exit 1 alone told a
        // script nothing. Name the count on the diagnostic channel so
        // text mode gets one line and JSON mode gets its error object
        // as the last stderr line, with no stdout report at all.
        diagFailed("dupes --all: {d} manifest(s) could not be read or decoded; scan incomplete\n", .{skipped});
        return 1;
    }
    if (manifests.items.len == 0) {
        if (clispec.asJson(opts.output, false)) {
            return if (writeDupesAllJson(io, gpa, 0, 0, 0, 0)) 0 else 1;
        }
        if (!printOut(io, gpa, "no manifests to compare\n", .{})) return 1;
        return 0;
    }
    const counts = countManifestPairs(gpa, manifests.items, total_pieces) catch return 1;
    if (clispec.asJson(opts.output, false)) {
        return if (writeDupesAllJson(io, gpa, manifests.items.len, total_pieces, counts.identical_pairs, counts.shared_pairs)) 0 else 1;
    }
    if (!printOut(io, gpa, "scanned {d} manifest(s), {d} piece(s) total\n", .{ manifests.items.len, total_pieces })) return 1;
    if (!printOut(io, gpa, "byte-identical pairs: {d}\n", .{counts.identical_pairs})) return 1;
    if (!printOut(io, gpa, "pairs sharing any digest: {d}\n", .{counts.shared_pairs})) return 1;
    return 0;
}

/// Counts byte-identical manifest pairs and pairs sharing at least one piece
/// digest across `manifests` via an O(N log N) digest inverted index and
/// whole-manifest content fingerprinting instead of O(K^2 * M) pairwise merges.
fn countManifestPairs(
    gpa: std.mem.Allocator,
    manifests: []const piece.Manifest,
    total_pieces: u64,
) !struct { identical_pairs: u64, shared_pairs: u64 } {
    if (manifests.len < 2) return .{ .identical_pairs = 0, .shared_pairs = 0 };

    // 1. Identical pairs: only complete, fully tracked manifests can be
    // identical (matching piece.manifestOverlapPrepared). Fingerprint each
    // complete manifest and verify exact equality inside matching buckets.
    const CompleteKey = struct {
        piece_size: u32,
        file_size: u64,
        fp: [piece.digest_len]u8,
        idx: usize,

        fn less(_: void, a: @This(), b: @This()) bool {
            if (a.piece_size != b.piece_size) return a.piece_size < b.piece_size;
            if (a.file_size != b.file_size) return a.file_size < b.file_size;
            return switch (piece.digestOrder(&a.fp, &b.fp)) {
                .lt => true,
                .gt => false,
                .eq => a.idx < b.idx,
            };
        }

        fn sameBucket(a: @This(), b: @This()) bool {
            return a.piece_size == b.piece_size and
                a.file_size == b.file_size and
                piece.digestEql(&a.fp, &b.fp);
        }
    };
    const manifestExactEql = struct {
        fn go(a: piece.Manifest, b: piece.Manifest) bool {
            if (a.piece_size != b.piece_size or a.file_size != b.file_size or a.entries.len != b.entries.len) return false;
            for (a.entries, b.entries) |ea, eb| {
                if (ea.idx != eb.idx or !piece.digestEql(&ea.hash, &eb.hash)) return false;
            }
            return true;
        }
    }.go;

    var complete: std.ArrayList(CompleteKey) = .empty;
    defer complete.deinit(gpa);
    try complete.ensureTotalCapacity(gpa, manifests.len);
    for (manifests, 0..) |m, mi| {
        if (piece.trackedEnd(m.file_size, m.piece_size) != m.file_size) continue;
        if (m.entries.len != piece.count(m.file_size, m.piece_size)) continue;
        var hasher = std.crypto.hash.Blake3.init(.{});
        var hdr: [16]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], m.piece_size, .little);
        std.mem.writeInt(u64, hdr[4..12], m.file_size, .little);
        std.mem.writeInt(u32, hdr[12..16], @intCast(m.entries.len), .little);
        hasher.update(&hdr);
        for (m.entries) |e| {
            var ib: [4]u8 = undefined;
            std.mem.writeInt(u32, &ib, e.idx, .little);
            hasher.update(&ib);
            hasher.update(&e.hash);
        }
        var fp: [piece.digest_len]u8 = undefined;
        hasher.final(&fp);
        complete.appendAssumeCapacity(.{
            .piece_size = m.piece_size,
            .file_size = m.file_size,
            .fp = fp,
            .idx = mi,
        });
    }
    std.mem.sort(CompleteKey, complete.items, {}, CompleteKey.less);
    var identical_pairs: u64 = 0;
    {
        var g0: usize = 0;
        while (g0 < complete.items.len) {
            var g1 = g0 + 1;
            while (g1 < complete.items.len and CompleteKey.sameBucket(complete.items[g0], complete.items[g1])) : (g1 += 1) {}
            const run = complete.items[g0..g1];
            if (run.len >= 2) {
                // Fast check: in the absence of a 256-bit collision every entry
                // matches run[0]; fall back to pairwise exact check inside the
                // bucket only if a collision ever appeared.
                const first = manifests[run[0].idx];
                var all_same = true;
                for (run[1..]) |k| {
                    if (!manifestExactEql(first, manifests[k.idx])) {
                        all_same = false;
                        break;
                    }
                }
                if (all_same) {
                    const c: u64 = @intCast(run.len);
                    identical_pairs += c * (c - 1) / 2;
                } else {
                    for (run, 0..) |ka, i| {
                        for (run[i + 1 ..]) |kb| {
                            if (manifestExactEql(manifests[ka.idx], manifests[kb.idx])) identical_pairs += 1;
                        }
                    }
                }
            }
            g0 = g1;
        }
    }

    // 2. Shared pairs: inverted index over (hash, manifest_idx). Unique piece
    // digests (the overwhelming majority) finish in O(1) without touching pairs.
    const DigestRef = struct {
        hash: [piece.digest_len]u8,
        manifest: u32,

        fn less(_: void, a: @This(), b: @This()) bool {
            return switch (piece.digestOrder(&a.hash, &b.hash)) {
                .lt => true,
                .gt => false,
                .eq => a.manifest < b.manifest,
            };
        }
    };
    const total_n = std.math.cast(usize, total_pieces) orelse return error.OutOfMemory;
    var refs = try gpa.alloc(DigestRef, total_n);
    defer gpa.free(refs);
    var out_i: usize = 0;
    for (manifests, 0..) |m, mi| {
        const m_idx: u32 = @intCast(mi);
        for (m.entries) |e| {
            refs[out_i] = .{ .hash = e.hash, .manifest = m_idx };
            out_i += 1;
        }
    }
    std.mem.sort(DigestRef, refs, {}, DigestRef.less);

    const k_u64: u64 = @intCast(manifests.len);
    const max_pairs: u64 = k_u64 * (k_u64 - 1) / 2;
    var seen_pairs: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen_pairs.deinit(gpa);

    // Deduplicate repeated identical sorted manifest-ID runs of length >= 3:
    // checkpoints or copies sharing S base pieces alongside an unrelated
    // manifest otherwise re-emit the same O(m^2) pairs S times in a row.
    const RunSlice = struct { off: usize, len: usize };
    const RunCtx = struct {
        pool: *const std.ArrayList(u32),
        pub fn hash(ctx: @This(), k: RunSlice) u64 {
            return std.hash.Wyhash.hash(0, std.mem.sliceAsBytes(ctx.pool.items[k.off .. k.off + k.len]));
        }
        pub fn eql(ctx: @This(), a: RunSlice, b: RunSlice) bool {
            if (a.len != b.len) return false;
            return std.mem.eql(u32, ctx.pool.items[a.off .. a.off + a.len], ctx.pool.items[b.off .. b.off + b.len]);
        }
    };
    const RunAdapter = struct {
        pool: *const std.ArrayList(u32),
        pub fn hash(_: @This(), key: []const u32) u64 {
            return std.hash.Wyhash.hash(0, std.mem.sliceAsBytes(key));
        }
        pub fn eql(ctx: @This(), key: []const u32, stored: RunSlice) bool {
            if (key.len != stored.len) return false;
            return std.mem.eql(u32, key, ctx.pool.items[stored.off .. stored.off + stored.len]);
        }
    };
    var run_pool: std.ArrayList(u32) = .empty;
    defer run_pool.deinit(gpa);
    var tmp_run: std.ArrayList(u32) = .empty;
    defer tmp_run.deinit(gpa);
    var seen_runs: std.HashMapUnmanaged(RunSlice, void, RunCtx, std.hash_map.default_max_load_percentage) = .empty;
    defer seen_runs.deinit(gpa);

    var r0: usize = 0;
    while (r0 < refs.len and seen_pairs.count() < max_pairs) {
        var r1 = r0 + 1;
        while (r1 < refs.len and piece.digestEql(&refs[r0].hash, &refs[r1].hash)) : (r1 += 1) {}
        // Deduplicate repeated digests within the same manifest in place.
        var uniq_end = r0 + 1;
        var scan = r0 + 1;
        while (scan < r1) : (scan += 1) {
            if (refs[scan].manifest != refs[uniq_end - 1].manifest) {
                refs[uniq_end].manifest = refs[scan].manifest;
                uniq_end += 1;
            }
        }
        const m_len = uniq_end - r0;
        if (m_len == 2) {
            const key = (@as(u64, refs[r0].manifest) << 32) | @as(u64, refs[r0 + 1].manifest);
            try seen_pairs.put(gpa, key, {});
        } else if (m_len >= 3) {
            tmp_run.clearRetainingCapacity();
            try tmp_run.ensureTotalCapacity(gpa, m_len);
            for (refs[r0..uniq_end]) |ref| tmp_run.appendAssumeCapacity(ref.manifest);
            if (!seen_runs.containsAdapted(tmp_run.items, RunAdapter{ .pool = &run_pool })) {
                const off = run_pool.items.len;
                try run_pool.appendSlice(gpa, tmp_run.items);
                try seen_runs.putContext(gpa, .{ .off = off, .len = m_len }, {}, .{ .pool = &run_pool });
                for (tmp_run.items, 0..) |ma_u32, ai| {
                    if (seen_pairs.count() >= max_pairs) break;
                    const ma: u64 = ma_u32;
                    for (tmp_run.items[ai + 1 ..]) |mb_u32| {
                        const key = (ma << 32) | @as(u64, mb_u32);
                        try seen_pairs.put(gpa, key, {});
                    }
                }
            }
        }
        r0 = r1;
    }

    return .{
        .identical_pairs = identical_pairs,
        .shared_pairs = @intCast(seen_pairs.count()),
    };
}

fn writeDupesAllJson(io: std.Io, gpa: std.mem.Allocator, manifests: usize, pieces_n: u64, identical_pairs: u64, shared_pairs: u64) bool {
    return writeJson(io, gpa, .{
        .manifests = manifests,
        .pieces = pieces_n,
        .identical_pairs = identical_pairs,
        .shared_pairs = shared_pairs,
    });
}

/// The dedup-telemetry command: compares piece-hash manifests across
/// paths and reports how much content they share. The manifest store on
/// the origin (`.cluster/manifests/<hex>`) is already a duplicate-content
/// index -- every ingested file's piece digests live there -- so this scan
/// reads manifests only, never the model bytes, and is cheap even for
/// hundreds of GB of files. This is the measured answer to "do we want
/// dedup?": aligned overlap is what a same-size
/// re-export would share, shifted overlap is what only CDC could recover,
/// and byte-identical files are outright duplicates. A path with no
/// manifest (never ingested through modelfs, or never fully hashed) is
/// reported as such, contributes nothing, and fails the command (exit 1,
/// kind `failed`) after the report over whatever loaded: a report omitting
/// one of the named paths silently would understate the overlap it exists
/// to measure. A manifest that cannot be read or decoded fails the
/// command (exit 1) with no report at all.
fn cmdDupes(io: std.Io, gpa: std.mem.Allocator, opts: Opts, paths: []const []const u8) !u8 {
    const origin_raw = opts.origin orelse {
        diagUsage("dupes needs --origin (or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    const origin = resolveOriginDir(io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);
    // Gate every rel before any origin I/O (same refusals as verify): a
    // bad path must not create cache dirs or read anything.
    for (paths) |path| {
        if (refuseCliRel("dupes", mountRel(path))) return 2;
    }
    var store = store_mod.Store.init(gpa, io, origin, opts.cache, opts.piece);
    defer store.deinit();

    const File = struct {
        rel: []const u8,
        manifest: piece.Manifest,
        /// Digest-sorted copy of manifest.entries, built once per file so
        /// the pair scan below does not re-sort per pair.
        by_digest: []piece.ManifestEntry,
    };
    var files: std.ArrayList(File) = .empty;
    var failed = false;
    var missing = false;
    defer {
        for (files.items) |f| {
            gpa.free(f.by_digest);
            gpa.free(f.manifest.entries);
        }
        files.deinit(gpa);
    }
    for (paths) |path| {
        const rel = mountRel(path);
        var mbuf: [sys.c.PATH_MAX]u8 = undefined;
        const mp = store.manifestPath(&mbuf, rel) catch {
            diagFailed("manifest path too long for {s}\n", .{rel});
            return 1;
        };
        var open_errno: i32 = 0;
        const blob = sys.readFileAllocNoFollowOpenErrno(gpa, mp, store_mod.Store.max_manifest_bytes, &open_errno, null) catch |err| switch (err) {
            error.OpenFailed => {
                if (open_errno == sys.c.ENOENT) {
                    diagFailed("{s}: no piece-hash manifest (not ingested through modelfs, or never fully hashed)\n", .{rel});
                    missing = true;
                } else {
                    diagFailed("manifest open failed for {s} (errno {d})\n", .{ rel, open_errno });
                    failed = true;
                }
                continue;
            },
            else => {
                diagFailed("manifest read failed for {s}: {t}\n", .{ rel, err });
                failed = true;
                continue;
            },
        };
        defer gpa.free(blob);
        const m = piece.manifestDecode(gpa, blob) catch {
            diagFailed("corrupt piece-hash manifest for {s}\n", .{rel});
            failed = true;
            continue;
        } orelse {
            diagFailed("unusable piece-hash manifest for {s}\n", .{rel});
            failed = true;
            continue;
        };
        // Own m.entries and the sorted copy before the append: once the
        // struct literal is evaluated neither is reachable from `files`,
        // so a failure here would orphan both to the exit below.
        const by_digest = piece.digestSorted(gpa, m.entries) catch {
            gpa.free(m.entries);
            return 1;
        };
        files.append(gpa, .{
            .rel = rel,
            .manifest = m,
            .by_digest = by_digest,
        }) catch {
            gpa.free(by_digest);
            gpa.free(m.entries);
            return 1;
        };
    }

    // A corrupt/unreadable manifest fails with no report at all; a merely
    // missing one still reports over whatever loaded, then exits 1.
    if (failed) return 1;
    if (clispec.asJson(opts.output, false)) {
        // Zero records when nothing was ingested. Text keeps the sentence.
        for (files.items) |f| {
            var tbuf: [256]u8 = undefined;
            const tail = std.mem.print(&tbuf, ",\"pieces\":{d},\"grid\":{d},\"bytes\":{d}}}", .{ f.manifest.entries.len, f.manifest.piece_size, f.manifest.file_size }) catch return 1;
            if (!writeJsonParts(io, gpa, &.{ "{\"rel\":", f.rel, tail })) return 1;
        }
        for (files.items, 0..) |a, ai| {
            for (files.items[ai + 1 ..]) |b| {
                const ov = piece.manifestOverlapPrepared(a.manifest, b.manifest, a.by_digest, b.by_digest);
                var tbuf: [512]u8 = undefined;
                const tail = std.mem.print(&tbuf, ",\"aligned\":{d},\"aligned_of\":{d},\"shared\":{d},\"shifted\":{d},\"identical\":{}}}", .{ ov.aligned, @min(a.manifest.entries.len, b.manifest.entries.len), ov.shared, ov.shifted, ov.identical }) catch return 1;
                if (!writeJsonParts(io, gpa, &.{ "{\"left\":", a.rel, ",\"right\":", b.rel, tail })) return 1;
            }
        }
        return if (missing) 1 else 0;
    }
    if (files.items.len == 0) {
        // Same empty-report result as cmdDupesAll: the "nothing to compare"
        // line is the report, so it rides stdout where a pipe sees it, not
        // stderr beside the per-path diagnostics.
        if (!printOut(io, gpa, "no manifests to compare\n", .{})) return 1;
        return if (missing) 1 else 0;
    }
    for (files.items) |f| {
        if (!printOut(io, gpa, "{s}: {d} piece(s), {d} grid, {d} bytes\n", .{
            f.rel,
            f.manifest.entries.len,
            f.manifest.piece_size,
            f.manifest.file_size,
        })) return 1;
    }
    for (files.items, 0..) |a, ai| {
        for (files.items[ai + 1 ..]) |b| {
            const ov = piece.manifestOverlapPrepared(a.manifest, b.manifest, a.by_digest, b.by_digest);
            // Shifted = digests shared outside the aligned positions: the
            // only overlap CDC (Level 3) could recover.
            if (!printOut(io, gpa, "overlap {s} vs {s}: {d}/{d} aligned, {d} shared digest(s), {d} shifted{s}\n", .{
                a.rel,
                b.rel,
                ov.aligned,
                @min(a.manifest.entries.len, b.manifest.entries.len),
                ov.shared,
                ov.shifted,
                if (ov.identical) " -- byte-identical" else "",
            })) return 1;
        }
    }
    return if (missing) 1 else 0;
}

test "cmdDupes counts shifted digests independently of repeated aligned pieces" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dupes-repeated");
    defer sys.deleteTree(std.testing.io, origin_d);

    const h0: [piece.digest_len]u8 = @splat(0x11);
    const h1: [piece.digest_len]u8 = @splat(0x22);
    const h2: [piece.digest_len]u8 = @splat(0x33);
    const a_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h0 },
        .{ .idx = 2, .hash = h1 },
        .{ .idx = 3, .hash = h2 },
    };
    const b_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h0 },
        .{ .idx = 2, .hash = h2 },
        .{ .idx = 3, .hash = h1 },
    };
    try writeManifestForTest(gpa, origin_d, "a.bin", 16, 64, &a_entries);
    try writeManifestForTest(gpa, origin_d, "b.bin", 16, 64, &b_entries);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdDupes(std.testing.io, gpa, .{ .origin = origin_d }, &.{ "a.bin", "b.bin" }));
    try std.testing.expectEqualStrings(
        "a.bin: 4 piece(s), 16 grid, 64 bytes\n" ++
            "b.bin: 4 piece(s), 16 grid, 64 bytes\n" ++
            "overlap a.bin vs b.bin: 2/4 aligned, 3 shared digest(s), 2 shifted\n",
        out.items,
    );
}

test "cmdDupes reports manifest overlap and gates its paths" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dupes");
    defer sys.deleteTree(std.testing.io, origin_d);

    const h0: [piece.digest_len]u8 = @splat(0x11);
    const h1: [piece.digest_len]u8 = @splat(0x22);
    var a_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h1 },
    };
    var b_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h1 },
    };
    // Two manifests sharing every digest: a byte-identical pair under two
    // names -- exactly the duplicate the telemetry exists to surface.
    try writeManifestForTest(gpa, origin_d, "a.bin", 16, 32, &a_entries);
    try writeManifestForTest(gpa, origin_d, "b.bin", 16, 32, &b_entries);
    const opts = Opts{ .origin = origin_d };
    try std.testing.expectEqual(@as(u8, 0), try cmdDupes(std.testing.io, gpa, opts, &.{ "a.bin", "b.bin" }));
    // A path with no manifest is reported and fails the command (kind
    // `failed`, exit 1) after the report over whatever loaded.
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, opts, &.{ "a.bin", "missing.bin" }));
    // All paths missing is the same empty report as --all: the line lands on
    // stdout (a pipe sees it), not stderr beside the diagnostics.
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, opts, &.{"missing.bin"}));
    try std.testing.expect(std.mem.find(u8, out.items, "no manifests to compare") != null);
    // Path gates match verify's; a missing origin is a usage error.
    try std.testing.expectEqual(@as(u8, 2), try cmdDupes(std.testing.io, gpa, opts, &.{"../escape.bin"}));
    try std.testing.expectEqual(@as(u8, 2), try cmdDupes(std.testing.io, gpa, opts, &.{".cluster/spark1.json"}));
    try std.testing.expectEqual(@as(u8, 2), try cmdDupes(std.testing.io, gpa, .{}, &.{"a.bin"}));
    // A corrupt manifest fails the command instead of undercounting the
    // overlap the report exists to measure.
    try writeManifestForTest(gpa, origin_d, "c.bin", 16, 32, &a_entries);
    var mb: [2 * piece.digest_len]u8 = undefined;
    var zb: [256]u8 = undefined;
    const mname = piece.manifestName("c.bin", &mb);
    var pbuf: [256]u8 = undefined;
    const mp = try std.mem.print(&pbuf, "{s}/.cluster/manifests/{s}", .{ origin_d, mname });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(try sys.toZ(&zb, mp), "MFSM junk"));
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, opts, &.{ "a.bin", "c.bin" }));
}

/// Writes a piece-hash manifest for rel directly under origin's
/// .cluster/manifests/, the way a writer's release would (test helper).
fn writeManifestForTest(gpa: std.mem.Allocator, origin: []const u8, rel: []const u8, ps: u32, fs: u64, entries: []const piece.ManifestEntry) !void {
    var mname: [2 * piece.digest_len]u8 = undefined;
    const name = piece.manifestName(rel, &mname);
    var mb: [256]u8 = undefined;
    var tb: [256]u8 = undefined;
    var zb: [256]u8 = undefined;
    const dir = try std.mem.print(&mb, "{s}/.cluster/manifests", .{origin});
    _ = sys.mkdirAll(dir, 0o755);
    const fp = try std.mem.print(&tb, "{s}/{s}", .{ dir, name });
    const need = piece.manifestLen(entries.len);
    const blob = try gpa.alloc(u8, need);
    defer gpa.free(blob);
    const enc = try piece.manifestEncode(ps, fs, entries, blob);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(try sys.toZ(&zb, fp), enc));
}

test "cmdDupesAll scans the manifest store and --all is dupes-only" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dupes-all");
    defer sys.deleteTree(std.testing.io, origin_d);

    const h0: [piece.digest_len]u8 = @splat(0x11);
    const h1: [piece.digest_len]u8 = @splat(0x22);
    const h2: [piece.digest_len]u8 = @splat(0x33);
    var a_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h1 },
    };
    var c_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h2 },
        .{ .idx = 1, .hash = h1 },
    };
    try writeManifestForTest(gpa, origin_d, "a.bin", 16, 32, &a_entries);
    try writeManifestForTest(gpa, origin_d, "b.bin", 16, 32, &a_entries); // byte-identical to a
    try writeManifestForTest(gpa, origin_d, "c.bin", 16, 32, &c_entries); // shares one digest with a/b

    const opts = Opts{ .origin = origin_d };
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdDupesAll(std.testing.io, gpa, opts));
    const report = out.items;
    try std.testing.expect(std.mem.find(u8, report, "scanned 3 manifest(s), 6 piece(s) total") != null);
    try std.testing.expect(std.mem.find(u8, report, "byte-identical pairs: 1") != null);
    // a-b (identical + shared), a-c (shared), b-c (shared) = 3 shared pairs.
    try std.testing.expect(std.mem.find(u8, report, "pairs sharing any digest: 3") != null);

    // A missing manifests dir is an empty scan, not an error.
    var nb: [128]u8 = undefined;
    const empty_origin = try sys.scratchDir(&nb, "modelfs-o-dupes-empty");
    defer sys.deleteTree(std.testing.io, empty_origin);
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cmdDupesAll(std.testing.io, gpa, .{ .origin = empty_origin }));
    try std.testing.expect(std.mem.find(u8, out.items, "no manifests to compare") != null);

    // A regular file at origin/.cluster/manifests is unreadable, not an
    // empty scan: must fail instead of printing "no manifests to compare"
    // on stdout (the report a pipe consumes).
    var zb: [256]u8 = undefined;
    var cb: [192]u8 = undefined;
    const cluster_d = try std.mem.print(&cb, "{s}/.cluster", .{empty_origin});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));
    var mb: [192]u8 = undefined;
    const manifests_fp = try std.mem.print(&mb, "{s}/manifests", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, manifests_fp), "not-a-dir"));
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 1), try cmdDupesAll(std.testing.io, gpa, .{ .origin = empty_origin }));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    // --all parses on dupes and is refused anywhere else.
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    const parsed_ok = try parseArgs(gpa, &env, &.{ "dupes", "--all", "--origin", origin_d });
    freeParsed(parsed_ok, gpa);
    try std.testing.expect(parsed_ok.opts.all);
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &env, &.{ "peers", "--all", "--origin", origin_d }));
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &env, &.{ "verify", "--all", "--origin", origin_d, "m.bin" }));
}

test "cmdDupesAll rejects unusable published manifests without a partial report" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var ob: [128]u8 = undefined;
    const origin = try sys.scratchDir(&ob, "modelfs-dupes-unusable");
    defer sys.deleteTree(io, origin);

    const entries = [_]piece.ManifestEntry{.{ .idx = 0, .hash = @splat(0x11) }};
    try writeManifestForTest(gpa, origin, "good.bin", 16, 16, &entries);
    try writeManifestForTest(gpa, origin, "bad.bin", 16, 16, &entries);
    var store = store_mod.Store.init(gpa, io, origin, "", 16);
    defer store.deinit();
    var pb: [sys.c.PATH_MAX]u8 = undefined;
    const path = try store.manifestPath(&pb, "bad.bin");

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;
    for ([_][]const u8{ "", "MFS", "junk", "MFSM junk" }) |blob| {
        try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(path, blob));
        err.clearRetainingCapacity();
        try std.testing.expectEqual(@as(u8, 1), try cmdDupesAll(io, gpa, .{ .origin = origin }));
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        // The skipped-manifest verdict is a diagnostic, not only a warn
        // line: at `--log err` the warn would vanish and exit 1 alone
        // would name nothing.
        try std.testing.expect(std.mem.find(u8, err.items, "dupes --all: 1 manifest(s) could not be read or decoded; scan incomplete") != null);
        try std.testing.expectEqual(@as(u8, 1), try cmdDupes(io, gpa, .{ .origin = origin }, &.{ "good.bin", "bad.bin" }));
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
    }
}

test "cmdDupesAll ignores unpublished manifest temporaries" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dupes-tmp");
    defer sys.deleteTree(std.testing.io, origin_d);

    const entries = [_]piece.ManifestEntry{.{ .idx = 0, .hash = @splat(0x11) }};
    try writeManifestForTest(gpa, origin_d, "a.bin", 16, 16, &entries);
    var blob: [piece.manifestLen(entries.len)]u8 = undefined;
    const enc = try piece.manifestEncode(16, 16, &entries, &blob);
    var nb: [2 * piece.digest_len]u8 = undefined;
    const name = piece.manifestName("a.bin", &nb);
    var pb: [256]u8 = undefined;
    var zb: [256]u8 = undefined;
    const tmp = try std.mem.print(&pb, "{s}/.cluster/manifests/{s}.tmp.1", .{ origin_d, name });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(try sys.toZ(&zb, tmp), enc));

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdDupesAll(std.testing.io, gpa, .{ .origin = origin_d }));
    const expected = "scanned 1 manifest(s), 1 piece(s) total\nbyte-identical pairs: 0\npairs sharing any digest: 0\n";
    try std.testing.expectEqualStrings(expected, out.items);

    try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(try sys.toZ(&zb, tmp), enc[0 .. enc.len - 1]));
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cmdDupesAll(std.testing.io, gpa, .{ .origin = origin_d }));
    try std.testing.expectEqualStrings(expected, out.items);
}

test "cmdDupesAll skips a control-byte manifest name and still scans the rest" {
    // Origin-write plant: a manifests/ file whose name holds CR/LF. The
    // skip-warn goes through displayName (so the raw name never reaches
    // the journal); this pins that the scan still succeeds and does not
    // count the junk as a manifest. The echo gate itself is tested in
    // discover.zig.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dupes-ctrl");
    defer sys.deleteTree(std.testing.io, origin_d);

    const h0: [piece.digest_len]u8 = @splat(0x11);
    var entries = [_]piece.ManifestEntry{.{ .idx = 0, .hash = h0 }};
    try writeManifestForTest(gpa, origin_d, "a.bin", 16, 16, &entries);

    var mb: [256]u8 = undefined;
    var zb: [256]u8 = undefined;
    const evil = try std.mem.print(&mb, "{s}/.cluster/manifests/evil\n2026-09-02 forged", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(try sys.toZ(&zb, evil), "not a manifest"));

    const opts = Opts{ .origin = origin_d };
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    try std.testing.expectEqual(@as(u8, 0), try cmdDupesAll(std.testing.io, gpa, opts));
    try std.testing.expect(std.mem.find(u8, out.items, "scanned 1 manifest(s), 1 piece(s) total") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "forged") == null);
}

fn freeParsed(p: anytype, gpa: std.mem.Allocator) void {
    // deinit takes a mutable receiver, so each list is copied out of the
    // (possibly const) parsed value before release.
    var adv = p.opts.advertise;
    adv.deinit(gpa);
    var seed = p.opts.seed;
    seed.deinit(gpa);
    gpa.free(p.rest);
}

test "parseArgs mount flags" {
    const gpa = std.testing.allocator;
    const args = [_][]const u8{
        "mount",    "/mnt/models",      "--origin", "/srv/origin",     "--piece", "4M",
        "--psk",    "/etc/modelfs.psk", "--listen", "127.0.0.1:19090", "--seed",  "10.0.0.9:19099",
        "--brun",   "12",               "--bcull",  "6",               "--bstop", "2",
        "--detach",
    };
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    const parsed = try parseArgs(gpa, &environ, &args);
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqualStrings("mount", parsed.cmd);
    try std.testing.expectEqualStrings("/mnt/models", parsed.rest[0]);
    try std.testing.expectEqualStrings("/srv/origin", parsed.opts.origin.?);
    try std.testing.expectEqualStrings("/etc/modelfs.psk", parsed.opts.psk_file);
    try std.testing.expectEqual(@as(u32, 4 * 1024 * 1024), parsed.opts.piece);
    // --listen is fully parsed at the flag boundary; only the port survives
    try std.testing.expectEqual(@as(u16, 19090), parsed.opts.listen_port.?);
    try std.testing.expectEqual(@as(usize, 1), parsed.opts.seed.items.len);
    try std.testing.expectEqualStrings("10.0.0.9:19099", parsed.opts.seed.items[0]);
    try std.testing.expectEqual(@as(u32, 12), parsed.opts.water.brun);
    try std.testing.expectEqual(@as(u32, 6), parsed.opts.water.bcull);
    try std.testing.expectEqual(@as(u32, 2), parsed.opts.water.bstop);
    try std.testing.expect(parsed.opts.detach);
    // --kernel-cache flips direct_io off; default is on. --allow-other is
    // off until named: that is the only way a uid other than the mounter
    // reaches the mount.
    try std.testing.expect(parsed.opts.direct_io);
    try std.testing.expect(!parsed.opts.allow_other);
    {
        const d = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(d, gpa);
        try std.testing.expectEqual(@as(u32, 8 * 1024 * 1024), d.opts.piece);
        try std.testing.expectEqual(piece.default_size, d.opts.piece);
    }
    {
        const kc = try parseArgs(gpa, &environ, &.{ "mount", "--kernel-cache", "--allow-other" });
        defer freeParsed(kc, gpa);
        try std.testing.expect(!kc.opts.direct_io);
        try std.testing.expect(kc.opts.allow_other);
    }
}

test "parseArgs rejects bad values" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // Usage errors print through diagUsage, captured under test, so all
    // rejection paths are assertable here.
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "mount", "--origin" }));
    try std.testing.expectError(error.Help, parseArgs(gpa, &environ, &.{ "mount", "--help" }));
    try std.testing.expectError(error.UnknownFlag, parseArgs(gpa, &environ, &.{ "mount", "--nope" }));
    // piece size overflows u32
    try std.testing.expectError(error.ValueTooLarge, parseArgs(gpa, &environ, &.{ "mount", "--piece", "999G" }));
    // zero piece size would break hydration and reads (cover() yields nothing)
    try std.testing.expectError(error.ZeroPieceSize, parseArgs(gpa, &environ, &.{ "mount", "--piece", "0" }));
    // malformed seed/advertise addresses are named, not bare parseInt failures
    try std.testing.expectError(error.BadHostPort, parseArgs(gpa, &environ, &.{ "mount", "--seed", "h:70000" }));
    try std.testing.expectError(error.BadHostPort, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "10.0.0.1:99999" }));
    // --listen is validated at the flag like its sibling value flags: a bare
    // word or empty spec names no port and must not silently mount on 18080
    // (regression: both were accepted-and-defaulted, exiting 1 only after the
    // origin/cache/mountpoint had already been created)
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "spark1" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "abc:def" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "70000" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "0" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "127.0.0.1:0" }));
    try std.testing.expectError(error.BadHostPort, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "10.0.0.1:0" }));
    try std.testing.expectError(error.BadHostPort, parseArgs(gpa, &environ, &.{ "mount", "--seed", "10.0.0.9:0" }));
    // Empty path flags name no configuration: fail at parse, not later as
    // "not reachable" / missing PSK with no mention of the flag.
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "mount", "--origin", "" }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "mount", "--cache", "" }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "status", "--psk", "" }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "mount", "--origin=" }));
    // an empty address (bare comma split) is refused at the flag, not at bind
    try std.testing.expectError(error.BadHostPort, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "," }));
    // host names in --advertise would publish addresses no peer can dial
    try std.testing.expectError(error.BadAdvertiseIp, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "spark1" }));
    try std.testing.expectError(error.BadAdvertiseIp, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "10.0.0.1:19091,host.example" }));
    try std.testing.expectError(error.BadAdvertiseIp, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "::1" }));
    // Unspecified and limited-broadcast are dotted quads inet_pton accepts
    // but no peer can dial: --advertise would publish them, --seed would
    // wait out a connect timeout on every miss. Loopback stays legal
    // (single-node / the no-NIC fallback).
    try std.testing.expectError(error.UndialableIp, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "0.0.0.0" }));
    try std.testing.expectError(error.UndialableIp, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "255.255.255.255:19091" }));
    try std.testing.expectError(error.UndialableIp, parseArgs(gpa, &environ, &.{ "mount", "--seed", "0.0.0.0" }));
    try std.testing.expectError(error.UndialableIp, parseArgs(gpa, &environ, &.{ "mount", "--seed", "255.255.255.255:18080" }));
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--advertise", "127.0.0.1" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("127.0.0.1", parsed.opts.advertise.items[0].ip);
    }
    // Empty mount directory is the same missing positional as omitting it.
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "mount", "" }));
    // watermarks are percentages of free space (freePercent clamps to 100):
    // values above 100 would pin the cull phase permanently
    try std.testing.expectError(error.BadWatermark, parseArgs(gpa, &environ, &.{ "mount", "--brun", "101" }));
    try std.testing.expectError(error.BadWatermark, parseArgs(gpa, &environ, &.{ "mount", "--bstop", "4294967295" }));
    // Boundary percentages are accepted when the set stays ordered.
    try std.testing.expectEqual(@as(u32, 100), blk: {
        const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--brun", "100", "--bcull", "99", "--bstop", "0" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(@as(u32, 99), parsed.opts.water.bcull);
        break :blk parsed.opts.water.brun;
    });
    // Only strict ordering gives phase() hysteresis: bstop >= bcull pins .stop
    // (hard-culling toward bstop% used no matter how empty the disk), and
    // brun <= bcull flaps run/cull every tick across [brun, bcull].
    try std.testing.expectError(error.BadWatermarks, parseArgs(gpa, &environ, &.{ "mount", "--brun", "5", "--bcull", "10" }));
    try std.testing.expectError(error.BadWatermarks, parseArgs(gpa, &environ, &.{ "mount", "--brun", "7", "--bcull", "7" }));
    try std.testing.expectError(error.BadWatermarks, parseArgs(gpa, &environ, &.{ "mount", "--brun", "90", "--bcull", "70", "--bstop", "80" }));
    // An id that cannot ride in the lease file name or JSON document would
    // make every peer's parser refuse this node's lease (or skip it as a
    // dot file): rejected at the flag boundary like --advertise's quads.
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a\"b" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a\\b" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a/b" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", ".lead" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a\nb" }));
    // An empty id would collide every such node onto one lease, but from the
    // environment it reads as unset (hostname fallback) instead of bricking
    // mounts until the stray variable is unset; only the explicit flag is
    // refused. Kept last because the env put below taints every later parse.
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "" }));
    try environ.put("MODELFS_ID", "");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expect(parsed.opts.id == null);
    }
    // A non-empty env id answers to the same gate.
    try environ.put("MODELFS_ID", "x\"y");
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{"mount"}));
}

test "cluster ids must fit the staged lease filename" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--id", &@as([246]u8, @splat('x')) });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings(&@as([246]u8, @splat('x')), parsed.opts.id.?);
    }
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", &@as([247]u8, @splat('x')) }));
    try environ.put("MODELFS_ID", &@as([247]u8, @splat('x')));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{"mount"}));
    var buf: [512]u8 = undefined;
    try std.testing.expect(std.mem.find(u8, badIdLine(&buf, &@as([247]u8, @splat('x'))), "1..246 bytes") != null);
}

test "empty environment variables read as unset" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // A leftover "export MODELFS_X=" must not replace defaults with unusable
    // values: every variable falls back to its default exactly as if it had
    // never been set.
    try environ.put("MODELFS_ORIGIN", "");
    try environ.put("MODELFS_CACHE", "");
    try environ.put("MODELFS_PSK", "");
    try environ.put("MODELFS_PSK_VALUE", "");
    try environ.put("MODELFS_ID", "");
    try environ.put("MODELFS_LOG", "");
    const parsed = try parseArgs(gpa, &environ, &.{"mount"});
    defer freeParsed(parsed, gpa);
    try std.testing.expect(parsed.opts.origin == null);
    try std.testing.expectEqualStrings("/var/cache/modelfs", parsed.opts.cache);
    try std.testing.expectEqualStrings("/etc/modelfs.psk", parsed.opts.psk_file);
    try std.testing.expect(parsed.opts.psk_value == null);
    try std.testing.expect(parsed.opts.id == null);
    try std.testing.expectEqual(std.log.Level.info, parsed.opts.log_level);

    // Non-empty values still apply, and an explicitly empty flag keeps its
    // stricter meaning where one exists (--id "" is refused by the BadId
    // gate above). The two PSK sources are exclusive on mount, so the
    // file form and the inline form are applied in separate parses.
    try environ.put("MODELFS_ORIGIN", "/env/origin");
    try environ.put("MODELFS_CACHE", "/env/cache");
    try environ.put("MODELFS_PSK", "/env/psk");
    try environ.put("MODELFS_ID", "spark-env");
    {
        const parsed2 = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed2, gpa);
        try std.testing.expectEqualStrings("/env/origin", parsed2.opts.origin.?);
        try std.testing.expectEqualStrings("/env/cache", parsed2.opts.cache);
        try std.testing.expectEqualStrings("/env/psk", parsed2.opts.psk_file);
        try std.testing.expect(parsed2.opts.psk_value == null);
        try std.testing.expectEqualStrings("spark-env", parsed2.opts.id.?);
    }
    _ = environ.orderedRemove("MODELFS_PSK");
    try environ.put("MODELFS_PSK_VALUE", "env-secret");
    {
        const parsed3 = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed3, gpa);
        try std.testing.expectEqualStrings("env-secret", parsed3.opts.psk_value.?);
        try std.testing.expectEqualStrings("/etc/modelfs.psk", parsed3.opts.psk_file);
    }
}

test "parseArgs trims surrounding whitespace on environment values" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // EnvironmentFile trailing space and a copied path with a newline must
    // not become the path (realpath would then fail as "not reachable").
    try environ.put("MODELFS_ORIGIN", " /env/origin \n");
    try environ.put("MODELFS_CACHE", "\t/env/cache ");
    try environ.put("MODELFS_PSK", " /env/psk\r\n");
    try environ.put("MODELFS_ID", " spark-env ");
    try environ.put("MODELFS_LOG", " debug ");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/env/origin", parsed.opts.origin.?);
        try std.testing.expectEqualStrings("/env/cache", parsed.opts.cache);
        try std.testing.expectEqualStrings("/env/psk", parsed.opts.psk_file);
        try std.testing.expectEqualStrings("spark-env", parsed.opts.id.?);
        try std.testing.expectEqual(std.log.Level.debug, parsed.opts.log_level);
    }
    // Whitespace-only non-secret knobs count as unset, like an empty export.
    try environ.put("MODELFS_ORIGIN", "  \t");
    try environ.put("MODELFS_CACHE", " \n");
    try environ.put("MODELFS_PSK", " ");
    try environ.put("MODELFS_ID", " ");
    try environ.put("MODELFS_LOG", "  ");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expect(parsed.opts.origin == null);
        try std.testing.expectEqualStrings("/var/cache/modelfs", parsed.opts.cache);
        try std.testing.expectEqualStrings("/etc/modelfs.psk", parsed.opts.psk_file);
        try std.testing.expect(parsed.opts.id == null);
        try std.testing.expectEqual(std.log.Level.info, parsed.opts.log_level);
    }
    // Interior spaces in an id survive the trim (validId allows them).
    try environ.put("MODELFS_ID", " spark 1 ");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("spark 1", parsed.opts.id.?);
    }
    _ = environ.orderedRemove("MODELFS_PSK");
    _ = environ.orderedRemove("MODELFS_ID");
    // A whitespace-only inline secret is not "unset": falling through to
    // the PSK file would start with a different credential than the
    // operator just tried to set. loadPsk refuses it as empty.
    try environ.put("MODELFS_PSK_VALUE", " \t\n");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("", parsed.opts.psk_value.?);
        try std.testing.expectError(error.EmptyPsk, loadPsk(gpa, parsed.opts));
    }
    // Surrounding whitespace on a real secret is stripped; interior spaces
    // stay, matching loadPsk's file-form trim.
    try environ.put("MODELFS_PSK_VALUE", "  top secret \n");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("top secret", parsed.opts.psk_value.?);
    }
}

test "parseLogLevel accepts the documented names only" {
    // Every std.log.Level tag must parse, and parseLogLevel's accept set must
    // equal the schema's --log enum (clispec.log_names): a level added to the
    // stdlib enum but missing from either list would stay unselectable from
    // the CLI while @tagName prints it in `config`.
    inline for (std.enums.values(std.log.Level)) |level| {
        try std.testing.expectEqual(level, parseLogLevel(@tagName(level)).?);
    }
    try std.testing.expectEqual(clispec.log_names.len, std.enums.values(std.log.Level).len);
    for (clispec.log_names, std.enums.values(std.log.Level)) |name, level| {
        try std.testing.expectEqualStrings(@tagName(level), name);
        try std.testing.expectEqual(level, parseLogLevel(name).?);
    }
    // Near-misses must refuse rather than silently keep the default
    // ceiling: the operator asked for a verbosity change and would never
    // learn it did not happen.
    try std.testing.expect(parseLogLevel("Info") == null);
    try std.testing.expect(parseLogLevel("warning") == null);
    try std.testing.expect(parseLogLevel("verbose") == null);
    try std.testing.expect(parseLogLevel("") == null);
}

test "parseArgs reads no environment for schema" {
    // Bug pinned: schema printed the document only after checkKnownEnv
    // and the MODELFS_LOG gate had read the ambient config, so a shell
    // with MODELFS_LOG=verbose or a typo'd MODELFS_* line kept the
    // document from a consumer with no daemon configuration at all,
    // contradicting the declared "no config ... read". Explicit flags
    // still validate; only the environment is unread.
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_LOG", "verbose");
    try environ.put("MODELFS_BOGUSXYZ", "1");
    const parsed = try parseArgs(gpa, &environ, &.{"schema"});
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqualStrings("schema", parsed.cmd);
    try std.testing.expectEqual(std.log.Level.info, parsed.opts.log_level);
    try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{ "schema", "--log", "verbose" }));
}

test "parseArgs refuses an unknown MODELFS_LOG value on every command" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_LOG", "verbose");
    try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{ "mount", "--origin", "/o" }));
    try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{"status"}));
    try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{"peers"}));
    // A documented value is accepted on the non-mount commands too: the log
    // ceiling is shared configuration, not a mount-only knob.
    _ = environ.orderedRemove("MODELFS_LOG");
    try environ.put("MODELFS_LOG", "err");
    const parsed = try parseArgs(gpa, &environ, &.{"status"});
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(std.log.Level.err, parsed.opts.log_level);
}

test "parseArgs --log wins over MODELFS_LOG on every command" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_LOG", "debug");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"status"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(std.log.Level.debug, parsed.opts.log_level);
    }
    // Explicit flag wins, including the attached --name=VALUE form, and
    // is not mount-only: a cron'd `status --log err` must quiet the
    // journal without a shell-wide MODELFS_LOG.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "status", "--log", "err" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(std.log.Level.err, parsed.opts.log_level);
    }
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pin", "x.bin", "--log=warn" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(std.log.Level.warn, parsed.opts.log_level);
    }
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--log", "info" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(std.log.Level.info, parsed.opts.log_level);
    }
    try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{ "status", "--log", "verbose" }));
    try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{ "peers", "--log", "" }));
    try std.testing.expectError(error.BadLogLevel, takeLogLevel("--log", "err\x1b[31m"));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "unpin", "--log" }));
}

test "parseArgs explicit log overrides an invalid environment default" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_LOG", "verbose");
    for ([_][]const u8{ "mount", "status", "peers", "pin", "unpin", "verify", "dupes", "pull", "update" }) |cmd| {
        try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{cmd}));
        for ([_][]const []const u8{
            &.{ cmd, "--log", "err" },
            &.{ cmd, "--log=err" },
        }) |args| {
            const parsed = try parseArgs(gpa, &environ, args);
            defer freeParsed(parsed, gpa);
            try std.testing.expectEqual(std.log.Level.err, parsed.opts.log_level);
        }
        try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{ cmd, "--log=invalid" }));
        try std.testing.expectError(error.BadLogLevel, parseArgs(gpa, &environ, &.{ cmd, "--", "--log=err" }));
    }
}

test "parseArgs refuses unknown commands before flag scanning" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try std.testing.expect(knownCommand("update"));
    try std.testing.expectError(error.UnknownCommand, parseArgs(gpa, &environ, &.{"frobnicate"}));
    // A trailing -h must not turn a typo'd command into a successful help
    // request (regression: it printed the usage and exited 0).
    try std.testing.expectError(error.UnknownCommand, parseArgs(gpa, &environ, &.{ "frobnicate", "-h", "--origin", "/o" }));
}

test "closestCommand names the word a typo was aiming at" {
    try std.testing.expectEqualStrings("verify", closestCommand("verifz").?);
    // A truncated command is a typo before an edit-distance neighbour is:
    // `ver` is one edit from `version` but a prefix of nothing but a slip.
    try std.testing.expectEqualStrings("verify", closestCommand("verif").?);
    try std.testing.expectEqualStrings("peers", closestCommand("peer").?);
    try std.testing.expectEqualStrings("status", closestCommand("stat").?);
    try std.testing.expectEqualStrings("unpin", closestCommand("unpi").?);
    // "pins" is a command now, not a typo of pin; a real command resolves
    // to itself below, and the prefix rule would otherwise return pin.
    try std.testing.expectEqualStrings("pins", closestCommand("pins").?);
    try std.testing.expectEqualStrings("pin", closestCommand("pim").?);
    // A prefix too short to be a word on its own is scored like any other
    // typo, so it answers only when the edit distance is within reach.
    try std.testing.expectEqual(@as(?[]const u8, null), closestCommand("pe"));
    // Nothing in the list is close to a word that is not a command.
    try std.testing.expectEqual(@as(?[]const u8, null), closestCommand("frobnicate"));
    // A plural or gerund of a command is a typo, not a separate verb.
    try std.testing.expectEqualStrings("mount", closestCommand("mounts").?);
    // A real command resolves to itself, so a suggestion is never a redirect.
    for (all_commands) |c| try std.testing.expectEqualStrings(c, closestCommand(c).?);
}

test "editDistance counts the three single-character operations" {
    try std.testing.expectEqual(@as(usize, 0), editDistance("pin", "pin"));
    try std.testing.expectEqual(@as(usize, 1), editDistance("pin", "pins"));
    try std.testing.expectEqual(@as(usize, 1), editDistance("pins", "pin"));
    try std.testing.expectEqual(@as(usize, 1), editDistance("pin", "win"));
    try std.testing.expectEqual(@as(usize, 1), editDistance("pin", "pie"));
    try std.testing.expectEqual(@as(usize, 3), editDistance("", "abc"));
    try std.testing.expectEqual(@as(usize, 3), editDistance("abc", ""));
    try std.testing.expectEqual(@as(usize, 3), editDistance("abc", "xyz"));
    try std.testing.expectEqual(@as(usize, 2), editDistance("flaw", "lawn"));
    // A word longer than the row buffer is not scored, so it never wins a
    // suggestion; a command word cannot be, which is the point.
    try std.testing.expectEqual(std.math.maxInt(usize), editDistance(&@as([80]u8, @splat('a')), &@as([80]u8, @splat('a'))));
}

test "reportUnknownCommand separates a mistyped flag, a bare --, and a word" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stderr = &out;
    defer captured_stderr = null;
    // A flag in the command position is reported as the flag it is, with the
    // same wording the flag loop uses after a command word.
    reportUnknownCommand("--hepl");
    // The end-of-flags marker carries no command behind it.
    reportUnknownCommand("--");
    // A near miss names the word it was aiming at.
    reportUnknownCommand("verifz");
    // A word nothing resembles falls back to the plain refusal.
    reportUnknownCommand("frobnicate");
    try std.testing.expectEqualStrings(
        \\unknown flag --hepl (see 'modelfs help')
        \\missing command (want mount, status, peers, pin, pins, unpin, verify, dupes, pull, update, config, schema, version, help)
        \\unknown command "verifz" (did you mean verify? want mount, status, peers, pin, pins, unpin, verify, dupes, pull, update, config, schema, version, help)
        \\unknown command "frobnicate" (want mount, status, peers, pin, pins, unpin, verify, dupes, pull, update, config, schema, version, help)
        \\
    , out.items);
}

test "parseArgs accepts update and honors --cache" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try std.testing.expect(knownCommand("update"));
    {
        const parsed = try parseArgs(gpa, &environ, &.{"update"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("update", parsed.cmd);
        try std.testing.expectEqualStrings("/var/cache/modelfs", parsed.opts.cache);
        try std.testing.expectEqual(@as(usize, 0), parsed.rest.len);
    }
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "update", "--cache", "/c" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/c", parsed.opts.cache);
    }
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "update", "--cache=/env/cache" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/env/cache", parsed.opts.cache);
    }
    try environ.put("MODELFS_CACHE", "/from-env");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"update"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/from-env", parsed.opts.cache);
    }
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "update", "--detach" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "update", "--kernel-cache" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "update", "--listen", "19090" }));
    try std.testing.expectError(error.Help, parseArgs(gpa, &environ, &.{ "update", "--help" }));
    try std.testing.expectError(error.Version, parseArgs(gpa, &environ, &.{ "update", "-V" }));
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "update", "--check", "--repo", "maci0/modelfs" });
        defer freeParsed(parsed, gpa);
        try std.testing.expect(parsed.opts.update_check);
        try std.testing.expectEqualStrings("maci0/modelfs", parsed.opts.update_repo.?);
        try std.testing.expect(!parsed.opts.update_reload);
    }
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "update", "--reload" });
        defer freeParsed(parsed, gpa);
        try std.testing.expect(parsed.opts.update_reload);
        try std.testing.expect(!parsed.opts.update_check);
        try std.testing.expect(parsed.opts.update_repo == null);
    }
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "update", "--check=true" }));
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "update", "--reload=1" }));
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &environ, &.{ "mount", "/models", "--check" }));
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &environ, &.{ "status", "--reload" }));
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &environ, &.{ "status", "--repo", "maci0/modelfs" }));
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "update", "extra" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(@as(usize, 1), parsed.rest.len);
    }
}

test "cmdUpdate rejects invalid repo format" {
    const gpa = std.testing.allocator;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;

    const code = try cmdUpdate(std.testing.io, gpa, null, .{
        .update_repo = "https://github.com/not/a/repo",
        .update_check = true,
    });
    try std.testing.expectEqual(@as(u8, 2), code);
    try std.testing.expect(std.mem.find(u8, err.items, "want owner/repo") != null);
}

test "cmdUpdate bad repo is a usage refusal in JSON mode" {
    // Bug pinned: the refusal exited 2 but reported kind "failed", the
    // hybrid no client can route on (usage exits 2, failures exit 1).
    // A bad --repo value is an argument mistake like pull's bad repo id,
    // so JSON mode must name kind "usage" and the echoed value must pass
    // the displayName gate instead of forging a second stderr line.
    const gpa = std.testing.allocator;
    const prev = clispec.errors_as_json;
    defer clispec.errors_as_json = prev;
    clispec.errors_as_json = true;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;

    const code = try cmdUpdate(std.testing.io, gpa, null, .{
        .update_repo = "bad\nforged",
        .update_check = true,
    });
    try std.testing.expectEqual(@as(u8, 2), code);
    try std.testing.expect(std.mem.find(u8, err.items, "\"kind\":\"usage\"") != null);
    try std.testing.expect(std.mem.find(u8, err.items, "want owner/repo") != null);
    try std.testing.expect(std.mem.count(u8, err.items, "\n") == 1);
}

test "cmdUpdate refuses --check with --reload as a usage error" {
    // Bug pinned: --check --reload silently took the reload branch
    // (cmdReload) and never checked releases, so a script asking to
    // "check, then reload if newer" got a bare image swap or a
    // not-running failure with no hint the combination was refused.
    // The flags contradict each other; refuse like pull refuses a bad
    // repo id: exit 2, kind usage, one stderr line.
    const gpa = std.testing.allocator;
    const prev = clispec.errors_as_json;
    defer clispec.errors_as_json = prev;
    clispec.errors_as_json = true;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;

    const code = try cmdUpdate(std.testing.io, gpa, null, .{
        .update_check = true,
        .update_reload = true,
    });
    try std.testing.expectEqual(@as(u8, 2), code);
    try std.testing.expect(std.mem.find(u8, err.items, "\"kind\":\"usage\"") != null);
    try std.testing.expect(std.mem.find(u8, err.items, "--check and --reload cannot be combined") != null);
    try std.testing.expect(std.mem.count(u8, err.items, "\n") == 1);
}

test "cmdPull failure is one structured error with the hint in its field" {
    // Bug pinned: a listing refusal printed two printErr lines (the
    // failure, then "modelfs: <hint>") each rendered as its own JSON
    // error object, ahead of a bare `error:` log line from hf.zig. A
    // script reading the first object as the result got a hint-less
    // failure and a second object it never asked for. JSON mode must
    // emit exactly one object, carrying the actionable sentence in
    // `hint`; text mode folds the same sentence into the one line.
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&db, "modelfs-pull-hint");
    defer sys.deleteTree(std.testing.io, origin_d);
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();

    const prev = clispec.errors_as_json;
    defer clispec.errors_as_json = prev;
    clispec.errors_as_json = true;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;

    diagFailedHint(pullFetchHint(error.ListingDenied).?, "modelfs: pull {s}@{s} failed ({t}) after {d} file(s); rerun to resume\n", .{
        "owner/repo", "main", error.ListingDenied, @as(usize, 0),
    });
    try std.testing.expect(std.mem.count(u8, err.items, "\n") == 1);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, lastStdErrLine(err.items), .{});
        defer parsed.deinit();
        const body = parsed.value.object.get("error").?.object;
        try std.testing.expectEqualStrings("failed", body.get("kind").?.string);
        try std.testing.expect(std.mem.find(u8, body.get("message").?.string, "rerun to resume") != null);
        try std.testing.expectEqualStrings(pullFetchHint(error.ListingDenied).?, body.get("hint").?.string);
    }
    // Text mode: still one line, hint folded in, no JSON.
    err.clearRetainingCapacity();
    clispec.errors_as_json = false;
    diagFailed("modelfs: pull {s}@{s} failed ({t}) after {d} file(s); rerun to resume ({s})\n", .{
        "owner/repo", "main", error.ListingDenied, @as(usize, 0), pullFetchHint(error.ListingDenied).?,
    });
    try std.testing.expect(std.mem.count(u8, err.items, "\n") == 1);
    try std.testing.expect(std.mem.find(u8, err.items, "HF_TOKEN") != null);
    try std.testing.expect(std.mem.find(u8, err.items, "{\"error\"") == null);
}

test "updateFetchHint tells the actionable refusals apart" {
    // The point of the split: a report that named every refusal the same
    // way is a report an operator cannot act on.
    try std.testing.expect(!std.mem.eql(u8, updateFetchHint(error.HttpNotFound), updateFetchHint(error.HttpDenied)));
    try std.testing.expect(!std.mem.eql(u8, updateFetchHint(error.HttpDenied), updateFetchHint(error.HttpRateLimited)));
    try std.testing.expect(!std.mem.eql(u8, updateFetchHint(error.HttpRateLimited), updateFetchHint(error.HttpStatus)));
    // The unnamed failures keep the reachability wording, and the two that
    // can be fixed by a token name it.
    try std.testing.expectEqualStrings("could not reach GitHub", updateFetchHint(error.NetworkError));
    try std.testing.expect(std.mem.find(u8, updateFetchHint(error.FetchTimeout), "did not answer") != null);
    try std.testing.expect(std.mem.find(u8, updateFetchHint(error.HttpDenied), "GITHUB_TOKEN") != null);
    try std.testing.expect(std.mem.find(u8, updateFetchHint(error.HttpNotFound), "private") != null);
}

test "pullFetchHint names the same actionable refusals updateFetchHint does" {
    // pull and update are the two CLI network paths; a status one of them
    // reports by name must be reported by name in the other too, or the
    // operator learns the rule twice from two different vocabularies.
    try std.testing.expect(pullFetchHint(error.RepoNotFound) != null);
    try std.testing.expect(pullFetchHint(error.ListingDenied) != null);
    try std.testing.expect(pullFetchHint(error.DownloadDenied) != null);
    try std.testing.expect(pullFetchHint(error.ListingRateLimited) != null);
    try std.testing.expect(pullFetchHint(error.DownloadRateLimited) != null);
    // The 401 answers agree across both endpoints of a pull.
    try std.testing.expectEqualStrings(pullFetchHint(error.ListingDenied).?, pullFetchHint(error.DownloadDenied).?);
    try std.testing.expectEqualStrings(pullFetchHint(error.ListingRateLimited).?, pullFetchHint(error.DownloadRateLimited).?);
    // Distinct refusals stay distinct sentences, and each names its fix.
    try std.testing.expect(!std.mem.eql(u8, pullFetchHint(error.RepoNotFound).?, pullFetchHint(error.ListingDenied).?));
    try std.testing.expect(!std.mem.eql(u8, pullFetchHint(error.ListingDenied).?, pullFetchHint(error.ListingRateLimited).?));
    try std.testing.expect(std.mem.find(u8, pullFetchHint(error.ListingDenied).?, "HF_TOKEN") != null);
    try std.testing.expect(std.mem.find(u8, pullFetchHint(error.RepoNotFound).?, "private") != null);
    // A failure with nothing actionable to add adds nothing.
    try std.testing.expect(pullFetchHint(error.DownloadFailed) == null);
    try std.testing.expect(pullFetchHint(error.ListingFailed) == null);
    try std.testing.expect(pullFetchHint(error.ListingTimeout) != null);
    try std.testing.expectEqualStrings(pullFetchHint(error.ListingTimeout).?, pullFetchHint(error.DownloadTimeout).?);
}

test "parseArgs scopes the pull flags to pull and defaults the revision" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try std.testing.expect(knownCommand("pull"));
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pull", "owner/repo", "--origin", "/o" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("pull", parsed.cmd);
        try std.testing.expectEqualStrings("/o", parsed.opts.origin.?);
        try std.testing.expectEqualStrings(hf.default_revision, parsed.opts.revision);
        try std.testing.expectEqual(@as(?[]const u8, null), parsed.opts.dest);
        try std.testing.expectEqual(@as(usize, 1), parsed.rest.len);
        try std.testing.expectEqualStrings("owner/repo", parsed.rest[0]);
    }
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pull", "owner/repo", "--origin=/o", "--revision=v2", "--dest=gguf/x" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("v2", parsed.opts.revision);
        try std.testing.expectEqualStrings("gguf/x", parsed.opts.dest.?);
    }
    // Accepted-and-ignored is the failure to avoid: --revision on verify
    // would read as a working knob.
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &environ, &.{ "verify", "a.bin", "--origin", "/o", "--revision", "v2" }));
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &environ, &.{ "status", "--dest", "x" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "pull", "owner/repo", "--origin", "/o", "--listen", "19090" }));
    try std.testing.expectError(error.FlagOutsideCommand, parseArgs(gpa, &environ, &.{ "pull", "owner/repo", "--origin", "/o", "--all" }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "pull", "owner/repo", "--origin", "/o", "--revision" }));
}

test "cmdPull names a bad repo, revision, or destination and never opens a socket" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    var db: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&db, "modelfs-pull-args");
    defer sys.deleteTree(std.testing.io, origin_d);

    const Case = struct { repo: []const u8, opts: Opts, want: []const u8 };
    const cases = [_]Case{
        .{ .repo = "owner/repo", .opts = .{}, .want = "pull needs --origin" },
        .{ .repo = "no-slash", .opts = .{ .origin = origin_d }, .want = "not a Hugging Face owner/repo id" },
        .{ .repo = "owner/..", .opts = .{ .origin = origin_d }, .want = "not a Hugging Face owner/repo id" },
        .{ .repo = "owner/repo", .opts = .{ .origin = origin_d, .revision = "bad ref" }, .want = "not a branch, tag, or commit" },
        .{ .repo = "owner/repo", .opts = .{ .origin = origin_d, .dest = "" }, .want = "not a path under the origin" },
        .{ .repo = "owner/repo", .opts = .{ .origin = origin_d, .dest = "../escape" }, .want = "not a path under the origin" },
        .{ .repo = "owner/repo", .opts = .{ .origin = origin_d, .dest = proto.cluster_dir }, .want = "not a path under the origin" },
    };
    for (cases) |case| {
        var err: std.ArrayList(u8) = .empty;
        defer err.deinit(gpa);
        captured_stderr = &err;
        defer captured_stderr = null;
        // Exit 2, the usage code: these are all argument mistakes, and none
        // of them may cost a DNS lookup or a TLS handshake first.
        try std.testing.expectEqual(@as(u8, 2), try cmdPull(std.testing.io, gpa, &environ, case.opts, case.repo));
        try std.testing.expect(std.mem.find(u8, err.items, case.want) != null);
    }
}

test "parseArgs rejects mount-only flags on other commands" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // The help text promises status/peers/pin/unpin take only their Usage-line
    // flags; mount-only knobs must be refused, not accepted-and-ignored.
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--detach" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--kernel-cache" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--allow-other" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--direct-io" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "peers", "--origin", "/o", "--piece", "4M" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "peers", "--id", "spark9" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "pin", "x.bin", "--listen", "19090" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "unpin", "x.bin", "-f" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "peers", "--seed", "10.0.0.9" }));
    // Shared value flags stay legal on every command (the e2e suites pass
    // --psk/--origin to pin and peers).
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pin", "x.bin", "--cache", "/c", "--origin", "/o", "--psk", "/p", "--log", "err" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/c", parsed.opts.cache);
        try std.testing.expectEqual(std.log.Level.err, parsed.opts.log_level);
    }
}

test "classifyMeta answers help/version and refuses real extras" {
    try std.testing.expectEqual(.help, classifyMeta(&.{"help"}));
    try std.testing.expectEqual(.help, classifyMeta(&.{"--help"}));
    try std.testing.expectEqual(.help, classifyMeta(&.{"-h"}));
    try std.testing.expectEqual(.version, classifyMeta(&.{"version"}));
    try std.testing.expectEqual(.version, classifyMeta(&.{"--version"}));
    try std.testing.expectEqual(.version, classifyMeta(&.{"-V"}));
    // Documented "every command also accepts -h/--help": version --help is
    // help, not a positional error. Help wins when both globals appear.
    try std.testing.expectEqual(.help, classifyMeta(&.{ "version", "--help" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "version", "-h" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "help", "--version" }));
    try std.testing.expectEqual(.version, classifyMeta(&.{ "version", "-V" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "help", "junk" }));
    // Bug pinned: `help status` (and `--help status`) died as a bad extra
    // while `status --help` printed the same document with exit 0. A known
    // command word after a help token names the topic; an unknown one
    // stays refused above.
    try std.testing.expectEqual(.help, classifyMeta(&.{ "help", "status" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "--help", "pin" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "version", "status" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "version", "junk" }));
    try std.testing.expectEqual(.none, classifyMeta(&.{"mount"}));
    try std.testing.expectEqual(.none, classifyMeta(&.{}));
}

test "classifyMeta consumes a trailing output global and names a bad one" {
    // Bug pinned: `-o` is documented as selectable "before or after the
    // command", but help/version are classified before parseArgs ever
    // sees the trailing copy, so `modelfs version -o json` died as a
    // positional error while `modelfs status -o json` worked.
    try std.testing.expectEqual(.version, classifyMeta(&.{ "version", "-o", "json" }));
    try std.testing.expectEqual(.version, classifyMeta(&.{ "-V", "--output=json" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "help", "--output", "text" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "version", "-o=json", "--help" }));
    try std.testing.expectEqual(.bad_output, classifyMeta(&.{ "version", "-o", "bogus" }));
    try std.testing.expectEqual(.bad_output, classifyMeta(&.{ "version", "--output=" }));
    try std.testing.expectEqual(.bad_output, classifyMeta(&.{ "version", "-o" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "version", "-o", "json", "junk" }));
    try std.testing.expectEqualStrings("bogus", metaBadOutput(&.{ "version", "-o", "bogus" }));
    try std.testing.expectEqualStrings("-o", metaBadOutput(&.{ "version", "-o" }));
}

test "usage lists exclusive dupes forms and interpolates the default port" {
    var buf: [usage.len + 16]u8 = undefined;
    const text = try std.mem.print(&buf, usage, .{proto.default_port});
    try std.testing.expect(std.mem.find(u8, text, "modelfs update [--check] [--repo owner/name] [--reload] [--cache PATH]") != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs pull <owner/repo> --origin PATH") != null);
    // The token has no flag on purpose; help has to say where it comes from
    // or the only documented way to reach a private repo is guesswork.
    try std.testing.expect(std.mem.find(u8, text, hf.token_env) != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs dupes <relpath>... --origin PATH") != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs dupes --all --origin PATH") != null);
    // pin/unpin name the mount the relpath is relative to, and the command
    // refuses without it, so the usage line has to say so: an example that
    // omits --origin is how the pin-with-no-origin slip got shipped.
    try std.testing.expect(std.mem.find(u8, text, "modelfs pin <relpath> --origin PATH") != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs unpin <relpath> --origin PATH") != null);
    // Combined `[--all]` next to the path list implied `dupes a --all` was
    // legal; that combination is refused (exit 2).
    try std.testing.expect(std.mem.find(u8, text, "[--all]") == null);
    try std.testing.expect(std.mem.find(u8, text, "Usage errors exit 2") != null);
    var port_buf: [8]u8 = undefined;
    const port = try std.mem.print(&port_buf, "{d}", .{proto.default_port});
    try std.testing.expect(std.mem.find(u8, text, port) != null);
}

test "splitFlag splits --name=VALUE and leaves short flags whole" {
    {
        const s = splitFlag("--origin=/nas/models");
        try std.testing.expectEqualStrings("--origin", s.name);
        try std.testing.expectEqualStrings("/nas/models", s.value.?);
    }
    {
        const s = splitFlag("--origin");
        try std.testing.expectEqualStrings("--origin", s.name);
        try std.testing.expect(s.value == null);
    }
    {
        const s = splitFlag("--origin=");
        try std.testing.expectEqualStrings("--origin", s.name);
        try std.testing.expectEqualStrings("", s.value.?);
    }
    // Short flags have no attached-value form; `-f=x` is one unknown token.
    {
        const s = splitFlag("-f=x");
        try std.testing.expectEqualStrings("-f=x", s.name);
        try std.testing.expect(s.value == null);
    }
    {
        const s = splitFlag("-h");
        try std.testing.expectEqualStrings("-h", s.name);
        try std.testing.expect(s.value == null);
    }
}

test "parseArgs accepts --name=VALUE and refuses it on boolean flags" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    {
        const parsed = try parseArgs(gpa, &environ, &.{
            "mount",          "/mnt/models", "--origin=/srv/origin", "--piece=4M",
            "--listen=19090", "--brun=12",   "--bcull=6",            "--bstop=2",
        });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/mnt/models", parsed.rest[0]);
        try std.testing.expectEqualStrings("/srv/origin", parsed.opts.origin.?);
        try std.testing.expectEqual(@as(u32, 4 * 1024 * 1024), parsed.opts.piece);
        try std.testing.expectEqual(@as(u16, 19090), parsed.opts.listen_port.?);
        try std.testing.expectEqual(@as(u32, 12), parsed.opts.water.brun);
        try std.testing.expectEqual(@as(u32, 6), parsed.opts.water.bcull);
        try std.testing.expectEqual(@as(u32, 2), parsed.opts.water.bstop);
    }
    // Space and attached forms mix: the attached payload is the value, so
    // the next token stays positional.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pin", "--cache=/c", "x.bin" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/c", parsed.opts.cache);
        try std.testing.expectEqualStrings("x.bin", parsed.rest[0]);
    }
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "mount", "--detach=true" }));
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "mount", "--help=foo" }));
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "mount", "--foreground=1" }));
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "mount", "--kernel-cache=off" }));
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "mount", "--allow-other=1" }));
    try std.testing.expectError(error.UnexpectedValue, parseArgs(gpa, &environ, &.{ "mount", "--direct-io=false" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--kernel-cache=off" }));
}

test "parseArgs trims whitespace in --advertise lists" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--advertise", "10.0.0.1, 10.0.0.2:19091" });
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(@as(usize, 2), parsed.opts.advertise.items.len);
    try std.testing.expectEqualStrings("10.0.0.1", parsed.opts.advertise.items[0].ip);
    try std.testing.expectEqual(@as(?u16, null), parsed.opts.advertise.items[0].port);
    try std.testing.expectEqualStrings("10.0.0.2", parsed.opts.advertise.items[1].ip);
    try std.testing.expectEqual(@as(?u16, 19091), parsed.opts.advertise.items[1].port);
}

test "parseArgs trims surrounding whitespace on --seed" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--seed", " 10.0.0.9:19099 " });
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(@as(usize, 1), parsed.opts.seed.items.len);
    try std.testing.expectEqualStrings("10.0.0.9:19099", parsed.opts.seed.items[0]);
}

test "parseArgs treats everything after -- as positional" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // A relpath starting with '-' would otherwise die as an unknown flag;
    // "--" hands it through verbatim.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pin", "--", "-weird.gguf" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(@as(usize, 1), parsed.rest.len);
        try std.testing.expectEqualStrings("-weird.gguf", parsed.rest[0]);
    }
    // -h after -- is a positional, not a help request.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--", "-h", "/mnt" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(@as(usize, 2), parsed.rest.len);
        try std.testing.expectEqualStrings("-h", parsed.rest[0]);
        try std.testing.expectEqualStrings("/mnt", parsed.rest[1]);
    }
    // Flags before -- still parse; a bare -- changes nothing.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pin", "--origin", "/o", "--" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/o", parsed.opts.origin.?);
        try std.testing.expectEqual(@as(usize, 0), parsed.rest.len);
    }
}

test "the inline secret comes from MODELFS_PSK_VALUE and has no flag" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_PSK_VALUE", "env-secret");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("env-secret", parsed.opts.psk_value.?);
    }
    // No argv spelling exists: a secret on the command line is world-readable
    // through /proc/<pid>/cmdline, so the flag is an unknown one.
    try std.testing.expectError(
        error.UnknownFlag,
        parseArgs(gpa, &environ, &.{ "mount", "--psk-value", "flag-secret" }),
    );
    // Combined with an explicit file source on mount, loadPsk would silently
    // prefer the env secret while the operator believed --psk won.
    try std.testing.expectError(
        error.ConflictingPsk,
        parseArgs(gpa, &environ, &.{ "mount", "--psk", "/etc/modelfs.psk" }),
    );
    // status/peers/pin/unpin never load the secret; a shell-wide inline value
    // must not fail them the way the e2e suites pass --psk.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "status", "--psk", "/etc/modelfs.psk" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("env-secret", parsed.opts.psk_value.?);
        try std.testing.expectEqualStrings("/etc/modelfs.psk", parsed.opts.psk_file);
    }
}

test "MODELFS_PSK and MODELFS_PSK_VALUE conflict on mount" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_PSK", "/env/psk");
    try environ.put("MODELFS_PSK_VALUE", "env-secret");
    try std.testing.expectError(error.ConflictingPsk, parseArgs(gpa, &environ, &.{"mount"}));
    // config shares mount's scope: it reports the knobs a mount would run
    // with, so it refuses the same pair instead of printing both sources.
    try std.testing.expectError(error.ConflictingPsk, parseArgs(gpa, &environ, &.{"config"}));
    // Either source alone still applies.
    _ = environ.orderedRemove("MODELFS_PSK_VALUE");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/env/psk", parsed.opts.psk_file);
        try std.testing.expect(parsed.opts.psk_value == null);
    }
}

test "parseArgs refuses whitespace-only path flags on every command" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // A whitespace-only --cache/--origin/--psk is as unusable as an empty
    // one; env values trim to unset, but an explicit flag keeps its refusal
    // instead of reaching config or a later realpath as a usable path.
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "config", "--cache", "  " }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "config", "--origin", " \t\r\n" }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "status", "--psk", " " }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "mount", "--cache=" }));
    // Surrounding whitespace on a real value is not trimmed either: it
    // stays part of the path as typed, so the refusal above is the only
    // whitespace gate, and a real path still parses.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "config", "--cache", "/real/cache" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("/real/cache", parsed.opts.cache);
    }
}

test "parseArgs defaults come from the environ map" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_ORIGIN", "/env/origin");
    try environ.put("MODELFS_ID", "spark-env");
    const parsed = try parseArgs(gpa, &environ, &.{"mount"});
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqualStrings("/env/origin", parsed.opts.origin.?);
    try std.testing.expectEqualStrings("spark-env", parsed.opts.id.?);
}

test "env MODELFS_ID follows the --id mount-only scope" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // Outside mount the ambient id is neither applied nor refused: status
    // never reads it, so a shell-wide MODELFS_ID must not break the command
    // (the explicit flag is rejected there by rejectOutsideMount instead).
    try environ.put("MODELFS_ID", "x\"y");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"status"});
        defer freeParsed(parsed, gpa);
        try std.testing.expect(parsed.opts.id == null);
    }
    // On mount it answers to the same validation gate as the flag.
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{"mount"}));
}

test "embedded version parses as semver" {
    // build_options.version is extracted from build.zig.zon by build.zig;
    // `modelfs version` must only ever print a well-formed release string.
    // Pin the parsed components, not just parse success: a zon edit that
    // swapped major/minor would still parse and still ship a wrong version.
    const v = try std.SemanticVersion.parse(build_options.version);
    // Shipped releases are 0.x.y: a zon edit zeroing major is plausible,
    // zeroing minor would collapse every release onto 0.0.x.
    try std.testing.expect(v.major == 0);
    try std.testing.expect(v.minor > 0);
    var buf: [64]u8 = undefined;
    const printed = try std.fmt.bufPrint(&buf, "{d}.{d}.{d}", .{ v.major, v.minor, v.patch });
    try std.testing.expectEqualStrings(build_options.version, printed);
}

test "loadPsk refuses empty secrets and trims file contents" {
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&db, "modelfs-psk");
    defer sys.deleteTree(std.testing.io, scratch);

    // Group-readable PSK files warn at load; world-readable ones refuse.
    // Tests that must load a secret chmod 0600 after write. The log ceiling
    // still hides the group warning for the 0640 case below.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Inline value passes through interior spaces...
    {
        const psk = try loadPsk(gpa, .{ .psk_value = "inline secret with enough length" });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("inline secret with enough length", psk);
    }
    // ...and surrounding whitespace/newlines, matching the file form, so
    // EnvironmentFile lines and `$(cat psk)`-shaped copies of a file secret
    // produce the same token. bearerOk trims only the received token.
    {
        const psk = try loadPsk(gpa, .{ .psk_value = "  topsecret padded well past the floor  \r\n" });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("topsecret padded well past the floor", psk);
    }
    // ...but an empty or whitespace-only one would authenticate every
    // "Bearer " request (or 401 forever against a trimmed wire token).
    try std.testing.expectError(error.EmptyPsk, loadPsk(gpa, .{ .psk_value = "" }));
    try std.testing.expectError(error.EmptyPsk, loadPsk(gpa, .{ .psk_value = " \t\n" }));
    // Below the floor is refused, not merely warned about: the peer port
    // takes bearer guesses at line rate with no lockout, so a one-word
    // secret is brute-forceable online. The boundary itself loads.
    try std.testing.expectError(error.PskTooShort, loadPsk(gpa, .{ .psk_value = "a" }));
    try std.testing.expectError(error.PskTooShort, loadPsk(gpa, .{ .psk_value = &@as([proto.min_psk_bytes - 1]u8, @splat('k')) }));
    {
        const psk = try loadPsk(gpa, .{ .psk_value = &@as([proto.min_psk_bytes]u8, @splat('k')) });
        defer gpa.free(psk);
        try std.testing.expectEqual(@as(usize, proto.min_psk_bytes), psk.len);
    }
    // The file form is capped at proto.max_psk_bytes; the inline form must
    // match or a huge env value would start the daemon and then fail the
    // peer request head.
    try std.testing.expectError(error.PskTooLarge, loadPsk(gpa, .{ .psk_value = &@as([proto.max_psk_bytes + 1]u8, @splat('k')) }));
    {
        const psk = try loadPsk(gpa, .{ .psk_value = &@as([proto.max_psk_bytes]u8, @splat('k')) });
        defer gpa.free(psk);
        try std.testing.expectEqual(@as(usize, proto.max_psk_bytes), psk.len);
    }
    // Cap is the trimmed token: a max-size secret plus a trailing newline
    // (EnvironmentFile, a copied psk file) is still one legal token.
    {
        const psk = try loadPsk(gpa, .{ .psk_value = &@as([proto.max_psk_bytes]u8, @splat('k')) ++ "\n" });
        defer gpa.free(psk);
        try std.testing.expectEqual(@as(usize, proto.max_psk_bytes), psk.len);
    }

    var zb: [192]u8 = undefined;
    // Missing file: the named error the CLI turns into remediation output.
    {
        var pb: [160]u8 = undefined;
        const absent = try std.mem.print(&pb, "{s}/absent.psk", .{scratch});
        try std.testing.expectError(error.MissingPsk, loadPsk(gpa, .{ .psk_file = absent }));
    }
    // A path that exists but cannot be opened must be reported unreadable,
    // not "missing": the remediation for a missing file would misdiagnose
    // it. A regular file in place of the final directory component makes
    // open fail ENOTDIR deterministically, even under root.
    {
        var pb: [160]u8 = undefined;
        const blocker = try std.mem.print(&pb, "{s}/blocker", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, blocker), "x"));
        var qb: [176]u8 = undefined;
        const behind_blocker = try std.mem.print(&qb, "{s}/x.psk", .{blocker});
        try std.testing.expectError(error.PskUnreadable, loadPsk(gpa, .{ .psk_file = behind_blocker }));
    }
    {
        var pb: [160]u8 = undefined;
        const big_psk = try std.mem.print(&pb, "{s}/big.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, big_psk), &@as([5000]u8, @splat('x'))));
        try std.testing.expectError(error.PskUnreadable, loadPsk(gpa, .{ .psk_file = big_psk }));
    }
    // File contents are trimmed of surrounding whitespace and newline.
    {
        var pb: [160]u8 = undefined;
        const fp = try std.mem.print(&pb, "{s}/trimmed.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "  topsecret padded well past the floor \r\n"));
        try std.testing.expectEqual(@as(i32, 0), sys.c.chmod(try sys.toZ(&zb, fp), 0o600));
        const psk = try loadPsk(gpa, .{ .psk_file = fp });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("topsecret padded well past the floor", psk);
    }
    // A whitespace-only file is an empty secret: refuse it too.
    {
        var pb: [160]u8 = undefined;
        const fp = try std.mem.print(&pb, "{s}/blank.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "\n\t  \n"));
        try std.testing.expectEqual(@as(i32, 0), sys.c.chmod(try sys.toZ(&zb, fp), 0o600));
        try std.testing.expectError(error.EmptyPsk, loadPsk(gpa, .{ .psk_file = fp }));
    }
    // World-readable is a stolen credential waiting to happen: refuse
    // rather than warn. Group-readable still loads (a dedicated group
    // is a valid deployment) and is the warning the log ceiling hides.
    {
        var pb: [160]u8 = undefined;
        const world = try std.mem.print(&pb, "{s}/world.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, world), "secret"));
        try std.testing.expectEqual(@as(i32, 0), sys.c.chmod(try sys.toZ(&zb, world), 0o644));
        try std.testing.expectError(error.PskWorldReadable, loadPsk(gpa, .{ .psk_file = world }));
        const group = try std.mem.print(&pb, "{s}/group.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, group), "secret padded well past the floor"));
        try std.testing.expectEqual(@as(i32, 0), sys.c.chmod(try sys.toZ(&zb, group), 0o640));
        const psk = try loadPsk(gpa, .{ .psk_file = group });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("secret padded well past the floor", psk);
    }
    // A short file secret hits the same floor as the inline form.
    {
        var pb: [160]u8 = undefined;
        const fp = try std.mem.print(&pb, "{s}/short.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "secret"));
        try std.testing.expectEqual(@as(i32, 0), sys.c.chmod(try sys.toZ(&zb, fp), 0o600));
        try std.testing.expectError(error.PskTooShort, loadPsk(gpa, .{ .psk_file = fp }));
    }
}

test "loadPsk file and inline limits agree with newline terminated secrets" {
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&db, "modelfs-psk-limit");
    defer sys.deleteTree(std.testing.io, scratch);
    var pb: [192]u8 = undefined;
    const path = try sys.joinZ(&pb, scratch, "key.psk");

    inline for (.{ proto.max_psk_bytes - 1, proto.max_psk_bytes }) |size| {
        inline for (.{ "", "\n", "\r\n" }) |suffix| {
            const raw = &@as([size]u8, @splat('k')) ++ suffix;
            try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(path, raw));
            const from_file = try loadPsk(gpa, .{ .psk_file = std.mem.span(path) });
            defer gpa.free(from_file);
            const from_env = try loadPsk(gpa, .{ .psk_value = raw });
            defer gpa.free(from_env);
            try std.testing.expectEqualStrings(&@as([size]u8, @splat('k')), from_file);
            try std.testing.expectEqualStrings(from_env, from_file);
        }
    }
    const oversized = &@as([proto.max_psk_bytes + 1]u8, @splat('k'));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(path, oversized));
    try std.testing.expectError(error.PskTooLarge, loadPsk(gpa, .{ .psk_file = std.mem.span(path) }));
    try std.testing.expectError(error.PskTooLarge, loadPsk(gpa, .{ .psk_value = oversized }));
}

test "loadPsk refuses line breaks but rides every other byte header-safe" {
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const scratch = try sys.scratchDir(&db, "modelfs-psk-frame");
    defer sys.deleteTree(std.testing.io, scratch);
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // sendRequest embeds the secret verbatim in one HTTP header line; an
    // interior CR/LF splits the head there, so both nodes' fetches 401
    // forever while reads silently fall back to NFS. Refused at load, for
    // the inline value...
    try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_value = "ab\rcd padded well past the floor ok" }));
    try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_value = "ab\ncd padded well past the floor ok" }));
    try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_value = "a\r\nb padded well past the floor ok" }));
    // ...and for the file form (surrounding breaks are trim, not content).
    var zb: [192]u8 = undefined;
    {
        var pb: [160]u8 = undefined;
        const fp = try std.mem.print(&pb, "{s}/wrapped.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "first part padded\r\nsecond part padded\n"));
        try std.testing.expectEqual(@as(i32, 0), sys.c.chmod(try sys.toZ(&zb, fp), 0o600));
        try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_file = fp }));
    }
    // Everything else survives verbatim: spaces and tabs (both sides trim
    // only the token's ends), high bytes, and multi-byte UTF-8 spellings of
    // the same secret ride the slice-based head parser byte-exact.
    {
        const psk = try loadPsk(gpa, .{ .psk_value = "ke\u{e9}y \ttw\xfeice padded well past the floor" });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("ke\xc3\xa9y \ttw\xfeice padded well past the floor", psk);
    }
}

test "disableCoreDumps zeros RLIMIT_CORE" {
    try disableCoreDumps();
    const lim = std.posix.getrlimit(.CORE) catch return error.SkipZigTest;
    try std.testing.expectEqual(@as(std.posix.rlim_t, 0), lim.cur);
    try std.testing.expectEqual(@as(std.posix.rlim_t, 0), lim.max);
}

test "scrubPskEnv X-fills MODELFS_PSK_VALUE in place" {
    // The entry must keep its '=': std's Environ.scan slices the value as
    // entry[key_end + 1 .. nul], and a keyless '='-less entry (start > end)
    // panics the first std.log of the process. Children therefore inherit
    // the known knob with a meaningless value instead of the secret.
    try std.testing.expectEqual(@as(c_int, 0), sys.c.setenv("MODELFS_PSK_VALUE", "inline-secret", 1));
    try std.testing.expect(sys.c.getenv("MODELFS_PSK_VALUE") != null);
    scrubPskEnv();
    const scrubbed = sys.c.getenv("MODELFS_PSK_VALUE") orelse return error.TestUnexpectedValue;
    // getenv returns the value past the '=': X-filled, exactly as long as
    // the secret was, entry (and its '=') otherwise intact.
    const scrubbed_str = std.mem.span(scrubbed);
    try std.testing.expectEqual(@as(usize, "inline-secret".len), scrubbed_str.len);
    try std.testing.expect(std.mem.allEqual(u8, scrubbed_str, 'X'));
}

test "buildSeeds passes numeric ips through and resolves names" {
    const gpa = std.testing.allocator;
    // Numeric form: the common case, untouched, nothing owned.
    {
        var sl = try buildSeeds(gpa, &.{"127.0.0.1:19099"});
        defer sl.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), sl.addrs.items.len);
        try std.testing.expectEqualStrings("127.0.0.1", sl.addrs.items[0].ip);
        try std.testing.expectEqual(@as(u16, 19099), sl.addrs.items[0].port);
        try std.testing.expectEqual(@as(usize, 0), sl.owned_ips.items.len);
    }
    // Name form: documented "--seed HOST[:PORT]". Resolved here (localhost
    // via /etc/holds no-network hosts file) and owned by the list.
    {
        var sl = try buildSeeds(gpa, &.{"localhost"});
        defer sl.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), sl.addrs.items.len);
        try std.testing.expectEqualStrings("127.0.0.1", sl.addrs.items[0].ip);
        try std.testing.expectEqual(@as(u16, proto.default_port), sl.addrs.items[0].port);
        try std.testing.expectEqual(@as(usize, 1), sl.owned_ips.items.len);
    }
    // Malformed specs keep parseArgs' named failure path (port overflow
    // surfaces as the underlying parse error, as proto.parseHostPort has always
    // propagated it).
    try std.testing.expectError(error.Overflow, buildSeeds(gpa, &.{"h:70000"}));
    // parseArgs already refuses these; buildSeeds is the mount-time backstop
    // for a hostname that resolved to the unspecified address.
    try std.testing.expectError(error.SeedUndialable, buildSeeds(gpa, &.{"0.0.0.0"}));
    try std.testing.expectError(error.SeedUndialable, buildSeeds(gpa, &.{"255.255.255.255:19099"}));
}

test "buildSeeds releases resolved ips on allocation failure" {
    const Runner = struct {
        fn run(gpa: std.mem.Allocator) !void {
            const specs = [_][]const u8{"127.0.0.1:19099"} ++ @as([12][]const u8, @splat("localhost:19098"));
            var seeds = try buildSeeds(gpa, &specs);
            defer seeds.deinit(gpa);
            try std.testing.expectEqual(specs.len, seeds.addrs.items.len);
            try std.testing.expectEqual(@as(usize, 12), seeds.owned_ips.items.len);
            for (seeds.addrs.items, 0..) |addr, i| {
                try std.testing.expectEqualStrings("127.0.0.1", addr.ip);
                try std.testing.expectEqual(@as(u16, if (i == 0) 19099 else 19098), addr.port);
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{});
}

test "leaseAddrs preserves explicit default ports regardless of flag order" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    const cases = [_][]const []const u8{
        &.{ "mount", "--listen", "19091", "--advertise", "127.0.0.1:18080,127.0.0.2,127.0.0.3:19090" },
        &.{ "mount", "--advertise", "127.0.0.3:19090,127.0.0.2,127.0.0.1:18080", "--listen", "19091" },
        &.{ "mount", "--advertise", "127.0.0.1:18080,127.0.0.2,127.0.0.3:19090" },
    };
    for (cases) |args| {
        const parsed = try parseArgs(gpa, &environ, args);
        defer freeParsed(parsed, gpa);
        const eff_port = parsed.opts.listen_port orelse proto.default_port;
        var addrs = try discover.leaseAddrs(gpa, parsed.opts.advertise.items, &.{}, eff_port);
        defer addrs.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 3), addrs.items.len);
        try std.testing.expectEqualStrings("127.0.0.1", addrs.items[0].ip);
        try std.testing.expectEqual(@as(u16, 18080), addrs.items[0].port);
        try std.testing.expectEqualStrings("127.0.0.2", addrs.items[1].ip);
        try std.testing.expectEqual(eff_port, addrs.items[1].port);
        try std.testing.expectEqualStrings("127.0.0.3", addrs.items[2].ip);
        try std.testing.expectEqual(@as(u16, 19090), addrs.items[2].port);
    }
}

test "leaseAddrs follows --listen and falls back to loopback" {
    const gpa = std.testing.allocator;

    {
        var opts = Opts{};
        opts.listen_port = 19091;
        try opts.advertise.append(gpa, .{ .ip = "10.0.0.1" });
        try opts.advertise.append(gpa, .{ .ip = "10.0.0.2", .port = 19090 });
        defer opts.advertise.deinit(gpa);
        var addrs = try discover.leaseAddrs(gpa, opts.advertise.items, &.{}, 19091);
        defer addrs.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 2), addrs.items.len);
        try std.testing.expectEqual(@as(u16, 19091), addrs.items[0].port);
        try std.testing.expectEqual(@as(u16, 19090), addrs.items[1].port);
    }
    // --advertise order is canonicalized the same way: 10.0.0.1 before
    // 10.0.0.2 regardless of flag order.
    {
        var opts = Opts{};
        opts.listen_port = 19091;
        try opts.advertise.append(gpa, .{ .ip = "10.0.0.2", .port = 19090 });
        try opts.advertise.append(gpa, .{ .ip = "10.0.0.1" });
        defer opts.advertise.deinit(gpa);
        var addrs = try discover.leaseAddrs(gpa, opts.advertise.items, &.{}, 19091);
        defer addrs.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 2), addrs.items.len);
        try std.testing.expectEqualStrings("10.0.0.1", addrs.items[0].ip);
        try std.testing.expectEqual(@as(u16, 19091), addrs.items[0].port);
        try std.testing.expectEqualStrings("10.0.0.2", addrs.items[1].ip);
        try std.testing.expectEqual(@as(u16, 19090), addrs.items[1].port);
    }
    // --advertise replaces auto-detect: local IPs must not also be published.
    {
        var opts = Opts{};
        try opts.advertise.append(gpa, .{ .ip = "10.0.0.9", .port = 18080 });
        defer opts.advertise.deinit(gpa);
        const local = [_][]const u8{ "192.168.1.5", "10.1.1.5" };
        var addrs = try discover.leaseAddrs(gpa, opts.advertise.items, &local, 18080);
        defer addrs.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), addrs.items.len);
        try std.testing.expectEqualStrings("10.0.0.9", addrs.items[0].ip);
    }
    // Without --advertise, every advertised local IP publishes with the
    // effective listening port, sorted by ip so getifaddrs order cannot
    // decide the lease document.
    {
        const local = [_][]const u8{ "192.168.1.5", "10.1.1.5" };
        var addrs = try discover.leaseAddrs(gpa, &.{}, &local, 18080);
        defer addrs.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 2), addrs.items.len);
        try std.testing.expectEqualStrings("10.1.1.5", addrs.items[0].ip);
        try std.testing.expectEqual(@as(u16, 18080), addrs.items[0].port);
        try std.testing.expectEqualStrings("192.168.1.5", addrs.items[1].ip);
        try std.testing.expectEqual(@as(u16, 18080), addrs.items[1].port);
    }
    // No addresses at all: loopback keeps the node visible on localhost.
    {
        var addrs = try discover.leaseAddrs(gpa, &.{}, &.{}, 19095);
        defer addrs.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), addrs.items.len);
        try std.testing.expectEqualStrings("127.0.0.1", addrs.items[0].ip);
        try std.testing.expectEqual(@as(u16, 19095), addrs.items[0].port);
    }
}

fn lastStdErrLine(bytes: []const u8) []const u8 {
    const trimmed = std.mem.trimEnd(u8, bytes, "\n");
    const nl = std.mem.findScalarLast(u8, trimmed, '\n');
    return if (nl) |i| trimmed[i + 1 ..] else trimmed;
}

test "cli schema is the clispec document and ignores the token" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    const sentinel = "SENTINEL_HF_9f3c1e";
    try env.put("HF_TOKEN", sentinel);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stdout = &out;
    captured_stderr = &err;
    defer captured_stdout = null;
    defer captured_stderr = null;
    clispec.tty_override = null;

    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{"schema"}, null));
    try std.testing.expect(std.mem.find(u8, out.items, sentinel) == null);
    try std.testing.expect(std.mem.find(u8, err.items, sentinel) == null);
    try std.testing.expect(std.mem.find(u8, out.items, "HF_TOKEN") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "--token") == null);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.items, .{});
        defer parsed.deinit();
        const root = parsed.value.object;
        try std.testing.expectEqualStrings("0.4", root.get("clispec").?.string);
        try std.testing.expectEqualStrings("modelfs", root.get("name").?.string);
        try std.testing.expectEqualStrings(build_options.version, root.get("version").?.string);
        try std.testing.expectEqualStrings("text", root.get("output").?.object.get("tty").?.string);
        try std.testing.expectEqualStrings("json", root.get("output").?.object.get("piped").?.string);
        try std.testing.expect(root.get("commands").?.array.items.len >= 1);
        try std.testing.expect(root.get("errors").?.array.items.len >= 1);
        var saw = false;
        for (root.get("global_args").?.array.items) |arg| {
            if (!std.mem.eql(u8, arg.object.get("name").?.string, "--output")) continue;
            saw = true;
            try std.testing.expectEqualStrings("-o", arg.object.get("short").?.string);
            try std.testing.expectEqualStrings("auto", arg.object.get("default").?.string);
        }
        try std.testing.expect(saw);
        var saw_usage = false;
        for (root.get("errors").?.array.items) |e| {
            if (!std.mem.eql(u8, e.object.get("kind").?.string, "usage")) continue;
            saw_usage = true;
            try std.testing.expectEqual(@as(i64, 2), e.object.get("exit_code").?.integer);
        }
        try std.testing.expect(saw_usage);
    }
    const full = try gpa.dupe(u8, out.items);
    defer gpa.free(full);

    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "text", "schema" }, null));
    try std.testing.expectEqualStrings(full, out.items);

    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "schema", "status" }, null));
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.items, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("0.4", parsed.value.object.get("clispec").?.string);
        try std.testing.expectEqual(@as(usize, 1), parsed.value.object.get("commands").?.array.items.len);
        try std.testing.expectEqualStrings("status", parsed.value.object.get("commands").?.array.items[0].object.get("name").?.string);
    }

    out.clearRetainingCapacity();
    err.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 2), try cli(io, gpa, &env, &.{ "-o", "json", "schema", "nope" }, null));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, lastStdErrLine(err.items), .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("usage", parsed.value.object.get("error").?.object.get("kind").?.string);
    }
}

test "cli status and peers follow -o and the terminal" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    clispec.tty_override = null;
    defer clispec.tty_override = null;

    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-cli-status");
    defer sys.deleteTree(io, cache_d);
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-cli-peers");
    defer sys.deleteTree(io, origin_d);

    var zbuf: [256]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/{s}", .{ cache_d, store_mod.status_file });
    var live_buf: [160]u8 = undefined;
    const live_doc = try std.mem.print(&live_buf, "{{\"id\":\"me\",\"pid\":{d},\"uptime_s\":1,\"peers\":0,\"stats\":{{}}}}\n", .{sys.pidSelf()});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), live_doc));

    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));
    const lease_fp = try std.mem.print(&pbuf, "{s}/spark.json", .{cluster_d});
    const lease = "{\"id\":\"spark\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.9\",\"port\":18081,\"mbps\":0},{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":1}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, lease_fp), lease));

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;

    const cache_args = [_][]const u8{ "status", "--cache", cache_d };
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "json", "status", "--cache", cache_d }, null));
    try std.testing.expectEqualStrings(live_doc, out.items);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.items, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("me", parsed.value.object.get("id").?.string);
        try std.testing.expect(parsed.value.object.get("items") == null);
    }

    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "text", "status", "--cache", cache_d }, null));
    try std.testing.expect(std.mem.startsWith(u8, out.items, "field"));
    try std.testing.expect(std.mem.find(u8, out.items, "me") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "\"id\"") == null);
    if (std.json.parseFromSlice(std.json.Value, gpa, out.items, .{})) |parsed| {
        defer parsed.deinit();
        return error.TextModeWasJson;
    } else |_| {}

    out.clearRetainingCapacity();
    clispec.tty_override = true;
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &cache_args, null));
    try std.testing.expect(std.mem.startsWith(u8, out.items, "field"));
    out.clearRetainingCapacity();
    clispec.tty_override = false;
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &cache_args, null));
    try std.testing.expectEqualStrings(live_doc, out.items);
    out.clearRetainingCapacity();
    clispec.tty_override = true;
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "json", "status", "--cache", cache_d }, null));
    try std.testing.expectEqualStrings(live_doc, out.items);
    clispec.tty_override = null;

    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "json", "peers", "--origin", origin_d }, null));
    var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, out.items, "\n"), '\n');
    const peer_line = lines.next() orelse return error.MissingPeer;
    try std.testing.expect(lines.next() == null);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, peer_line, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("spark", parsed.value.object.get("id").?.string);
        try std.testing.expect(parsed.value.object.get("live").?.bool);
        const addrs = parsed.value.object.get("addrs").?.array;
        try std.testing.expectEqual(@as(usize, 2), addrs.items.len);
        try std.testing.expectEqualStrings("10.0.0.1", addrs.items[0].object.get("ip").?.string);
    }

    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "text", "peers", "--origin", origin_d }, null));
    try std.testing.expect(std.mem.startsWith(u8, out.items, "id"));
    try std.testing.expect(std.mem.find(u8, out.items, "live") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "10.0.0.1:18080") != null);
    try std.testing.expect(std.mem.find(u8, out.items, "{\"id\"") == null);

    var empty_b: [128]u8 = undefined;
    const empty_origin = try sys.scratchDir(&empty_b, "modelfs-cli-peers-empty");
    defer sys.deleteTree(io, empty_origin);
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "json", "peers", "--origin", empty_origin }, null));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "cli pin reports changed and dupes --all is one json aggregate" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    clispec.tty_override = null;
    defer clispec.tty_override = null;

    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-cli-pin");
    defer sys.deleteTree(io, origin_d);
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-cli-pin-cache");
    defer sys.deleteTree(io, cache_d);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;

    const pin_args = [_][]const u8{ "-o", "json", "pin", "a.bin", "--origin", origin_d, "--cache", cache_d };
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &pin_args, null));
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.items, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("a.bin", parsed.value.object.get("path").?.string);
        try std.testing.expect(parsed.value.object.get("pinned").?.bool);
        try std.testing.expect(parsed.value.object.get("changed").?.bool);
    }
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &pin_args, null));
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.items, .{});
        defer parsed.deinit();
        try std.testing.expect(parsed.value.object.get("pinned").?.bool);
        try std.testing.expect(!parsed.value.object.get("changed").?.bool);
    }
    out.clearRetainingCapacity();
    const unpin_args = [_][]const u8{ "-o", "json", "unpin", "a.bin", "--origin", origin_d, "--cache", cache_d };
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &unpin_args, null));
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.items, .{});
        defer parsed.deinit();
        try std.testing.expect(!parsed.value.object.get("pinned").?.bool);
        try std.testing.expect(parsed.value.object.get("changed").?.bool);
    }
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &unpin_args, null));
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.items, .{});
        defer parsed.deinit();
        try std.testing.expect(!parsed.value.object.get("changed").?.bool);
    }

    const h0: [piece.digest_len]u8 = @splat(0x11);
    const h1: [piece.digest_len]u8 = @splat(0x22);
    const h2: [piece.digest_len]u8 = @splat(0x33);
    var a_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h0 },
        .{ .idx = 1, .hash = h1 },
    };
    var c_entries = [_]piece.ManifestEntry{
        .{ .idx = 0, .hash = h2 },
        .{ .idx = 1, .hash = h1 },
    };
    try writeManifestForTest(gpa, origin_d, "a.bin", 16, 32, &a_entries);
    try writeManifestForTest(gpa, origin_d, "b.bin", 16, 32, &a_entries);
    try writeManifestForTest(gpa, origin_d, "c.bin", 16, 32, &c_entries);
    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "json", "dupes", "--all", "--origin", origin_d }, null));
    var agg_lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, out.items, "\n"), '\n');
    const agg = agg_lines.next() orelse return error.MissingAggregate;
    try std.testing.expect(agg_lines.next() == null);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, agg, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("manifests").?.integer);
        try std.testing.expectEqual(@as(i64, 6), parsed.value.object.get("pieces").?.integer);
        try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("identical_pairs").?.integer);
        try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("shared_pairs").?.integer);
    }

    out.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 0), try cli(io, gpa, &env, &.{ "-o", "json", "dupes", "a.bin", "b.bin", "--origin", origin_d }, null));
    var n_lines: usize = 0;
    var recs = std.mem.splitScalar(u8, std.mem.trimEnd(u8, out.items, "\n"), '\n');
    while (recs.next()) |line| {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, line, .{});
        defer parsed.deinit();
        n_lines += 1;
        if (n_lines == 3) try std.testing.expect(parsed.value.object.get("left") != null);
    }
    try std.testing.expectEqual(@as(usize, 3), n_lines);
}

test "cli json mode reports usage as the last stderr line" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    clispec.tty_override = false;
    defer clispec.tty_override = null;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stdout = &out;
    captured_stderr = &err;
    defer captured_stdout = null;
    defer captured_stderr = null;

    try std.testing.expectEqual(@as(u8, 2), try cli(io, gpa, &env, &.{ "-o", "json", "nope" }, null));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, lastStdErrLine(err.items), .{});
        defer parsed.deinit();
        const body = parsed.value.object.get("error").?.object;
        try std.testing.expectEqualStrings("usage", body.get("kind").?.string);
        try std.testing.expect(body.get("message").?.string.len > 0);
        try std.testing.expect(body.get("hint") != null);
    }
    // A bad flag value is the same usage channel as an unknown command:
    // JSON mode must still leave one error object as the last stderr line,
    // and stdout must stay empty so a pipe cannot parse the refusal as data.
    out.clearRetainingCapacity();
    err.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 2), try cli(io, gpa, &env, &.{ "-o", "json", "mount", "--piece", "nope" }, null));
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, lastStdErrLine(err.items), .{});
        defer parsed.deinit();
        const body = parsed.value.object.get("error").?.object;
        try std.testing.expectEqualStrings("usage", body.get("kind").?.string);
        try std.testing.expect(std.mem.find(u8, body.get("message").?.string, "--piece") != null);
        try std.testing.expect(body.get("hint") != null);
    }
}

test "json error encoding refuses invalid UTF-8 argv bytes" {
    const gpa = std.testing.allocator;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;
    // A raw 0xFF command word (non-UTF-8 argv) reaches diagKind verbatim;
    // Stringify would copy it into the JSON document, which strict parsers
    // reject as undecodable. The emitter must fall back instead.
    writeErrorJson("usage", "unknown command \"bad\xff\"", "see 'modelfs help'");
    try std.testing.expectEqualStrings("{\"error\":{\"kind\":\"failed\",\"message\":\"failed to encode error\"}}\n", err.items);
    err.clearRetainingCapacity();
    // Valid UTF-8 (including astral) still encodes as the named message.
    writeErrorJson("usage", "unknown command \"caf\u{e9}\u{1f600}\"", "");
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, std.mem.trimEnd(u8, err.items, "\n"), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("usage", parsed.value.object.get("error").?.object.get("kind").?.string);
    try std.testing.expect(std.unicode.utf8ValidateSlice(err.items));
}

test "countManifestPairs matches pairwise manifestOverlapPrepared across edge cases" {
    const gpa = std.testing.allocator;
    const h0: [piece.digest_len]u8 = @splat(0x11);
    const h1: [piece.digest_len]u8 = @splat(0x22);
    const h2: [piece.digest_len]u8 = @splat(0x33);
    const h3: [piece.digest_len]u8 = @splat(0x44);

    var e_full_a = [_]piece.ManifestEntry{ .{ .idx = 0, .hash = h0 }, .{ .idx = 1, .hash = h1 } };
    var e_full_b = [_]piece.ManifestEntry{ .{ .idx = 0, .hash = h0 }, .{ .idx = 1, .hash = h1 } };
    var e_shifted = [_]piece.ManifestEntry{ .{ .idx = 0, .hash = h1 }, .{ .idx = 1, .hash = h0 } };
    var e_partial_a = [_]piece.ManifestEntry{.{ .idx = 0, .hash = h2 }};
    var e_partial_b = [_]piece.ManifestEntry{.{ .idx = 0, .hash = h2 }};
    var e_dup_self = [_]piece.ManifestEntry{ .{ .idx = 0, .hash = h3 }, .{ .idx = 1, .hash = h3 } };
    var e_other_grid = [_]piece.ManifestEntry{.{ .idx = 0, .hash = h0 }};

    const manifests = [_]piece.Manifest{
        .{ .piece_size = 16, .file_size = 32, .entries = &e_full_a },
        .{ .piece_size = 16, .file_size = 32, .entries = &e_full_b },
        .{ .piece_size = 16, .file_size = 32, .entries = &e_shifted },
        // Partial manifests (1 of 2 pieces): share h2, NOT identical.
        .{ .piece_size = 16, .file_size = 32, .entries = &e_partial_a },
        .{ .piece_size = 16, .file_size = 32, .entries = &e_partial_b },
        // Repeated digest inside one manifest: shares with nobody else.
        .{ .piece_size = 16, .file_size = 32, .entries = &e_dup_self },
        // Different piece grid sharing h0 with full_a/full_b/shifted.
        .{ .piece_size = 32, .file_size = 32, .entries = &e_other_grid },
    };

    var total: u64 = 0;
    var sorted_list: [manifests.len][]piece.ManifestEntry = undefined;
    for (manifests, 0..) |m, i| {
        total += m.entries.len;
        sorted_list[i] = try piece.digestSorted(gpa, m.entries);
    }
    defer for (sorted_list) |s| gpa.free(s);

    var ref_identical: u64 = 0;
    var ref_shared: u64 = 0;
    for (manifests, 0..) |a, ai| {
        for (manifests[ai + 1 ..], 0..) |b, bj| {
            const ov = piece.manifestOverlapPrepared(a, b, sorted_list[ai], sorted_list[ai + 1 + bj]);
            if (ov.identical) ref_identical += 1;
            if (ov.shared > 0) ref_shared += 1;
        }
    }

    const got = try countManifestPairs(gpa, &manifests, total);
    try std.testing.expectEqual(ref_identical, got.identical_pairs);
    try std.testing.expectEqual(ref_shared, got.shared_pairs);
}

test "countManifestPairs deduplicates repeated manifest runs alongside unrelated manifests" {
    const gpa = std.testing.allocator;
    // 4 manifests sharing 8 base digests (run length 4 >= 3 repeated 8 times),
    // plus a subset of 3 sharing an extra digest, plus 1 unrelated manifest
    // keeping seen_pairs.count() strictly below max_pairs throughout the scan.
    var shared_digests: [9][piece.digest_len]u8 = undefined;
    for (&shared_digests, 0..) |*d, i| d.* = @splat(@as(u8, @intCast(0x20 + i)));
    const uniq_a: [piece.digest_len]u8 = @splat(0xA1);
    const uniq_b: [piece.digest_len]u8 = @splat(0xB2);

    var e0: [8]piece.ManifestEntry = undefined;
    var e1: [8]piece.ManifestEntry = undefined;
    var e2: [9]piece.ManifestEntry = undefined;
    var e3: [9]piece.ManifestEntry = undefined;
    for (0..8) |i| {
        const idx: u32 = @intCast(i);
        e0[i] = .{ .idx = idx, .hash = shared_digests[i] };
        e1[i] = .{ .idx = idx, .hash = shared_digests[i] };
        e2[i] = .{ .idx = idx, .hash = shared_digests[i] };
        e3[i] = .{ .idx = idx, .hash = shared_digests[i] };
    }
    e2[8] = .{ .idx = 8, .hash = shared_digests[8] };
    e3[8] = .{ .idx = 8, .hash = shared_digests[8] };
    var e4 = [_]piece.ManifestEntry{ .{ .idx = 0, .hash = shared_digests[8] }, .{ .idx = 1, .hash = uniq_a } };
    var e5 = [_]piece.ManifestEntry{ .{ .idx = 0, .hash = uniq_b }, .{ .idx = 1, .hash = uniq_b } };

    const manifests = [_]piece.Manifest{
        .{ .piece_size = 16, .file_size = 128, .entries = &e0 },
        .{ .piece_size = 16, .file_size = 128, .entries = &e1 },
        .{ .piece_size = 16, .file_size = 144, .entries = &e2 },
        .{ .piece_size = 16, .file_size = 144, .entries = &e3 },
        .{ .piece_size = 16, .file_size = 32, .entries = &e4 },
        .{ .piece_size = 16, .file_size = 32, .entries = &e5 },
    };
    var total: u64 = 0;
    for (manifests) |m| total += m.entries.len;

    // Identical: (0,1) and (2,3) -> 2 pairs.
    // Shared: all 6 pairs among {0,1,2,3}, plus (2,4) and (3,4) via digest[8] -> 8 pairs;
    // manifest 5 is unrelated so total shared_pairs (8) < max_pairs (15).
    const got = try countManifestPairs(gpa, &manifests, total);
    try std.testing.expectEqual(@as(u64, 2), got.identical_pairs);
    try std.testing.expectEqual(@as(u64, 8), got.shared_pairs);
}

test "listenPort and parsePercent reject leading plus and underscores" {
    try std.testing.expectError(error.InvalidCharacter, listenPort("+18080"));
    try std.testing.expectError(error.InvalidCharacter, listenPort("18_080"));
    try std.testing.expectError(error.InvalidCharacter, listenPort("127.0.0.1:+18080"));
    try std.testing.expectError(error.InvalidCharacter, listenPort("127.0.0.1:18_080"));
    try std.testing.expectError(error.BadWatermark, parsePercent("--brun", "+50"));
    try std.testing.expectError(error.BadWatermark, parsePercent("--brun", "5_0"));
}
