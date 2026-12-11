//! CLI entry point: arg parsing, command dispatch, and mount wiring into State.init / fuse_fs.run.
const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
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
const httpfetch = @import("httpfetch.zig");
const update_mod = @import("update.zig");
const clispec = @import("clispec.zig");
const c = @import("c.zig").c;

/// Runtime log ceiling set by MODELFS_LOG/--log in parseArgs (default info).
var active_log_level: std.log.Level = .info;

pub const std_options: std.Options = .{
    // Keep compile-time gate open so active_log_level controls verbosity at runtime.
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
    \\                        or after it; the last one wins. -o also accepts
    \\                        the attached forms -oFORMAT and -o=FORMAT.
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
    \\named line on stderr; an unknown command or help topic names the
    \\closest one.
    \\In JSON mode that line is {{"error":{{"kind","message","hint"}}}} and it
    \\is the last line on stderr. Other failures exit 1 (kind failed).
    \\Help, version, and command results print on stdout.
    \\
    \\Env: MODELFS_ORIGIN MODELFS_CACHE MODELFS_PSK MODELFS_PSK_VALUE
    \\MODELFS_ID (mount and config, like --id) MODELFS_LOG set the same values
    \\as their flags; an explicit flag wins. MODELFS_PSK_VALUE cannot be
    \\combined with --psk or MODELFS_PSK on mount or config. Every MODELFS_* value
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

/// `init` is null in tests; mount and handover require a real process Init.
fn cli(
    io: std.Io,
    gpa: std.mem.Allocator,
    environ: *const std.process.Environ.Map,
    args: []const []const u8,
    init: ?*const std.process.Init,
) !u8 {
    clispec.bindIo(io);
    // Enable auto error mode upfront so bare invocations and bad leading -o emit JSON when piped.
    clispec.setErrorMode(.auto);
    defer clispec.errors_as_json = false;
    if (args.len == 0) {
        // Use the standard one-line usage channel instead of dumping full help.
        diagUsage("missing command (want {s})\n", .{commandList()});
        return 2;
    }
    const peeled = peelOutput(args) catch return 2;
    clispec.setErrorMode(peeled.output);
    if (peeled.args.len == 0) {
        diagUsage("missing command (want {s})\n", .{commandList()});
        return 2;
    }
    // Handle bare global help/version forms at argv[0]; allow extra global flags (e.g. `version --help`).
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
            if (isHelpTok(peeled.args[0])) {
                if (metaUnknownTopic(peeled.args)) |topic| {
                    const shown = proto.displayName(topic);
                    if (closestCommand(topic)) |near| {
                        diagUsage("unknown help topic \"{s}\" (did you mean {s}? see 'modelfs help')\n", .{ shown, near });
                    } else {
                        diagUsage("unknown help topic \"{s}\" (see 'modelfs help')\n", .{shown});
                    }
                } else {
                    diagUsage("help takes at most one command (see 'modelfs help')\n", .{});
                }
            } else {
                diagUsage("version takes no arguments (see 'modelfs help')\n", .{});
            }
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
        // Usage errors (already reported by parseArgs) exit 2; OOM exits 1 so monitors do not treat it as bad flags.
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
    // Enforce exact positional counts per command; never silently drop extras.
    switch (parsed.cmd) {
        .mount => {
            if (parsed.rest.len != 1) {
                diagUsage("mount takes exactly one directory argument (see 'modelfs help')\n", .{});
                return 2;
            }
            const real = init orelse {
                diagFailed("modelfs: mount is only available from a running process\n", .{});
                return 1;
            };
            return cmdMount(real.*, opts, parsed.rest[0]);
        },
        .status => {
            if (parsed.rest.len != 0) {
                diagUsage("status takes no arguments (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdStatus(io, gpa, opts);
        },
        .peers => {
            if (parsed.rest.len != 0) {
                diagUsage("peers takes no arguments (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdPeers(io, gpa, opts);
        },
        .pin, .unpin => {
            if (parsed.rest.len != 1) {
                diagUsage("{s} takes exactly one path relative to the mount (see 'modelfs help')\n", .{parsed.cmd.name()});
                return 2;
            }
            return cmdPin(io, gpa, opts, parsed.rest[0], parsed.cmd == .pin);
        },
        .pins => {
            if (parsed.rest.len != 0) {
                diagUsage("pins takes no arguments (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdPins(io, gpa, opts);
        },
        .verify => {
            if (parsed.rest.len != 1) {
                diagUsage("verify takes exactly one path relative to the mount (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdVerify(io, gpa, opts, parsed.rest[0]);
        },
        .dupes => {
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
        },
        .pull => {
            if (parsed.rest.len != 1) {
                diagUsage("pull takes exactly one owner/repo (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdPull(io, gpa, environ, opts, parsed.rest[0]);
        },
        .update => {
            if (parsed.rest.len != 0) {
                diagUsage("update takes no arguments (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdUpdate(io, gpa, environ, opts);
        },
        .config => {
            if (parsed.rest.len != 0) {
                diagUsage("config takes no arguments (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdConfig(io, gpa, opts);
        },
        .schema => {
            if (parsed.rest.len > 1) {
                diagUsage("schema takes at most one command path (see 'modelfs help')\n", .{});
                return 2;
            }
            return cmdSchema(io, gpa, if (parsed.rest.len == 1) parsed.rest[0] else null);
        },
    }
}

fn outputModeOrDiag(raw: []const u8) !clispec.Output {
    return clispec.parseOutput(raw) orelse {
        diagUsage("--output must be auto, text, or json (got {s})\n", .{raw});
        return error.BadOutput;
    };
}

/// `-o` / `--output` before the command. Later copies inside parseArgs win.
fn peelOutput(args: []const []const u8) !struct { output: clispec.Output, args: []const []const u8 } {
    var output: clispec.Output = .auto;
    var i: usize = 0;
    while (i < args.len) {
        const a = args[i];
        var raw: []const u8 = undefined;
        var advance: usize = 1;
        if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--output")) {
            if (i + 1 >= args.len) {
                diagUsage("{s} needs a value (see 'modelfs help')\n", .{a});
                return error.MissingValue;
            }
            raw = args[i + 1];
            advance = 2;
        } else if (std.mem.startsWith(u8, a, "-o=")) {
            raw = a["-o=".len..];
        } else if (std.mem.startsWith(u8, a, "-o") and a.len > 2) {
            raw = a[2..];
        } else {
            const split = splitFlag(a);
            if (!std.mem.eql(u8, split.name, "--output")) break;
            raw = split.value orelse "";
        }
        output = try outputModeOrDiag(raw);
        clispec.setErrorMode(output);
        i += advance;
    }
    return .{ .output = output, .args = args[i..] };
}

/// Writes data output to stdout (diagnostics stay on stderr). Returns false
/// on WriteFailed (e.g. closed pipe with ignored SIGPIPE, ENOSPC, EIO) so
/// callers exit 1 instead of reporting success on lost output.
fn writeOut(io: std.Io, bytes: []const u8) bool {
    // In tests, stdout is the runner's IPC channel (--listen=-); capture via captured_stdout.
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

/// Writes one operator line to stderr (512B stack buffer, unformatted fallback
/// if longer; routed to `captured_stderr` in tests, ignoring append failure).
fn printErr(comptime fmt: []const u8, args: anytype) void {
    diagKind(.failed, "", fmt, args);
}

/// Error kind: alias of the single closed set in `src/clispec.zig` so the
/// JSON wire name and the `schema` document cannot drift apart. Exit codes
/// stay at the `cli` dispatch / command returns (`ErrorKind.exitCode`).
const DiagKind = clispec.ErrorKind;
/// Emits a text line or single JSON error object (last stderr line) to stderr,
/// or to `captured_stderr` under test.
fn diagKind(kind: DiagKind, hint: []const u8, comptime fmt: []const u8, args: anytype) void {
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
    emitStderr(line);
}

fn diagUsage(comptime fmt: []const u8, args: anytype) void {
    diagKind(.usage, "see 'modelfs help'", fmt, args);
}

fn diagFailed(comptime fmt: []const u8, args: anytype) void {
    diagKind(.failed, "", fmt, args);
}

/// Failure diagnostic carrying a separate `hint` field in JSON mode (text mode folds it in).
fn diagFailedHint(hint: []const u8, comptime fmt: []const u8, args: anytype) void {
    diagKind(.failed, hint, fmt, args);
}

/// True when `message` is valid UTF-8 for std.json (Stringify copies invalid
/// bytes verbatim; callers fall back to a fixed error string otherwise).
fn jsonMessageClean(message: []const u8) bool {
    return std.unicode.utf8ValidateSlice(message);
}

const error_json_fallback = "{\"error\":{\"kind\":\"failed\",\"message\":\"failed to encode error\"}}\n";

fn emitStderr(bytes: []const u8) void {
    if (builtin.is_test) {
        if (captured_stderr) |b| b.appendSlice(std.testing.allocator, bytes) catch {};
        return;
    }
    std.debug.print("{s}", .{bytes});
}

fn writeErrorJson(kind: DiagKind, message: []const u8, hint: []const u8) void {
    if (!jsonMessageClean(message) or !jsonMessageClean(hint)) return emitStderr(error_json_fallback);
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
    sty.write(.{ .@"error" = Body{ .kind = kind.name(), .message = message, .hint = hint_opt } }) catch {
        emitStderr(error_json_fallback);
        return;
    };
    w.writeByte('\n') catch {};
    emitStderr(w.buffered());
}

/// Encodes arbitrary path bytes as a JSON string: valid UTF-8 via std.json,
/// invalid bytes as `\u00XX` so strict parsers see a string (not a byte array).
fn jsonStringBytes(gpa: std.mem.Allocator, s: []const u8) ![]u8 {
    if (std.unicode.utf8ValidateSlice(s)) {
        return std.json.Stringify.valueAlloc(gpa, s, .{});
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.append(gpa, '"');
    const hex = "0123456789abcdef";
    // Decode valid UTF-8 sequences verbatim; only stray bytes become \u00XX.
    // Byte-wise \u00XX would re-encode valid multibyte text as mojibake
    // (e.g. "café\xff" would decode as "cafÃ©ÿ", not the original bytes).
    var i: usize = 0;
    while (i < s.len) {
        const b = s[i];
        if (b >= 0x80) {
            const seq_len = std.unicode.utf8ByteSequenceLength(b) catch 0;
            if (seq_len > 1 and i + seq_len <= s.len and std.unicode.utf8ValidateSlice(s[i .. i + seq_len])) {
                try out.appendSlice(gpa, s[i .. i + seq_len]);
                i += seq_len;
                continue;
            }
            try out.appendSlice(gpa, "\\u00");
            try out.append(gpa, hex[b >> 4]);
            try out.append(gpa, hex[b & 0x0f]);
            i += 1;
            continue;
        }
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
            else => try out.append(gpa, b),
        }
        i += 1;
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

/// Writes one JSON line where odd `parts` are path-byte strings encoded via
/// jsonStringBytes and even `parts` are literal JSON fragments.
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
        // Fall back to heap when unbounded lease ids or argv paths outgrow 4 KiB.
        const heap = gpa.print(fmt, args) catch return false;
        defer gpa.free(heap);
        return writeOut(io, heap);
    };
    return writeOut(io, line);
}

const Opts = struct {
    origin: ?[]const u8 = null,
    cache: []const u8 = "/var/cache/modelfs",
    /// `-o`/`--output`: auto keeps legacy bytes in tests and follows tty at runtime.
    output: clispec.Output = .auto,
    output_set: bool = false,
    /// dupes-only: scan all manifests under origin/.cluster/manifests.
    all: bool = false,
    /// pull-only: HF ref and destination relpath under origin (default: repo id).
    revision: []const u8 = hf.default_revision,
    dest: ?[]const u8 = null,
    /// update-only: check without installing, repo override, or direct handover reload.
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
    /// Tracks env vs flag provenance for `config` (unused elsewhere).
    from_env: KnobSet = .{},
    from_flag: KnobSet = .{},
};

/// Per-knob source bits for `config` (precedence: flag > MODELFS_* > default).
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

/// Resolves knob provenance (flag > env_knobs variable > default).
/// `env_field` is null for mount-only knobs with no env variable.
fn knobSource(env_field: ?EnvField, from_flag: bool, flag_name: []const u8) []const u8 {
    if (from_flag) return flag_name;
    if (env_field) |f| return envName(f);
    return "default";
}

/// Parses "--listen [IP:]PORT" (host ignored; socket binds wildcard). Refuses
/// bare words, empty values, and port 0 (which would bind ephemeral while
/// advertising 0 in the lease).
fn listenPort(spec: []const u8) !u16 {
    const port = if (std.mem.findScalarLast(u8, spec, ':')) |i|
        try proto.parseStrictUint(u16, spec[i + 1 ..])
    else
        try proto.parseStrictUint(u16, spec);
    if (port == 0) return error.ZeroPort;
    return port;
}

/// Parses `--piece` byte counts or 1024-based K/M/G[B] suffixes; rejects trailing garbage.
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

/// Splits `--name=VALUE` long options; short flags (`-f`, `-h`, `-V`) stay unsplit.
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

/// Consumes attached `--name=VALUE` or next argv token; reports missing value.
fn takeValue(args: []const []const u8, flag: []const u8, i: *usize, inline_val: ?[]const u8) ![]const u8 {
    if (inline_val) |v| return v;
    i.* += 1;
    if (i.* >= args.len) {
        diagUsage("{s} needs a value (see 'modelfs help')\n", .{flag});
        return error.MissingValue;
    }
    return args[i.*];
}

/// Refuses empty or whitespace-only flag values (without trimming real values)
/// so bad --origin/--cache/--psk fail at parse time.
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

/// Pre-parseArgs classifier for help/version and their flag spellings. Allows
/// extra help/version flags, at most one `help <known-cmd>` topic, and trailing
/// `-o`/`--output` (returning `.bad_output` on bad/missing output value,
/// `.bad` on other extras).
fn classifyMeta(args: []const []const u8) enum { none, help, version, bad, bad_output } {
    if (args.len == 0) return .none;
    const first_help = isHelpTok(args[0]);
    const first_ver = isVersionTok(args[0]);
    if (!first_help and !first_ver) return .none;
    var help = first_help;
    var topic_seen = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isHelpTok(a)) {
            help = true;
            continue;
        }
        // Allow one `help <known-cmd>` topic; a second topic or unknown word is `.bad`.
        if (first_help and !topic_seen and isKnownTopic(a)) {
            topic_seen = true;
            continue;
        }
        if (isVersionTok(a)) continue;
        if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--output")) {
            if (i + 1 >= args.len) return .bad_output;
            if (clispec.parseOutput(args[i + 1]) == null) return .bad_output;
            i += 1;
            continue;
        }
        if (std.mem.startsWith(u8, a, "-o") and a.len > 2 and !std.mem.startsWith(u8, a, "-o=")) {
            if (clispec.parseOutput(a[2..]) == null) return .bad_output;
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

/// First non-meta token classifyMeta refuses as a help topic, or null when a
/// known topic was already seen (the refusal is then a second topic).
fn metaUnknownTopic(args: []const []const u8) ?[]const u8 {
    var topic_seen = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isHelpTok(a) or isVersionTok(a)) continue;
        if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--output")) {
            i += 1;
            continue;
        }
        if (std.mem.startsWith(u8, a, "-o") and a.len > 2) continue;
        const split = splitFlag(a);
        if (std.mem.eql(u8, split.name, "--output")) continue;
        if (isKnownTopic(a)) {
            if (topic_seen) return null;
            topic_seen = true;
            continue;
        }
        return a;
    }
    return null;
}

/// Flag name a boolean meta token refuses a value for (`--help=foo`, `-h=foo`), or null.
fn metaValueFlag(a: []const u8) ?[]const u8 {
    const split = splitFlag(a);
    if (split.value != null and (std.mem.eql(u8, split.name, "--help") or std.mem.eql(u8, split.name, "--version"))) return split.name;
    if (std.mem.startsWith(u8, a, "-h=")) return "-h";
    if (std.mem.startsWith(u8, a, "-V=")) return "-V";
    return null;
}

/// Returns the rejected value or missing-value flag token for `.bad_output`.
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
        if (std.mem.startsWith(u8, a, "-o") and a.len > 2 and !std.mem.startsWith(u8, a, "-o=")) {
            if (clispec.parseOutput(a[2..]) == null) return a[2..];
        }
        const split = splitFlag(a);
        if (std.mem.eql(u8, split.name, "--output") or std.mem.startsWith(u8, a, "-o=")) {
            const raw = split.value orelse a["-o=".len..];
            if (clispec.parseOutput(raw) == null) return raw;
        }
    }
    return "";
}

/// Reads an env var, trimming surrounding whitespace; empty/whitespace-only
/// counts as unset (defaults apply). Explicit flags and MODELFS_PSK_VALUE
/// handle emptiness separately (MODELFS_PSK_VALUE must still fail EmptyPsk).
fn envValue(environ: *const std.process.Environ.Map, name: []const u8) ?[]const u8 {
    const v = environ.get(name) orelse return null;
    const trimmed = std.mem.trim(u8, v, " \t\r\n");
    return if (trimmed.len == 0) null else trimmed;
}

/// Exact std.log.Level tag parser; callers refuse mismatches.
fn parseLogLevel(s: []const u8) ?std.log.Level {
    inline for (std.enums.values(std.log.Level)) |v| {
        if (std.mem.eql(u8, s, @tagName(v))) return v;
    }
    return null;
}

/// Parses a log level or emits a refusal naming `source` (`--log` / `MODELFS_LOG`).
fn takeLogLevel(source: []const u8, raw: []const u8) !std.log.Level {
    return parseLogLevel(raw) orelse {
        diagUsage("{s} {s}: want err, warn, info, or debug\n", .{ source, proto.displayName(raw) });
        return error.BadLogLevel;
    };
}

/// Formats the refusal for an unknown `MODELFS_*` var through `proto.displayName`
/// to block terminal/log injection; falls back to a generic line on overflow.
fn unknownEnvLine(buf: []u8, name: []const u8) []const u8 {
    return std.mem.print(buf, "unknown environment variable {s} (see 'modelfs help')\n", .{proto.displayName(name)}) catch "unknown environment variable (see 'modelfs help')\n";
}

/// Which `Opts` field an environment knob feeds.
const EnvField = enum { origin, cache, psk_file, psk_value, id, log };

/// Sole `MODELFS_` namespace table: `checkKnownEnv` accepts and `parseArgs`
/// applies every entry (add a knob here plus one switch arm).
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

/// Lexicographically first unknown `MODELFS_*` name (aliases `environ`), deterministic across map order.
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

/// Refuses unrecognized `MODELFS_*` env vars as typos; ignores other namespaces.
fn checkKnownEnv(environ: *const std.process.Environ.Map) !void {
    const name = unknownEnvName(environ) orelse return;
    var lbuf: [512]u8 = undefined;
    diagUsage("{s}", .{unknownEnvLine(&lbuf, name)});
    return error.UnknownEnv;
}

/// Component-wise containment for realpaths (handles `/` as the sole trailing-slash root).
fn pathWithin(sub: []const u8, dir: []const u8) bool {
    if (!std.mem.startsWith(u8, sub, dir)) return false;
    if (dir.len > 0 and dir[dir.len - 1] == '/') return true;
    return sub.len > dir.len and sub[dir.len] == '/';
}

/// True when equal or one contains the other; used by cmdMount to prevent self-recursion/overlap.
fn pathsOverlap(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b) or pathWithin(a, b) or pathWithin(b, a);
}

/// True when a realpathed path is an existing directory (gates `--origin` so files fail fast instead of ENOTDIR/empty scans).
fn pathIsDir(zp: [*:0]const u8) bool {
    var st: c.struct_stat = undefined;
    return sys.statPath(zp, &st) == 0 and (st.st_mode & c.S_IFMT) == c.S_IFDIR;
}

/// Resolves `--origin` to a realpath directory; fails with named diagnostics on missing or non-dir paths.
fn resolveOriginDir(io: std.Io, gpa: std.mem.Allocator, origin: []const u8) ![]u8 {
    const real = sys.realpathAlloc(io, gpa, origin) catch {
        // Route through diagFailed (not std.log) so JSON mode emits a structured error.
        diagFailed("origin {s} is not reachable\n", .{origin});
        return error.BadPath;
    };
    errdefer gpa.free(real);
    var zbuf: [c.PATH_MAX]u8 = undefined;
    if (!if (sys.toZ(&zbuf, real)) |z| pathIsDir(z) else |_| false) {
        diagFailed("origin {s} is not a directory\n", .{origin});
        return error.NotDir;
    }
    return real;
}

/// Refuses a single-command flag outside `want` (never accept-and-ignore).
fn rejectOutsideCommand(cmd: Command, want: Command, flag: []const u8) !void {
    if (cmd != want) {
        diagUsage("{s} only applies to modelfs {s}\n", .{ flag, want.name() });
        return error.FlagOutsideCommand;
    }
}

fn rejectOutsideMount(cmd: Command, flag: []const u8) !void {
    if (!mountScope(cmd)) {
        diagUsage("{s} only applies to modelfs mount\n", .{flag});
        return error.FlagOutsideMount;
    }
}

/// True for `mount` and `config` (which resolves and reports mount knobs); mount-only flags fail elsewhere.
fn mountScope(cmd: Command) bool {
    return cmd == .mount or cmd == .config;
}

/// True when `raw` names any topic `help <cmd>` may take (dispatched commands
/// plus bare `version`/`help`), matching `all_commands`.
fn isKnownTopic(raw: []const u8) bool {
    if (parseCommand(raw) != null) return true;
    return std.mem.eql(u8, raw, "version") or std.mem.eql(u8, raw, "help");
}

/// Formats `--id`/`MODELFS_ID` refusal through `proto.displayName` (blocks terminal/log injection); generic fallback on overflow.
fn badIdLine(buf: []u8, id: []const u8) []const u8 {
    return std.mem.print(buf, "--id \"{s}\": must be 1..{d} bytes of printable ASCII without / \\ \" or a leading dot\n", .{ proto.displayName(id), discover.max_id_bytes }) catch "--id unusable as cluster id (see 'modelfs help')\n";
}

/// Parses watermark percentage (0..100), naming `flag` on failure.
fn parsePercent(flag: []const u8, raw: []const u8) !u32 {
    const pct = proto.parseStrictUint(u32, raw) catch {
        diagUsage("{s} {s}: not a percentage\n", .{ flag, raw });
        return error.BadWatermark;
    };
    // freePercent clamps to 0..100, so >100 would pin cull phase permanently.
    if (pct > 100) {
        diagUsage("{s} {s}: percentage must be 0..100\n", .{ flag, raw });
        return error.BadWatermark;
    }
    return pct;
}

/// Commands dispatched after parseArgs: the single closed set the compiler
/// checks. `version`/`help` stay only in `all_commands` (suggestions/refusal
/// lists); parseArgs must never produce them.
const Command = enum {
    mount,
    status,
    peers,
    pin,
    pins,
    unpin,
    verify,
    dupes,
    pull,
    update,
    config,
    schema,

    pub fn name(self: Command) []const u8 {
        return @tagName(self);
    }
};

fn parseCommand(raw: []const u8) ?Command {
    inline for (std.enums.values(Command)) |cmd| {
        if (std.mem.eql(u8, raw, @tagName(cmd))) return cmd;
    }
    return null;
}

/// Dispatched commands plus bare `version`/`help`, in refusal-list order.
/// Derived from `Command` so the suggestion/refusal lists cannot drift
/// from the dispatched set; `version`/`help` append in dispatch order.
const all_commands = blk: {
    const dispatched = std.enums.values(Command);
    var names: [dispatched.len + 2][]const u8 = undefined;
    for (dispatched, 0..) |cmd, i| names[i] = @tagName(cmd);
    names[dispatched.len] = "version";
    names[dispatched.len + 1] = "help";
    break :blk names;
};

/// Comptime comma-separated `all_commands` string for missing/unknown-command messages.
fn commandList() []const u8 {
    const total = comptime blk: {
        var n: usize = 0;
        for (all_commands, 0..) |cmd_name, i| {
            if (i != 0) n += 2;
            n += cmd_name.len;
        }
        break :blk n;
    };
    const buf = comptime blk: {
        var out: [total]u8 = undefined;
        var n: usize = 0;
        for (all_commands, 0..) |cmd_name, i| {
            if (i != 0) {
                out[n] = ',';
                n += 1;
                out[n] = ' ';
                n += 1;
            }
            @memcpy(out[n .. n + cmd_name.len], cmd_name);
            n += cmd_name.len;
        }
        break :blk out;
    };
    return &buf;
}

/// Closest command suggestion for `typed` (exact match, >=3-char prefix, then Levenshtein within max(len/3, 1)).
fn closestCommand(typed: []const u8) ?[]const u8 {
    if (typed.len == 0) return null;
    // Check exact match before prefix so `pin` does not suggest `pins`.
    for (all_commands) |cand| {
        if (std.mem.eql(u8, cand, typed)) return cand;
    }
    // Require >=3 chars for prefix matches so short inputs do not over-match.
    if (typed.len >= 3) {
        for (all_commands) |cand| {
            if (cand.len > typed.len and std.mem.startsWith(u8, cand, typed)) return cand;
        }
    }
    // Budget: 1 edit per 3 typed chars (min 1).
    const budget = @max(typed.len / 3, 1);
    var best: ?[]const u8 = null;
    var best_d: usize = std.math.maxInt(usize);
    for (all_commands) |cand| {
        const d = editDistance(typed, cand);
        if (d <= budget and d < best_d) {
            best = cand;
            best_d = d;
        }
    }
    return best;
}

/// Unit-cost byte Levenshtein distance using two 64-entry stack rows.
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

/// Emits one-line stderr usage error for unknown command, misplaced flag (`-...`), or bare `--`.
fn reportUnknownCommand(cmd: []const u8) void {
    if (std.mem.eql(u8, cmd, "--")) {
        diagUsage("missing command (want {s})\n", .{commandList()});
        return;
    }
    // Gate via displayName to prevent newline/terminal-escape/bidi spoofing.
    const shown = proto.displayName(cmd);
    if (cmd.len > 1 and cmd[0] == '-') {
        if (metaValueFlag(cmd)) |flag| {
            diagUsage("{s} does not take a value (see 'modelfs help')\n", .{flag});
            return;
        }
        diagUsage("unknown flag {s} (see 'modelfs help')\n", .{shown});
        return;
    }
    if (closestCommand(cmd)) |near| {
        diagUsage("unknown command \"{s}\" (did you mean {s}? want {s})\n", .{ shown, near, commandList() });
    } else {
        diagUsage("unknown command \"{s}\" (want {s})\n", .{ shown, commandList() });
    }
}

fn parseArgs(gpa: std.mem.Allocator, environ: *const std.process.Environ.Map, args: []const []const u8) !struct { cmd: Command, opts: Opts, rest: []const []const u8 } {
    if (args.len == 0) return error.Help;
    // Validate command before flag scanning so `typo -h` fails instead of printing help with exit 0.
    const cmd = parseCommand(args[0]) orelse {
        reportUnknownCommand(args[0]);
        return error.UnknownCommand;
    };
    var opts = Opts{};
    // `schema` reads no ambient env (explicit flags still validate).
    const read_env = cmd != .schema;
    // Reject unknown MODELFS_* vars as typos instead of silently dropping them.
    if (read_env) try checkKnownEnv(environ);
    // Apply all env_knobs from the threaded environ map; track explicit PSK file
    // source so mount/config can refuse combining it with MODELFS_PSK_VALUE.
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
            // Sole inline PSK source (never a flag: argv is world-readable via /proc).
            // Keep whitespace-only values set so loadPsk refuses EmptyPsk instead of
            // falling back to /etc/modelfs.psk.
            .psk_value => if (environ.get(knob.name)) |raw| {
                if (raw.len != 0) {
                    opts.psk_value = std.mem.trim(u8, raw, " \t\r\n");
                    opts.from_env.psk_value = true;
                }
            },
            // Scope MODELFS_ID to mount/config like --id so an ambient value never leaks into or fails other commands.
            .id => if (mountScope(cmd)) {
                if (envValue(environ, knob.name)) |v| {
                    opts.id = v;
                    opts.from_env.id = true;
                }
            },
            // Applied after flag scan so explicit --log wins even over an invalid MODELFS_LOG.
            .log => {},
        }
    }
    var log_set = false;

    var i: usize = 1;
    var rest: std.ArrayList([]const u8) = .empty;
    // Release lists on error since callers only run freeParsed on success.
    errdefer {
        rest.deinit(gpa);
        opts.advertise.deinit(gpa);
        opts.seed.deinit(gpa);
    }
    while (i < args.len) : (i += 1) {
        const a = args[i];
        // POSIX `--`: remaining args are literal positionals (checked before splitFlag).
        if (std.mem.eql(u8, a, "--")) {
            try rest.appendSlice(gpa, args[i + 1 ..]);
            break;
        }
        if (std.mem.startsWith(u8, a, "-o=")) {
            opts.output = try outputModeOrDiag(a["-o=".len..]);
            opts.output_set = true;
            clispec.setErrorMode(opts.output);
            continue;
        }
        if (std.mem.startsWith(u8, a, "-o") and a.len > 2) {
            opts.output = try outputModeOrDiag(a[2..]);
            opts.output_set = true;
            clispec.setErrorMode(opts.output);
            continue;
        }
        if (std.mem.startsWith(u8, a, "-h=") or std.mem.startsWith(u8, a, "-V=")) {
            diagUsage("{s} does not take a value (see 'modelfs help')\n", .{a[0..2]});
            return error.UnexpectedValue;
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
            opts.output = try outputModeOrDiag(raw);
            opts.output_set = true;
            clispec.setErrorMode(opts.output);
        } else if (std.mem.eql(u8, flag, "--origin")) {
            opts.origin = try takeValue(args, flag, &i, inline_val);
            opts.from_flag.origin = true;
        } else if (std.mem.eql(u8, flag, "--cache")) {
            opts.cache = try takeValue(args, flag, &i, inline_val);
            opts.from_flag.cache = true;
        } else if (std.mem.eql(u8, flag, "--all")) {
            // dupes-only: never accept-and-ignore on other commands.
            try rejectOutsideCommand(cmd, .dupes, flag);
            try rejectInlineValue(flag, inline_val);
            opts.all = true;
        } else if (std.mem.eql(u8, flag, "--revision")) {
            try rejectOutsideCommand(cmd, .pull, flag);
            opts.revision = try takeValue(args, flag, &i, inline_val);
        } else if (std.mem.eql(u8, flag, "--dest")) {
            try rejectOutsideCommand(cmd, .pull, flag);
            opts.dest = try takeValue(args, flag, &i, inline_val);
        } else if (std.mem.eql(u8, flag, "--check")) {
            try rejectOutsideCommand(cmd, .update, flag);
            try rejectInlineValue(flag, inline_val);
            opts.update_check = true;
        } else if (std.mem.eql(u8, flag, "--reload")) {
            try rejectOutsideCommand(cmd, .update, flag);
            try rejectInlineValue(flag, inline_val);
            opts.update_reload = true;
        } else if (std.mem.eql(u8, flag, "--repo")) {
            try rejectOutsideCommand(cmd, .update, flag);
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
            // Piece size 0 makes piece.cover() empty (would serve zeros forever).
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
                // Trim whitespace around comma-separated entries before parsing.
                const tok = std.mem.trim(u8, one, " \t");
                const hp = proto.parseHostPort(tok) catch |err| {
                    if (err == error.ZeroPort)
                        diagUsage("--advertise {s}: port 0 is not a peer port (want 1-65535)\n", .{v})
                    else
                        diagUsage("--advertise {s}: bad address (want IP[:PORT])\n", .{v});
                    return error.BadHostPort;
                };
                // Require dialable IPv4 dotted quad at parse time (peer dials use inet_pton).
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
            // Trim spaces and validate now for a named error (hostnames resolving to undialable IPs fail in buildSeeds).
            const s = std.mem.trim(u8, try takeValue(args, flag, &i, inline_val), " \t");
            // Validate format at flag time.
            const hp = proto.parseHostPort(s) catch |err| {
                if (err == error.ZeroPort)
                    diagUsage("--seed {s}: port 0 is not a peer port (want 1-65535)\n", .{s})
                else
                    diagUsage("--seed {s}: bad address (want HOST[:PORT])\n", .{s});
                return error.BadHostPort;
            };
            // Gate numeric IPs here; DNS-resolved undialable IPs fail in buildSeeds.
            var seed_quad: [4]u8 = undefined;
            if (sys.parseV4(hp.ip, &seed_quad) and !sys.isDialablePeerIp(hp.ip)) {
                diagUsage("--seed {s}: {s} is not a dialable peer address\n", .{ s, hp.ip });
                return error.UndialableIp;
            }
            try opts.seed.append(gpa, s);
            opts.from_flag.seed = true;
        } else if (flag.len > 0 and flag[0] == '-') {
            // Echo raw token (e.g. `--nope=x`) via diagUsage.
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
    // Validate flag/env id against discover.validId (lease filename & JSON safe).
    if (opts.id) |id| {
        if (!discover.validId(id)) {
            var lbuf: [512]u8 = undefined;
            diagUsage("{s}", .{badIdLine(&lbuf, id)});
            return error.BadId;
        }
    }
    // Require strict brun > bcull > bstop for cull.phase() hysteresis.
    if (!cull.ordered(opts.water)) {
        diagUsage("watermarks out of order (brun {d}, bcull {d}, bstop {d}): need brun > bcull > bstop\n", .{ opts.water.brun, opts.water.bcull, opts.water.bstop });
        return error.BadWatermarks;
    }
    // Refuse empty path flags at parse time (empty env vars already count as unset).
    if (opts.origin) |o| try refuseEmpty("--origin", o);
    try refuseEmpty("--cache", opts.cache);
    try refuseEmpty("--psk", opts.psk_file);
    // Refuse combining MODELFS_PSK_VALUE with --psk/MODELFS_PSK on mount/config
    // (non-mount commands never load the PSK, and e2e passes --psk to them).
    if (mountScope(cmd) and opts.psk_value != null and psk_file_set) {
        diagUsage("MODELFS_PSK_VALUE cannot be combined with --psk or MODELFS_PSK; pick one\n", .{});
        return error.ConflictingPsk;
    }
    // On mount/config, validate the inline secret's shape (never its value):
    // `config` must not report a PSK mount would refuse at loadPsk.
    if (mountScope(cmd)) {
        if (opts.psk_value) |v| {
            const trimmed = std.mem.trim(u8, v, " \t\r\n");
            if (trimmed.len == 0) {
                diagUsage("MODELFS_PSK_VALUE is empty; refusing to serve unauthenticated\n", .{});
                return error.EmptyPsk;
            }
            if (trimmed.len > proto.max_psk_bytes) {
                diagUsage("MODELFS_PSK_VALUE is longer than {d} bytes; refusing\n", .{proto.max_psk_bytes});
                return error.PskTooLarge;
            }
            if (trimmed.len < proto.min_psk_bytes) {
                diagUsage("MODELFS_PSK_VALUE is shorter than {d} bytes; refusing a guessable shared secret (generate one: umask 077; openssl rand -hex 32)\n", .{proto.min_psk_bytes});
                return error.PskTooShort;
            }
            for (trimmed) |ch| {
                if (ch == '\r' or ch == '\n') {
                    diagUsage("MODELFS_PSK_VALUE contains a line break; it would corrupt the peer request head -- regenerate it (umask 077; openssl rand -hex 32)\n", .{});
                    return error.PskNotHeaderSafe;
                }
            }
        }
    }
    // Refuse empty mountpoint positional at parse time.
    if (cmd == .mount) {
        for (rest.items) |r| {
            if (r.len == 0) {
                diagUsage("mount takes exactly one directory argument (see 'modelfs help')\n", .{});
                return error.MissingValue;
            }
        }
    }
    // Apply ceiling only after full parse succeeds; keep runner default in tests.
    if (!builtin.is_test) active_log_level = opts.log_level;
    return .{ .cmd = cmd, .opts = opts, .rest = try rest.toOwnedSlice(gpa) };
}

const max_psk_file_bytes = proto.max_psk_bytes + "\r\n".len;

fn loadPsk(gpa: std.mem.Allocator, opts: Opts) ![]u8 {
    // Refuse empty/oversized/undersized secrets before binding any socket.
    if (opts.psk_value) |v| {
        // Trim surrounding whitespace like file form (bearerOk hashes `want` verbatim).
        const trimmed = std.mem.trim(u8, v, " \t\r\n");
        if (trimmed.len == 0) {
            diagFailed("MODELFS_PSK_VALUE is empty; refusing to serve unauthenticated\n", .{});
            return error.EmptyPsk;
        }
        // Cap after trim so a max-size secret with trailing newline is accepted.
        if (trimmed.len > proto.max_psk_bytes) {
            diagFailed("MODELFS_PSK_VALUE is longer than {d} bytes; refusing\n", .{proto.max_psk_bytes});
            return error.PskTooLarge;
        }
        // Enforce minimum length against online line-rate brute-force.
        if (trimmed.len < proto.min_psk_bytes) {
            diagFailed("MODELFS_PSK_VALUE is shorter than {d} bytes; refusing a guessable shared secret (generate one: umask 077; openssl rand -hex 32)\n", .{proto.min_psk_bytes});
            return error.PskTooShort;
        }
        return dupeHeaderSafePsk(gpa, trimmed);
    }
    var z: [c.PATH_MAX]u8 = undefined;
    const p = try sys.toZ(&z, opts.psk_file);
    var open_errno: i32 = 0;
    var file_mode: c.mode_t = 0;
    const raw = sys.readFileAllocOpenErrno(gpa, p, max_psk_file_bytes, &open_errno, &file_mode) catch |err| switch (err) {
        // Distinguish unreadable (EACCES/EISDIR) from missing (ENOENT) for accurate remediation.
        error.OpenFailed => {
            if (open_errno != c.ENOENT) {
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
    // Check mode from the opened fd (not path stat, avoiding TOCTOU): refuse
    // world-readable (0o007), warn on group-readable (0o070).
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

/// Dupes the PSK, rejecting interior CR/LF (peer.zig embeds it verbatim in the
/// HTTP Authorization header and proto.bearerOk matches byte-exact; line breaks
/// split the request head and cause 401 storms). Other bytes ride verbatim.
fn dupeHeaderSafePsk(gpa: std.mem.Allocator, secret: []const u8) ![]u8 {
    for (secret) |ch| {
        if (ch == '\r' or ch == '\n') {
            diagFailed("shared secret contains a line break; it would corrupt the peer request head -- regenerate it (umask 077; openssl rand -hex 32)\n", .{});
            return error.PskNotHeaderSafe;
        }
    }
    return gpa.dupe(u8, secret);
}

/// Returns realpath of `path`, creating the directory if missing; `label` names it in errors.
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
    // realpath accepts regular files; verify it is a directory before ensureLayout.
    var zbuf: [c.PATH_MAX]u8 = undefined;
    if (!if (sys.toZ(&zbuf, abs)) |z| pathIsDir(z) else |_| false) {
        diagFailed("{s} {s} is not a directory\n", .{ label, path });
        gpa.free(abs);
        return error.NotDir;
    }
    return abs;
}

/// Resolved `--seed HOST[:PORT]` list for Catalog; resolves hostnames once at
/// mount setup (peer dials require IPv4 dotted quads via inet_pton).
const SeedList = struct {
    addrs: std.ArrayList(proto.LeaseAddr) = .empty,
    /// Backing storage for resolved hostnames borrowed by `addrs` (Catalog frees nothing).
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
        // Record ownership in owned_ips before publishing the borrow in addrs.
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

/// Checks that `piece_size` is a positive multiple of the cache fs block size;
/// `what` names the source (flag or sidecar) in failure diagnostics.
fn validateCachePieceSize(store: *const store_mod.Store, piece_size: u32, what: []const u8) !void {
    var buf: [c.PATH_MAX]u8 = undefined;
    const path = try store.cacheDataPath(&buf, "");
    var fs: c.struct_statfs = undefined;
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
    var path_buf: [c.PATH_MAX]u8 = undefined;
    const data = try store.cacheDataPath(&path_buf, "");
    var fs: c.struct_statfs = undefined;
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

    // Refuse overlapping realpaths: origin/cache under mountpoint recurses into
    // FUSE and deadlocks; origin overlapping cache corrupts the shared store.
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

    // Named PSK errors are already diagnosed in loadPsk; report any other failure here.
    const psk = loadPsk(gpa, opts) catch |err| {
        if (err != error.MissingPsk and err != error.EmptyPsk and err != error.PskUnreadable and err != error.PskWorldReadable and err != error.PskTooLarge and err != error.PskTooShort and err != error.PskNotHeaderSafe)
            diagFailed("load PSK: {t}\n", .{err});
        return 1;
    };
    defer {
        std.crypto.secureZero(u8, psk);
        gpa.free(psk);
    }
    // Secret is now in memory: disable core dumps and scrub MODELFS_PSK_VALUE
    // so fuse_main's auto_unmount helper cannot inherit it.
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
        // Already reported via diagUsage inside buildSeeds; exit 2 keeps the
        // schema kind/exit pairing (usage = 2, nothing attempted).
        error.SeedUnresolved, error.SeedUndialable => return 2,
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
    // Ensure teardown on any later error (e.g. OOM) so listen fds never leak.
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
    // Use one wall-clock sample for both lease publish and expiry refresh.
    const cluster_now = sys.nowSec(init.io);
    fuse_fs.tickCluster(st, cluster_now);
    st.server.bindAll(addrs.items) catch |err| {
        std.log.err("bind peer http: {t}", .{err});
        teardownMount(st);
        return 1;
    };

    // Log full effective config (no secrets) for journal diagnosis.
    std.log.info("mount {s} origin={s} cache={s} id={s} piece={d} listen=:{d} io={s} water={d}/{d}/{d} allow_other={}", .{
        mount_abs,                                  origin,           cache,
        id,                                         opts.piece,       eff_port,
        if (opts.direct_io) "direct" else "kernel", opts.water.brun,  opts.water.bcull,
        opts.water.bstop,                           opts.allow_other,
    });

    const rc = fuse_fs.run(st);
    // Log clean unmount on rc == 0 (distinguishes clean stop from crash; nonzero already logged by libfuse).
    return teardownMountAfterRun(st, rc, mount_abs);
}

/// Destroys heap-allocated `fuse_fs.State` on pre-serve setup failures.
fn teardownMount(st: *fuse_fs.State) void {
    st.deinit();
    if (st.leaked) return;
    st.gpa.destroy(st);
}

/// Post-serve teardown for `cmdMount`/`cmdHandover`. If a stuck peer worker
/// outlived drain (`st.leaked`), calls `_exit` so caller defers do not
/// zero/free slices borrowed by `State` or destroy the allocator while live.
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

/// Zeros soft/hard RLIMIT_CORE so crashes cannot dump the in-memory PSK/token
/// and the process cannot re-raise the limit without CAP_SYS_RESOURCE.
fn disableCoreDumps() !void {
    std.posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch |err| {
        std.log.err("cannot disable core dumps ({t}); a crash may write the cluster PSK", .{err});
        return err;
    };
}

/// Overwrites `MODELFS_PSK_VALUE` value bytes in `std.c.environ` with `'X'`
/// so `/proc/<pid>/environ` and child helpers (auto_unmount) cannot read it.
/// Blanked in place rather than `unsetenv`: Zig's `Environ.Block` aliases libc
/// `environ`, and `unsetenv` compacts NULL into a slot std still treats as live
/// (crashing/deadlocking on musl static builds) without wiping the secret bytes.
fn scrubPskEnv() void {
    const prefix = "MODELFS_PSK_VALUE=";
    var i: usize = 0;
    while (std.c.environ[i]) |entry| : (i += 1) {
        const str = std.mem.span(entry);
        if (std.mem.startsWith(u8, str, prefix)) {
            // Keep '=' intact: std's Environ.scan slices entry[key_end + 1 .. nul],
            // and removing '=' panics/UBs (regression shipped in 0.10.0).
            @memset(str[prefix.len..], 'X');
        }
    }
}

/// Liveness subset of status.json (timestamps optional for older builds).
const StatusLiveness = struct { pid: i64, now_s: ?i64 = null, mono_s: ?i64 = null, boot_s: ?i64 = null };

/// Max status.json age before `status` treats a live-pid daemon as wedged (12x the 10s tick).
const max_status_age_secs: i64 = 120;

/// Heartbeat age in seconds: prefers `boot_s` (CLOCK_BOOTTIME, advances across
/// suspend), then `mono_s`, then wall-clock `now_s`. Uses saturating symmetric
/// gap so i64-min stamps cannot overflow and future/pre-reboot stamps do not read as 0.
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

/// Shared pid + 120s heartbeat check for `status`/`update`. Sets `blob_out`
/// (caller frees) on success; prints via diagFailed and returns NotLive otherwise.
fn liveDaemon(io: std.Io, gpa: std.mem.Allocator, cache: []const u8, blob_out: *?[]u8) error{ NotLive, OutOfMemory }!i64 {
    blob_out.* = null;
    var z: [c.PATH_MAX]u8 = undefined;
    const p = store_mod.Store.cacheStatusPath(cache, &z) catch {
        diagFailed("modelfs: cache path too long to name {s}/{s}\n", .{ cache, store_mod.status_file });
        return error.NotLive;
    };
    var open_errno: i32 = 0;
    // Use the writer's derived max document bound so wide valid status docs are never rejected.
    const blob = sys.readFileAllocNoFollowOpenErrno(gpa, p, fuse_fs.status_doc_max_bytes, &open_errno, null) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        // Distinguish oversized/unreadable files from missing status.json.
        if (err == error.FileTooBig)
            diagFailed("modelfs: not running ({s}/{s} is larger than any document the daemon writes)\n", .{ cache, store_mod.status_file })
        else if (err == error.OpenFailed and open_errno != c.ENOENT)
            diagFailed("modelfs: cannot read {s}/{s} (errno {d}); cannot tell whether the daemon is running\n", .{ cache, store_mod.status_file, open_errno })
        else
            diagFailed("modelfs: not running (no {s}/{s})\n", .{ cache, store_mod.status_file });
        return error.NotLive;
    };
    const doc = std.json.parseFromSlice(StatusLiveness, gpa, blob, .{ .ignore_unknown_fields = true }) catch {
        diagFailed("modelfs: not running ({s}/{s} is unreadable)\n", .{ cache, store_mod.status_file });
        gpa.free(blob);
        return error.NotLive;
    };
    defer doc.deinit();
    if (!sys.pidAlive(doc.value.pid)) {
        diagFailed("modelfs: not running (stale status.json names exited pid {d})\n", .{doc.value.pid});
        gpa.free(blob);
        return error.NotLive;
    }
    if (statusAgeSecs(io, doc.value)) |age| {
        // Reject any future monotonic/boot stamp (pre-reboot leftover or hostile value).
        const future_mono = if (doc.value.boot_s) |stamp|
            stamp > sys.bootSec(io)
        else if (doc.value.mono_s) |stamp|
            stamp > sys.monoSec(io)
        else
            false;
        if (age > max_status_age_secs or future_mono) {
            diagFailed("modelfs: not serving ({s}/{s} is {d}s stale; the daemon stopped ticking)\n", .{ cache, store_mod.status_file, age });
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

/// Terminal display width of valid UTF-8 `s`, capped at 2: CJK/wide and
/// fullwidth scalars count 2, combining marks (incl. variation selectors)
/// count 0, everything else 1; invalid input falls back to byte count
/// (matching the old `{s:<16}` pad for non-UTF-8 keys). Code points alone
/// misalign: 2-code-point CJK needs 4 columns, NFD `cafe\u{301}` needs 4 not 5.
fn utf8DisplayWidth(s: []const u8) usize {
    var it = std.unicode.Utf8View.init(s) catch return s.len;
    var iter = it.iterator();
    var n: usize = 0;
    while (iter.nextCodepoint()) |cp| {
        if (isWideCodepoint(cp)) {
            n += 2;
        } else if (!isZeroWidthCodepoint(cp)) {
            n += 1;
        }
    }
    return n;
}

fn isWideCodepoint(cp: u21) bool {
    // East Asian Wide/Fullwidth ranges (wcwidth table).
    return (cp >= 0x1100 and cp <= 0x115f) or
        (cp >= 0x2329 and cp <= 0x232a) or
        (cp >= 0x2e80 and cp <= 0x303e) or
        (cp >= 0x3041 and cp <= 0xa4cf) or
        (cp >= 0xac00 and cp <= 0xd7a3) or
        (cp >= 0xf900 and cp <= 0xfaff) or
        (cp >= 0xfe10 and cp <= 0xfe19) or
        (cp >= 0xfe30 and cp <= 0xfe6f) or
        (cp >= 0xff00 and cp <= 0xff60) or
        (cp >= 0xffe0 and cp <= 0xffe6) or
        (cp >= 0x1f300 and cp <= 0x1f64f) or
        (cp >= 0x1f900 and cp <= 0x1f9ff) or
        (cp >= 0x20000 and cp <= 0x3fffd);
}

fn isZeroWidthCodepoint(cp: u21) bool {
    // Combining marks, variation selectors, ZWJ/ZWNJ, and format controls
    // occupy no column. `containsControl` already withholds most Cf via
    // `displayName`, but ordinary combining marks (e.g. U+0301) reach here.
    return (cp >= 0x0300 and cp <= 0x036f) or
        (cp >= 0x0483 and cp <= 0x0489) or
        (cp >= 0x0591 and cp <= 0x05bd) or
        cp == 0x05bf or
        (cp >= 0x05c1 and cp <= 0x05c2) or
        (cp >= 0x05c4 and cp <= 0x05c7) or
        (cp >= 0x0610 and cp <= 0x061a) or
        (cp >= 0x064b and cp <= 0x065f) or
        cp == 0x0670 or
        (cp >= 0x06d6 and cp <= 0x06dc) or
        (cp >= 0x0e31 and cp <= 0x0e3a) or
        (cp >= 0x0e47 and cp <= 0x0e4e) or
        (cp >= 0x200b and cp <= 0x200f) or
        (cp >= 0x202a and cp <= 0x202e) or
        (cp >= 0x2060 and cp <= 0x2064) or
        (cp >= 0x20d0 and cp <= 0x20f0) or
        (cp >= 0xfe00 and cp <= 0xfe0f) or
        (cp >= 0xfe20 and cp <= 0xfe2f) or
        (cp >= 0x1f3fb and cp <= 0x1f3ff) or
        (cp >= 0xe0100 and cp <= 0xe01ef);
}

/// Longest prefix of `s` at most `max_bytes` long that does not split a
/// UTF-8 sequence. Invalid bytes pass through byte-exact: a straddled lead
/// byte retreats to its boundary so echoed diagnostics stay valid UTF-8.
fn utf8Prefix(s: []const u8, max_bytes: usize) []const u8 {
    if (s.len <= max_bytes) return s;
    var end = max_bytes;
    // Retreat past continuation bytes to the sequence start, then drop a
    // straddled sequence whole (lead byte plus any continuation bytes).
    while (end > 0 and (s[end] & 0xc0) == 0x80) end -= 1;
    if (end > 0 and end < s.len) {
        const seq_len = std.unicode.utf8ByteSequenceLength(s[end]) catch 0;
        if (seq_len > 1 and end + seq_len > max_bytes) return s[0..end];
        if (seq_len == 0 and (s[end] & 0x80) != 0) return s[0..end];
    }
    return s[0..end];
}

/// `{s:<width}` pads by bytes and code-point count misaligns wide/combining
/// keys; pad by display width instead.
fn printPaddedCell(io: std.Io, gpa: std.mem.Allocator, key: []const u8, shown: []const u8) bool {
    const shown_key = proto.displayName(key);
    const pad = 16 -| utf8DisplayWidth(shown_key);
    if (pad == 0) return printOut(io, gpa, "{s} {s}\n", .{ shown_key, shown });
    var spaces_buf: [16]u8 = @splat(' ');
    const spaces = spaces_buf[0..pad];
    return printOut(io, gpa, "{s}{s} {s}\n", .{ shown_key, spaces, shown });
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
    return printPaddedCell(io, gpa, key, shown);
}

test "json string bytes escape non-UTF-8 paths as strings" {
    // Regression: non-UTF-8 Linux filenames (0xff) pass relOk; JSON must escape
    // as a string (`\u00ff`), not degrade to Stringify's byte array (`[97,255,98]`).
    const gpa = std.testing.allocator;
    const esc = try jsonStringBytes(gpa, "a\xffb");
    defer gpa.free(esc);
    try std.testing.expectEqualStrings("\"a\\u00ffb\"", esc);
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, esc, .{});
    defer parsed.deinit();
    // JSON parses \u00ff to UTF-8 U+00FF (remains a string rather than an array).
    try std.testing.expectEqualStrings("a\xc3\xbfb", parsed.value.string);
    const utf8 = try jsonStringBytes(gpa, "café");
    defer gpa.free(utf8);
    try std.testing.expectEqualStrings("\"café\"", utf8);
    // Mixed valid+invalid: valid multibyte sequences stay verbatim; only the
    // stray 0xff becomes \u00ff (byte-wise escaping mojibakes "é" to "Ã©").
    const mixed = try jsonStringBytes(gpa, "café\xff");
    defer gpa.free(mixed);
    try std.testing.expectEqualStrings("\"café\\u00ff\"", mixed);
    const mixed_parsed = try std.json.parseFromSlice(std.json.Value, gpa, mixed, .{});
    defer mixed_parsed.deinit();
    try std.testing.expectEqualStrings("café\xc3\xbf", mixed_parsed.value.string);
    // Truncated multibyte prefix: each stray byte escapes singly.
    const trunc = try jsonStringBytes(gpa, "a\xc3");
    defer gpa.free(trunc);
    try std.testing.expectEqualStrings("\"a\\u00c3\"", trunc);
}

test "status text table pads keys by display width, not bytes or code points" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    // Wide CJK key (2 code points, 6 bytes, width 4): 12 pad + separator.
    try std.testing.expect(writeStatusTable(std.testing.io, gpa, "{\"权重\":1}"));
    try std.testing.expect(std.mem.find(u8, out.items, "权重             1") != null);
    out.clearRetainingCapacity();
    // NFD key `cafe` + U+0301 (5 code points, width 4): same padding as NFC.
    try std.testing.expect(writeStatusTable(std.testing.io, gpa, "{\"cafe\\u0301\":1}"));
    try std.testing.expect(std.mem.find(u8, out.items, "cafe\u{301}             1") != null);
    out.clearRetainingCapacity();
    // ASCII keys unchanged.
    try std.testing.expect(writeStatusTable(std.testing.io, gpa, "{\"id\":\"n1\"}"));
    try std.testing.expect(std.mem.find(u8, out.items, "id               n1") != null);
}

test "utf8DisplayWidth counts columns and falls back to bytes on invalid UTF-8" {
    try std.testing.expectEqual(@as(usize, 4), utf8DisplayWidth("café"));
    try std.testing.expectEqual(@as(usize, 4), utf8DisplayWidth("权重"));
    try std.testing.expectEqual(@as(usize, 4), utf8DisplayWidth("cafe\u{301}"));
    try std.testing.expectEqual(@as(usize, 4), utf8DisplayWidth("caf\u{e9}"));
    try std.testing.expectEqual(@as(usize, 0), utf8DisplayWidth(""));
    try std.testing.expectEqual(@as(usize, 3), utf8DisplayWidth("a\xffb"));
    // Astral emoji is wide (2), skin-tone modifier zero-width here.
    try std.testing.expectEqual(@as(usize, 2), utf8DisplayWidth("\u{1f600}"));
}

test "utf8Prefix never splits a UTF-8 sequence" {
    try std.testing.expectEqualStrings("abc", utf8Prefix("abc", 80));
    try std.testing.expectEqualStrings("", utf8Prefix("", 80));
    // 79 ASCII + 3-byte CJK: byte 80 cuts inside the sequence; prefix drops it.
    var buf: [90]u8 = undefined;
    @memset(buf[0..79], 'a');
    @memcpy(buf[79..82], "权");
    @memcpy(buf[82..84], "/x");
    const cut = utf8Prefix(buf[0..84], 80);
    try std.testing.expectEqual(@as(usize, 79), cut.len);
    try std.testing.expect(std.unicode.utf8ValidateSlice(cut));
    // Exact-fit multibyte sequence is kept whole.
    try std.testing.expectEqualStrings("权", utf8Prefix("权", 3));
    // Invalid byte inside the budget passes byte-exact (displayName withholds
    // it later); the cut itself never splits a valid sequence.
    try std.testing.expectEqualStrings("a\xff", utf8Prefix("a\xffb", 2));
    // 2-byte sequence straddling the cut drops whole.
    try std.testing.expectEqualStrings("a", utf8Prefix("aébc", 2));
}

test "status text table withholds control bytes in keys and values" {
    // Regression: gate status.json keys/strings via displayName in text table
    // mode to prevent forged lines (JSON passthrough already escapes controls).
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

/// `var` so tests can shrink the ack wait; production values are the handshake budget.
var update_wait_ms: u32 = 30_000;
var update_poll_ms: u32 = 50;

/// Dupes the handover token for `fuse_fs.State.update_token`; returns null on OOM so caller logs why no ack will be written.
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

/// Atomically publishes `update.req` via a per-pid staging file; unlinks the stage on any failure.
fn publishReqStaged(cache: []const u8, req: []const u8) !void {
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const req_path = sys.joinZ(&pbuf, cache, handover.req_file) catch return error.StageNameTooLong;
    var sbuf: [32]u8 = undefined;
    const ext = std.mem.print(&sbuf, ".tmp.{d}", .{sys.pidSelf()}) catch return error.StageNameTooLong;
    var tbuf: [c.PATH_MAX]u8 = undefined;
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

    var exe_buf: [c.PATH_MAX]u8 = undefined;
    const bin = sys.selfExe(io, &exe_buf) catch {
        diagFailed("modelfs: cannot resolve this binary via /proc/self/exe\n", .{});
        return 1;
    };
    var tok: [handover.token_bytes * 2]u8 = undefined;
    handover.randomToken(io, &tok) catch {
        diagFailed("modelfs: cannot read random bytes for the update handshake token\n", .{});
        return 1;
    };
    const req = handover.encodeReq(gpa, bin, &tok) catch return 1;
    defer gpa.free(req);
    // Atomic rename avoids concurrent `modelfs update` truncating update.req mid-read.
    // update.req is removed only by its consumers (`execHandover`, startup adopt):
    // on kill failure or ack timeout the daemon may still be mid-handover and
    // needs it, and every SIGUSR2 is preceded by a fresh publish here, so a
    // leftover req cannot replay a stale update.
    publishReqStaged(opts.cache, req) catch |err| {
        switch (err) {
            error.StageNameTooLong => diagFailed("modelfs: cache path too long to stage {s}/{s}\n", .{ opts.cache, handover.req_file }),
            error.StageWriteFailed => diagFailed("modelfs: cannot write {s}/{s}\n", .{ opts.cache, handover.req_file }),
            error.StageRenameFailed => diagFailed("modelfs: cannot publish {s}/{s}\n", .{ opts.cache, handover.req_file }),
        }
        return 1;
    };
    std.posix.kill(@intCast(pid), .USR2) catch {
        diagFailed("modelfs: cannot signal pid {d} to replace its image\n", .{pid});
        return 1;
    };

    var ack_buf: [c.PATH_MAX]u8 = undefined;
    const ack_path = sys.joinZ(&ack_buf, opts.cache, handover.ack_file) catch {
        diagFailed("modelfs: cache path too long to name {s}/{s}\n", .{ opts.cache, handover.ack_file });
        return 1;
    };
    var waited: u32 = 0;
    while (waited < update_wait_ms) : (waited += update_poll_ms) {
        var open_errno: i32 = 0;
        var ack_owner: u32 = 0;
        const ack_blob = sys.readFileAllocNoFollowOpenErrno(gpa, ack_path, handover.req_max_bytes, &open_errno, &ack_owner) catch {
            sys.sleepMs(io, update_poll_ms);
            continue;
        };
        // Mirror the daemon's `reqOwnerOk` gate: a forged ack from another
        // uid must not certify a handover that never happened.
        if (!handover.reqOwnerOk(ack_owner, sys.euidSelf())) {
            gpa.free(ack_blob);
            sys.sleepMs(io, update_poll_ms);
            continue;
        }
        // Free each polled ack blob/arena inside the loop, not at function exit.
        const matched = blk: {
            defer gpa.free(ack_blob);
            const ack = handover.decodeAck(gpa, ack_blob) catch break :blk false;
            defer ack.deinit();
            break :blk std.crypto.timing_safe.eql([32]u8, proto.bearerDigest(ack.value.token), proto.bearerDigest(&tok));
        };
        if (matched) {
            _ = sys.unlink(ack_path);
            if (!printOut(io, gpa, "updated pid {d}\n", .{pid})) return 1;
            return 0;
        }
        sys.sleepMs(io, update_poll_ms);
    }
    diagFailed("modelfs: update timed out waiting for pid {d} to replace its image\n", .{pid});
    // Leave update.req for the daemon to consume (see publish above); only the
    // stale ack is discarded, and the next attempt matches on its fresh token.
    _ = sys.unlink(ack_path);
    return 1;
}

/// Actionable diagnostic hint for a failed `update_mod.fetchUrl` (404, 401/403, 429, timeout, etc.).
fn updateFetchHint(err: anyerror) []const u8 {
    return switch (err) {
        error.HttpNotFound => "GitHub has no such repository, or it is private",
        error.HttpDenied => "GitHub refused the request; check GITHUB_TOKEN",
        error.HttpRateLimited => "GitHub rate-limited this host; retry later",
        error.HttpStatus => "the GitHub API answered an error status",
        error.BodyTooLarge => "the answer was past the read cap",
        error.FetchTimeout => "GitHub did not answer in time; retry or check the network",
        error.CaBundleUnreadable => "SSL_CERT_FILE points at an unreadable CA bundle; check the path",
        else => "could not reach GitHub",
    };
}

/// Actionable diagnostic hint for a failed `hf.pull` (404, 401/403, 429, timeout); null when the error name suffices.
fn pullFetchHint(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.RepoNotFound => "Hugging Face has no such repository, or it is private",
        error.ListingDenied, error.DownloadDenied => "Hugging Face refused the request; check HF_TOKEN",
        error.ListingRateLimited, error.DownloadRateLimited => "Hugging Face rate-limited this host; retry later",
        error.ListingTimeout, error.DownloadTimeout => "Hugging Face did not answer in time; retry or check the network",
        error.CaBundleUnreadable => "SSL_CERT_FILE points at an unreadable CA bundle; check the path",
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
        const shown = utf8Prefix(repo, 80);
        diagUsage("want owner/repo, not a URL (got '{s}')\n", .{proto.displayName(shown)});
        return 2;
    };

    var bearer_buf: [update_mod.max_token_bytes + "Bearer ".len]u8 = undefined;
    defer std.crypto.secureZero(u8, &bearer_buf);
    const bearer = blk: {
        const b = update_mod.githubBearer(&bearer_buf, environ) catch |err| {
            switch (err) {
                error.TokenTooLarge => diagFailed("error: {s} exceeds {d} bytes\n", .{ update_mod.token_env, update_mod.max_token_bytes }),
                error.TokenNotHeaderSafe => diagFailed("error: {s} holds a line break\n", .{update_mod.token_env}),
                error.NameTooLong => diagFailed("error: {s} does not fit the request head\n", .{update_mod.token_env}),
            }
            return 1;
        };
        // Disable core dumps while GITHUB_TOKEN is in memory (refuse rather than drop auth).
        if (b != null) {
            disableCoreDumps() catch {
                diagFailed("error: cannot disable core dumps; refusing to update with a token in a dumpable process\n", .{});
                return 1;
            };
        }
        break :blk b;
    };

    const rel_json = update_mod.fetchUrl(io, gpa, api, bearer, environ, update_mod.max_json_bytes) catch |err| {
        diagFailed("error: {s} ({s})\n", .{ updateFetchHint(err), repo });
        return 1;
    };
    defer gpa.free(rel_json);

    var rel = update_mod.parseRelease(gpa, rel_json) catch {
        diagFailed("error: the latest release could not be read\n", .{});
        return 1;
    };
    defer rel.deinit();

    if (!update_mod.trustedGithubUrl(rel.page)) {
        diagFailed("error: refusing to install unverified binary\n", .{});
        return 1;
    }

    var line_buf: [256]u8 = undefined;
    // Check version order before downloading (matches `decide` via `runningIsNewer`).
    const is_current = update_mod.sameRelease(build_options.version, rel.tag);
    if (is_current or update_mod.runningIsNewer(build_options.version, rel.tag)) {
        const rendered = if (is_current)
            update_mod.formatCurrent(&line_buf, update_mod.tool_name, build_options.version, rel.tag)
        else
            update_mod.formatAhead(&line_buf, update_mod.tool_name, build_options.version, rel.tag);
        const line = rendered catch {
            diagFailed("error: could not format the version comparison\n", .{});
            return 1;
        };
        // Command result (exit 0) prints on stdout in every mode; stderr stays clean.
        if (!printOut(io, gpa, "{s}\n", .{line})) return 1;
        // `--check` prints the release page URL even when already current/ahead.
        if (opts.update_check) {
            if (!printOut(io, gpa, "{s}\n", .{rel.page})) return 1;
        }
        return 0;
    }

    const line = update_mod.formatNewRelease(&line_buf, rel.tag, build_options.version) catch {
        diagFailed("error: could not format the version comparison\n", .{});
        return 1;
    };
    if (!printOut(io, gpa, "{s}\n", .{line})) return 1;

    if (opts.update_check) {
        if (!printOut(io, gpa, "{s}\n", .{rel.page})) return 1;
        return 0;
    }

    const target_asset = update_mod.thisAssetName() orelse {
        diagFailed("error: unsupported platform for prebuilt releases\n", .{});
        return 1;
    };

    const a_url = update_mod.assetUrl(rel, target_asset) orelse {
        diagFailed("error: missing release asset {s}; the binary was not replaced\n", .{target_asset});
        return 1;
    };

    const s_url = update_mod.assetUrl(rel, "SHA256SUMS") orelse {
        diagFailed("error: missing checksum sidecar; the binary was not replaced\n", .{});
        return 1;
    };

    if (!update_mod.trustedGithubUrl(a_url) or !update_mod.trustedGithubUrl(s_url)) {
        diagFailed("error: refusing to install unverified binary\n", .{});
        return 1;
    }

    const sums_bytes = update_mod.fetchUrl(io, gpa, s_url, bearer, environ, update_mod.max_sums_bytes) catch |err| {
        diagFailed("error: could not download the checksum sidecar: {s}; the binary was not replaced\n", .{updateFetchHint(err)});
        return 1;
    };
    defer gpa.free(sums_bytes);

    const asset_bytes = update_mod.fetchUrl(io, gpa, a_url, bearer, environ, update_mod.max_asset_bytes) catch |err| {
        diagFailed("error: could not download {s}: {s}; the binary was not replaced\n", .{ target_asset, updateFetchHint(err) });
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
            diagFailed("error: checksum mismatch; refusing to install unverified binary\n", .{});
            return 1;
        },
        .checksum_not_found, .missing_checksums => {
            diagFailed("error: missing checksum sidecar; the binary was not replaced\n", .{});
            return 1;
        },
        .missing_asset => {
            diagFailed("error: missing release asset; the binary was not replaced\n", .{});
            return 1;
        },
        .untrusted_url => {
            diagFailed("error: refusing to install unverified binary\n", .{});
            return 1;
        },
        .unsupported_target => {
            diagFailed("error: unsupported platform for prebuilt releases\n", .{});
            return 1;
        },
        .current, .ahead => return 0,
    }

    const installed_path = update_mod.replaceExecutable(io, gpa, asset_bytes) catch |err| {
        diagFailed("error: could not replace the binary ({s})\n", .{@errorName(err)});
        return 1;
    };
    defer gpa.free(installed_path);

    const installed_line = update_mod.formatInstalled(&line_buf, rel.tag, installed_path) catch {
        diagFailed("error: could not format the install line\n", .{});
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

/// Prints resolved mount knobs as `key = value (source)` (already validated by
/// parseArgs). Never prints the inline PSK value; names file PSKs by path.
fn cmdConfig(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const w = &aw.writer;

    if (opts.origin) |v| {
        try w.print("origin = {s} ({s})\n", .{ proto.displayName(v), knobSource(if (opts.from_env.origin) .origin else null, opts.from_flag.origin, "--origin") });
    } else {
        try w.print("origin = (unset: modelfs mount needs --origin or MODELFS_ORIGIN) (default)\n", .{});
    }
    try w.print("cache = {s} ({s})\n", .{ proto.displayName(opts.cache), knobSource(if (opts.from_env.cache) .cache else null, opts.from_flag.cache, "--cache") });
    if (opts.id) |v| {
        try w.print("id = {s} ({s})\n", .{ proto.displayName(v), knobSource(if (opts.from_env.id) .id else null, opts.from_flag.id, "--id") });
    } else {
        try w.print("id = (unset: mount uses the short hostname) (default)\n", .{});
    }
    try w.print("psk_file = {s} ({s})\n", .{ proto.displayName(opts.psk_file), knobSource(if (opts.from_env.psk_file) .psk_file else null, opts.from_flag.psk_file, "--psk") });
    if (opts.psk_value != null) {
        // Never print the secret value; MODELFS_PSK_VALUE is its sole source.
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
            try w.print("{s}", .{proto.displayName(s)});
        }
        try w.print(" ({s})\n", .{knobSource(null, opts.from_flag.seed, "--seed")});
    }
    try w.print("direct_io = {s} ({s})\n", .{ if (opts.direct_io) "on" else "off", knobSource(null, opts.from_flag.direct_io, "--direct-io/--kernel-cache") });
    try w.print("allow_other = {s} ({s})\n", .{ if (opts.allow_other) "on" else "off", knobSource(null, opts.from_flag.allow_other, "--allow-other") });
    try w.print("detach = {s} ({s})\n", .{ if (opts.detach) "on" else "off", knobSource(null, opts.from_flag.detach, "--detach/-f") });

    return if (writeOut(io, aw.written())) 0 else 1;
}

/// Downloads one Hugging Face revision onto `--origin` (no daemon/PSK needed);
/// skips files already present at listed size so reruns resume idempotently.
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
    // Default destination to repo id to avoid collisions.
    const dest = opts.dest orelse repo;
    // Refuse empty, invalid, or `.cluster` destinations (root placement would sit beside `.cluster`).
    if (dest.len == 0 or !proto.relOk(dest) or proto.relIsCluster(dest)) {
        diagUsage("modelfs: --dest {s} is not a path under the origin\n", .{proto.displayName(dest)});
        return 2;
    }

    const origin = resolveOriginDir(io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);

    // Fall back to anonymous only on absent token; surface OOM and invalid token errors.
    const token: ?[]u8 = hf.loadToken(gpa, environ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TokenTooLarge => {
            diagFailed("modelfs: Hugging Face token exceeds {d} bytes; check HF_TOKEN or the token file\n", .{hf.max_token_bytes});
            return 1;
        },
        error.TokenPathTooLong => {
            diagFailed("modelfs: Hugging Face token path is too long; check HF_HOME, XDG_CACHE_HOME, or HOME\n", .{});
            return 1;
        },
        error.TokenFileUnreadable => {
            diagFailed("modelfs: cannot read Hugging Face token file; check HF_HOME/token, XDG_CACHE_HOME/huggingface/token, or HOME/.cache/huggingface/token and its permissions\n", .{});
            return 1;
        },
        error.TokenNotHeaderSafe => {
            diagFailed("modelfs: token contains a line break; refusing header-unsafe token\n", .{});
            return 1;
        },
    };
    defer if (token) |t| {
        std.crypto.secureZero(u8, t);
        gpa.free(t);
    };
    // Disable core dumps while HF bearer token is in memory.
    if (token != null) {
        disableCoreDumps() catch {
            diagFailed("modelfs: cannot disable core dumps; refusing to pull with a token in a dumpable process\n", .{});
            return 1;
        };
    }

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    httpfetch.seedCaBundleFromEnv(io, gpa, &client, environ, .{ .nanoseconds = @as(i96, sys.nowSec(io)) * std.time.ns_per_s }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            printErr("modelfs: SSL_CERT_FILE points at an unreadable CA bundle; check the path\n", .{});
            return 1;
        },
    };
    var report: hf.Report = .{};
    hf.pull(gpa, io, &client, origin, dest, repo, opts.revision, token, &report) catch |err| {
        // Emit one diagnostic line: separate `hint` field in JSON mode, inline in text mode.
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

/// Re-validates origin/cache/mount as disjoint realpathed directories on
/// handover (guards against symlink repoints or file replacement between images).
/// Returns the failing name/pair or null if disjoint.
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
        diagFailed("modelfs: _handover needs --state-fd N MOUNTPOINT\n", .{});
        return 1;
    };
    var owned = handover.readStateFd(gpa, @intCast(handoff.state_fd)) catch |err| {
        sys.close(handoff.state_fd);
        diagFailed("modelfs: cannot read handover state fd {d} ({t})\n", .{ handoff.state_fd, err });
        return 1;
    };
    // Close the PSK-bearing memfd immediately so it does not remain in /proc/<pid>/fd.
    sys.close(handoff.state_fd);
    defer {
        std.crypto.secureZero(u8, owned.psk);
        owned.deinit();
    }
    active_log_level = owned.log_level;
    // Verify argv mountpoint matches the handover state blob.
    if (!std.mem.eql(u8, handoff.mount, owned.mount)) {
        diagFailed("modelfs: handover state names {s} but argv names {s}\n", .{ owned.mount, handoff.mount });
        return 1;
    }
    disableCoreDumps() catch {
        diagFailed("modelfs: cannot disable core dumps; refusing handover with the PSK in a dumpable process\n", .{});
        return 1;
    };
    scrubPskEnv();

    // Re-check disjoint realpaths against symlink repoints since outgoing mount.
    if (refused_overlap_names(init.io, gpa, owned.origin, owned.cache, owned.mount)) |pair| {
        diagFailed("modelfs: handover state {s} now overlap; refusing to serve\n", .{pair});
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
        diagFailed("modelfs: handover state carries no usable FUSE_INIT request\n", .{});
        teardownMount(st);
        return 1;
    };
    errdefer teardownMount(st);
    sys.requireKernelFloor() catch {
        teardownMount(st);
        return 1;
    };
    fuse_fs.restoreMaps(st, &owned) catch {
        diagFailed("modelfs: cannot restore the inode and open-file tables after handover\n", .{});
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
    // Consume update.req to adopt the CLI's ack token and prevent SIGUSR2 replay.
    // Quiet on ENOENT; log read/decode/OOM errors since the waiting CLI will time out.
    {
        var pbuf: [c.PATH_MAX]u8 = undefined;
        if (sys.joinZ(&pbuf, owned.cache, handover.req_file)) |rp| {
            var open_errno: i32 = 0;
            var req_owner: u32 = 0;
            if (sys.readFileAllocNoFollowOpenErrno(gpa, rp, handover.req_max_bytes, &open_errno, &req_owner)) |req_blob| {
                defer gpa.free(req_blob);
                if (!handover.reqOwnerOk(req_owner, sys.euidSelf())) {
                    printErr("modelfs: {s} owned by uid {d}, not this daemon (uid {d} or root); no update token, no ack\n", .{ rp, req_owner, sys.euidSelf() });
                } else if (handover.decodeReq(gpa, req_blob)) |parsed| {
                    defer parsed.deinit();
                    if (adoptUpdateToken(st, parsed.value.token)) |tok| {
                        st.update_token = tok;
                    } else {
                        diagFailed("modelfs: cannot copy update token from {s} (out of memory); no ack, waiting CLI will time out\n", .{rp});
                    }
                } else |err| {
                    diagFailed("modelfs: cannot decode {s} ({t}); no update token, no ack\n", .{ rp, err });
                }
            } else |err| {
                if (err != error.OpenFailed or open_errno != c.ENOENT)
                    diagFailed("modelfs: cannot read {s} ({t} errno {d}); no update token, no ack\n", .{ rp, err, open_errno });
            }
            _ = sys.unlink(rp);
        } else |_| {}
    }
    // Log handover resume (with restored node/open counts) before attach() blocks.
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
    // Verify origin is a reachable directory so typos/files fail instead of listing empty.
    const real = resolveOriginDir(io, gpa, origin) catch return 1;
    defer gpa.free(real);

    // Copy and sort rows (by filename) and addrs (via addrTieLess) for
    // deterministic output independent of NFS readdir/getifaddrs order;
    // walkLeases aliases a stack buffer.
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

        // Unwind partial Row via one defer; `n` tracks initialized entries in `addrs`.
        pub fn visit(acc: *@This(), name: []const u8, parsed: std.json.Parsed(proto.Lease)) void {
            const lease = parsed.value;
            // Match Catalog.refresh: skip invalid ids (non-ASCII/control) that the daemon never dials.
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
            // Keep only dialable IPv4 quads with nonzero ports (matching pushPath).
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
            // Ownership transferred to `rows`; disarm unwind defer.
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
            // Reachable origin without `.cluster` is an empty cluster (empty JSON stream / text notice).
            if (clispec.asJson(opts.output, false)) return 0;
            return if (printOut(io, gpa, "no cluster leases at {s}/{s}\n", .{ origin, proto.cluster_dir })) 0 else 1;
        },
        .io_err => |e| {
            // Unreadable `.cluster` (EIO/ENOTDIR/EACCES): report error on stderr, never empty cluster.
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
            // Escape id/ip via jsonStringBytes so non-UTF-8 bytes stay JSON strings.
            var head_buf: [256]u8 = undefined;
            const head = std.mem.print(&head_buf, "{{\"id\":", .{}) catch return 1;
            var mid_buf: [256]u8 = undefined;
            const mid = std.mem.print(&mid_buf, ",\"until\":{d},\"live\":{},\"addrs\":[", .{ r.until, discover.leaseLive(r.until, now) }) catch return 1;
            // Stream parts: head, escaped id, mid, then per-addr objects.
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
        // Withhold control bytes from shared-storage ids/IPs to block terminal injection.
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

/// Strips `/models/` (or bare `/models`) and a leading `/`; callers still run `relOk`/`relIsCluster`.
fn mountRel(path: []const u8) []const u8 {
    var rel = path;
    if (std.mem.startsWith(u8, rel, "/models/")) rel = rel["/models/".len..];
    // Bare `/models` is the mount root (empty), not origin-root file "models".
    if (std.mem.eql(u8, rel, "/models")) rel = "";
    if (rel.len > 0 and rel[0] == '/') rel = rel[1..];
    return rel;
}

/// Validates `rel` for CLI commands (pin/verify/dupes) before any I/O; emits usage error and returns true if refused.
fn refuseCliRel(cmd: Command, rel: []const u8) bool {
    // Usage error (callers exit 2): nothing attempted.
    if (!proto.relOk(rel)) {
        // Distinguish empty (e.g. stripped `/models/`) from traversal outside root.
        if (rel.len == 0)
            diagUsage("{s}: empty path (need a path relative to the mount, not /models itself)\n", .{cmd.name()})
        else
            diagUsage("{s}: refusing path outside the mount root\n", .{cmd.name()});
        return true;
    }
    // Hide `.cluster` control plane (matches FUSE and peer HTTP).
    if (proto.relIsCluster(rel)) {
        diagUsage("{s}: refusing cluster control path\n", .{cmd.name()});
        return true;
    }
    return false;
}

fn cmdPin(io: std.Io, gpa: std.mem.Allocator, opts: Opts, path: []const u8, on: bool) !u8 {
    // Require `--origin` (exit 2) before creating cache layout so pins cannot land against no mount.
    if (opts.origin == null) {
        // Exit 2 (usage), like other missing-operand refusals.
        diagUsage("{s} needs --origin (or MODELFS_ORIGIN)\n", .{if (on) "pin" else "unpin"});
        return 2;
    }
    const rel = mountRel(path);
    // Gate before ensureLayout so a refused path cannot create cache dirs.
    if (refuseCliRel(if (on) .pin else .unpin, rel)) return 2;
    // Use injected process Io for recency/mutex clocks.
    var store = store_mod.Store.init(gpa, io, opts.origin.?, opts.cache, opts.piece);
    defer store.deinit();
    // Report layout errno (distinguishes EACCES vs ENOSPC).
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
    // Journal audit record for persistent pin state (rel already passed relOk).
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

/// Lists sorted pin markers under `cache/pin/` (origin-free, read-only, creates
/// no layout; DR replay input per docs/recovery.md section A). Missing dir is empty.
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
            // Escape via jsonStringBytes so non-UTF-8 pin names stay JSON strings.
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

/// Quiet pid + 120s heartbeat probe (no diagnostics). Fails closed (`true`) if
/// `status.json` exists but is unreadable/unparseable so tools avoid rewriting live sidecars.
fn daemonRunning(io: std.Io, gpa: std.mem.Allocator, cache: []const u8) bool {
    var z: [c.PATH_MAX]u8 = undefined;
    const p = store_mod.Store.cacheStatusPath(cache, &z) catch return true;
    var open_errno: i32 = 0;
    const blob = sys.readFileAllocNoFollowOpenErrno(gpa, p, fuse_fs.status_doc_max_bytes, &open_errno, null) catch |err| {
        return !(err == error.OpenFailed and open_errno == c.ENOENT);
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

fn metaStatSame(a: c.struct_stat, b: c.struct_stat) bool {
    return a.st_dev == b.st_dev and
        a.st_ino == b.st_ino and
        a.st_size == b.st_size and
        a.st_mtim.tv_sec == b.st_mtim.tv_sec and
        a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

/// Rehashes marked cache pieces (opened read-only) against trusted digests
/// (origin manifest or learned hashes) and clears mismatched marks. Safe offline
/// (persists cleared bits) or alongside a live daemon (unlinks `meta/<rel>.pieces`
/// on mismatch to avoid resurrecting punched bits). Files without trusted hashes
/// report "no trusted hashes" without clearing marks.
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
    if (refuseCliRel(.verify, rel)) return 2;
    // Use injected Io for expectedHash retry and recency clocks.
    var store = store_mod.Store.init(gpa, io, origin, cache, opts.piece);
    defer store.deinit();
    const layout_rc = store.ensureLayout();
    if (layout_rc != 0) {
        diagFailed("cannot create cache dirs under {s} (errno {d})\n", .{ cache, -layout_rc });
        return 1;
    }
    // Prefer the sidecar's recorded piece grid over `--piece` (falls back if absent),
    // and validate it against the cache fs block size before sizing allocations off it.
    if (store.sidecarPieceSize(rel)) |ps| {
        var what_buf: [256]u8 = undefined;
        const what = std.mem.print(&what_buf, "cache sidecar for {s}", .{proto.displayName(rel)}) catch "cache sidecar";
        validateCachePieceSize(&store, ps, what) catch return 1;
        store.piece_size = ps;
    }
    const piece_size = store.piece_size;
    // Require regular origin file to establish size and identity.
    var st: c.struct_stat = undefined;
    const sstat = store.statOrigin(rel, &st);
    if (sstat != 0) {
        diagFailed("origin stat failed for {s} (errno {d})\n", .{ rel, -sstat });
        return 1;
    }
    if ((st.st_mode & c.S_IFMT) != c.S_IFREG) {
        diagFailed("verify: {s} is not a regular file\n", .{rel});
        return 1;
    }
    const size = sys.sizeFromStat(st.st_size) orelse {
        diagFailed("origin size unusable for {s}\n", .{rel});
        return 1;
    };
    var meta_path_buf: [c.PATH_MAX]u8 = undefined;
    const meta_path: ?[*:0]u8 = store.cacheMetaPath(&meta_path_buf, rel) catch null;
    var meta_st0: c.struct_stat = undefined;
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
    // Walk marked pieces via `Bitfield.nextSet`, stream-hashing in 64 KiB chunks
    // (read-only fd, never creating/truncating cache data), and persist once after.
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
        // Lazy-load origin manifest; stop early if no trusted hashes exist.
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
        var meta_st1: c.struct_stat = undefined;
        const meta_unchanged = meta_st0_ok and (if (meta_path) |mp|
            sys.lstatPath(mp, &meta_st1) == 0 and metaStatSame(meta_st0, meta_st1)
        else
            false);
        if (daemonRunning(io, gpa, cache) or !meta_unchanged) {
            // Live daemon or sidecar change: unlink sidecar rather than writing a
            // stale bitfield snapshot that could resurrect punched pieces.
            store.distrust(rel);
        } else {
            file.mu.lockUncancelable(io);
            _ = store.saveBits(file, false);
            file.mu.unlock(io);
        }
    }
    std.log.info("verified {s}: {d} piece(s) checked, {d} mismatch(es) cleared", .{ rel, checked, mismatches });
    // Report cache read failures distinctly from "no trusted hashes" and exit 1.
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
    // Gate MODELFS_ID/--id refusals via displayName so ESC/CR/LF cannot inject into terminals.
    var buf: [512]u8 = undefined;
    {
        const line = badIdLine(&buf, "\x1b]0;pwned\x07");
        try std.testing.expect(std.mem.find(u8, line, "\x1b") == null);
        try std.testing.expect(std.mem.find(u8, line, "\n2026-08-26 forged") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    // UTF-8 C1 controls (0xC2 0x80..0x9F) are withheld like C0.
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
    // Printable invalid ids (e.g. quote) still echo verbatim.
    {
        const line = badIdLine(&buf, "a\"b");
        try std.testing.expect(std.mem.find(u8, line, "--id \"a\"b\":") != null);
    }
    // Oversized ids fall back to the generic refusal line.
    const long = badIdLine(buf[0..64], &@as([100]u8, @splat('x')));
    try std.testing.expectEqualStrings("--id unusable as cluster id (see 'modelfs help')\n", long);
}

test "listenPort accepts bare port per --listen [IP:]PORT" {
    // bare port must win, not fall back to the default (regression: it did)
    try std.testing.expectEqual(@as(u16, 19090), try listenPort("19090"));
    try std.testing.expectEqual(@as(u16, 19090), try listenPort("127.0.0.1:19090"));
    // Host part is ignored (wildcard bind) when an explicit port is present.
    try std.testing.expectEqual(@as(u16, 19090), try listenPort("spark1:19090"));
    try std.testing.expectEqual(@as(u16, 19090), try listenPort(":19090"));
    // Bare words or empty specs have no port and must fail rather than default to 18080.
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
    // u64 max + 1 overflows the mul/add ladder.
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

/// Independent parseSize oracle using std.fmt.parseInt so mul/add ladder bugs cannot self-confirm.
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

/// Fuzzes CLI value parsers (--piece, watermarks, --seed, --listen) against
/// independent oracles, canonical roundtrip, and HOST:PORT port agreement.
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

    // --seed (HOST[:PORT]) and --listen ([IP:]PORT) must agree on explicit ports.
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
            // Bare "0" is a --seed host (port 18080) but refused as --listen port 0.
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
    // Real directories on disk (gate realpaths): cache under mountpoint must be refused.
    var base = std.testing.tmpDir(.{ .iterate = true });
    defer base.cleanup();
    try base.dir.createDirPath(io, "origin");
    try base.dir.createDirPath(io, "mount/cache");
    try base.dir.createDirPath(io, "cache");
    // Build absolute path under .zig-cache/tmp/<sub_path>.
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
    // Root "/" contains everything.
    try std.testing.expect(pathsOverlap("/x", "/"));
    // Cache under origin would publish piece files through the shared store.
    try std.testing.expect(pathsOverlap("/net/nas/models", "/net/nas/models/cache"));
    try std.testing.expect(pathsOverlap("/var/cache/modelfs", "/var/cache/modelfs"));
    // String prefix without path boundary is not containment (e.g. /models2 vs /models).
    try std.testing.expect(!pathsOverlap("/models2/c", "/models"));
    try std.testing.expect(!pathsOverlap("/models", "/models2/c"));
    try std.testing.expect(!pathsOverlap("/a/b", "/a/bc"));
    try std.testing.expect(!pathsOverlap("/other", "/m"));
}

test "parseArgs refuses unknown MODELFS_ variables as typos" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // Misspelled MODELFS_* vars fail on every config-reading command.
    try environ.put("MODELFS_CACHEE", "/intended/cache");
    try std.testing.expectError(error.UnknownEnv, parseArgs(gpa, &environ, &.{ "mount", "--origin", "/o" }));
    try std.testing.expectError(error.UnknownEnv, parseArgs(gpa, &environ, &.{"status"}));
    // Foreign env vars pass untouched; known MODELFS_* vars apply.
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
    // Verify every entry in env_knobs is actually applied by parseArgs (none silently ignored).
    for (env_knobs) |knob| {
        var environ = std.process.Environ.Map.init(gpa);
        defer environ.deinit();
        try environ.put("PATH", "/usr/bin");
        try environ.put(knob.name, switch (knob.field) {
            .origin => "/env/origin",
            .cache => "/env/cache",
            .psk_file => "/env/psk",
            .psk_value => "envsecret-envsecret-envsecret-0123",
            .id => "env-node",
            .log => "err",
        });
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        switch (knob.field) {
            .origin => try std.testing.expectEqualStrings("/env/origin", parsed.opts.origin.?),
            .cache => try std.testing.expectEqualStrings("/env/cache", parsed.opts.cache),
            .psk_file => try std.testing.expectEqualStrings("/env/psk", parsed.opts.psk_file),
            .psk_value => try std.testing.expectEqualStrings("envsecret-envsecret-envsecret-0123", parsed.opts.psk_value.?),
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

    // Assert exact full report (knobs, order, and sources).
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
    try environ.put("MODELFS_PSK_VALUE", "cluster-secret-hex-cluster-secret-hex");

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    // --cache beats MODELFS_CACHE, so the reported source must be the flag.
    const parsed = try parseArgs(gpa, &environ, &.{ "config", "--cache", "/flag/cache" });
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(@as(u8, 0), try cmdConfig(std.testing.io, gpa, parsed.opts));
    // --cache beats MODELFS_CACHE; inline PSK value must stay redacted.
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
    // Secret value must never appear anywhere in config output.
    try std.testing.expect(std.mem.find(u8, out.items, "cluster-secret-hex") == null);
}

test "config and mount refuse an inline PSK mount would reject, without printing it" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // Short, oversized, and line-break secrets fail at parse time on
    // mount/config, but stay inert on non-mount commands that never load them.
    try environ.put("MODELFS_PSK_VALUE", "short");
    try std.testing.expectError(error.PskTooShort, parseArgs(gpa, &environ, &.{"config"}));
    try std.testing.expectError(error.PskTooShort, parseArgs(gpa, &environ, &.{"mount"}));
    {
        const parsed = try parseArgs(gpa, &environ, &.{"status"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("short", parsed.opts.psk_value.?);
    }
    var big_buf: [proto.max_psk_bytes + 1]u8 = @splat('k');
    try environ.put("MODELFS_PSK_VALUE", &big_buf);
    try std.testing.expectError(error.PskTooLarge, parseArgs(gpa, &environ, &.{"config"}));
    try environ.put("MODELFS_PSK_VALUE", "ab\ncd padded well past the floor ok");
    try std.testing.expectError(error.PskNotHeaderSafe, parseArgs(gpa, &environ, &.{"mount"}));
    try std.testing.expectError(error.PskNotHeaderSafe, parseArgs(gpa, &environ, &.{"config"}));
}

test "config withholds control bytes in reported paths" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_ORIGIN", "/tmp/a\nFORGED");
    try environ.put("MODELFS_CACHE", "/tmp/b\x1b]0;pwned\x07");
    try environ.put("MODELFS_PSK", "/tmp/c\rd");
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    const parsed = try parseArgs(gpa, &environ, &.{"config"});
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(@as(u8, 0), try cmdConfig(std.testing.io, gpa, parsed.opts));
    try std.testing.expect(std.mem.find(u8, out.items, "FORGED") == null);
    try std.testing.expect(std.mem.find(u8, out.items, "pwned") == null);
    try std.testing.expect(std.mem.find(u8, out.items, "<name withheld: control bytes>") != null);
}

test "config takes the mount options and is refused them nowhere else" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("PATH", "/usr/bin");

    // config resolves mount options (same scope as mount).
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
    // Insert Z before A to verify deterministic lexicographical selection (not map order).
    try environ.put("MODELFS_ZZZ", "1");
    try environ.put("MODELFS_AAA", "1");
    try environ.put("PATH", "/usr/bin");
    try environ.put("MODELFS_CACHE", "/env/cache");
    try std.testing.expectEqualStrings("MODELFS_AAA", unknownEnvName(&environ).?);
    try std.testing.expectError(error.UnknownEnv, parseArgs(gpa, &environ, &.{"status"}));
}

test "unknownEnvLine renders refused names through the displayName echo gate" {
    // Gate unknown MODELFS_* names via displayName to block ESC/CR/LF injection.
    var buf: [512]u8 = undefined;
    {
        const line = unknownEnvLine(&buf, "MODELFS_\x1b]0;pwned\x07");
        try std.testing.expect(std.mem.find(u8, line, "\x1b") == null);
        try std.testing.expect(std.mem.find(u8, line, "<name withheld: control bytes>") != null);
    }
    // UTF-8 C1 controls are withheld like C0.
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
    // Printable typos still echo verbatim.
    {
        const line = unknownEnvLine(&buf, "MODELFS_CACHEE");
        try std.testing.expect(std.mem.find(u8, line, "unknown environment variable MODELFS_CACHEE") != null);
    }
    // Oversized names fall back to the generic refusal line.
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

    var zbuf: [c.PATH_MAX]u8 = undefined;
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
    // Prefer CLOCK_BOOTTIME (boot_s) so suspend time counts toward staleness.
    const io = std.testing.io;
    const boot = sys.bootSec(io);
    const mono = sys.monoSec(io);
    try std.testing.expect(boot >= mono);
    // Fresh boot_s wins over hours-old mono_s: age is the 5s gap (plus a
    // one-second tick), not merely under the 120s staleness bound — a
    // minutes-granularity or wrong-clock reading must fail here.
    const doc: StatusLiveness = .{ .pid = 1, .mono_s = mono - 7200, .boot_s = boot - 5 };
    const age = statusAgeSecs(io, doc).?;
    try std.testing.expect(age >= 4 and age <= 10);
    // Without boot_s the older document still ages on the awake clock.
    const legacy: StatusLiveness = .{ .pid = 1, .mono_s = mono - 7200 };
    try std.testing.expect(statusAgeSecs(io, legacy).? >= 7200);
}

test "status age takes a future wall stamp by its gap, not as fresh" {
    // Future now_s uses symmetric gap so a clock-corrected leftover does not read as age 0.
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
    // Live pid exits 0 and prints document verbatim.
    {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        captured_stdout = &out;
        defer captured_stdout = null;
        try std.testing.expectEqual(@as(u8, 0), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
        try std.testing.expectEqualStrings(live_doc, out.items);
    }

    // Exited pid (crash/SIGKILL leftover) exits 1 as not running.
    var dead_buf: [96]u8 = undefined;
    const dead_doc = try std.mem.print(&dead_buf, "{{\"id\":\"me\",\"pid\":-3,\"uptime_s\":99}}\n", .{});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), dead_doc));
    try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));

    // Wedged daemon (live pid, stale now_s fallback > 120s) exits 1; fresh serves.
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

    // Prefer mono_s over now_s so NTP jumps do not flip liveness.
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

    // Future mono_s (previous-boot leftover or hostile stamp) must fail liveness.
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

    // i64 min now_s must saturate as stale without overflowing.
    {
        var min_buf: [128]u8 = undefined;
        const min_doc = try std.mem.print(&min_buf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d}}}\n", .{ sys.pidSelf(), std.math.minInt(i64) });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), min_doc));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
    }

    // An unparseable leftover gets the same verdict as an absent one.
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "not json"));
    try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));

    // Unopenable status.json (self-symlink ELOOP) exits 1 via cannot-read branch.
    {
        var sbuf: [192]u8 = undefined;
        try std.testing.expectEqual(@as(i32, 0), c.unlink(try sys.toZ(&zbuf, fp)));
        try std.testing.expectEqual(@as(i32, 0), c.symlink(try sys.toZ(&zbuf, fp), try sys.toZ(&sbuf, fp)));
        try std.testing.expectEqual(@as(u8, 1), try cmdStatus(std.testing.io, gpa, .{ .cache = cache_d }));
    }

    // Planted symlink to another document fails ELOOP via O_NOFOLLOW.
    {
        var live_path_buf: [192]u8 = undefined;
        var sbuf: [192]u8 = undefined;
        const other = try std.mem.print(&live_path_buf, "{s}/other.json", .{cache_d});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, other), live_doc));
        try std.testing.expectEqual(@as(i32, 0), c.unlink(try sys.toZ(&zbuf, fp)));
        // Relative symlink must fail O_NOFOLLOW instead of serving other.json.
        try std.testing.expectEqual(@as(i32, 0), c.symlink("other.json", try sys.toZ(&sbuf, fp)));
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

    // Exact status_doc_max_bytes document must succeed.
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

    // One byte over status_doc_max_bytes exits 1 naming the size cap, not "no status.json".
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
    // Child.kill both signals and reaps (no second wait).
    defer child.kill(std.testing.io);

    var ready_buf: [192]u8 = undefined;
    const ready = try std.mem.print(&ready_buf, "{s}/child.ready", .{cache_d});
    var waited: u32 = 0;
    while (waited < 2000) : (waited += 20) {
        var stbuf: c.struct_stat = undefined;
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

test "cmdUpdate timeout leaves update.req for the daemon and drops only the ack" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-update-timeout");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Live but never-acking daemon: a shell that ignores SIGUSR2 and loops.
    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{ "sh", "-c", "trap '' USR2; while true; do sleep 3600; done" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer child.kill(std.testing.io);
    const child_pid: i32 = child.id.?;

    var sbuf: [512]u8 = undefined;
    const mono_s: i64 = @intCast(@divTrunc(sys.monoNs(std.testing.io), std.time.ns_per_s));
    const status = try std.fmt.bufPrint(&sbuf, "{{\"id\":\"me\",\"pid\":{d},\"now_s\":{d},\"mono_s\":{d},\"uptime_s\":1,\"peers\":0,\"piece\":16,\"inflight\":0,\"stats\":{{}}}}\n", .{ child_pid, sys.nowSec(std.testing.io), mono_s });
    var sp: [288]u8 = undefined;
    var ap: [288]u8 = undefined;
    var zbuf: [c.PATH_MAX]u8 = undefined;
    const status_path = try std.mem.print(&sp, "{s}/status.json", .{cache_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, status_path), status));

    // A stale ack from an earlier attempt must be discarded on timeout.
    const ack_path = try std.mem.print(&ap, "{s}/{s}", .{ cache_d, handover.ack_file });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, ack_path), "{\"token\":\"stale\"}\n"));

    const saved_wait, const saved_poll = .{ update_wait_ms, update_poll_ms };
    update_wait_ms = 150;
    update_poll_ms = 10;
    defer update_wait_ms, update_poll_ms = .{ saved_wait, saved_poll };

    try std.testing.expectEqual(@as(u8, 1), try cmdUpdate(std.testing.io, gpa, null, .{ .cache = cache_d }));

    // The daemon may still consume update.req after we stop waiting; a retry
    // republishes atomically before signalling, so no stale replay is possible.
    var rp: [192]u8 = undefined;
    const req_path = try std.mem.print(&rp, "{s}/{s}", .{ cache_d, handover.req_file });
    var stbuf: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(try sys.toZ(&zbuf, req_path), &stbuf));
    try std.testing.expect(sys.statPath(try sys.toZ(&zbuf, ack_path), &stbuf) != 0);
}

test "publishReqStaged leaves no staging file on a failed publish and republishes cleanly" {
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-stage-req");
    defer sys.deleteTree(std.testing.io, cache_d);

    var reqp: [256]u8 = undefined;
    const req_path = try std.mem.print(&reqp, "{s}/{s}", .{ cache_d, handover.req_file });
    var req_z: [c.PATH_MAX]u8 = undefined;
    var sbuf: [32]u8 = undefined;
    const ext = try std.mem.print(&sbuf, ".tmp.{d}", .{sys.pidSelf()});
    var spp: [300]u8 = undefined;
    const staged_path = try std.mem.print(&spp, "{s}{s}", .{ req_path, ext });
    var sp_z: [c.PATH_MAX]u8 = undefined;
    const staged_z = try sys.toZ(&sp_z, staged_path);
    var stbuf: c.struct_stat = undefined;

    // Rename onto a directory fails; staging file must be unlinked immediately.
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(req_path, 0o755));
    try std.testing.expectError(error.StageRenameFailed, publishReqStaged(cache_d, "first"));
    try std.testing.expect(sys.statPath(staged_z, &stbuf) != 0);

    // Once unblocked, repeated publishes replace cleanly without leaving stages.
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

/// Fuzzes StatusLiveness JSON parsing and statusAgeSecs against untrusted
/// status.json: asserts fail-closed parsing, determinism, and overflow-free
/// symmetric monotonic/boot/wall age.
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
    // Regular file passes realpath but must fail the --origin directory gate.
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

    // Existing origin without .cluster is an empty cluster (exit 0).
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

    // Unreachable origin fails with exit 1.
    var nb: [160]u8 = undefined;
    const absent = try std.mem.print(&nb, "{s}/does-not-exist", .{origin_d});
    try std.testing.expectEqual(@as(u8, 1), try cmdPeers(std.testing.io, gpa, .{ .origin = absent }));

    // Regular file at --origin fails with exit 1.
    var wb: [256]u8 = undefined;
    var fb: [160]u8 = undefined;
    const file_origin = try std.mem.print(&fb, "{s}/regular", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&wb, file_origin), "x"));
    try std.testing.expectEqual(@as(u8, 1), try cmdPeers(std.testing.io, gpa, .{ .origin = file_origin }));

    // Regular file at origin/.cluster fails with exit 1 (stderr only, empty stdout).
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

    // Regression: dupes --all previously exited 0 on file/absent origins.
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
    // Skip non-ASCII/emoji ids (fail validId) and drop non-quad/undialable/port-0 addrs, matching Catalog.refresh.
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

    // Self-referential symlink (ELOOP) beside healthy lease: skip poisoned entry, keep spark9.
    var zbuf: [192]u8 = undefined;
    var sbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const poison_fp = try std.mem.print(&pbuf, "{s}/poison.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), c.symlink(try sys.toZ(&zbuf, poison_fp), try sys.toZ(&sbuf, poison_fp)));
    const live_fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, live_fp), "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[]}"));
    // Keep expired leases visible (sorted by filename).
    const old_fp = try std.mem.print(&pbuf, "{s}/old.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, old_fp), "{\"id\":\"old\",\"until\":1,\"addrs\":[]}"));
    // Skip leading-dot filenames (invalid lease ids).
    const hidden_fp = try std.mem.print(&pbuf, "{s}/.hidden.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, hidden_fp), "{\"id\":\"hidden\",\"until\":4102444800,\"addrs\":[]}"));

    // Suppress expected cannot-open warning from test runner stderr.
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
    // Document order is .9:18081 then .1:18080; output must sort by ip then port.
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
    try std.testing.expectEqual(@as(i32, 0), c.symlink("outside.lease", try sys.toZ(&sbuf, planted_fp)));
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
    var stbuf: c.struct_stat = undefined;

    // Strips `/models/` prefix and writes marker at `cache/pin/<rel>` (consulted by culling).
    try std.testing.expectEqual(@as(u8, 0), try cmdPin(std.testing.io, gpa, opts, "/models/gguf/big.gguf", true));
    var pin_buf: [192]u8 = undefined;
    const pin_fp = try std.mem.print(&pin_buf, "{s}/pin/gguf/big.gguf", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, pin_fp), &stbuf) == 0);

    // Traversal `..` exits 2 without writing outside cache/pin.
    try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts, "../escape.bin", true));
    const escape_fp = try std.mem.print(&pbuf, "{s}/pin/escape.bin", .{cache_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zb, escape_fp), &stbuf) != 0);

    // Bare `/models/` strips to empty and exits 2.
    try std.testing.expectEqual(@as(u8, 2), try cmdPin(std.testing.io, gpa, opts, "/models/", true));

    // Refuse `.cluster` control-plane paths (component match, not substring: `.clusterfoo` allowed).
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
    try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.statPath(try sys.toZ(&zb, pin_fp), &stbuf));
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

    // Absent pin dir is empty and creates no cache layout.
    var zb: [224]u8 = undefined;
    var pbuf: [224]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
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

    // Skip planted `.cluster` entries and symlinks (report operator pin files only).
    const cluster_dir = try std.mem.print(&pbuf, "{s}/pin/.cluster", .{cache_d});
    _ = sys.mkdirAll(cluster_dir, 0o755);
    var zb2: [224]u8 = undefined;
    const cluster_file = try std.mem.print(&pbuf, "{s}/pin/.cluster/spark1.json", .{cache_d});
    _ = sys.writeFileOwnerOnly(try sys.toZ(&zb2, cluster_file), "");
    var zb4: [224]u8 = undefined;
    const link_to = try std.mem.print(&pbuf, "{s}/pin/link.gguf", .{cache_d});
    _ = c.symlink("a.gguf", try sys.toZ(&zb4, link_to));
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

    // Non-UTF-8 pin name (0xff) must emit as escaped JSON string, not byte array.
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
    var stbuf: c.struct_stat = undefined;

    // Missing --origin exits 2 without creating cache layout.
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

/// Returns the cache data filesystem block size (minimum legal `--piece` / sidecar grid).
fn cacheFsBlockSize(gpa: std.mem.Allocator, origin: []const u8, cache: []const u8) !u32 {
    var store = store_mod.Store.init(gpa, std.testing.io, origin, cache, piece.default_size);
    defer store.deinit();
    try std.testing.expectEqual(@as(i32, 0), store.ensureLayout());
    var buf: [c.PATH_MAX]u8 = undefined;
    const path = try store.cacheDataPath(&buf, "");
    var fs: c.struct_statfs = undefined;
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
    // Use cache fs block size as grid (>= 16B, so file is 1 piece).
    const grid = try cacheFsBlockSize(gpa, origin_d, cache_d);
    try std.testing.expect(grid >= 16);
    const opts = Opts{ .origin = origin_d, .cache = cache_d, .piece = grid };

    // Without a manifest there are no trusted hashes: exit 0, nothing cleared.
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, opts, "m.bin"));

    // Publish manifest by filling from origin and publishing learned hashes.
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

    // Corrupt cached bytes; verify uses sidecar's recorded grid (not mismatched --piece), clears mark, exits 1.
    var dpb: [256]u8 = undefined;
    const dp = try std.mem.print(&dpb, "{s}/data/m.bin", .{cache_d});
    const cfd = sys.open(try sys.toZ(&zb, dp), c.O_WRONLY, 0);
    try std.testing.expect(cfd >= 0);
    defer sys.close(cfd);
    const junk: [16]u8 = @splat(0xAA);
    try std.testing.expectEqual(@as(isize, 16), sys.pwriteAll(cfd, &junk, 0));
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid * 2,
    }, "m.bin"));

    // Cleared mark persisted: second verify checks 0 pieces and exits 0.
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, opts, "m.bin"));

    // Refuse escapes, `.cluster`, and missing `--origin` with exit 2.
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

    // Bare 8B sidecar header with non-block-aligned grid (1000) must fail validation before sizing allocations.
    var mb: [c.PATH_MAX]u8 = undefined;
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

    // Refused naming the sidecar artifact.
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{ .origin = origin_d, .cache = cache_d, .piece = piece.default_size }, "m.bin"));

    // Same header with a valid fs-aligned grid succeeds.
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
    const cfd = sys.open(dpz, c.O_RDWR, 0);
    try std.testing.expect(cfd >= 0);
    const junk: [16]u8 = @splat(0x55);
    try std.testing.expectEqual(@as(isize, 16), sys.pwriteAll(cfd, &junk, 0));
    const extended_len: u64 = orig.len + 64;
    try std.testing.expectEqual(@as(i32, 0), sys.ftruncate(cfd, extended_len));
    sys.close(cfd);

    // Plant a live status.json naming our own pid and current monotonic clock.
    var spb: [c.PATH_MAX]u8 = undefined;
    const sp = try store_mod.Store.cacheStatusPath(cache_d, &spb);
    var sdoc: [256]u8 = undefined;
    const doc_slice = try std.mem.print(&sdoc, "{{\"pid\":{d},\"mono_s\":{d},\"boot_s\":{d}}}\n", .{
        c.getpid(),
        sys.monoSec(std.testing.io),
        sys.bootSec(std.testing.io),
    });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(sp, doc_slice));

    // Verify exits 1, leaves extended data file untruncated, and unlinks meta sidecar.
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid,
    }, "m.bin"));

    var stbuf: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(dpz, &stbuf));
    try std.testing.expectEqual(@as(i64, @intCast(extended_len)), stbuf.st_size);

    var mb: [c.PATH_MAX]u8 = undefined;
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

    var mp_buf: [c.PATH_MAX]u8 = undefined;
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

    var spb: [c.PATH_MAX]u8 = undefined;
    const sp = try store_mod.Store.cacheStatusPath(cache_d, &spb);
    var sdoc: [256]u8 = undefined;
    const doc_slice = try std.mem.print(&sdoc, "{{\"pid\":{d},\"mono_s\":{d},\"boot_s\":{d}}}\n", .{
        c.getpid(),
        sys.monoSec(std.testing.io),
        sys.bootSec(std.testing.io),
    });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(sp, doc_slice));

    var st0: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp, &st0));
    try std.testing.expectEqual(@as(u8, 0), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid,
    }, "m.bin"));
    var st1: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp, &st1));
    try std.testing.expect(metaStatSame(st0, st1));
}

test "cmdVerify exits 1 and leaves the mark when cached bytes cannot be read" {
    // Regression: missing cache data for a marked piece with a trusted hash
    // must exit 1 and leave the mark (not report "no trusted hashes" / exit 0).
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

    var dp_buf: [c.PATH_MAX]u8 = undefined;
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
    // Unlink cache data while manifest+mark exist: read fails, mark stays, exits 1.
    try std.testing.expectEqual(@as(i32, 0), sys.unlink(data_path));
    try std.testing.expectEqual(@as(u8, 1), try cmdVerify(std.testing.io, gpa, .{
        .origin = origin_d,
        .cache = cache_d,
        .piece = grid,
    }, "m.bin"));
}

/// Aggregate duplicate telemetry over `origin/.cluster/manifests` (manifests
/// only, never model bytes; digest-keyed so unnamed). Missing dir is an empty
/// scan (exit 0); unreadable dir (EIO/ENOTDIR/EACCES) exits 1.
fn cmdDupesAll(io: std.Io, gpa: std.mem.Allocator, opts: Opts) !u8 {
    const origin_raw = opts.origin orelse {
        diagUsage("dupes needs --origin (or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    const origin = resolveOriginDir(io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);
    var store = store_mod.Store.init(gpa, io, origin, opts.cache, opts.piece);
    defer store.deinit();
    var dbuf: [c.PATH_MAX]u8 = undefined;
    const dirz = store.manifestsDirPath(&dbuf) catch {
        diagFailed("manifest dir path too long at {s}\n", .{origin});
        return 1;
    };
    // O_NOFOLLOW prevents following a planted `.cluster/manifests` symlink.
    const dir = sys.opendirNoFollow(dirz) orelse {
        const e = sys.errno();
        if (e == c.ENOENT) {
            // Missing manifests dir is an empty origin (zero counts in JSON, text notice).
            if (clispec.asJson(opts.output, false)) {
                return if (writeDupesAllJson(io, gpa, 0, 0, 0, 0)) 0 else 1;
            }
            if (!printOut(io, gpa, "no manifests to compare\n", .{})) return 1;
            return 0;
        }
        // Unreadable manifests dir (EIO/ENOTDIR/EACCES): report error on stderr, exit 1.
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
        // Gate shared-storage names via displayName in skip warnings to prevent log injection.
        var fbuf: [c.PATH_MAX]u8 = undefined;
        const fp = sys.joinZ(&fbuf, std.mem.span(dirz), name) catch continue;
        var open_errno: i32 = 0;
        const blob = sys.readFileAllocNoFollowOpenErrno(gpa, fp, store_mod.Store.max_manifest_bytes, &open_errno, null) catch |err| switch (err) {
            error.OpenFailed => {
                if (open_errno != c.ENOENT) {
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
        // Free m.entries if append fails before ownership transfers.
        manifests.append(gpa, m) catch {
            gpa.free(m.entries);
            return 1;
        };
    }

    if (skipped > 0) {
        // Emit diagnostic via diagFailed (visible even at `--log err` and in JSON mode); no stdout report.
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

/// Counts byte-identical and digest-sharing manifest pairs via O(N log N)
/// inverted index and whole-manifest fingerprinting (avoids O(K^2 * M) merges).
fn countManifestPairs(
    gpa: std.mem.Allocator,
    manifests: []const piece.Manifest,
    total_pieces: u64,
) !struct { identical_pairs: u64, shared_pairs: u64 } {
    if (manifests.len < 2) return .{ .identical_pairs = 0, .shared_pairs = 0 };

    // 1. Identical pairs: fingerprint complete, fully-tracked manifests (matching
    // manifestOverlapPrepared) and verify exact equality per bucket.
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
                // Fast path assumes no 256-bit collision; fall back to pairwise check if any differ.
                const first = manifests[run[0].idx];
                var all_same = true;
                for (run[1..]) |k| {
                    if (!manifestExactEql(first, manifests[k.idx])) {
                        all_same = false;
                        break;
                    }
                }
                if (all_same) {
                    const n: u64 = @intCast(run.len);
                    identical_pairs += n * (n - 1) / 2;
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

    // Deduplicate repeated manifest-ID runs (len >= 3) so shared base pieces
    // do not re-emit the same O(m^2) pairs for every digest.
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

/// Compares origin manifests (`.cluster/manifests/<hex>`, never model bytes)
/// for named paths, reporting aligned/shifted overlap and byte-identical pairs.
/// Corrupt/unreadable manifests exit 1 with no report; missing manifests report
/// loaded pairs then exit 1 so overlap is never silently understated.
fn cmdDupes(io: std.Io, gpa: std.mem.Allocator, opts: Opts, paths: []const []const u8) !u8 {
    const origin_raw = opts.origin orelse {
        diagUsage("dupes needs --origin (or MODELFS_ORIGIN)\n", .{});
        return 2;
    };
    const origin = resolveOriginDir(io, gpa, origin_raw) catch return 1;
    defer gpa.free(origin);
    // Validate all paths before any origin I/O.
    for (paths) |path| {
        if (refuseCliRel(.dupes, mountRel(path))) return 2;
    }
    var store = store_mod.Store.init(gpa, io, origin, opts.cache, opts.piece);
    defer store.deinit();

    const File = struct {
        rel: []const u8,
        manifest: piece.Manifest,
        /// Digest-sorted entries built once per file for pairwise overlap scans.
        by_digest: []piece.ManifestEntry,
    };
    var files: std.ArrayList(File) = .empty;
    var failed = false;
    var missing = false;
    // Per-path failures collect here; flush emits prose lines in text mode
    // or one JSON error object (last stderr line) in JSON mode.
    var fail_lines: std.ArrayList([]u8) = .empty;
    defer {
        for (files.items) |f| {
            gpa.free(f.by_digest);
            gpa.free(f.manifest.entries);
        }
        files.deinit(gpa);
        for (fail_lines.items) |l| gpa.free(l);
        fail_lines.deinit(gpa);
    }
    for (paths) |path| {
        const rel = mountRel(path);
        var mbuf: [c.PATH_MAX]u8 = undefined;
        const mp = store.manifestPath(&mbuf, rel) catch {
            diagFailed("manifest path too long for {s}\n", .{rel});
            return 1;
        };
        var open_errno: i32 = 0;
        const blob = sys.readFileAllocNoFollowOpenErrno(gpa, mp, store_mod.Store.max_manifest_bytes, &open_errno, null) catch |err| switch (err) {
            error.OpenFailed => {
                if (open_errno == c.ENOENT) {
                    fail_lines.append(gpa, gpa.print("{s}: no piece-hash manifest (not ingested through modelfs, or never fully hashed)", .{rel}) catch return 1) catch return 1;
                    missing = true;
                } else {
                    fail_lines.append(gpa, gpa.print("manifest open failed for {s} (errno {d})", .{ rel, open_errno }) catch return 1) catch return 1;
                    failed = true;
                }
                continue;
            },
            else => {
                fail_lines.append(gpa, gpa.print("manifest read failed for {s}: {t}", .{ rel, err }) catch return 1) catch return 1;
                failed = true;
                continue;
            },
        };
        defer gpa.free(blob);
        const m = piece.manifestDecode(gpa, blob) catch {
            fail_lines.append(gpa, gpa.print("corrupt piece-hash manifest for {s}", .{rel}) catch return 1) catch return 1;
            failed = true;
            continue;
        } orelse {
            fail_lines.append(gpa, gpa.print("unusable piece-hash manifest for {s}", .{rel}) catch return 1) catch return 1;
            failed = true;
            continue;
        };
        // Free both slices if sorting or append fails before ownership transfers.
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

    // Abort without report on corrupt/unreadable manifests; missing ones still report loaded pairs then exit 1.
    // Structured mode: one joined error object as the last stderr line, after any stdout records.
    if (failed) {
        emitDupesFailures(gpa, fail_lines.items);
        return 1;
    }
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
        if (missing) emitDupesFailures(gpa, fail_lines.items);
        return if (missing) 1 else 0;
    }
    if (files.items.len == 0) {
        // Empty report goes to stdout (same as cmdDupesAll), separate from stderr diagnostics.
        if (!printOut(io, gpa, "no manifests to compare\n", .{})) return 1;
        if (missing) emitDupesFailures(gpa, fail_lines.items);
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
            // Shifted = shared digests at non-aligned positions (CDC-recoverable overlap).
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
    if (missing) emitDupesFailures(gpa, fail_lines.items);
    return if (missing) 1 else 0;
}

/// Emits collected dupes failures: one prose line per path in text mode, or
/// one `{"error":...}` object (messages joined with `; `) in JSON mode.
fn emitDupesFailures(gpa: std.mem.Allocator, lines: []const []const u8) void {
    if (lines.len == 0) return;
    if (!clispec.errors_as_json) {
        for (lines) |l| diagFailed("{s}\n", .{l});
        return;
    }
    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(gpa);
    for (lines, 0..) |l, i| {
        if (i != 0) joined.appendSlice(gpa, "; ") catch break;
        joined.appendSlice(gpa, l) catch break;
    }
    diagKind(.failed, "", "{s}\n", .{joined.items});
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
    // Two byte-identical manifests under different names.
    try writeManifestForTest(gpa, origin_d, "a.bin", 16, 32, &a_entries);
    try writeManifestForTest(gpa, origin_d, "b.bin", 16, 32, &b_entries);
    const opts = Opts{ .origin = origin_d };
    try std.testing.expectEqual(@as(u8, 0), try cmdDupes(std.testing.io, gpa, opts, &.{ "a.bin", "b.bin" }));
    // Missing manifest prints report for loaded files then exits 1.
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, opts, &.{ "a.bin", "missing.bin" }));
    // All paths missing writes empty report to stdout (matching --all) and exits 1.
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
    // Corrupt manifest exits 1 rather than undercounting overlap.
    try writeManifestForTest(gpa, origin_d, "c.bin", 16, 32, &a_entries);
    var mb: [2 * piece.digest_len]u8 = undefined;
    var zb: [256]u8 = undefined;
    const mname = piece.manifestName("c.bin", &mb);
    var pbuf: [256]u8 = undefined;
    const mp = try std.mem.print(&pbuf, "{s}/.cluster/manifests/{s}", .{ origin_d, mname });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(try sys.toZ(&zb, mp), "MFSM junk"));
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, opts, &.{ "a.bin", "c.bin" }));
}

test "cmdDupes JSON failures emit one error object as the last stderr line" {
    // Regression: two missing manifests emitted two JSON error objects; structured
    // mode appends exactly one object, joining per-path messages.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dupes-jsonerr");
    defer sys.deleteTree(std.testing.io, origin_d);
    const prev = clispec.errors_as_json;
    defer clispec.errors_as_json = prev;
    clispec.errors_as_json = true;
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    captured_stderr = &err;
    defer captured_stderr = null;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stdout = &out;
    defer captured_stdout = null;
    const opts = Opts{ .origin = origin_d, .output = .json };
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, opts, &.{ "missing-a.bin", "missing-b.bin" }));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, err.items, "{\"error\""));
    try std.testing.expect(std.mem.find(u8, err.items, "missing-a.bin") != null);
    try std.testing.expect(std.mem.find(u8, err.items, "missing-b.bin") != null);
    try std.testing.expect(std.mem.endsWith(u8, err.items, "}\n"));
    // Text mode keeps one prose line per missing path.
    clispec.errors_as_json = false;
    err.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 1), try cmdDupes(std.testing.io, gpa, .{ .origin = origin_d }, &.{ "missing-a.bin", "missing-b.bin" }));
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, err.items, "no piece-hash manifest"));
}

/// Test helper: writes a piece-hash manifest directly under `origin/.cluster/manifests/`.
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

    // Regular file at origin/.cluster/manifests exits 1 with empty stdout.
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
    var pb: [c.PATH_MAX]u8 = undefined;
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
        // Unreadable manifest count must surface on diag stderr (not only warn log).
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
    // Planted manifest name with CR/LF is skipped cleanly without forging stdout/log lines.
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
    // Copy lists out of possibly-const `p` so deinit has a mutable receiver.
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
    try std.testing.expectEqual(Command.mount, parsed.cmd);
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
    // Defaults: direct_io on (--kernel-cache disables), allow_other off.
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
    // Usage errors route via captured diagUsage in tests.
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
    // Regression: --listen rejects bare words, empty values, invalid/overflow/zero ports at parse time.
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "spark1" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "abc:def" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "70000" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "0" }));
    try std.testing.expectError(error.BadListen, parseArgs(gpa, &environ, &.{ "mount", "--listen", "127.0.0.1:0" }));
    try std.testing.expectError(error.BadHostPort, parseArgs(gpa, &environ, &.{ "mount", "--advertise", "10.0.0.1:0" }));
    try std.testing.expectError(error.BadHostPort, parseArgs(gpa, &environ, &.{ "mount", "--seed", "10.0.0.9:0" }));
    // Empty path flags fail at parse time (empty env vars fall back to defaults).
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
    // Refuse unspecified (0.0.0.0) and broadcast (255.255.255.255); loopback stays allowed.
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
    // Watermarks must be 0..100 (freePercent clamps to 100).
    try std.testing.expectError(error.BadWatermark, parseArgs(gpa, &environ, &.{ "mount", "--brun", "101" }));
    try std.testing.expectError(error.BadWatermark, parseArgs(gpa, &environ, &.{ "mount", "--bstop", "4294967295" }));
    // Boundary percentages are accepted when the set stays ordered.
    try std.testing.expectEqual(@as(u32, 100), blk: {
        const parsed = try parseArgs(gpa, &environ, &.{ "mount", "--brun", "100", "--bcull", "99", "--bstop", "0" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(@as(u32, 99), parsed.opts.water.bcull);
        break :blk parsed.opts.water.brun;
    });
    // Require strict brun > bcull > bstop for cull.phase() hysteresis.
    try std.testing.expectError(error.BadWatermarks, parseArgs(gpa, &environ, &.{ "mount", "--brun", "5", "--bcull", "10" }));
    try std.testing.expectError(error.BadWatermarks, parseArgs(gpa, &environ, &.{ "mount", "--brun", "7", "--bcull", "7" }));
    try std.testing.expectError(error.BadWatermarks, parseArgs(gpa, &environ, &.{ "mount", "--brun", "90", "--bcull", "70", "--bstop", "80" }));
    // Reject ids unsafe for lease filenames or JSON (same gate as discover.validId).
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a\"b" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a\\b" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a/b" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", ".lead" }));
    try std.testing.expectError(error.BadId, parseArgs(gpa, &environ, &.{ "mount", "--id", "a\nb" }));
    // Explicit empty `--id ""` fails BadId; empty `MODELFS_ID=""` counts as unset (kept last: mutates environ).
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
    // Exported empty `MODELFS_*=` vars count as unset so defaults apply.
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

    // Non-empty env vars apply; test file vs inline PSK separately since they conflict on mount.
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
    try environ.put("MODELFS_PSK_VALUE", "env-secret-env-secret-env-secret-0123");
    {
        const parsed3 = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed3, gpa);
        try std.testing.expectEqualStrings("env-secret-env-secret-env-secret-0123", parsed3.opts.psk_value.?);
        try std.testing.expectEqualStrings("/etc/modelfs.psk", parsed3.opts.psk_file);
    }
}

test "parseArgs trims surrounding whitespace on environment values" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // Trim surrounding whitespace on env values (e.g. EnvironmentFile trailing spaces/newlines).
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
    // Whitespace-only MODELFS_PSK_VALUE stays set (not unset) and mount/config
    // refuse it at parse time instead of falling back to the PSK file.
    try environ.put("MODELFS_PSK_VALUE", " \t\n");
    try std.testing.expectError(error.EmptyPsk, parseArgs(gpa, &environ, &.{"mount"}));
    try std.testing.expectError(error.EmptyPsk, parseArgs(gpa, &environ, &.{"config"}));
    // Trim surrounding whitespace on inline secret; preserve interior spaces (matches file form).
    try environ.put("MODELFS_PSK_VALUE", "  top secret padded well past the floor \n");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("top secret padded well past the floor", parsed.opts.psk_value.?);
    }
}

test "parseLogLevel accepts the documented names only" {
    // Assert parseLogLevel, std.log.Level, and clispec.log_names stay in exact 1:1 parity.
    inline for (std.enums.values(std.log.Level)) |level| {
        try std.testing.expectEqual(level, parseLogLevel(@tagName(level)).?);
    }
    try std.testing.expectEqual(clispec.log_names.len, std.enums.values(std.log.Level).len);
    for (clispec.log_names, std.enums.values(std.log.Level)) |name, level| {
        try std.testing.expectEqualStrings(@tagName(level), name);
        try std.testing.expectEqual(level, parseLogLevel(name).?);
    }
    // Reject case/alias near-misses rather than silently keeping the default.
    try std.testing.expect(parseLogLevel("Info") == null);
    try std.testing.expect(parseLogLevel("warning") == null);
    try std.testing.expect(parseLogLevel("verbose") == null);
    try std.testing.expect(parseLogLevel("") == null);
}

test "parseArgs reads no environment for schema" {
    // Regression: `schema` must ignore ambient MODELFS_* env vars; explicit flags still validate.
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    try environ.put("MODELFS_LOG", "verbose");
    try environ.put("MODELFS_BOGUSXYZ", "1");
    const parsed = try parseArgs(gpa, &environ, &.{"schema"});
    defer freeParsed(parsed, gpa);
    try std.testing.expectEqual(Command.schema, parsed.cmd);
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
    // MODELFS_LOG is shared across non-mount commands too.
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
    // Explicit --log (including --log=VALUE) overrides MODELFS_LOG on every command.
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
    try std.testing.expectEqual(Command.update, parseCommand("update").?);
    try std.testing.expectEqual(@as(?Command, null), parseCommand("version"));
    try std.testing.expectEqual(@as(?Command, null), parseCommand("help"));
    try std.testing.expectError(error.UnknownCommand, parseArgs(gpa, &environ, &.{"frobnicate"}));
    // Regression: trailing -h must not turn an unknown command into exit-0 help.
    try std.testing.expectError(error.UnknownCommand, parseArgs(gpa, &environ, &.{ "frobnicate", "-h", "--origin", "/o" }));
}

test "closestCommand names the word a typo was aiming at" {
    try std.testing.expectEqualStrings("verify", closestCommand("verifz").?);
    // Truncated >=3-char prefix matches before edit distance.
    try std.testing.expectEqualStrings("verify", closestCommand("verif").?);
    try std.testing.expectEqualStrings("peers", closestCommand("peer").?);
    try std.testing.expectEqualStrings("status", closestCommand("stat").?);
    try std.testing.expectEqualStrings("unpin", closestCommand("unpi").?);
    // Exact match wins over prefix (`pins` resolves to `pins`, not `pin`).
    try std.testing.expectEqualStrings("pins", closestCommand("pins").?);
    try std.testing.expectEqualStrings("pin", closestCommand("pim").?);
    // Prefixes <3 chars use edit-distance budget only.
    try std.testing.expectEqual(@as(?[]const u8, null), closestCommand("pe"));
    // Nothing in the list is close to a word that is not a command.
    try std.testing.expectEqual(@as(?[]const u8, null), closestCommand("frobnicate"));
    // A plural or gerund of a command is a typo, not a separate verb.
    try std.testing.expectEqualStrings("mount", closestCommand("mounts").?);
    // A real command resolves to itself, so a suggestion is never a redirect.
    for (all_commands) |cmd_name| try std.testing.expectEqualStrings(cmd_name, closestCommand(cmd_name).?);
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
    // Inputs exceeding the 64-entry row buffer return maxInt (unscored).
    try std.testing.expectEqual(std.math.maxInt(usize), editDistance(&@as([80]u8, @splat('a')), &@as([80]u8, @splat('a'))));
}

test "reportUnknownCommand separates a mistyped flag, a bare --, and a word" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    captured_stderr = &out;
    defer captured_stderr = null;
    // Leading '-' reports unknown flag.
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
    try std.testing.expectEqual(Command.update, parseCommand("update").?);
    {
        const parsed = try parseArgs(gpa, &environ, &.{"update"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(Command.update, parsed.cmd);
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
    // Regression: bad --repo must exit 2 with kind "usage" and pass displayName (no forged lines).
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
    // Regression: --check + --reload contradict and must exit 2 (kind usage) instead of silently reloading.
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
    // Regression: pull failure must emit one stderr line (JSON object with `hint` field, or inline text).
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
    // Each actionable refusal gets a distinct hint; unnamed errors fall back to reachability.
    try std.testing.expect(!std.mem.eql(u8, updateFetchHint(error.HttpNotFound), updateFetchHint(error.HttpDenied)));
    try std.testing.expect(!std.mem.eql(u8, updateFetchHint(error.HttpDenied), updateFetchHint(error.HttpRateLimited)));
    try std.testing.expect(!std.mem.eql(u8, updateFetchHint(error.HttpRateLimited), updateFetchHint(error.HttpStatus)));
    // Keep reachability wording for generic errors; name token/private where actionable.
    try std.testing.expectEqualStrings("could not reach GitHub", updateFetchHint(error.NetworkError));
    try std.testing.expect(std.mem.find(u8, updateFetchHint(error.FetchTimeout), "did not answer") != null);
    try std.testing.expect(std.mem.find(u8, updateFetchHint(error.HttpDenied), "GITHUB_TOKEN") != null);
    try std.testing.expect(std.mem.find(u8, updateFetchHint(error.HttpNotFound), "private") != null);
}

test "pullFetchHint names the same actionable refusals updateFetchHint does" {
    // Keep pullFetchHint aligned with updateFetchHint for 404/401/429/timeout.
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
    try std.testing.expectEqual(Command.pull, parseCommand("pull").?);
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "pull", "owner/repo", "--origin", "/o" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(Command.pull, parsed.cmd);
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
    // Refuse pull flags on other commands (never accept-and-ignore).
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
        // Argument errors exit 2 before any DNS/TLS I/O.
        try std.testing.expectEqual(@as(u8, 2), try cmdPull(std.testing.io, gpa, &environ, case.opts, case.repo));
        try std.testing.expect(std.mem.find(u8, err.items, case.want) != null);
    }
}

test "parseArgs rejects mount-only flags on other commands" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    // Refuse mount-only flags on non-mount commands.
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--detach" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--kernel-cache" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--allow-other" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "status", "--direct-io" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "peers", "--origin", "/o", "--piece", "4M" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "peers", "--id", "spark9" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "pin", "x.bin", "--listen", "19090" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "unpin", "x.bin", "-f" }));
    try std.testing.expectError(error.FlagOutsideMount, parseArgs(gpa, &environ, &.{ "peers", "--seed", "10.0.0.9" }));
    // Shared flags stay allowed on every command (e2e passes --psk/--origin to pin/peers).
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
    // Every command accepts -h/--help; help wins over version when both appear.
    try std.testing.expectEqual(.help, classifyMeta(&.{ "version", "--help" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "version", "-h" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "help", "--version" }));
    try std.testing.expectEqual(.version, classifyMeta(&.{ "version", "-V" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "help", "junk" }));
    // Regression: `help <known-cmd>` is accepted as a topic; unknown words stay `.bad`.
    try std.testing.expectEqual(.help, classifyMeta(&.{ "help", "status" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "--help", "pin" }));
    // A second help topic is `.bad` (exit 2), not silently accepted like the first.
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "help", "status", "peers" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "help", "status", "status" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "--help", "mount", "status" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "version", "status" }));
    try std.testing.expectEqual(.bad, classifyMeta(&.{ "version", "junk" }));
    try std.testing.expectEqual(.none, classifyMeta(&.{"mount"}));
    try std.testing.expectEqual(.none, classifyMeta(&.{}));
}

test "classifyMeta consumes a trailing output global and names a bad one" {
    // Regression: trailing `-o`/`--output` is allowed on help/version (invalid values return `.bad_output`).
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
    // Attached `-oFORMAT` is the same global in every position.
    try std.testing.expectEqual(.version, classifyMeta(&.{ "version", "-ojson" }));
    try std.testing.expectEqual(.help, classifyMeta(&.{ "help", "-otext" }));
    try std.testing.expectEqual(.bad_output, classifyMeta(&.{ "version", "-obogus" }));
    try std.testing.expectEqualStrings("bogus", metaBadOutput(&.{ "version", "-obogus" }));
}

test "cli help names an unknown topic and meta flags refuse values" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    clispec.tty_override = null;
    defer clispec.tty_override = null;
    try std.testing.expectEqualStrings("statu", metaUnknownTopic(&.{ "help", "statu" }).?);
    try std.testing.expectEqual(@as(?[]const u8, null), metaUnknownTopic(&.{ "help", "status", "peers" }));
    const cases = [_]struct { args: []const []const u8, want: []const u8 }{
        .{ .args = &.{ "help", "bogus" }, .want = "unknown help topic \"bogus\"" },
        .{ .args = &.{ "help", "statu" }, .want = "did you mean status?" },
        .{ .args = &.{ "help", "--bogus" }, .want = "unknown help topic \"--bogus\"" },
        .{ .args = &.{ "help", "status", "peers" }, .want = "help takes at most one command" },
        .{ .args = &.{"--help=foo"}, .want = "--help does not take a value" },
        .{ .args = &.{"--version=foo"}, .want = "--version does not take a value" },
        .{ .args = &.{"-h=foo"}, .want = "-h does not take a value" },
        .{ .args = &.{ "status", "-V=foo" }, .want = "-V does not take a value" },
    };
    for (cases) |case| {
        var err: std.ArrayList(u8) = .empty;
        defer err.deinit(gpa);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        captured_stderr = &err;
        captured_stdout = &out;
        defer captured_stderr = null;
        defer captured_stdout = null;
        try std.testing.expectEqual(@as(u8, 2), try cli(io, gpa, &env, case.args, null));
        try std.testing.expectEqual(@as(usize, 0), out.items.len);
        try std.testing.expect(std.mem.find(u8, err.items, case.want) != null);
    }
}

test "parseArgs accepts attached -oFORMAT output" {
    const gpa = std.testing.allocator;
    var environ = std.process.Environ.Map.init(gpa);
    defer environ.deinit();
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "status", "-ojson" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(clispec.Output.json, parsed.opts.output);
        try std.testing.expect(parsed.opts.output_set);
    }
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "status", "-otext", "--cache", "/c" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqual(clispec.Output.text, parsed.opts.output);
    }
    try std.testing.expectError(error.BadOutput, parseArgs(gpa, &environ, &.{ "status", "-obogus" }));
}

test "usage lists exclusive dupes forms and interpolates the default port" {
    var buf: [usage.len + 16]u8 = undefined;
    const text = try std.mem.print(&buf, usage, .{proto.default_port});
    try std.testing.expect(std.mem.find(u8, text, "modelfs update [--check] [--repo owner/name] [--reload] [--cache PATH]") != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs pull <owner/repo> --origin PATH") != null);
    // Help must document HF_TOKEN since there is no token flag.
    try std.testing.expect(std.mem.find(u8, text, hf.token_env) != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs dupes <relpath>... --origin PATH") != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs dupes --all --origin PATH") != null);
    // pin/unpin Usage lines must show required `--origin PATH`.
    try std.testing.expect(std.mem.find(u8, text, "modelfs pin <relpath> --origin PATH") != null);
    try std.testing.expect(std.mem.find(u8, text, "modelfs unpin <relpath> --origin PATH") != null);
    // Do not show `[--all]` beside paths (`dupes a --all` exits 2).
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
    // Attached `--name=VALUE` consumes only its payload; next token stays positional.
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
    // `--` passes `-`-prefixed positionals verbatim.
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
    try environ.put("MODELFS_PSK_VALUE", "env-secret-env-secret-env-secret-0123");
    {
        const parsed = try parseArgs(gpa, &environ, &.{"mount"});
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("env-secret-env-secret-env-secret-0123", parsed.opts.psk_value.?);
    }
    // No `--psk-value` flag (argv is world-readable via /proc/<pid>/cmdline).
    try std.testing.expectError(
        error.UnknownFlag,
        parseArgs(gpa, &environ, &.{ "mount", "--psk-value", "flag-secret" }),
    );
    // Conflict on mount when combined with --psk.
    try std.testing.expectError(
        error.ConflictingPsk,
        parseArgs(gpa, &environ, &.{ "mount", "--psk", "/etc/modelfs.psk" }),
    );
    // Non-mount commands ignore PSK values, so ambient MODELFS_PSK_VALUE + --psk is allowed.
    {
        const parsed = try parseArgs(gpa, &environ, &.{ "status", "--psk", "/etc/modelfs.psk" });
        defer freeParsed(parsed, gpa);
        try std.testing.expectEqualStrings("env-secret-env-secret-env-secret-0123", parsed.opts.psk_value.?);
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
    // config shares mount's scope and refuses the same conflicting pair.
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
    // Whitespace-only path flags fail MissingValue; real paths are not trimmed.
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "config", "--cache", "  " }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "config", "--origin", " \t\r\n" }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "status", "--psk", " " }));
    try std.testing.expectError(error.MissingValue, parseArgs(gpa, &environ, &.{ "mount", "--cache=" }));
    // Real path values parse untouched.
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
    // Outside mount/config, ambient MODELFS_ID is ignored (neither applied nor rejected).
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
    // Pin build_options.version (from build.zig.zon) to well-formed 0.x.y semver.
    const v = try std.SemanticVersion.parse(build_options.version);
    // Releases are 0.x.y with minor > 0.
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

    // Silence expected group-readable (0640) warning in test runner output.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Inline value passes through interior spaces...
    {
        const psk = try loadPsk(gpa, .{ .psk_value = "inline secret with enough length" });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("inline secret with enough length", psk);
    }
    // Inline secret trims surrounding whitespace like file form (matching bearerOk).
    {
        const psk = try loadPsk(gpa, .{ .psk_value = "  topsecret padded well past the floor  \r\n" });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("topsecret padded well past the floor", psk);
    }
    // Empty/whitespace-only inline secret fails EmptyPsk.
    try std.testing.expectError(error.EmptyPsk, loadPsk(gpa, .{ .psk_value = "" }));
    try std.testing.expectError(error.EmptyPsk, loadPsk(gpa, .{ .psk_value = " \t\n" }));
    // Enforce min_psk_bytes floor (boundary itself loads).
    try std.testing.expectError(error.PskTooShort, loadPsk(gpa, .{ .psk_value = "a" }));
    try std.testing.expectError(error.PskTooShort, loadPsk(gpa, .{ .psk_value = &@as([proto.min_psk_bytes - 1]u8, @splat('k')) }));
    {
        const psk = try loadPsk(gpa, .{ .psk_value = &@as([proto.min_psk_bytes]u8, @splat('k')) });
        defer gpa.free(psk);
        try std.testing.expectEqual(@as(usize, proto.min_psk_bytes), psk.len);
    }
    // Inline max_psk_bytes matches file form (measured after trimming).
    try std.testing.expectError(error.PskTooLarge, loadPsk(gpa, .{ .psk_value = &@as([proto.max_psk_bytes + 1]u8, @splat('k')) }));
    {
        const psk = try loadPsk(gpa, .{ .psk_value = &@as([proto.max_psk_bytes]u8, @splat('k')) });
        defer gpa.free(psk);
        try std.testing.expectEqual(@as(usize, proto.max_psk_bytes), psk.len);
    }
    // Trailing newline does not count toward max_psk_bytes.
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
    // Unopenable path (ENOTDIR via file blocker, works even as root) returns PskUnreadable, not MissingPsk.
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
        try std.testing.expectEqual(@as(i32, 0), c.chmod(try sys.toZ(&zb, fp), 0o600));
        const psk = try loadPsk(gpa, .{ .psk_file = fp });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("topsecret padded well past the floor", psk);
    }
    // A whitespace-only file is an empty secret: refuse it too.
    {
        var pb: [160]u8 = undefined;
        const fp = try std.mem.print(&pb, "{s}/blank.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "\n\t  \n"));
        try std.testing.expectEqual(@as(i32, 0), c.chmod(try sys.toZ(&zb, fp), 0o600));
        try std.testing.expectError(error.EmptyPsk, loadPsk(gpa, .{ .psk_file = fp }));
    }
    // Refuse world-readable (0644); allow group-readable (0640, logs warning).
    {
        var pb: [160]u8 = undefined;
        const world = try std.mem.print(&pb, "{s}/world.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, world), "secret"));
        try std.testing.expectEqual(@as(i32, 0), c.chmod(try sys.toZ(&zb, world), 0o644));
        try std.testing.expectError(error.PskWorldReadable, loadPsk(gpa, .{ .psk_file = world }));
        const group = try std.mem.print(&pb, "{s}/group.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, group), "secret padded well past the floor"));
        try std.testing.expectEqual(@as(i32, 0), c.chmod(try sys.toZ(&zb, group), 0o640));
        const psk = try loadPsk(gpa, .{ .psk_file = group });
        defer gpa.free(psk);
        try std.testing.expectEqualStrings("secret padded well past the floor", psk);
    }
    // A short file secret hits the same floor as the inline form.
    {
        var pb: [160]u8 = undefined;
        const fp = try std.mem.print(&pb, "{s}/short.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "secret"));
        try std.testing.expectEqual(@as(i32, 0), c.chmod(try sys.toZ(&zb, fp), 0o600));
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

    // Interior CR/LF would split HTTP Authorization header: refuse inline and file forms.
    try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_value = "ab\rcd padded well past the floor ok" }));
    try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_value = "ab\ncd padded well past the floor ok" }));
    try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_value = "a\r\nb padded well past the floor ok" }));
    // ...and for the file form (surrounding breaks are trim, not content).
    var zb: [192]u8 = undefined;
    {
        var pb: [160]u8 = undefined;
        const fp = try std.mem.print(&pb, "{s}/wrapped.psk", .{scratch});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, fp), "first part padded\r\nsecond part padded\n"));
        try std.testing.expectEqual(@as(i32, 0), c.chmod(try sys.toZ(&zb, fp), 0o600));
        try std.testing.expectError(error.PskNotHeaderSafe, loadPsk(gpa, .{ .psk_file = fp }));
    }
    // Interior spaces/tabs, high bytes, and UTF-8 survive verbatim.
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
    // Keep '=' intact (std's Environ.scan panics without '='); only X-fill value bytes.
    try std.testing.expectEqual(@as(c_int, 0), c.setenv("MODELFS_PSK_VALUE", "inline-secret", 1));
    try std.testing.expect(c.getenv("MODELFS_PSK_VALUE") != null);
    scrubPskEnv();
    const scrubbed = c.getenv("MODELFS_PSK_VALUE") orelse return error.TestUnexpectedValue;
    // getenv returns the X-filled value past '=' with identical length.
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
    // Hostname form resolves via /etc/hosts and is owned by owned_ips.
    {
        var sl = try buildSeeds(gpa, &.{"localhost"});
        defer sl.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), sl.addrs.items.len);
        try std.testing.expectEqualStrings("127.0.0.1", sl.addrs.items[0].ip);
        try std.testing.expectEqual(@as(u16, proto.default_port), sl.addrs.items[0].port);
        try std.testing.expectEqual(@as(usize, 1), sl.owned_ips.items.len);
    }
    // Malformed specs propagate underlying parse errors from proto.parseHostPort.
    try std.testing.expectError(error.Overflow, buildSeeds(gpa, &.{"h:70000"}));
    // Mount-time backstop for undialable IPs (e.g. DNS resolving to 0.0.0.0).
    try std.testing.expectError(error.SeedUndialable, buildSeeds(gpa, &.{"0.0.0.0"}));
    try std.testing.expectError(error.SeedUndialable, buildSeeds(gpa, &.{"255.255.255.255:19099"}));
    // Unresolvable hosts fail the same way (cmdMount maps both to exit 2,
    // matching the diagUsage kind; see the return in cmdMount).
    try std.testing.expectError(error.SeedUnresolved, buildSeeds(gpa, &.{"nonexistent.invalid"}));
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
    // Canonicalize --advertise order regardless of flag order.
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
    // Without --advertise, sort local IPs so getifaddrs order never affects leases.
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
        // Exact message: a length-only check lets a wrong/empty-substitution
        // message through (e.g. "unknown command \"\"" for input `nope`).
        try std.testing.expectEqualStrings("unknown command \"nope\" (want mount, status, peers, pin, pins, unpin, verify, dupes, pull, update, config, schema, version, help)", body.get("message").?.string);
        try std.testing.expectEqualStrings("see 'modelfs help'", body.get("hint").?.string);
    }
    // Bad flag value in JSON mode emits one error object on stderr and empty stdout.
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
    // Invalid UTF-8 argv byte (0xff) must trigger the fixed JSON error fallback.
    writeErrorJson(.usage, "unknown command \"bad\xff\"", "see 'modelfs help'");
    try std.testing.expectEqualStrings("{\"error\":{\"kind\":\"failed\",\"message\":\"failed to encode error\"}}\n", err.items);
    err.clearRetainingCapacity();
    // Valid UTF-8 (including astral) still encodes as the named message.
    writeErrorJson(.usage, "unknown command \"caf\u{e9}\u{1f600}\"", "");
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, std.mem.trimEnd(u8, err.items, "\n"), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("usage", parsed.value.object.get("error").?.object.get("kind").?.string);
    try std.testing.expect(std.unicode.utf8ValidateSlice(err.items));
    // Invalid UTF-8 in hint alone must also fall back: otherwise std.json
    // emits the hint as a byte array ([...]) instead of a string.
    err.clearRetainingCapacity();
    writeErrorJson(.usage, "unknown command \"x\"", "see \xff help");
    try std.testing.expectEqualStrings("{\"error\":{\"kind\":\"failed\",\"message\":\"failed to encode error\"}}\n", err.items);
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
    // 4 manifests sharing 8 digests + subset of 3 sharing 1 more + 1 unrelated (keeps seen_pairs < max_pairs).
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
