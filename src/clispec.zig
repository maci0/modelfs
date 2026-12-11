//! clispec 0.4 document (`modelfs schema`) and shared CLI output-mode logic; reads no config, token, or network.
const std = @import("std");
const builtin = @import("builtin");

pub const Output = enum { auto, text, json };

pub fn parseOutput(raw: []const u8) ?Output {
    inline for (std.enums.values(Output)) |v| {
        if (std.mem.eql(u8, raw, @tagName(v))) return v;
    }
    return null;
}

/// Set by CLI before dispatch; unset in tests for legacy auto mode (status JSON, others text).
var bound_io: ?std.Io = null;
pub var tty_override: ?bool = null;
pub var errors_as_json: bool = false;

pub fn bindIo(io: std.Io) void {
    bound_io = io;
}

pub fn stdoutIsTty() bool {
    if (tty_override) |v| return v;
    _ = bound_io orelse return false;
    // Capability probe, not a `/proc/self/fd/1` path guess: `isatty(1)` is
    // true for every terminal (pts/console/serial, wherever devpts is
    // mounted) and false for pipes/files/sockets/`/dev/null`, with no
    // `/proc` dependency. The path heuristic missed ttys outside
    // `/dev/pts|/dev/tty|/dev/console`, aliased `/dev/pts/ptmx` (the pty
    // master, not a tty) as a terminal, and silently fell back to JSON
    // in `/proc`-less sandboxes.
    return std.c.isatty(@intCast(1)) == 1;
}

/// `legacy_json_on_auto` preserves pre-`-o` test behavior (status JSON, other commands text).
pub fn asJson(output: Output, legacy_json_on_auto: bool) bool {
    return switch (output) {
        .json => true,
        .text => false,
        .auto => if (builtin.is_test and tty_override == null) legacy_json_on_auto else !stdoutIsTty(),
    };
}

/// Text table for status/peers; test `.auto` keeps legacy output (status JSON, peers prose).
pub fn asTextTable(output: Output) bool {
    return switch (output) {
        .text => true,
        .json => false,
        .auto => if (builtin.is_test and tty_override == null) false else stdoutIsTty(),
    };
}

pub fn setErrorMode(output: Output) void {
    errors_as_json = asJson(output, false);
}

/// Closed clispec value sets: typed here so a typo is a compile error, not a
/// schema document the test must catch. Serialized as `@tagName` by
/// `std.json.Stringify` (enum -> string), so wire bytes are unchanged.
pub const Effects = enum { read_only, idempotent, non_idempotent };
pub const OutputKind = enum { data, stream, @"opaque" };
pub const Cardinality = enum { single };
pub const StreamFormat = enum { ndjson };
/// Single closed set for CLI diagnostics and the `schema` error document.
/// Exit code is derived here so `schema` and dispatch cannot drift.
pub const ErrorKind = enum {
    usage,
    failed,

    pub fn name(self: ErrorKind) []const u8 {
        return @tagName(self);
    }

    pub fn exitCode(self: ErrorKind) u8 {
        return switch (self) {
            .usage => 2,
            .failed => 1,
        };
    }
};

pub fn parseErrorKind(raw: []const u8) ?ErrorKind {
    inline for (std.enums.values(ErrorKind)) |v| {
        if (std.mem.eql(u8, raw, @tagName(v))) return v;
    }
    return null;
}

/// JSON-schema-ish field/arg types (`"path"` is documented, not valid JSON Schema).
pub const ValueType = enum { string, boolean, integer, path, object, array };

const Arg = struct {
    name: []const u8,
    type: ValueType,
    description: ?[]const u8 = null,
    short: ?[]const u8 = null,
    required: ?bool = null,
    default: ?[]const u8 = null,
    @"enum": ?[]const []const u8 = null,
};

const Item = struct {
    type: ValueType,
    fields: ?[]const Field = null,
};

const Field = struct {
    name: []const u8,
    type: ValueType,
    description: ?[]const u8 = null,
    nullable: ?bool = null,
    items: ?Item = null,
    @"enum": ?[]const []const u8 = null,
};

const Command = struct {
    name: []const u8,
    description: []const u8,
    effects: Effects,
    output_kind: OutputKind,
    cardinality: ?Cardinality = null,
    output_fields: ?[]const Field = null,
    stream_format: ?StreamFormat = null,
    media_type: ?[]const u8 = null,
    args: ?[]const Arg = null,
    errors: ?[]const ErrorKind = null,
};

const ErrKind = struct {
    kind: ErrorKind,
    exit_code: u8,
    retryable: bool,
    description: []const u8,
};

const Doc = struct {
    clispec: []const u8 = "0.4",
    name: []const u8 = "modelfs",
    version: []const u8,
    description: []const u8,
    output: struct { tty: []const u8 = "text", piped: []const u8 = "json" } = .{},
    global_args: []const Arg,
    commands: []const Command,
    errors: []const ErrKind,
};

pub const output_names = blk: {
    var names: [std.enums.values(Output).len][]const u8 = undefined;
    for (std.enums.values(Output), &names) |v, *name| name.* = @tagName(v);
    break :blk names;
};
pub const log_names = blk: {
    var names: [std.enums.values(std.log.Level).len][]const u8 = undefined;
    for (std.enums.values(std.log.Level), &names) |v, *name| name.* = @tagName(v);
    break :blk names;
};
const usage_failed = [_]ErrorKind{ .usage, .failed };

const global_args = [_]Arg{
    .{
        .name = "--output",
        .short = "-o",
        .type = .string,
        .@"enum" = &output_names,
        .default = "auto",
        .description = "auto is a text table on a terminal and JSON when stdout is not a terminal. An explicit value wins, including -o text on a pipe.",
    },
    .{
        .name = "--help",
        .short = "-h",
        .type = .boolean,
        .description = "Print command help on stdout and exit 0.",
    },
    .{
        .name = "--version",
        .short = "-V",
        .type = .boolean,
        .description = "Print the release version on stdout and exit 0.",
    },
    .{
        .name = "--log",
        .type = .string,
        .@"enum" = &log_names,
        .default = "info",
        .description = "Journal ceiling. MODELFS_LOG sets the same value; the flag wins.",
    },
};

const origin_arg = Arg{
    .name = "--origin",
    .type = .path,
    .description = "Shared origin directory. MODELFS_ORIGIN sets the same value; the flag wins.",
};
const cache_arg = Arg{
    .name = "--cache",
    .type = .path,
    .default = "/var/cache/modelfs",
    .description = "Local piece cache. MODELFS_CACHE sets the same value; the flag wins.",
};
/// Declared on every command to match parseArgs in main.zig (e2e suites pass it
/// to pin/peers); only mount loads the secret and config reports its source.
const psk_arg = Arg{
    .name = "--psk",
    .type = .path,
    .default = "/etc/modelfs.psk",
    .description = "PSK file path, accepted on every command; only mount loads the secret and config reports its source. MODELFS_PSK sets the same value; the flag wins.",
};

const status_fields = [_]Field{
    .{ .name = "id", .type = .string, .description = "Node id the daemon published." },
    .{ .name = "pid", .type = .integer },
    .{ .name = "uptime_s", .type = .integer, .nullable = true },
    .{ .name = "peers", .type = .integer, .nullable = true },
    .{ .name = "piece", .type = .integer, .nullable = true },
    .{ .name = "inflight", .type = .integer, .nullable = true },
    .{ .name = "cache_free_pct", .type = .integer, .nullable = true, .description = "-1 when the cache filesystem could not be stat'ed." },
    .{ .name = "origin_down", .type = .integer, .nullable = true },
    .{ .name = "now_s", .type = .integer, .nullable = true },
    .{ .name = "mono_s", .type = .integer, .nullable = true },
    .{ .name = "boot_s", .type = .integer, .nullable = true },
    .{ .name = "stats", .type = .object, .nullable = true, .description = "Lifetime counters. Older documents omit fields this build adds." },
};

const addr_fields = [_]Field{
    .{ .name = "ip", .type = .string },
    .{ .name = "port", .type = .integer },
    .{ .name = "mbps", .type = .integer },
};
const addr_item = Item{ .type = .object, .fields = &addr_fields };
const peer_fields = [_]Field{
    .{ .name = "id", .type = .string },
    .{ .name = "until", .type = .integer },
    .{ .name = "live", .type = .boolean },
    .{ .name = "addrs", .type = .array, .items = addr_item },
};

const changed_fields = [_]Field{
    .{ .name = "path", .type = .string },
    .{ .name = "pinned", .type = .boolean },
    .{ .name = "changed", .type = .boolean, .description = "False when the pin marker was already in the requested state." },
};

const pin_item_fields = [_]Field{
    .{ .name = "path", .type = .string },
    .{ .name = "pinned", .type = .boolean },
};

const pull_fields = [_]Field{
    .{ .name = "repo", .type = .string },
    .{ .name = "revision", .type = .string },
    .{ .name = "dest", .type = .string },
    .{ .name = "pulled", .type = .integer },
    .{ .name = "bytes", .type = .integer },
    .{ .name = "skipped", .type = .integer },
    .{ .name = "changed", .type = .boolean, .description = "True when this run wrote at least one file. A rerun that only skips existing files is changed false and exits 0." },
};

const dupe_fields = [_]Field{
    .{ .name = "manifests", .type = .integer, .nullable = true, .description = "Set on the one record dupes --all streams." },
    .{ .name = "pieces", .type = .integer, .nullable = true, .description = "Piece count: the store total on a dupes --all record, or one file's count on a per-path record." },
    .{ .name = "identical_pairs", .type = .integer, .nullable = true },
    .{ .name = "shared_pairs", .type = .integer, .nullable = true },
    .{ .name = "rel", .type = .string, .nullable = true, .description = "Set on a per-path record." },
    .{ .name = "grid", .type = .integer, .nullable = true },
    .{ .name = "bytes", .type = .integer, .nullable = true },
    .{ .name = "left", .type = .string, .nullable = true, .description = "Set on an overlap record." },
    .{ .name = "right", .type = .string, .nullable = true },
    .{ .name = "aligned", .type = .integer, .nullable = true },
    .{ .name = "aligned_of", .type = .integer, .nullable = true },
    .{ .name = "shared", .type = .integer, .nullable = true },
    .{ .name = "shifted", .type = .integer, .nullable = true },
    .{ .name = "identical", .type = .boolean, .nullable = true },
};

const mount_args = [_]Arg{
    .{ .name = "dir", .type = .path, .required = true, .description = "Mountpoint directory." },
    origin_arg,
    cache_arg,
    .{ .name = "--id", .type = .string, .description = "Node id. Default is the short hostname. MODELFS_ID is mount and config only." },
    .{ .name = "--listen", .type = .string, .default = "18080", .description = "Peer HTTP [IP:]PORT. The IP is ignored; the socket binds all interfaces." },
    .{ .name = "--advertise", .type = .string, .description = "Comma-separated lease addresses. Repeatable." },
    .{ .name = "--psk", .type = .path, .default = "/etc/modelfs.psk", .description = "PSK file path. The secret itself is MODELFS_PSK_VALUE or the file, never a flag value." },
    .{ .name = "--seed", .type = .string, .description = "Peer seed HOST[:PORT]. Repeatable." },
    .{ .name = "--piece", .type = .string, .default = "8388608", .description = "Piece size in bytes, a positive multiple of the cache filesystem block size." },
    .{ .name = "--direct-io", .type = .boolean, .default = "true", .description = "FUSE direct_io (default; skips kernel cache). The later of --direct-io/--kernel-cache wins." },
    .{ .name = "--kernel-cache", .type = .boolean, .default = "false", .description = "Allow kernel page cache (uses UMA RAM, can OOM). The later of --direct-io/--kernel-cache wins." },
    .{ .name = "--brun", .type = .integer, .default = "10", .description = "Percent free on the cache filesystem that ends culling." },
    .{ .name = "--bcull", .type = .integer, .default = "7", .description = "Percent free that starts culling." },
    .{ .name = "--bstop", .type = .integer, .default = "3", .description = "Percent free at or below which hard culling punches to the floor." },
    .{ .name = "--allow-other", .type = .boolean, .default = "false" },
    .{ .name = "--detach", .type = .boolean, .default = "false", .description = "Background after mount. The later of --detach/--foreground wins." },
    .{ .name = "--foreground", .short = "-f", .type = .boolean, .default = "false", .description = "Stay in the foreground. The later of --detach/--foreground wins." },
};

const config_args = mount_args[1..];
const status_args = [_]Arg{ cache_arg, psk_arg };
const peers_args = [_]Arg{
    .{
        .name = "--origin",
        .type = .path,
        .required = true,
        .description = origin_arg.description,
    },
    psk_arg,
};
const pin_args = [_]Arg{
    .{ .name = "path", .type = .path, .required = true, .description = "Path relative to the mount. A /models/ prefix is stripped." },
    .{ .name = "--origin", .type = .path, .required = true, .description = origin_arg.description },
    cache_arg,
    psk_arg,
};
const verify_args = pin_args;
const pins_args = [_]Arg{ cache_arg, psk_arg };
const dupes_args = [_]Arg{
    .{ .name = "path", .type = .path, .description = "Path relative to the mount. Repeatable. Refused together with --all." },
    .{ .name = "--all", .type = .boolean, .description = "Scan every manifest. The result is one aggregate record, not a paged file list: manifests are keyed by digest and cannot be named." },
    .{ .name = "--origin", .type = .path, .required = true, .description = origin_arg.description },
    cache_arg,
    psk_arg,
};
const pull_args = [_]Arg{
    .{ .name = "repo", .type = .string, .required = true, .description = "Hugging Face owner/repo. The token is HF_TOKEN, else $HF_HOME/token, else $XDG_CACHE_HOME/huggingface/token, else ~/.cache/huggingface/token. There is no token flag." },
    .{ .name = "--origin", .type = .path, .required = true, .description = origin_arg.description },
    .{ .name = "--revision", .type = .string, .default = "main" },
    .{ .name = "--dest", .type = .path, .description = "Path under the origin. Default is the repo id." },
    psk_arg,
};
const update_args = [_]Arg{
    cache_arg,
    psk_arg,
    .{ .name = "--check", .type = .boolean, .description = "Print whether a release is newer without installing. Refused together with --reload." },
    .{ .name = "--repo", .type = .string, .description = "GitHub owner/name. Default maci0/modelfs." },
    .{ .name = "--reload", .type = .boolean, .description = "Ask the live daemon to replace its image without checking releases. Refused together with --check." },
};
const schema_args = [_]Arg{
    .{ .name = "path", .type = .string, .description = "Command path. Limits commands to that name and to names that start with it." },
    psk_arg,
};

const command_total = 13;

fn commands() [command_total]Command {
    return .{
        .{
            .name = "mount",
            .description = "Mount the origin at a directory and serve it until the process exits. A retry starts another mount and cannot be made safe. Success writes nothing to stdout.",
            .effects = .non_idempotent,
            .output_kind = .@"opaque",
            .media_type = "text/plain",
            .args = &mount_args,
            .errors = &usage_failed,
        },
        .{
            .name = "status",
            .description = "Read the daemon's status document from the cache. A terminal, or -o text, prints a table. A pipe, or -o json, prints the document unchanged. A daemon that is not running exits 1.",
            .effects = .read_only,
            .output_kind = .data,
            .cardinality = .single,
            .output_fields = &status_fields,
            .args = &status_args,
            .errors = &usage_failed,
        },
        .{
            .name = "peers",
            .description = "List cluster leases. A terminal, or -o text, prints a table. A pipe, or -o json, streams one JSON object per lease and writes no record when the cluster is empty. The walk is not paged: close the pipe to stop.",
            .effects = .read_only,
            .output_kind = .stream,
            .stream_format = .ndjson,
            .output_fields = &peer_fields,
            .args = &peers_args,
            .errors = &usage_failed,
        },
        .{
            .name = "pin",
            .description = "Keep one file out of the cull. Repeating a pin that is already set exits 0 with changed false.",
            .effects = .idempotent,
            .output_kind = .data,
            .cardinality = .single,
            .output_fields = &changed_fields,
            .args = &pin_args,
            .errors = &usage_failed,
        },
        .{
            .name = "pins",
            .description = "List every pin marker under the cache, sorted. Text is one relpath per line; JSON streams one object per pin and writes no record when empty. The capture a cache-loss rebuild replays through pin (docs/recovery.md section A). Needs no origin and creates no cache layout.",
            .effects = .read_only,
            .output_kind = .stream,
            .stream_format = .ndjson,
            .output_fields = &pin_item_fields,
            .args = &pins_args,
            .errors = &usage_failed,
        },
        .{
            .name = "unpin",
            .description = "Allow one file to be culled again. Repeating an unpin that is already clear exits 0 with changed false.",
            .effects = .idempotent,
            .output_kind = .data,
            .cardinality = .single,
            .output_fields = &changed_fields,
            .args = &pin_args,
            .errors = &usage_failed,
        },
        .{
            .name = "verify",
            .description = "Rehash cached pieces and clear marks that do not match a trusted digest. Repeating a clean verify changes nothing. A mismatch exits 1 after the mark is cleared. The summary is text; -o does not change it.",
            .effects = .idempotent,
            .output_kind = .@"opaque",
            .media_type = "text/plain",
            .args = &verify_args,
            .errors = &usage_failed,
        },
        .{
            .name = "dupes",
            .description = "Report piece-hash overlap. With paths, JSON mode streams one record per file and one per pair. dupes --all walks every manifest and streams one aggregate object: the manifests are keyed by digest, so they cannot be named or paged, and a retry repeats the scan. Text mode prints the same report as lines.",
            .effects = .read_only,
            .output_kind = .stream,
            .stream_format = .ndjson,
            .output_fields = &dupe_fields,
            .args = &dupes_args,
            .errors = &usage_failed,
        },
        .{
            .name = "pull",
            .description = "Download one Hugging Face revision onto the origin. Files already present at the listed size are skipped, unless a listed LFS SHA-256 mismatches the on-disk bytes, so a rerun exits 0 and repairs same-size corruption. changed is false when this run wrote nothing. The token stays in HF_TOKEN or the token file; there is no token flag. A retry of a branch can observe a moved tip; a commit revision converges.",
            .effects = .idempotent,
            .output_kind = .data,
            .cardinality = .single,
            .output_fields = &pull_fields,
            .args = &pull_args,
            .errors = &usage_failed,
        },
        .{
            .name = "update",
            .description = "Replace this binary with a newer GitHub release, or reload the running daemon. A retry can download and replace again and cannot be made safe. --check only reads the release page. The optional token is GITHUB_TOKEN in the environment (never a flag); unset means an anonymous request.",
            .effects = .non_idempotent,
            .output_kind = .@"opaque",
            .media_type = "text/plain",
            .args = &update_args,
            .errors = &usage_failed,
        },
        .{
            .name = "config",
            .description = "Print the knobs a mount would run with, one line each, without touching the daemon or the origin. The inline PSK is reported as set and never printed. -o does not change the text.",
            .effects = .read_only,
            .output_kind = .@"opaque",
            .media_type = "text/plain",
            .args = config_args,
            .errors = &usage_failed,
        },
        .{
            .name = "schema",
            .description = "Print this clispec 0.4 document on stdout and exit 0. No config file, token, or network is read. A command path limits commands to that name and to names that start with it. -o does not change the document.",
            .effects = .read_only,
            .output_kind = .@"opaque",
            .media_type = "application/json",
            .args = &schema_args,
            .errors = &usage_failed,
        },
        .{
            .name = "version",
            .description = "Print the release version. -o does not change the line.",
            .effects = .read_only,
            .output_kind = .@"opaque",
            .media_type = "text/plain",
            .errors = &usage_failed,
        },
    };
}

const errors = [_]ErrKind{
    .{
        .kind = .usage,
        .exit_code = ErrorKind.usage.exitCode(),
        .retryable = false,
        .description = "The invocation was wrong. Nothing was attempted.",
    },
    .{
        .kind = .failed,
        .exit_code = ErrorKind.failed.exitCode(),
        .retryable = false,
        .description = "The command could not finish. The message names the cause. A retry is not automatically safe.",
    },
};

pub fn schemaJson(gpa: std.mem.Allocator, version: []const u8, path: ?[]const u8) ![]u8 {
    const all = commands();
    var matched: [command_total]Command = undefined;
    var n: usize = 0;
    if (path) |p| {
        if (p.len == 0) return error.UnknownCommand;
        for (all) |cmd| {
            if (std.mem.startsWith(u8, cmd.name, p)) {
                matched[n] = cmd;
                n += 1;
            }
        }
        if (n == 0) return error.UnknownCommand;
    }
    const doc = Doc{
        .version = version,
        .description = "POSIX mount for model files. Local NVMe, then peers, then the origin.",
        .global_args = &global_args,
        .commands = if (path == null) &all else matched[0..n],
        .errors = &errors,
    };
    // Stringify serializes `all` by value before returning, so no borrow escapes.
    return std.json.Stringify.valueAlloc(gpa, doc, .{ .emit_null_optional_fields = false });
}

fn commandNamed(parsed: std.json.Value, name: []const u8) ?std.json.ObjectMap {
    const cmds = parsed.object.get("commands").?.array;
    for (cmds.items) |cmd| {
        if (std.mem.eql(u8, cmd.object.get("name").?.string, name)) return cmd.object;
    }
    return null;
}

test "schema document is clispec 0.4 and names output, errors, and effects" {
    const gpa = std.testing.allocator;
    const bytes = try schemaJson(gpa, "0.22.0", null);
    defer gpa.free(bytes);
    try std.testing.expect(std.mem.find(u8, bytes, "HF_TOKEN") != null);
    try std.testing.expect(std.mem.find(u8, bytes, "--token") == null);
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, bytes, .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings("0.4", root.get("clispec").?.string);
    try std.testing.expectEqualStrings("modelfs", root.get("name").?.string);
    try std.testing.expectEqualStrings("0.22.0", root.get("version").?.string);
    try std.testing.expectEqualStrings("text", root.get("output").?.object.get("tty").?.string);
    try std.testing.expectEqualStrings("json", root.get("output").?.object.get("piped").?.string);
    try std.testing.expect(root.get("outcomes") == null);

    var saw_output = false;
    for (root.get("global_args").?.array.items) |arg| {
        if (!std.mem.eql(u8, arg.object.get("name").?.string, "--output")) continue;
        saw_output = true;
        try std.testing.expectEqualStrings("-o", arg.object.get("short").?.string);
        try std.testing.expectEqualStrings("auto", arg.object.get("default").?.string);
        const en = arg.object.get("enum").?.array;
        try std.testing.expectEqual(@as(usize, 3), en.items.len);
    }
    try std.testing.expect(saw_output);

    var saw_usage = false;
    var saw_failed = false;
    for (root.get("errors").?.array.items) |err| {
        const kind = err.object.get("kind").?.string;
        const code = err.object.get("exit_code").?.integer;
        const parsed_kind = parseErrorKind(kind) orelse return error.UnexpectedKind;
        // Exhaustive switch over the closed set: a new kind without an
        // exit-code arm fails compilation here and in `exitCode`.
        try std.testing.expectEqual(@as(i64, parsed_kind.exitCode()), code);
        switch (parsed_kind) {
            .usage => {
                saw_usage = true;
                try std.testing.expectEqual(@as(i64, 2), code);
                try std.testing.expect(!err.object.get("retryable").?.bool);
            },
            .failed => {
                saw_failed = true;
                try std.testing.expectEqual(@as(i64, 1), code);
            },
        }
    }
    try std.testing.expect(saw_usage and saw_failed);
    // Schema document covers every kind in the closed set, derived not hardcoded.
    try std.testing.expectEqual(std.enums.values(ErrorKind).len, root.get("errors").?.array.items.len);

    const names = [_][]const u8{ "mount", "status", "peers", "pin", "pins", "unpin", "verify", "dupes", "pull", "update", "config", "schema", "version" };
    try std.testing.expectEqual(names.len, root.get("commands").?.array.items.len);
    for (names) |name| {
        const cmd = commandNamed(parsed.value, name) orelse return error.MissingCommand;
        try std.testing.expect(cmd.get("description").?.string.len > 0);
        const effects = cmd.get("effects").?.string;
        try std.testing.expect(std.mem.eql(u8, effects, "read_only") or std.mem.eql(u8, effects, "idempotent") or std.mem.eql(u8, effects, "non_idempotent"));
        try std.testing.expect(cmd.get("idempotency_key_arg") == null);
        const kind = cmd.get("output_kind").?.string;
        if (std.mem.eql(u8, kind, "data")) {
            try std.testing.expect(cmd.get("cardinality") != null);
            try std.testing.expect(cmd.get("output_fields") != null);
            try std.testing.expect(cmd.get("media_type") == null);
            try std.testing.expect(cmd.get("pagination") == null);
        } else if (std.mem.eql(u8, kind, "stream")) {
            try std.testing.expectEqualStrings("ndjson", cmd.get("stream_format").?.string);
            try std.testing.expect(cmd.get("cardinality") == null);
            try std.testing.expect(cmd.get("pagination") == null);
        } else if (std.mem.eql(u8, kind, "opaque")) {
            try std.testing.expect(cmd.get("media_type").?.string.len > 0);
            try std.testing.expect(cmd.get("cardinality") == null);
            try std.testing.expect(cmd.get("output_fields") == null);
        } else return error.BadOutputKind;
    }
    try std.testing.expectEqualStrings("idempotent", commandNamed(parsed.value, "pin").?.get("effects").?.string);
    try std.testing.expectEqualStrings("idempotent", commandNamed(parsed.value, "pull").?.get("effects").?.string);
    try std.testing.expectEqualStrings("stream", commandNamed(parsed.value, "dupes").?.get("output_kind").?.string);
    try std.testing.expect(std.mem.find(u8, commandNamed(parsed.value, "mount").?.get("description").?.string, "cannot be made safe") != null);
    try std.testing.expect(std.mem.find(u8, commandNamed(parsed.value, "update").?.get("description").?.string, "cannot be made safe") != null);
    try std.testing.expect(std.mem.find(u8, commandNamed(parsed.value, "update").?.get("description").?.string, "GITHUB_TOKEN") != null);

    // Schema mount defaults must match daemon defaults (Opts in main.zig, Water in cull.zig, piece.default_size).
    var mount_defaults: std.StringHashMap([]const u8) = .init(gpa);
    defer mount_defaults.deinit();
    for (commandNamed(parsed.value, "mount").?.get("args").?.array.items) |arg| {
        if (arg.object.get("default")) |d| try mount_defaults.put(arg.object.get("name").?.string, d.string);
    }
    try std.testing.expectEqualStrings("18080", mount_defaults.get("--listen").?);
    try std.testing.expectEqualStrings("8388608", mount_defaults.get("--piece").?);
    try std.testing.expectEqualStrings("/etc/modelfs.psk", mount_defaults.get("--psk").?);
    try std.testing.expectEqualStrings("/var/cache/modelfs", mount_defaults.get("--cache").?);
    try std.testing.expectEqualStrings("10", mount_defaults.get("--brun").?);
    try std.testing.expectEqualStrings("7", mount_defaults.get("--bcull").?);
    try std.testing.expectEqualStrings("3", mount_defaults.get("--bstop").?);
    try std.testing.expectEqualStrings("true", mount_defaults.get("--direct-io").?);
    try std.testing.expectEqualStrings("false", mount_defaults.get("--kernel-cache").?);
    try std.testing.expectEqualStrings("false", mount_defaults.get("--allow-other").?);
    try std.testing.expectEqualStrings("false", mount_defaults.get("--detach").?);
    try std.testing.expectEqualStrings("false", mount_defaults.get("--foreground").?);
}

test "schema path filter keeps the top-level document" {
    const gpa = std.testing.allocator;
    const bytes = try schemaJson(gpa, "0.22.0", "status");
    defer gpa.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, bytes, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("0.4", parsed.value.object.get("clispec").?.string);
    try std.testing.expectEqual(@as(usize, 1), parsed.value.object.get("commands").?.array.items.len);
    try std.testing.expectEqualStrings("status", commandNamed(parsed.value, "status").?.get("name").?.string);
    try std.testing.expectError(error.UnknownCommand, schemaJson(gpa, "0.22.0", "nope"));
    // Prefix filter keeps matching command names.
    const prefixed = try schemaJson(gpa, "0.22.0", "st");
    defer gpa.free(prefixed);
    const parsed_prefixed = try std.json.parseFromSlice(std.json.Value, gpa, prefixed, .{});
    defer parsed_prefixed.deinit();
    try std.testing.expectEqual(@as(usize, 1), parsed_prefixed.value.object.get("commands").?.array.items.len);
    try std.testing.expect(commandNamed(parsed_prefixed.value, "status") != null);
}

test "schema declares --psk on every command that accepts it" {
    // Regression: parseArgs accepts --psk on all commands (e2e passes it to
    // pin/peers), so the schema must declare it on every command except version.
    const gpa = std.testing.allocator;
    const bytes = try schemaJson(gpa, "0.22.0", null);
    defer gpa.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, bytes, .{});
    defer parsed.deinit();
    for ([_][]const u8{ "mount", "status", "peers", "pin", "pins", "unpin", "verify", "dupes", "pull", "update", "config", "schema" }) |name| {
        const cmd = commandNamed(parsed.value, name) orelse return error.MissingCommand;
        var saw = false;
        for (cmd.get("args").?.array.items) |arg| {
            if (std.mem.eql(u8, arg.object.get("name").?.string, "--psk")) saw = true;
        }
        try std.testing.expect(saw);
    }
    // `version` takes no args; leading --psk is global, not a command arg.
    const ver = commandNamed(parsed.value, "version").?;
    try std.testing.expect(ver.get("args") == null);
}

test "parseOutput accepts only the three documented modes" {
    // Regression: exact match only; peelOutput/parseArgs rely on null to reject invalid modes (no case-folding/prefixes).
    try std.testing.expectEqual(Output.auto, parseOutput("auto").?);
    try std.testing.expectEqual(Output.text, parseOutput("text").?);
    try std.testing.expectEqual(Output.json, parseOutput("json").?);
    for ([_][]const u8{ "", "JSON", "Json", "TEXT", "Auto", "js", "json ", " json", "text\x00x", "auto\n" }) |raw| {
        try std.testing.expectEqual(@as(?Output, null), parseOutput(raw));
    }
}

test "config schema lists no directory positional" {
    // Regression: config shares mount options minus the required `dir` positional (`modelfs config` refuses positionals).
    const all = commands();
    var mount: Command = undefined;
    var config: Command = undefined;
    for (all) |c| {
        if (std.mem.eql(u8, c.name, "mount")) mount = c;
        if (std.mem.eql(u8, c.name, "config")) config = c;
    }
    try std.testing.expectEqualStrings("dir", mount.args.?[0].name);
    try std.testing.expectEqual(mount.args.?.len - 1, config.args.?.len);
    try std.testing.expectEqualStrings("--origin", config.args.?[0].name);
    for (config.args.?) |a| {
        try std.testing.expect(!std.mem.eql(u8, a.name, "dir"));
    }
}

test "asJson and asTextTable resolve auto from the terminal, not the legacy flag" {
    // Regression: auto+tty => text table (not JSON), auto+pipe => JSON; legacy_json_on_auto applies only when tty_override == null in tests.
    try std.testing.expect(asJson(.json, false));
    try std.testing.expect(asJson(.json, true));
    try std.testing.expect(!asJson(.text, true));
    try std.testing.expect(!asTextTable(.json));
    try std.testing.expect(asTextTable(.text));
    const prev_tty = tty_override;
    defer tty_override = prev_tty;
    const prev_err = errors_as_json;
    defer errors_as_json = prev_err;
    tty_override = true;
    try std.testing.expect(!asJson(.auto, false));
    try std.testing.expect(!asJson(.auto, true));
    try std.testing.expect(asTextTable(.auto));
    setErrorMode(.auto);
    try std.testing.expect(!errors_as_json);
    setErrorMode(.json);
    try std.testing.expect(errors_as_json);
    setErrorMode(.text);
    try std.testing.expect(!errors_as_json);
    tty_override = false;
    try std.testing.expect(asJson(.auto, false));
    try std.testing.expect(asJson(.auto, true));
    try std.testing.expect(!asTextTable(.auto));
    setErrorMode(.auto);
    try std.testing.expect(errors_as_json);
}
