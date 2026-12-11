const std = @import("std");

comptime {
    if (!std.mem.eql(u8, @import("builtin").zig_version_string, @import("build.zig.zon").minimum_zig_version))
        @compileError("use the Zig version pinned by minimum_zig_version in build.zig.zon");
}

fn readRootFileAlloc(b: *std.Build, sub_path: []const u8, max_bytes: usize) ![]u8 {
    const f = try b.root.openFile(b.graph.io, sub_path, .{});
    defer f.close(b.graph.io);
    var read_buf: [4096]u8 = undefined;
    var reader = f.reader(b.graph.io, &read_buf);
    return reader.interface.allocRemaining(b.allocator, .limited(max_bytes));
}

fn isLowerHex(s: []const u8) bool {
    for (s) |ch| {
        const ok = (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f');
        if (!ok) return false;
    }
    return true;
}

/// Verifies `.deps/<dir>/SHA256SUMS` before compiling (`fuse3-arm64`, shared with
/// `scripts/extract_fuse3_arm64.sh`; `libfuse3-3.16.2` for static builds). Rejects
/// empty names, `..`, and absolute paths; entries are relative (`./name` or `lib/fuse.c`).
fn vendoredMismatch(b: *std.Build, dir_rel: []const u8, required: bool) ?[]const u8 {
    const sums_rel = b.fmt("{s}/SHA256SUMS", .{dir_rel});
    const sums = readRootFileAlloc(b, sums_rel, 256 << 10) catch |err| switch (err) {
        error.FileNotFound => {
            b.graph.poisonCache();
            return if (required)
                b.fmt("cannot read {s}: {t}", .{ sums_rel, err })
            else
                null;
        },
        else => {
            b.graph.poisonCache();
            return b.fmt("cannot read {s}: {t}", .{ sums_rel, err });
        },
    };
    b.dependOnFileContents(b.path(sums_rel));

    var saw_entry = false;
    var rest: []const u8 = sums;
    while (rest.len > 0) {
        const nl = std.mem.findScalar(u8, rest, '\n') orelse rest.len;
        const raw = rest[0..nl];
        rest = if (nl < rest.len) rest[nl + 1 ..] else rest[rest.len..];
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        if (line.len < 66) {
            return b.fmt("{s}: malformed line (need sha256 and filename)", .{sums_rel});
        }
        const hex = line[0..64];
        if (!isLowerHex(hex)) {
            return b.fmt("{s}: malformed digest (need 64 lowercase hex chars)", .{sums_rel});
        }
        var name = std.mem.trim(u8, line[64..], " \t");
        if (name.len > 0 and name[0] == '*') name = std.mem.trim(u8, name[1..], " \t");
        if (std.mem.startsWith(u8, name, "./")) name = name[2..];
        if (name.len == 0 or
            name[0] == '/' or
            std.mem.find(u8, name, "..") != null or
            name[name.len - 1] == '/')
        {
            return b.fmt("{s}: illegal path {s} (must be relative to the vendored dir)", .{ sums_rel, name });
        }

        saw_entry = true;
        const rel = b.fmt("{s}/{s}", .{ dir_rel, name });
        const bytes = readRootFileAlloc(b, rel, 8 << 20) catch |err| {
            b.graph.poisonCache();
            return b.fmt(
                "cannot read vendored input {s}: {t}",
                .{ rel, err },
            );
        };
        b.dependOnFileContents(b.path(rel));
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
        const got = std.fmt.bytesToHex(digest, .lower);
        if (!std.mem.eql(u8, &got, hex)) {
            return b.fmt(
                "vendored integrity check failed for {s}: expected sha256 {s}, got {s}; refresh per the README in {s}",
                .{ rel, hex, &got, dir_rel },
            );
        }
    }
    if (!saw_entry) {
        return b.fmt("{s} lists no files", .{sums_rel});
    }
    return null;
}

/// Preflight for missing libfuse3 headers: reports package name and `-Dfuse-include`
/// instead of burying a clang missing-header error in translate-c output.
fn fuseHeadersMissing(b: *std.Build, fuse_static: bool, fuse_inc_path: []const u8, fuse_inc: std.Build.LazyPath) ?[]const u8 {
    const access_res = if (fuse_static)
        b.root.access(b.graph.io, fuse_static_root ++ "/include", .{})
    else
        std.Io.Dir.cwd().access(b.graph.io, fuse_inc_path, .{});
    access_res catch |err| {
        b.graph.poisonCache();
        // Other access errors: let translate-c report them.
        if (err != error.FileNotFound) return null;
        return b.fmt(
            "libfuse3 headers not found at {s}: install them from your package manager (libfuse3-dev on Debian/Ubuntu, fuse3-devel on Fedora/RHEL), or pass -Dfuse-include=<dir> if they live elsewhere",
            .{fuse_inc_path},
        );
    };
    b.dependOnDirectoryMetadata(fuse_inc);
    return null;
}

/// Shared libfuse3 link contract for exe and test binaries: explicit `-Dfuse-lib`
/// (cross builds, pkg-config off) or system default. Unused under `-Dfuse-static`.
fn linkFuse(b: *std.Build, m: *std.Build.Module, fuse_lib: ?[]const u8) void {
    if (fuse_lib) |dir| {
        m.addLibraryPath(b.graph.cwdRelativePath(dir));
        m.linkSystemLibrary("fuse3", .{ .use_pkg_config = .no, .preferred_link_mode = .dynamic });
        m.linkSystemLibrary("pthread", .{ .use_pkg_config = .no });
    } else {
        m.linkSystemLibrary("fuse3", .{});
    }
}

/// Vendored libfuse3 Linux source list for `-Dfuse-static` (matches upstream
/// `lib/meson.build`: `mount.c`, no `mount_bsd.c`, no iconv/`HAVE_ICONV`), with
/// upstream meson macros. `FUSERMOUNT_DIR=/bin` is `mount.c`'s first exec guess
/// before its `PATH` fallback. `/bin` holds `fusermount3` on every claimed
/// distro (Debian/Ubuntu, Fedora/RHEL, Arch, Alpine all symlink or merge
/// `/bin` -> `/usr/bin`); `/usr/bin` alone missed Fedora's `/usr/bin/fusermount3`
/// only by the `PATH` fallback covering it, while `/bin` first is strictly
/// closer to upstream meson defaults.
const fuse_static_root = ".deps/libfuse3-3.16.2";
const fuse_static_sources = [_][]const u8{
    "buffer.c",     "compat.c",         "cuse_lowlevel.c", "fuse.c",
    "fuse_log.c",   "fuse_loop.c",      "fuse_loop_mt.c",  "fuse_lowlevel.c",
    "fuse_opt.c",   "fuse_signals.c",   "helper.c",        "mount.c",
    "mount_util.c", "modules/subdir.c",
};
const fuse_static_source_paths: [fuse_static_sources.len][]const u8 = blk: {
    var out: [fuse_static_sources.len][]const u8 = undefined;
    for (&fuse_static_sources, 0..) |src, i| out[i] = fuse_static_root ++ "/lib/" ++ src;
    break :blk out;
};
const fuse_static_cflags = [_][]const u8{
    "-DFUSE_USE_VERSION=312",
    "-DFUSERMOUNT_DIR=\"/bin\"",
    "-D_GNU_SOURCE",
    "-D_REENTRANT",
    "-D_FILE_OFFSET_BITS=64",
    // Active in ReleaseFast, warning-free no-op in Debug (-O0) and where unsupported.
    "-D_FORTIFY_SOURCE=2",
};

fn addVendoredFuse(m: *std.Build.Module) void {
    m.addIncludePath(m.owner.path(fuse_static_root ++ "/include"));
    m.addIncludePath(m.owner.path(fuse_static_root ++ "/lib"));
    m.addCSourceFiles(.{ .files = &fuse_static_source_paths, .flags = &fuse_static_cflags });
}

/// Fails `zig build` / `zig build test` unless the ELF is PIE with full RELRO,
/// BIND_NOW, non-executable stack, and no DT_RPATH/DT_RUNPATH. Also forces
/// `pub fn main` compilation during `zig build test`.
fn checkHardenedElf(b: *std.Build, exe: *std.Build.Step.Compile) *std.Build.Step {
    const checker = b.addExecutable(.{
        .name = "elf_check",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/elf_check.zig"),
            .target = b.graph.host,
            .optimize = .debug,
        }),
    });
    const run = b.addRunArtifact(checker);
    run.addArtifactArg2(exe, .{});
    return &run.step;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    // Zig 0.17 supports stack probing on x86/x86_64 only (fails on aarch64/Sparks).
    const stack_check_supported = target.result.cpu.arch == .x86 or target.result.cpu.arch == .x86_64;

    // Registered before libfuse3 preflight so help/fmt/check/ci work without headers.
    const fmt_step = b.step("fmt", "Format Zig sources in place");
    fmt_step.dependOn(&b.addFmt(.{ .paths = b.pathList(&.{ "src", "build.zig", "build.zig.zon" }) }).step);

    const check_cmd = b.addSystemCommand(&.{"./scripts/check.sh"});
    check_cmd.setCwd(b.path("."));
    const check_step = b.step("check", "Run the static gate (scripts/check.sh)");
    check_step.dependOn(&check_cmd.step);

    const ci_cmd = b.addSystemCommand(&.{"./scripts/ci.sh"});
    ci_cmd.setCwd(b.path("."));
    const ci_step = b.step("ci", "Run host-runnable CI jobs locally (scripts/ci.sh)");
    ci_step.dependOn(&ci_cmd.step);

    const test_step = b.step("test", "Run unit tests");

    // Compiles vendored libfuse3 statically (single-file release with musl; drops
    // libfuse3.so only on glibc).
    const fuse_static = b.option(
        bool,
        "fuse-static",
        "compile the vendored libfuse3 into the binary instead of linking a system libfuse3",
    ) orelse false;
    const fuse_inc_opt = b.option([]const u8, "fuse-include", "libfuse3 headers");
    const fuse_lib_opt = b.option([]const u8, "fuse-lib", "libfuse3 library dir");

    // Substring filter on test names (not filenames), e.g. `-Dtest-filter=relOk`.
    const test_filter = b.option([]const u8, "test-filter", "only run unit tests whose name contains this substring");

    // UBSan (`std.zig.SanitizeC`; Zig has no ASan) for tests only; `exe_mod` pins
    // `.off` so release builds are never instrumented. Gate runs with `-Doptimize=safe`.
    const sanitize_c = b.option(std.zig.SanitizeC, "sanitize-c", "C/Zig undefined-behavior sanitizer for test builds (off|trap|full)");

    const fail_step = struct {
        fn add(b2: *std.Build, step: *std.Build.Step, msg: []const u8) void {
            const f = b2.addFail(msg);
            b2.getInstallStep().dependOn(&f.step);
            step.dependOn(&f.step);
        }
    }.add;

    // Refuse conflicting knobs instead of silently ignoring -Dfuse-include/-Dfuse-lib.
    if (fuse_static and (fuse_inc_opt != null or fuse_lib_opt != null)) {
        fail_step(b, test_step, "-Dfuse-static ignores -Dfuse-include/-Dfuse-lib; the vendored libfuse3 provides both");
        return;
    }

    const fuse_inc_path = if (fuse_static)
        fuse_static_root ++ "/include"
    else
        fuse_inc_opt orelse "/usr/include/fuse3";
    const fuse_inc: std.Build.LazyPath = if (fuse_static)
        b.path(fuse_static_root ++ "/include")
    else
        b.graph.cwdRelativePath(fuse_inc_path);
    const fuse_lib = if (fuse_static) null else fuse_lib_opt;

    for ([_][]const u8{ ".deps/fuse3-arm64", ".deps/libfuse3-3.16.2" }) |dir| {
        if (vendoredMismatch(b, dir, fuse_static and std.mem.eql(u8, dir, fuse_static_root))) |msg| {
            fail_step(b, test_step, msg);
            return;
        }
    }

    // Options registered above so `--help` works. Linux-only: FUSE3, sendfile,
    // fallocate hole-punch, accept4.
    if (target.result.os.tag != .linux) {
        const fail = b.addFail("modelfs is Linux-only (libfuse3, sendfile, FUSE)");
        b.getInstallStep().dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        return;
    }

    // Supported targets: x86_64/aarch64 LP64 little-endian (`fuse_file_info` offsets
    // and `c_musl.h` `struct timespec` depend on this layout).
    if (target.result.cpu.arch != .x86_64 and target.result.cpu.arch != .aarch64) {
        const fail = b.addFail("modelfs ships x86_64 and aarch64 (LP64 little-endian) only; derive the fuse_file_info/c_musl layouts for this target first");
        b.getInstallStep().dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        return;
    }
    // Use target `ptrBitWidth()` (catches x32 ABI), not host `@sizeOf(usize)`.
    if (target.result.cpu.arch.endian() != .little or target.result.ptrBitWidth() != 64) {
        const fail = b.addFail("modelfs requires an LP64 little-endian target (x86_64/aarch64)");
        b.getInstallStep().dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        return;
    }

    if (fuseHeadersMissing(b, fuse_static, fuse_inc_path, fuse_inc)) |msg| {
        const fail = b.addFail(msg);
        b.getInstallStep().dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        return;
    }

    // Single version source of truth from build.zig.zon for `modelfs version`.
    const version_mod = blk: {
        const opts = b.addOptions();
        opts.addOption([]const u8, "version", @import("build.zig.zon").version);
        break :blk opts.createModule();
    };

    // Zig 0.17 C interop lives in build.zig. musl uses `src/c_musl.h` and prepends
    // `src/c-musl-shim` to avoid translate-c demotion of musl `timespec`/`statvfs`
    // anonymous bitfields.
    const c_root = if (target.result.abi == .musl) "src/c_musl.h" else "src/c.h";
    const tc = b.addTranslateC(.{
        .root_source_file = b.path(c_root),
        .target = target,
        // Pin `.debug` (no C compiled here): at `-O1+`/`-Osafe`, glibc enables
        // `_FORTIFY_SOURCE` and `diagnose_if` overloads (`bits/fcntl-linux-fortify.h`)
        // that fail translate-c.
        .optimize = .debug,
        .link_libc = true,
    });
    if (target.result.abi == .musl) {
        tc.addIncludePath(b.path("src/c-musl-shim"));
    }
    tc.defineCMacro("_GNU_SOURCE", "1");
    // 31 for Zig headers (vendored C compiles at 312). Only unused shapes differ
    // (`fuse_loop_config`, ioctl cmd width); `fuse_loop_mt`/`fuse_parse_cmdline`
    // stay function-like macros at 31 so accidental calls fail loudly.
    tc.defineCMacro("FUSE_USE_VERSION", "31");
    tc.defineCMacro("_FILE_OFFSET_BITS", "64");
    // Omit _FORTIFY_SOURCE here (header translation only; kept off via `.debug` above).
    tc.addIncludePath(fuse_inc);
    const c_mod = tc.createModule();

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    exe_mod.addImport("c", c_mod);
    exe_mod.addImport("build_options", version_mod);
    if (fuse_static) {
        addVendoredFuse(exe_mod);
    } else {
        linkFuse(b, exe_mod, fuse_lib);
        exe_mod.addIncludePath(fuse_inc);
    }

    // Harden all modes (Zig disables canaries/probes in ReleaseFast): stack canaries
    // everywhere, stack probes on x86 only (unsupported on aarch64/Sparks in 0.17),
    // PIC paired with PIE, and strip non-debug builds so DWARF `DW_AT_comp_dir`
    // paths do not break reproducibility.
    exe_mod.stack_protector = true;
    // Pinned off: `-Dsanitize-c` applies to tests only.
    exe_mod.sanitize_c = .off;
    exe_mod.pic = true;
    if (stack_check_supported) {
        exe_mod.stack_check = true;
    }
    if (optimize != .debug) {
        exe_mod.strip = true;
    }

    const exe = b.addExecutable(.{
        .name = "modelfs",
        .root_module = exe_mod,
        .use_llvm = true,
        .use_lld = true,
    });
    // Enable ASLR (`ET_DYN` PIE, including static-PIE on musl).
    exe.pie = true;
    // Pin full RELRO + BIND_NOW. No `link_z_noexecstack` in Zig 0.17; RW GNU_STACK
    // is enforced by `checkHardenedElf` and `assert_static_elf` (`scripts/lib.sh`).
    exe.link_z_relro = true;
    exe.link_z_lazy = false;
    // Prevent `-Dfuse-lib` from embedding build-host paths into DT_RPATH/DT_RUNPATH.
    exe.each_lib_rpath = false;
    // Pin `.none` so random UUID build-ids cannot break reproducibility.
    exe.build_id = .none;
    b.installArtifact(exe);

    if (target.result.ofmt == .elf) {
        const hardening = checkHardenedElf(b, exe);
        b.getInstallStep().dependOn(hardening);
        test_step.dependOn(hardening);
    }

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        // Match executable hardening (canaries, probes, PIC).
        .stack_protector = true,
        .stack_check = stack_check_supported,
        .sanitize_c = sanitize_c,
        .pic = true,
    });
    if (fuse_static) {
        addVendoredFuse(test_mod);
    } else {
        linkFuse(b, test_mod, fuse_lib);
    }
    test_mod.addIncludePath(fuse_inc);
    test_mod.addImport("c", c_mod);
    test_mod.addImport("build_options", version_mod);
    const unit = b.addTest(.{
        .name = "modelfs-test",
        .root_module = test_mod,
        .use_llvm = true,
        .use_lld = true,
        .filters = if (test_filter) |f| &.{f} else &.{},
    });
    // Mirror exe hardening at link level (module flags alone leave PIE/RELRO/
    // build-id to Zig defaults, and DT_RPATH could embed -Dfuse-lib paths).
    unit.pie = true;
    unit.link_z_relro = true;
    unit.link_z_lazy = false;
    unit.each_lib_rpath = false;
    unit.build_id = .none;
    const run_unit = b.addRunArtifact(unit);
    test_step.dependOn(&run_unit.step);
}
