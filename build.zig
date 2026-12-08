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

/// Digests in a vendored `.deps/<dir>/SHA256SUMS` (`fuse3-arm64`'s list is
/// the same one `scripts/extract_fuse3_arm64.sh` checks; `libfuse3-3.16.2`'s
/// covers the vendored static-build source). Verified before any compile so
/// vendored inputs cannot silently drift. Entries are paths relative to the
/// vendored directory (`./name` for flat lists, `lib/fuse.c` for nested
/// ones); `..`, absolute paths, and empty names are rejected.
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

/// Preflight for the most common first-build failure: without the libfuse3
/// headers, translate-c fails with a clang "file not found" buried in compile
/// noise. Name the missing package and the escape hatch instead.
fn fuseHeadersMissing(b: *std.Build, fuse_static: bool, fuse_inc_path: []const u8, fuse_inc: std.Build.LazyPath) ?[]const u8 {
    const access_res = if (fuse_static)
        b.root.access(b.graph.io, fuse_static_root ++ "/include", .{})
    else
        std.Io.Dir.cwd().access(b.graph.io, fuse_inc_path, .{});
    access_res catch |err| {
        b.graph.poisonCache();
        // Unreadable for any other reason: let translate-c report what it sees.
        if (err != error.FileNotFound) return null;
        return b.fmt(
            "libfuse3 headers not found at {s}: install them from your package manager (libfuse3-dev on Debian/Ubuntu, fuse3-devel on Fedora/RHEL), or pass -Dfuse-include=<dir> if they live elsewhere",
            .{fuse_inc_path},
        );
    };
    b.dependOnDirectoryMetadata(fuse_inc);
    return null;
}

/// One libfuse3 link contract for the executable and the test binary alike:
/// an explicit -Dfuse-lib dir (cross builds, pkg-config disabled) or the
/// system default. `-Dfuse-static` callers must not route here: the vendored
/// source is compiled in instead, and there is no library left to link.
fn linkFuse(b: *std.Build, m: *std.Build.Module, fuse_lib: ?[]const u8) void {
    if (fuse_lib) |dir| {
        m.addLibraryPath(b.graph.cwdRelativePath(dir));
        m.linkSystemLibrary("fuse3", .{ .use_pkg_config = .no, .preferred_link_mode = .dynamic });
        m.linkSystemLibrary("pthread", .{ .use_pkg_config = .no });
    } else {
        m.linkSystemLibrary("fuse3", .{});
    }
}

/// The vendored libfuse3 for `-Dfuse-static` builds: the exact source list of
/// upstream lib/meson.build for Linux (mount.c, not mount_bsd.c; the iconv
/// option module is left out and HAVE_ICONV stays undefined to match), built
/// with the same non-default macros upstream meson passes. FUSERMOUNT_DIR is
/// only mount.c's first exec guess before the PATH fallback, so /usr/bin is
/// right everywhere this ships (Debian/Ubuntu, Arch, Alpine).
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
    "-DFUSERMOUNT_DIR=\"/usr/bin\"",
    "-D_GNU_SOURCE",
    "-D_REENTRANT",
    "-D_FILE_OFFSET_BITS=64",
    // _FORTIFY_SOURCE=2: buffer-overflow checks on the vendored C. Zig already
    // passes -O<optimize>, so the flag is active in ReleaseFast and a no-op
    // warning-free in Debug (-O0). musl and glibc both provide __chk since
    // the flag is a no-op where unsupported, never a link error.
    "-D_FORTIFY_SOURCE=2",
};

fn addVendoredFuse(m: *std.Build.Module) void {
    m.addIncludePath(m.owner.path(fuse_static_root ++ "/include"));
    m.addIncludePath(m.owner.path(fuse_static_root ++ "/lib"));
    m.addCSourceFiles(.{ .files = &fuse_static_source_paths, .flags = &fuse_static_cflags });
}

/// Fail `zig build` / `zig build test` unless the shipped ELF is a PIE with
/// full RELRO, BIND_NOW, a non-executable stack, and no DT_RPATH/DT_RUNPATH.
/// Linking the executable as part of the test step also compiles
/// `pub fn main`, which the test binary does not reference.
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
    // Zig 0.17 implements stack probing only for the x86 family; requesting
    // it on aarch64 (the Sparks' deploy ABI) fails the compile, so gate on
    // the arch rather than forcing every target through an unsupported flag.
    const stack_check_supported = target.result.cpu.arch == .x86 or target.result.cpu.arch == .x86_64;

    // Registered before the libfuse3 preflight so `zig build --help`,
    // `zig build fmt`, and the check/ci wrappers still work on a machine
    // that cannot compile yet.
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

    // -Dfuse-static compiles the vendored libfuse3 in place of linking a
    // system library. With a musl target this is what produces the
    // single-file release binaries; on the host glibc toolchain it only
    // drops the libfuse3.so dependency (glibc itself stays dynamic).
    const fuse_static = b.option(
        bool,
        "fuse-static",
        "compile the vendored libfuse3 into the binary instead of linking a system libfuse3",
    ) orelse false;
    const fuse_inc_opt = b.option([]const u8, "fuse-include", "libfuse3 headers");
    const fuse_lib_opt = b.option([]const u8, "fuse-lib", "libfuse3 library dir");

    // Edit-test loop: substring match on test *names* (Zig collects tests
    // from the whole import graph, so a file name is not a filter). A
    // distinctive fragment like relOk or cacheFill keeps the loop short.
    // zig build test -Dtest-filter=relOk
    const test_filter = b.option([]const u8, "test-filter", "only run unit tests whose name contains this substring");

    // -Dsanitize-c=full wires Zig's undefined-behavior sanitizer (the
    // -fsanitize-c=full of std.zig.SanitizeC; Zig has no address sanitizer)
    // into the test module only: a shipped binary must never carry the
    // instrumentation, so exe_mod pins .off regardless of this option and
    // the same flag can never silently instrument a release recipe. The
    // gate's sanitizer leg passes it explicitly with -Doptimize=safe,
    // where findings trap instead of scrolling past. Injectable, never
    // suppressed wholesale: a failing leg fails the gate.
    const sanitize_c = b.option(std.zig.SanitizeC, "sanitize-c", "C/Zig undefined-behavior sanitizer for test builds (off|trap|full)");

    const fail_step = struct {
        fn add(b2: *std.Build, step: *std.Build.Step, msg: []const u8) void {
            const f = b2.addFail(msg);
            b2.getInstallStep().dependOn(&f.step);
            step.dependOn(&f.step);
        }
    }.add;

    // -Dfuse-static owns the headers and the library sources; the link
    // knobs would be silently dropped, so refuse the combination instead
    // of building something other than what was asked for.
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

    // Options are registered above so `zig build --help` still lists them
    // when this early-return fires. Linux is the only claimed OS: FUSE3,
    // sendfile, fallocate hole-punch, and accept4. A non-Linux target used
    // to proceed into translate-c / std.os.linux and die on missing headers
    // or glibc-only sockaddr unions.
    if (target.result.os.tag != .linux) {
        const fail = b.addFail("modelfs is Linux-only (libfuse3, sendfile, FUSE)");
        b.getInstallStep().dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        return;
    }

    // The claimed arches are x86_64 and aarch64 on LP64 little-endian:
    // fuse_file_info is reached by offset and c_musl.h pins struct timespec
    // to that layout. A 32-bit or big-endian target used to die inside
    // translate-c with a header error instead of naming the portability
    // boundary, so refuse it here like the OS gate above.
    if (target.result.cpu.arch != .x86_64 and target.result.cpu.arch != .aarch64) {
        const fail = b.addFail("modelfs ships x86_64 and aarch64 (LP64 little-endian) only; derive the fuse_file_info/c_musl layouts for this target first");
        b.getInstallStep().dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        return;
    }
    // @sizeOf(usize) here is the HOST's width, not the target's: an
    // x86_64-linux-gnux32 cross build from a 64-bit host passes it while
    // the target's `long`/pointers are 32-bit, so the LP64 layouts below
    // (c_musl timespec, fuse_file_info) would be wrong with no error.
    // ptrBitWidth(target) is the target's own width, x32 ABI included.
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

    // `modelfs version` reports the release from build.zig.zon, the single
    // source of truth.
    const version_mod = blk: {
        const opts = b.addOptions();
        opts.addOption([]const u8, "version", @import("build.zig.zon").version);
        break :blk opts.createModule();
    };

    // @cImport was removed in Zig 0.17: C interop lives in the build system.
    // src/c.h + these macros reproduce the former @cImport block verbatim.
    // musl targets translate src/c_musl.h instead: it includes src/c.h after
    // working around translate-c's demotion of musl's struct timespec (see
    // that file). The same demotion hits musl's struct statvfs (anonymous
    // bitfield again), so the shim directory goes first on the include path
    // to serve an ABI-identical sys/statvfs.h without the bitfield. The
    // include path below is the vendored fuse3 tree under -Dfuse-static and
    // the -Dfuse-include dir otherwise.
    const c_root = if (target.result.abi == .musl) "src/c_musl.h" else "src/c.h";
    const tc = b.addTranslateC(.{
        .root_source_file = b.path(c_root),
        .target = target,
        // Always debug, never the mode being built: this step translates
        // headers and compiles no C, so its optimization level only decides
        // which glibc declarations are visible. At -Osafe the driver
        // defines _FORTIFY_SOURCE, so bits/fcntl-linux-fortify.h contributes
        // __openat2_invalid_size and friends, whose diagnose_if bodies
        // translate-c reports as ten hard errors -- a host
        // `zig build test -Doptimize=safe` dies in the header step
        // before compiling a line of the project. Pinning .debug makes every
        // mode translate the same headers.
        .optimize = .debug,
        .link_libc = true,
    });
    if (target.result.abi == .musl) {
        tc.addIncludePath(b.path("src/c-musl-shim"));
    }
    tc.defineCMacro("_GNU_SOURCE", "1");
    // 31 while the daemon calls only the plain/_31-suffixed libfuse3
    // symbols; the vendored C under -Dfuse-static compiles at 312 (what
    // upstream meson passes). The only shapes that differ in that range are
    // struct fuse_loop_config and ioctl's cmd width, neither used here --
    // calling fuse_loop_mt/fuse_parse_cmdline would fail the build loudly
    // (they are function-like macros at 31), which is the intended guard.
    tc.defineCMacro("FUSE_USE_VERSION", "31");
    tc.defineCMacro("_FILE_OFFSET_BITS", "64");
    // No _FORTIFY_SOURCE here: this step only translates headers to Zig, it
    // compiles no C, so the fortify wrappers guard nothing. Defining it makes
    // glibc expose __builtin_object_size overloads whose diagnose_if bodies
    // translate-c reports as errors, and only at -O1 and above; the .debug
    // optimize above is what keeps those wrappers out in every mode.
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

    // Stack canaries and stack probes in every mode: Zig enables both by
    // default only in safe modes, so an unhardened -Doptimize=fast
    // ship build would link without either. Debug info stays on for debug
    // development but is stripped from anything shippable: DWARF records
    // absolute build paths (DW_AT_comp_dir), which is what makes two builds
    // of the same tree from different directories produce different bytes.
    // Stack probing exists only for the x86 family in 0.17: aarch64 and
    // other targets reject -fstack-check, and the Sparks deploy as aarch64,
    // so the cross-build must not request it. Canaries are supported
    // wherever libc is present, so they stay on for every target. PIC is
    // pinned with pie below: a non-PIC ET_DYN still relocates, but ASLR
    // then depends on the linker rewriting text instead of the image being
    // born position-independent.
    exe_mod.stack_protector = true;
    // Pinned off: -Dsanitize-c instruments the test module only, so no
    // shipped binary carries UBSan runtime or traps.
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
    // ASLR for the main image: without this Zig links ET_EXEC, so the
    // long-lived networked daemon runs at a fixed address. Static-PIE
    // (musl) keeps it too: the release binaries link as ET_DYN with no
    // interpreter and relocate themselves at entry.
    exe.pie = true;
    // Zig already defaults these on; pin them so a default flip cannot ship
    // a lazy-binding or partial-RELRO networked image. This Zig has no
    // link_z_noexecstack field, so the non-executable stack is pinned by
    // the check instead: checkHardenedElf refuses a GNU_STACK that is not
    // RW, and assert_static_elf (scripts/lib.sh) does the same for the
    // static release binaries, which this step never sees.
    exe.link_z_relro = true;
    exe.link_z_lazy = false;
    // -Dfuse-lib is a link-time -L search path. Embedding it as DT_RPATH
    // or DT_RUNPATH would bake the build-host extract directory into the
    // spark image, so two checkouts disagree and the binary looks for
    // libfuse3 next to .scratch instead of in /usr/lib.
    exe.each_lib_rpath = false;
    // uuid build-ids are random; pin none so `zig build --build-id=uuid`
    // cannot make two builds of the same tree disagree.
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
        // Exercise the same canary-, probe-, and PIC-instrumented code the executable ships.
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
    const run_unit = b.addRunArtifact(unit);
    test_step.dependOn(&run_unit.step);
}
