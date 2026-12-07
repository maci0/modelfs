//! Build-time ELF hardening verifier invoked by `build.zig`'s `checkHardenedElf`.
//! Fails the build unless the shipped ELF is a PIE (`ET_DYN` + `DF_1_PIE`) with
//! full RELRO (`PT_GNU_RELRO` + eager binding via `DT_BIND_NOW`/`DF_BIND_NOW`/
//! `DF_1_NOW`), a non-executable `PT_GNU_STACK` (`RW`), and no `DT_RPATH` or
//! `DT_RUNPATH`.
const std = @import("std");
const elf = std.elf;

pub const VerifyError = error{
    NotPieType,
    MissingRelro,
    MissingGnuStack,
    BadGnuStackFlags,
    MissingDynamic,
    MissingBindNow,
    MissingPieFlag,
    HasRpath,
    HasRunpath,
    TruncatedDynamic,
};

pub fn verifyHardenedElf(io: std.Io, file: std.Io.File) !void {
    var read_buf: [4096]u8 = undefined;
    var reader = file.reader(io, &read_buf);
    const hdr = try elf.Header.read(&reader.interface);

    if (hdr.type != .DYN) return error.NotPieType;

    var saw_relro = false;
    var saw_stack = false;
    var dynamic_phdr: ?elf.Elf64.Phdr = null;

    var ph_it = hdr.iterateProgramHeaders(&reader);
    while (try ph_it.next()) |phdr| {
        if (phdr.type == elf.PT.GNU_RELRO) {
            saw_relro = true;
        } else if (phdr.type == elf.PT.GNU_STACK) {
            saw_stack = true;
            if (!phdr.flags.R or !phdr.flags.W or phdr.flags.X) {
                return error.BadGnuStackFlags;
            }
        } else if (phdr.type == .DYNAMIC) {
            dynamic_phdr = phdr;
        }
    }

    if (!saw_relro) return error.MissingRelro;
    if (!saw_stack) return error.MissingGnuStack;
    const dyn = dynamic_phdr orelse return error.MissingDynamic;

    const entry_size: u64 = if (hdr.is_64) 16 else 8;
    const entry_count = @divFloor(dyn.filesz, entry_size);
    if (entry_count == 0) return error.TruncatedDynamic;

    try reader.seekTo(dyn.offset);

    var saw_now = false;
    var saw_pie = false;
    var i: u64 = 0;
    while (i < entry_count) : (i += 1) {
        const tag: i64 = if (hdr.is_64)
            try reader.interface.takeInt(i64, hdr.endian)
        else
            try reader.interface.takeInt(i32, hdr.endian);
        const val: u64 = if (hdr.is_64)
            try reader.interface.takeInt(u64, hdr.endian)
        else
            try reader.interface.takeInt(u32, hdr.endian);

        if (tag == elf.DT_NULL) break;
        if (tag == elf.DT_BIND_NOW) {
            saw_now = true;
        } else if (tag == elf.DT_FLAGS) {
            if ((val & elf.DF_BIND_NOW) != 0) saw_now = true;
        } else if (tag == elf.DT_FLAGS_1) {
            if ((val & elf.DF_1_NOW) != 0) saw_now = true;
            if ((val & elf.DF_1_PIE) != 0) saw_pie = true;
        } else if (tag == elf.DT_RPATH) {
            return error.HasRpath;
        } else if (tag == elf.DT_RUNPATH) {
            return error.HasRunpath;
        }
    }

    if (!saw_now) return error.MissingBindNow;
    if (!saw_pie) return error.MissingPieFlag;
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) {
        std.process.fatal("usage: elf_check <elf-path>", .{});
    }
    const path = args[1];
    const file = std.Io.Dir.cwd().openFile(init.io, path, .{}) catch |err| {
        std.process.fatal("elf_check: cannot open {s}: {t}", .{ path, err });
    };
    defer file.close(init.io);

    verifyHardenedElf(init.io, file) catch |err| {
        std.process.fatal("elf_check: {s} failed hardening check: {t}", .{ path, err });
    };
}

const SyntheticOpts = struct {
    e_type: elf.ET = .DYN,
    has_relro: bool = true,
    has_stack: bool = true,
    stack_flags: elf.PF = .{ .R = true, .W = true },
    has_dynamic: bool = true,
    dyn_entries: []const [2]u64 = &.{
        .{ elf.DT_FLAGS, elf.DF_BIND_NOW },
        .{ elf.DT_FLAGS_1, elf.DF_1_NOW | elf.DF_1_PIE },
        .{ elf.DT_NULL, 0 },
    },
};

fn buildSyntheticElf(gpa: std.mem.Allocator, opts: SyntheticOpts) ![]u8 {
    var phdrs: std.ArrayList(elf.Elf64.Phdr) = .empty;
    defer phdrs.deinit(gpa);

    if (opts.has_relro) {
        try phdrs.append(gpa, .{
            .type = elf.PT.GNU_RELRO,
            .flags = .{ .R = true },
            .offset = 0,
            .vaddr = 0,
            .paddr = 0,
            .filesz = 0,
            .memsz = 0,
            .@"align" = 1,
        });
    }
    if (opts.has_stack) {
        try phdrs.append(gpa, .{
            .type = elf.PT.GNU_STACK,
            .flags = opts.stack_flags,
            .offset = 0,
            .vaddr = 0,
            .paddr = 0,
            .filesz = 0,
            .memsz = 0,
            .@"align" = 16,
        });
    }

    const phoff: u64 = @sizeOf(elf.Elf64.Ehdr);
    const total_phdrs: u16 = @intCast(phdrs.items.len + @intFromBool(opts.has_dynamic));
    const dyn_off: u64 = phoff + @as(u64, total_phdrs) * @sizeOf(elf.Elf64.Phdr);
    const dyn_bytes: u64 = @as(u64, opts.dyn_entries.len) * 16;

    if (opts.has_dynamic) {
        try phdrs.append(gpa, .{
            .type = .DYNAMIC,
            .flags = .{ .R = true, .W = true },
            .offset = dyn_off,
            .vaddr = dyn_off,
            .paddr = dyn_off,
            .filesz = dyn_bytes,
            .memsz = dyn_bytes,
            .@"align" = 8,
        });
    }

    const total_len: usize = @intCast(dyn_off + if (opts.has_dynamic) dyn_bytes else 0);
    const buf = try gpa.alloc(u8, total_len);
    @memset(buf, 0);

    const ehdr: elf.Elf64.Ehdr = .{
        .ident = .{
            .class = .@"64",
            .data = .@"2LSB",
            .version = 1,
            .osabi = .NONE,
            .abiversion = 0,
        },
        .type = opts.e_type,
        .machine = .X86_64,
        .version = 1,
        .entry = 0,
        .phoff = phoff,
        .shoff = 0,
        .flags = .{ .int = 0 },
        .ehsize = @sizeOf(elf.Elf64.Ehdr),
        .phentsize = @sizeOf(elf.Elf64.Phdr),
        .phnum = total_phdrs,
        .shentsize = 0,
        .shnum = 0,
        .shstrndx = 0,
    };
    @memcpy(buf[0..@sizeOf(elf.Elf64.Ehdr)], std.mem.asBytes(&ehdr));

    var pos: usize = @intCast(phoff);
    for (phdrs.items) |ph| {
        @memcpy(buf[pos..][0..@sizeOf(elf.Elf64.Phdr)], std.mem.asBytes(&ph));
        pos += @sizeOf(elf.Elf64.Phdr);
    }

    if (opts.has_dynamic) {
        for (opts.dyn_entries) |ent| {
            std.mem.writeInt(u64, buf[pos..][0..8], ent[0], .little);
            std.mem.writeInt(u64, buf[pos + 8 ..][0..8], ent[1], .little);
            pos += 16;
        }
    }
    return buf;
}

fn checkSynthetic(opts: SyntheticOpts) !void {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const bytes = try buildSyntheticElf(gpa, opts);
    defer gpa.free(bytes);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "bin", .data = bytes });
    const f = try tmp.dir.openFile(io, "bin", .{});
    defer f.close(io);
    try verifyHardenedElf(io, f);
}

test "verifyHardenedElf accepts PIE with full RELRO, BIND_NOW, RW stack, and no rpath" {
    try checkSynthetic(.{});
    try checkSynthetic(.{
        .dyn_entries = &.{
            .{ elf.DT_BIND_NOW, 0 },
            .{ elf.DT_FLAGS_1, elf.DF_1_PIE },
            .{ elf.DT_NULL, 0 },
        },
    });
}

test "verifyHardenedElf rejects missing or weakened hardening flags" {
    try std.testing.expectError(error.NotPieType, checkSynthetic(.{ .e_type = .EXEC }));
    try std.testing.expectError(error.MissingRelro, checkSynthetic(.{ .has_relro = false }));
    try std.testing.expectError(error.MissingGnuStack, checkSynthetic(.{ .has_stack = false }));
    try std.testing.expectError(error.BadGnuStackFlags, checkSynthetic(.{
        .stack_flags = .{ .R = true, .W = true, .X = true },
    }));
    try std.testing.expectError(error.BadGnuStackFlags, checkSynthetic(.{
        .stack_flags = .{ .W = true },
    }));
    try std.testing.expectError(error.BadGnuStackFlags, checkSynthetic(.{
        .stack_flags = .{ .R = true },
    }));
    try std.testing.expectError(error.BadGnuStackFlags, checkSynthetic(.{
        .stack_flags = .{},
    }));
    try std.testing.expectError(error.TruncatedDynamic, checkSynthetic(.{ .dyn_entries = &.{} }));
    try std.testing.expectError(error.MissingDynamic, checkSynthetic(.{ .has_dynamic = false }));
    try std.testing.expectError(error.MissingBindNow, checkSynthetic(.{
        .dyn_entries = &.{
            .{ elf.DT_FLAGS_1, elf.DF_1_PIE },
            .{ elf.DT_NULL, 0 },
        },
    }));
    try std.testing.expectError(error.MissingPieFlag, checkSynthetic(.{
        .dyn_entries = &.{
            .{ elf.DT_FLAGS, elf.DF_BIND_NOW },
            .{ elf.DT_NULL, 0 },
        },
    }));
    try std.testing.expectError(error.HasRpath, checkSynthetic(.{
        .dyn_entries = &.{
            .{ elf.DT_RPATH, 1 },
            .{ elf.DT_FLAGS_1, elf.DF_1_NOW | elf.DF_1_PIE },
            .{ elf.DT_NULL, 0 },
        },
    }));
    try std.testing.expectError(error.HasRunpath, checkSynthetic(.{
        .dyn_entries = &.{
            .{ elf.DT_RUNPATH, 1 },
            .{ elf.DT_FLAGS_1, elf.DF_1_NOW | elf.DF_1_PIE },
            .{ elf.DT_NULL, 0 },
        },
    }));
}
