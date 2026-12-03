//! Single door to libfuse3/libc: re-exports the translate-c module that
//! build.zig generates from c.h (@cImport was removed in Zig 0.17).
pub const c = @import("c");
