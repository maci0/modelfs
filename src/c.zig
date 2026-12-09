//! Sole libfuse3/libc door: re-exports build.zig's translate-c module from c.h (@cImport removed in Zig 0.17).
pub const c = @import("c");
