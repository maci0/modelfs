/* Standalone musl translate-c entry point (used by build.zig instead of
 * src/c.h; never #included). Works around translate-c demoting structs with
 * anonymous bitfields to opaque: musl's bits/alltypes.h puts a zero-width
 * anonymous bitfield in struct timespec, making timespec, struct stat, and
 * struct statvfs opaque. Defining __DEFINED_struct_timespec suppresses
 * alltypes.h's definition in favor of the byte-identical LP64 little-endian
 * layout below (8*(sizeof(time_t)-sizeof(long)) == 0); non-x86_64/aarch64
 * targets must re-derive it. Never route glibc here: glibc guards timespec
 * with __timespec_defined, so this would collide with time.h.
 */
#if !defined(__x86_64__) && !defined(__aarch64__)
#error "c_musl.h pins struct timespec to the LP64 little-endian layout; \
derive the musl struct for this architecture before adding it"
#endif

#define __DEFINED_struct_timespec
struct timespec {
	long tv_sec;
	long tv_nsec;
};

/* Kernel ABI RENAME_* flags (linux/fs.h): glibc exposes them in <stdio.h>
 * under _GNU_SOURCE, musl does not. Musl/zig libc.a also lack a renameat2
 * wrapper/symbol, so sys.renameAt2 issues the raw syscall directly.
 */
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif
#ifndef RENAME_WHITEOUT
#define RENAME_WHITEOUT (1 << 2)
#endif

#include "c.h"
