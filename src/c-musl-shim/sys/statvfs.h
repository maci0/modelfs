/* Translate-c shim for musl's <sys/statvfs.h> (first on include path for
 * build.zig's musl translate-c step only; vendored libfuse3 compiles against
 * real musl headers and produces the identical layout). Musl pads struct
 * statvfs with an anonymous zero-width bitfield that translate-c demotes to
 * opaque, blocking FUSE statfs declarations. On LP64 little-endian targets
 * (8*(2*sizeof(int)-sizeof(long)) == 0) omitting it preserves byte-for-byte
 * layout; big-endian ports must re-derive it (as src/c_musl.h requires).
 */
#ifndef _SYS_STATVFS_H
#define _SYS_STATVFS_H

#ifdef __cplusplus
extern "C" {
#endif

#define __NEED_fsblkcnt_t
#define __NEED_fsfilcnt_t
#include <bits/alltypes.h>

#if __BYTE_ORDER != __LITTLE_ENDIAN
#error "c-musl-shim/sys/statvfs.h pins struct statvfs to the LP64 \
little-endian layout; derive the big-endian one before adding it"
#endif

struct statvfs {
	unsigned long f_bsize, f_frsize;
	fsblkcnt_t f_blocks, f_bfree, f_bavail;
	fsfilcnt_t f_files, f_ffree, f_favail;
	unsigned long f_fsid;
	unsigned long f_flag, f_namemax;
	unsigned int f_type;
	int __reserved[5];
};

int statvfs(const char *__restrict, struct statvfs *__restrict);
int fstatvfs(int, struct statvfs *);

#define ST_RDONLY 1
#define ST_NOSUID 2
#define ST_NODEV 4
#define ST_NOEXEC 8
#define ST_SYNCHRONOUS 16
#define ST_MANDLOCK 64
#define ST_WRITE 128
#define ST_APPEND 256
#define ST_IMMUTABLE 512
#define ST_NOATIME 1024
#define ST_NODIRATIME 2048
#define ST_RELATIME 4096

#ifdef __cplusplus
}
#endif

#endif
