/* Mahal - GPL-3.0-only. Adapter for audited F3 8/9, unprivileged ONLY.
 * Never reopen a selected block-device pathname. Duplicate the already pinned
 * exclusive descriptor when F3 opens the deliberately invalid magic pathname.
 * If interposition is not supported, the magic pathname cannot open a disk.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#ifndef BLKGETDISKSEQ
#define BLKGETDISKSEQ _IOR(0x12,128,uint64_t)
#endif
#define MAGIC "/proc/self/status/mahal-pinned-disk"
static int pinned = -1;
static uint64_t seq, size, major_n, minor_n;
static int number(const char *name, uint64_t *v) {
    const char *s = getenv(name); char *end = NULL;
    if (!s || *s < '0' || *s > '9') return 0;
    errno=0; unsigned long long n=strtoull(s,&end,10);
    if (errno || !end || *end) return 0;
    *v=(uint64_t)n; return 1;
}
static int verified(void) {
    struct stat s; uint64_t q=0,b=0; int ro=1;
    int flags=fcntl(pinned,F_GETFL);
    return pinned>=3 && flags>=0 && (flags&O_ACCMODE)==O_RDWR &&
        (flags&O_DIRECT) && fstat(pinned,&s)==0 && S_ISBLK(s.st_mode) &&
        major(s.st_rdev)==major_n && minor(s.st_rdev)==minor_n &&
        ioctl(pinned,BLKGETDISKSEQ,&q)==0 && q==seq &&
        ioctl(pinned,BLKGETSIZE64,&b)==0 && b==size &&
        ioctl(pinned,BLKROGET,&ro)==0 && !ro;
}
__attribute__((constructor)) static void initialize(void) {
    uint64_t fd, parent;
    if (getuid()==0 || geteuid()==0 || getuid()!=geteuid() ||
        !number("MAHAL_PROBE_FD",&fd) || fd<3 || fd>1048576 ||
        !number("MAHAL_PROBE_SEQ",&seq) || !number("MAHAL_PROBE_SIZE",&size) ||
        !number("MAHAL_PROBE_MAJOR",&major_n) || !number("MAHAL_PROBE_MINOR",&minor_n) ||
        !number("MAHAL_PROBE_PARENT",&parent) || parent<2 ||
        prctl(PR_SET_PDEATHSIG,SIGTERM)!=0 || (uint64_t)getppid()!=parent) _exit(125);
    pinned=(int)fd;
    if (!verified()) _exit(125);
    setvbuf(stdout,NULL,_IOLBF,0);
}
static int do_open(int dir, const char *name, int flags, mode_t mode) {
    if (name && !strcmp(name,MAGIC)) {
        if ((flags&O_ACCMODE)!=O_RDWR || !(flags&O_DIRECT) || (flags&O_CREAT) || !verified()) {
            errno=EPERM; return -1;
        }
        int fd=fcntl(pinned,F_DUPFD_CLOEXEC,3);
        if (fd>=0) {
            static const char mark[]="MAHAL_FD_BOUND_V1\n";
            if (write(STDERR_FILENO,mark,sizeof(mark)-1)!=(ssize_t)(sizeof(mark)-1)) {
                close(fd); errno=EIO; return -1;
            }
        }
        return fd;
    }
    return (int)syscall(SYS_openat,dir,name,flags,mode);
}
static int needs_mode(int flags) { return (flags&O_CREAT) || ((flags&O_TMPFILE)==O_TMPFILE); }
#define OPEN_VARIANT(fn,extra) \
int fn(const char *name,int flags,...) { mode_t mode=0; \
    if (needs_mode(flags)) { va_list v; va_start(v,flags); mode=va_arg(v,mode_t); va_end(v); } \
    return do_open(AT_FDCWD,name,flags|extra,mode); }
OPEN_VARIANT(open,0)
OPEN_VARIANT(open64,O_LARGEFILE)
int __open_2(const char *name,int flags) { if(needs_mode(flags)){errno=EINVAL;return -1;} return do_open(AT_FDCWD,name,flags,0); }
int __open64_2(const char *name,int flags) { if(needs_mode(flags)){errno=EINVAL;return -1;} return do_open(AT_FDCWD,name,flags|O_LARGEFILE,0); }
#define OPENAT_VARIANT(fn,extra) \
int fn(int dir,const char *name,int flags,...) { mode_t mode=0; \
    if (needs_mode(flags)) { va_list v; va_start(v,flags); mode=va_arg(v,mode_t); va_end(v); } \
    return do_open(dir,name,flags|extra,mode); }
OPENAT_VARIANT(openat,0)
OPENAT_VARIANT(openat64,O_LARGEFILE)
int __openat_2(int dir,const char *name,int flags) { if(needs_mode(flags)){errno=EINVAL;return -1;} return do_open(dir,name,flags,0); }
int __openat64_2(int dir,const char *name,int flags) { if(needs_mode(flags)){errno=EINVAL;return -1;} return do_open(dir,name,flags|O_LARGEFILE,0); }

