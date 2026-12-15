// Loaded (LD_PRELOAD) into what runs in the phone's Linux when the helper has
// no root. Android's policy refuses its shell user link(2) everywhere, with
// EACCES and whatever the directory, and nothing in that Linux expects it:
// apk cannot write its own database, a package holding hard links does not
// unpack. So a link refused that way is made a copy here, and O_TMPFILE, whose
// only way to a name is a link, is said not to be there, which its users are
// ready for. Nothing else is touched, and where link works this changes
// nothing.
//
// Built by build.sh, freestanding: it needs __errno_location and nothing else,
// which musl and glibc both have.

#define SYS_openat 56
#define SYS_close 57
#define SYS_linkat 37
#define SYS_unlinkat 35
#define SYS_symlinkat 36
#define SYS_readlinkat 78
#define SYS_fstat 80
#define SYS_newfstatat 79
#define SYS_sendfile 71
#define SYS_fchmod 52
#define SYS_utimensat 88

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_SYMLINK_FOLLOW 0x400
#define AT_EMPTY_PATH 0x1000
#define O_WRONLY 01
#define O_CREAT 0100
#define O_EXCL 0200
#define O_CLOEXEC 02000000
#define TMPFILE_BIT 020000000

#define EPERM 1
#define EACCES 13
#define EOPNOTSUPP 95

typedef long s64;
typedef unsigned int u32;

struct ts { s64 sec, nsec; };
// arm64's struct stat, as the kernel fills it.
struct st {
	unsigned long dev, ino;
	u32 mode, nlink, uid, gid;
	unsigned long rdev, pad1;
	s64 size;
	int blksize, pad2;
	s64 blocks;
	struct ts atim, mtim, ctim;
	u32 unused[2];
};

extern int *__errno_location(void);

static long sc(long n, long a, long b, long c, long d, long e)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	// Every register is said to change: the kernel gives them back as they
	// were, and proot, which puts its own paths in them, does not always.
	__asm__ volatile("svc 0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x8) : : "memory", "cc");
	return x0;
}

static int done(long r)
{
	if (r < 0 && r > -4096) {
		*__errno_location() = (int)-r;
		return -1;
	}
	return (int)r;
}

static long copy(int afd, const char *a, int bfd, const char *b, int flags)
{
	struct st s;
	long r = sc(SYS_newfstatat, afd, (long)a, (long)&s,
		(flags & AT_EMPTY_PATH) | ((flags & AT_SYMLINK_FOLLOW) ? 0 : AT_SYMLINK_NOFOLLOW), 0);
	if (r < 0) return r;
	if ((s.mode & 0170000) == 0120000) {
		char to[4096];
		r = sc(SYS_readlinkat, afd, (long)a, (long)to, sizeof to - 1, 0);
		if (r < 0) return r;
		to[r] = 0;
		return sc(SYS_symlinkat, (long)to, bfd, (long)b, 0, 0);
	}
	if ((s.mode & 0170000) != 0100000) return -EPERM;
	long in = sc(SYS_openat, afd, (long)a, O_CLOEXEC, 0, 0);
	if (in < 0) return in;
	long out = sc(SYS_openat, bfd, (long)b, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600, 0);
	if (out < 0) {
		sc(SYS_close, in, 0, 0, 0, 0);
		return out;
	}
	while ((r = sc(SYS_sendfile, out, in, 0, 1 << 20, 0)) > 0)
		;
	if (r == 0) {
		struct ts t[2] = { s.atim, s.mtim };
		sc(SYS_utimensat, out, 0, (long)t, 0, 0);
		r = sc(SYS_fchmod, out, s.mode & 07777, 0, 0, 0);
	}
	sc(SYS_close, in, 0, 0, 0, 0);
	sc(SYS_close, out, 0, 0, 0, 0);
	if (r < 0) sc(SYS_unlinkat, bfd, (long)b, 0, 0, 0);
	return r;
}

__attribute__((visibility("default")))
int linkat(int afd, const char *a, int bfd, const char *b, int flags)
{
	long r = sc(SYS_linkat, afd, (long)a, bfd, (long)b, flags);
	if (r == -EACCES || r == -EPERM) r = copy(afd, a, bfd, b, flags);
	return done(r);
}

__attribute__((visibility("default")))
int link(const char *a, const char *b)
{
	return linkat(AT_FDCWD, a, AT_FDCWD, b, 0);
}

static int openit(int dfd, const char *p, int flags, u32 mode)
{
	if (flags & TMPFILE_BIT) return done(-EOPNOTSUPP);
	return done(sc(SYS_openat, dfd, (long)p, flags, mode, 0));
}

// The mode is read whether or not one was passed: on arm64 it is a register
// either way, and the kernel looks at it only where a file is made.
__attribute__((visibility("default")))
int openat(int dfd, const char *p, int flags, ...)
{
	__builtin_va_list v;
	__builtin_va_start(v, flags);
	u32 mode = __builtin_va_arg(v, u32);
	__builtin_va_end(v);
	return openit(dfd, p, flags, mode);
}

__attribute__((visibility("default")))
int open(const char *p, int flags, ...)
{
	__builtin_va_list v;
	__builtin_va_start(v, flags);
	u32 mode = __builtin_va_arg(v, u32);
	__builtin_va_end(v);
	return openit(AT_FDCWD, p, flags, mode);
}

__attribute__((visibility("default"), alias("openat"))) int openat64(int, const char *, int, ...);
__attribute__((visibility("default"), alias("open"))) int open64(const char *, int, ...);
