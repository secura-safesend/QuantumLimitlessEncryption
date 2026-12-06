// Fault injection for tests/interrupt_race/stress.py, loaded with LD_PRELOAD
// (Linux, glibc). It widens the windows in which an interrupt used to leave the
// qle tool's temporary output file behind.
//
//   QLE_NO_TMPFILE=1     O_TMPFILE opens fail (EOPNOTSUPP), so the tool writes
//                        through a named temporary file, as on macOS
//   QLE_SLOW_OPEN_TMP=N  sleep N ms right after a .qle-tmp- file is created
//   QLE_SLOW_EXIT=N      sleep N ms in exit(), as a slow process teardown would
//
// Build: cc -shared -fPIC -O2 -o shim.so tests/interrupt_race/shim.c -ldl
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static long env_ms(const char *name) {
    const char *v = getenv(name);
    return v ? atol(v) : 0;
}

static void nap(long ms) {
    if (ms > 0) {
        struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
        nanosleep(&t, 0);
    }
}

#define TMPFILE(flags) (((flags) & O_TMPFILE) == O_TMPFILE)

static int after_open(int fd, const char *path, int flags) {
    if (fd >= 0 && (flags & O_CREAT) && path && strstr(path, ".qle-tmp-"))
        nap(env_ms("QLE_SLOW_OPEN_TMP"));
    return fd;
}

#define MODE(flags, m)                                    \
    do {                                                  \
        va_list a;                                        \
        va_start(a, flags);                               \
        if ((flags) & (O_CREAT | __O_TMPFILE))            \
            m = va_arg(a, int);                           \
        va_end(a);                                        \
    } while (0)

#define REFUSE_TMPFILE(flags)                             \
    if (TMPFILE(flags) && env_ms("QLE_NO_TMPFILE")) {     \
        errno = EOPNOTSUPP;                               \
        return -1;                                        \
    }

int open(const char *path, int flags, ...) {
    static int (*real)(const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open");
    mode_t m = 0;
    MODE(flags, m);
    REFUSE_TMPFILE(flags);
    return after_open(real(path, flags, m), path, flags);
}

int open64(const char *path, int flags, ...) {
    static int (*real)(const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open64");
    mode_t m = 0;
    MODE(flags, m);
    REFUSE_TMPFILE(flags);
    return after_open(real(path, flags, m), path, flags);
}

int openat(int dir, const char *path, int flags, ...) {
    static int (*real)(int, const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "openat");
    mode_t m = 0;
    MODE(flags, m);
    REFUSE_TMPFILE(flags);
    return after_open(real(dir, path, flags, m), path, flags);
}

int openat64(int dir, const char *path, int flags, ...) {
    static int (*real)(int, const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "openat64");
    mode_t m = 0;
    MODE(flags, m);
    REFUSE_TMPFILE(flags);
    return after_open(real(dir, path, flags, m), path, flags);
}

void exit(int code) {
    static void (*real)(int);
    if (!real) real = dlsym(RTLD_NEXT, "exit");
    nap(env_ms("QLE_SLOW_EXIT"));
    real(code);
    __builtin_unreachable();
}
