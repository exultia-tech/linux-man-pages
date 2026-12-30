// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <gnu/libc-version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef int (*mseal_fn_t)(void *, size_t, unsigned long);

static mseal_fn_t
resolve_mseal(void)
{
    mseal_fn_t fn = NULL;
    void *sym = dlsym(RTLD_DEFAULT, "mseal");

    if (sym != NULL) {
        memcpy(&fn, &sym, sizeof(fn));
    }
    return fn;
}

static int
invoke_mseal(mseal_fn_t fn, void *addr, size_t len, unsigned long flags)
{
    if (fn != NULL) {
        return fn(addr, len, flags);
    }
#ifdef __NR_mseal
    return (int)syscall(__NR_mseal, addr, len, flags);
#else
    (void)addr;
    (void)len;
    (void)flags;
    errno = ENOSYS;
    return -1;
#endif
}

int
main(void)
{
    const char *libc_ver = gnu_get_libc_version();
    mseal_fn_t mseal_fn;
    long ps;
    size_t pagesize;
    void *p;
    unsigned char *base;
    int rc;
    int err;

    printf("INFO: glibc version: %s\n", libc_ver);

    mseal_fn = resolve_mseal();
    if (mseal_fn != NULL) {
        printf("PASS: resolved glibc mseal() symbol via dlsym\n");
    } else {
        printf("INFO: mseal symbol not found via dlsym, using syscall(__NR_mseal)\n");
    }

    errno = 0;
    rc = invoke_mseal(mseal_fn, MAP_FAILED, 0, 0);
    err = errno;
    if (rc != -1 || err != EINVAL) {
        fprintf(stderr, "FAIL: mseal(MAP_FAILED, 0, 0) returned %d errno=%d (%s), expected -1 EINVAL\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: mseal(MAP_FAILED, 0, 0) failed with EINVAL\n");

    ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", ps);
        return 1;
    }
    pagesize = (size_t)ps;

    p = mmap(NULL, 4 * pagesize, PROT_READ, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap failed: %s\n", strerror(errno));
        return 1;
    }
    base = (unsigned char *)p;

    if (munmap(base + 2 * pagesize, pagesize) != 0) {
        fprintf(stderr, "FAIL: munmap hole failed: %s\n", strerror(errno));
        return 1;
    }

    errno = 0;
    rc = invoke_mseal(mseal_fn, base + 1, pagesize, 0);
    err = errno;
    if (rc != -1 || err != EINVAL) {
        fprintf(stderr, "FAIL: unaligned mseal returned %d errno=%d (%s), expected -1 EINVAL\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: mseal with unaligned address failed with EINVAL\n");

    errno = 0;
    rc = invoke_mseal(mseal_fn, base, pagesize, 1UL);
    err = errno;
    if (rc != -1 || err != EINVAL) {
        fprintf(stderr, "FAIL: nonzero-flags mseal returned %d errno=%d (%s), expected -1 EINVAL\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: mseal with nonzero flags failed with EINVAL\n");

    errno = 0;
    rc = invoke_mseal(mseal_fn, base, 3 * pagesize, 0);
    err = errno;
    if (rc != -1 || err != ENOMEM) {
        fprintf(stderr, "FAIL: mseal across unmapped hole returned %d errno=%d (%s), expected -1 ENOMEM\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: mseal across unmapped hole failed with ENOMEM\n");

    errno = 0;
    rc = invoke_mseal(mseal_fn, base, pagesize, 0);
    err = errno;
    if (rc != 0) {
        fprintf(stderr, "FAIL: mseal on valid page returned %d errno=%d (%s)\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: mseal sealed page successfully\n");

    errno = 0;
    rc = invoke_mseal(mseal_fn, base, pagesize, 0);
    err = errno;
    if (rc != 0) {
        fprintf(stderr, "FAIL: idempotent mseal returned %d errno=%d (%s)\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: mseal on already-sealed page is idempotent\n");

    errno = 0;
    rc = mprotect(base, pagesize, PROT_WRITE);
    err = errno;
    if (rc != -1 || err != EPERM) {
        fprintf(stderr, "FAIL: mprotect on sealed page returned %d errno=%d (%s), expected -1 EPERM\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: mprotect on sealed page failed with EPERM\n");

    errno = 0;
    rc = munmap(base, pagesize);
    err = errno;
    if (rc != -1 || err != EPERM) {
        fprintf(stderr, "FAIL: munmap on sealed page returned %d errno=%d (%s), expected -1 EPERM\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: munmap on sealed page failed with EPERM\n");

    errno = 0;
    rc = mprotect(base + pagesize, pagesize, PROT_READ | PROT_WRITE);
    err = errno;
    if (rc != 0) {
        fprintf(stderr, "FAIL: mprotect on adjacent unsealed page returned %d errno=%d (%s)\n",
                rc, err, strerror(err));
        return 1;
    }
    printf("PASS: adjacent unsealed page remains modifiable\n");

    if (munmap(base + pagesize, pagesize) != 0 ||
        munmap(base + 3 * pagesize, pagesize) != 0) {
        fprintf(stderr, "FAIL: cleanup munmap of unsealed pages failed: %s\n", strerror(errno));
        return 1;
    }

    printf("PASS: all mseal checks succeeded (pagesize=%zu)\n", pagesize);
    return 0;
}
