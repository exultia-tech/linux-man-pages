// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <gnu/libc-version.h>
#include <malloc.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void (*free_aligned_sized_fn)(void *, size_t, size_t);

static free_aligned_sized_fn
resolve_free_aligned_sized(void)
{
    /* Compile-time signature check against <stdlib.h> without emitting a
       direct link-time relocation against an older host libc. */
    __typeof__(&free_aligned_sized) hdr_fn = NULL;
    free_aligned_sized_fn fn = hdr_fn;
    void *sym = NULL;

    dlerror();
    sym = dlsym(RTLD_DEFAULT, "free_aligned_sized");
    if (sym == NULL) {
        const char *err1 = dlerror();
        void *handle = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
        if (handle != NULL) {
            dlerror();
            sym = dlsym(handle, "free_aligned_sized");
            if (sym == NULL) {
                const char *err2 = dlerror();
                fprintf(stderr,
                        "FAIL: dlsym(libc.so.6, free_aligned_sized) failed: %s\n",
                        err2 != NULL ? err2 : "symbol not found");
            }
            dlclose(handle);
        } else {
            fprintf(stderr,
                    "FAIL: dlsym(RTLD_DEFAULT, free_aligned_sized) failed: %s\n",
                    err1 != NULL ? err1 : "symbol not found");
        }
    }
    if (sym == NULL)
        return NULL;

    _Static_assert(sizeof(fn) == sizeof(sym), "pointer size mismatch");
    memcpy(&fn, &sym, sizeof(fn));
    return fn;
}

int
main(void)
{
    const char *libc_ver = gnu_get_libc_version();
    printf("INFO: gnu_get_libc_version() = %s\n", libc_ver);

    free_aligned_sized_fn fn = resolve_free_aligned_sized();
    if (fn == NULL)
        return 1;
    printf("PASS: resolved free_aligned_sized via dlsym\n");

    /* NULL pointer must be a no-op */
    fn(NULL, 0, 0);
    fn(NULL, 64, 256);
    fn(NULL, 4096, 4096);
    printf("PASS: free_aligned_sized(NULL, ...) no-op checks succeeded\n");

    /* aligned_alloc + free_aligned_sized */
    const size_t aa_cases[][2] = {
        { 16, 64 },
        { 64, 64 },
        { 128, 1024 },
        { 256, 512 },
        { 4096, 8192 },
    };
    for (size_t i = 0; i < sizeof(aa_cases) / sizeof(aa_cases[0]); i++) {
        size_t align = aa_cases[i][0];
        size_t sz = aa_cases[i][1];
        unsigned char *p = aligned_alloc(align, sz);
        if (p == NULL) {
            fprintf(stderr, "FAIL: aligned_alloc(%zu, %zu) returned NULL\n",
                    align, sz);
            return 1;
        }
        if (((uintptr_t)p % align) != 0) {
            fprintf(stderr, "FAIL: aligned_alloc(%zu, %zu) misaligned: %p\n",
                    align, sz, (void *)p);
            fn(p, align, sz);
            return 1;
        }
        memset(p, 0xA5, sz);
        if (p[0] != 0xA5 || p[sz - 1] != 0xA5) {
            fprintf(stderr, "FAIL: memory check failed for aligned_alloc\n");
            fn(p, align, sz);
            return 1;
        }
        fn(p, align, sz);
    }
    printf("PASS: aligned_alloc + free_aligned_sized checks succeeded\n");

    /* posix_memalign + free_aligned_sized */
    const size_t pm_cases[][2] = {
        { sizeof(void *), 32 },
        { 64, 100 },
        { 256, 512 },
        { 4096, 1234 },
        { 4096, 16384 },
    };
    for (size_t i = 0; i < sizeof(pm_cases) / sizeof(pm_cases[0]); i++) {
        size_t align = pm_cases[i][0];
        size_t sz = pm_cases[i][1];
        void *vp = NULL;
        int rc = posix_memalign(&vp, align, sz);
        if (rc != 0 || vp == NULL) {
            fprintf(stderr, "FAIL: posix_memalign(%zu, %zu) rc=%d\n",
                    align, sz, rc);
            return 1;
        }
        if (((uintptr_t)vp % align) != 0) {
            fprintf(stderr, "FAIL: posix_memalign(%zu, %zu) misaligned: %p\n",
                    align, sz, vp);
            fn(vp, align, sz);
            return 1;
        }
        unsigned char *p = vp;
        memset(p, 0x5A, sz);
        if (p[0] != 0x5A || p[sz - 1] != 0x5A) {
            fprintf(stderr, "FAIL: memory check failed for posix_memalign\n");
            fn(vp, align, sz);
            return 1;
        }
        fn(vp, align, sz);
    }
    printf("PASS: posix_memalign + free_aligned_sized checks succeeded\n");

    /* memalign + free_aligned_sized */
    const size_t ma_cases[][2] = {
        { 16, 48 },
        { 64, 300 },
        { 512, 1000 },
        { 4096, 4096 },
    };
    for (size_t i = 0; i < sizeof(ma_cases) / sizeof(ma_cases[0]); i++) {
        size_t align = ma_cases[i][0];
        size_t sz = ma_cases[i][1];
        unsigned char *p = memalign(align, sz);
        if (p == NULL) {
            fprintf(stderr, "FAIL: memalign(%zu, %zu) returned NULL\n",
                    align, sz);
            return 1;
        }
        if (((uintptr_t)p % align) != 0) {
            fprintf(stderr, "FAIL: memalign(%zu, %zu) misaligned: %p\n",
                    align, sz, (void *)p);
            fn(p, align, sz);
            return 1;
        }
        memset(p, 0x3C, sz);
        if (p[0] != 0x3C || p[sz - 1] != 0x3C) {
            fprintf(stderr, "FAIL: memory check failed for memalign\n");
            fn(p, align, sz);
            return 1;
        }
        fn(p, align, sz);
    }
    printf("PASS: memalign + free_aligned_sized checks succeeded\n");

    /* Batch allocation/free heap integrity check */
    enum { N = 64 };
    void *ptrs[N];
    for (size_t i = 0; i < sizeof(ptrs) / sizeof(ptrs[0]); i++) {
        ptrs[i] = aligned_alloc(128, 1024);
        if (ptrs[i] == NULL || ((uintptr_t)ptrs[i] % 128) != 0) {
            fprintf(stderr, "FAIL: batch aligned_alloc[%zu] failed\n", i);
            return 1;
        }
        memset(ptrs[i], (int)(i & 0xff), 1024);
    }
    for (size_t i = 0; i < sizeof(ptrs) / sizeof(ptrs[0]); i++) {
        unsigned char *p = ptrs[i];
        if (p[0] != (unsigned char)(i & 0xff) ||
            p[1023] != (unsigned char)(i & 0xff)) {
            fprintf(stderr, "FAIL: batch memory corruption at %zu\n", i);
            return 1;
        }
        fn(ptrs[i], 128, 1024);
    }
    printf("PASS: batch allocation and free_aligned_sized checks succeeded\n");

    /* Negative allocator path: invalid alignment returns EINVAL, NULL safe */
    {
        void *bad = NULL;
        volatile size_t bad_align = 24;
        int rc = posix_memalign(&bad, bad_align, 64);
        if (rc != EINVAL) {
            fprintf(stderr,
                    "FAIL: posix_memalign(align=24) expected EINVAL (%d), got %d\n",
                    EINVAL, rc);
            return 1;
        }
        fn(bad, bad_align, 64);
        printf("PASS: invalid alignment EINVAL path and NULL handling succeeded\n");
    }

    return 0;
}
