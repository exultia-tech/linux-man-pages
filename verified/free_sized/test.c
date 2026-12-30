// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#define _ISOC23_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <gnu/libc-version.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void (*free_sized_fn)(void *, size_t);

_Static_assert(_Generic(&free_sized, void (*)(void *, size_t): 1, default: 0),
               "free_sized must have signature void (void *, size_t)");

static free_sized_fn
resolve_free_sized(void)
{
    void *sym;
    free_sized_fn fn = NULL;

    dlerror();
    sym = dlvsym(RTLD_DEFAULT, "free_sized", "GLIBC_2.43");
    if (sym == NULL) {
        const char *err = dlerror();
        fprintf(stderr, "NOTE: dlvsym(GLIBC_2.43) returned NULL (%s), trying dlsym\n",
                err ? err : "no error");
        sym = dlsym(RTLD_DEFAULT, "free_sized");
    }
    if (sym == NULL) {
        const char *err = dlerror();
        fprintf(stderr, "FAIL: unable to resolve free_sized: %s\n",
                err ? err : "symbol not found");
        return NULL;
    }

    printf("PASS: resolved free_sized at %p\n", sym);
    memcpy(&fn, &sym, sizeof(fn));
    return fn;
}

int
main(void)
{
    const char *libc_ver = gnu_get_libc_version();
    printf("INFO: gnu_get_libc_version() = %s\n", libc_ver);

    free_sized_fn fn_free_sized = resolve_free_sized();
    if (fn_free_sized == NULL)
        return 1;

    /* 1. NULL pointer must be a no-op and preserve errno */
    errno = EAGAIN;
    fn_free_sized(NULL, 0);
    fn_free_sized(NULL, 128);
    if (errno != EAGAIN) {
        fprintf(stderr, "FAIL: free_sized(NULL, ...) clobbered errno (%d)\n", errno);
        return 1;
    }
    printf("PASS: free_sized(NULL, 0) and free_sized(NULL, 128) are no-ops and preserve errno\n");

    /* 2. malloc + free_sized across small, page-sized, and large (mmap) allocations */
    static const size_t sizes[] = {1, 16, 128, 4096, 262144};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t sz = sizes[i];
        unsigned char *p = malloc(sz);
        if (p == NULL) {
            fprintf(stderr, "FAIL: malloc(%zu) returned NULL\n", sz);
            return 1;
        }
        memset(p, 0x5A, sz);
        if (p[0] != 0x5A || p[sz - 1] != 0x5A) {
            fprintf(stderr, "FAIL: memory write verification failed for size %zu\n", sz);
            fn_free_sized(p, sz);
            return 1;
        }
        errno = ENOENT;
        fn_free_sized(p, sz);
        if (errno != ENOENT) {
            fprintf(stderr, "FAIL: free_sized(p, %zu) clobbered errno (%d)\n", sz, errno);
            return 1;
        }
    }
    printf("PASS: malloc + free_sized succeeded across small, page, and mmap sizes\n");

    /* 3. calloc + free_sized with nmemb * size */
    const size_t nmemb = 64;
    const size_t elem_size = sizeof(uint64_t);
    const size_t total_size = nmemb * elem_size;
    uint64_t *arr = calloc(nmemb, elem_size);
    if (arr == NULL) {
        fprintf(stderr, "FAIL: calloc(%zu, %zu) returned NULL\n", nmemb, elem_size);
        return 1;
    }
    for (size_t i = 0; i < nmemb; i++) {
        if (arr[i] != 0) {
            fprintf(stderr, "FAIL: calloc memory not zero-initialized at index %zu\n", i);
            fn_free_sized(arr, total_size);
            return 1;
        }
        arr[i] = (uint64_t)i * 3ULL;
    }
    fn_free_sized(arr, total_size);
    printf("PASS: calloc(%zu, %zu) + free_sized(ptr, %zu) succeeded\n",
           nmemb, elem_size, total_size);

    /* 4. realloc (grow and shrink) + free_sized with final requested size */
    unsigned char *buf = malloc(32);
    if (buf == NULL) {
        fprintf(stderr, "FAIL: initial malloc(32) returned NULL\n");
        return 1;
    }
    memset(buf, 0xA5, 32);

    unsigned char *grown = realloc(buf, 512);
    if (grown == NULL) {
        fprintf(stderr, "FAIL: realloc grow to 512 returned NULL\n");
        fn_free_sized(buf, 32);
        return 1;
    }
    for (size_t i = 0; i < 32; i++) {
        if (grown[i] != 0xA5) {
            fprintf(stderr, "FAIL: realloc grow corrupted byte %zu\n", i);
            fn_free_sized(grown, 512);
            return 1;
        }
    }
    memset(grown + 32, 0x3C, 512 - 32);

    unsigned char *shrunk = realloc(grown, 64);
    if (shrunk == NULL) {
        fprintf(stderr, "FAIL: realloc shrink to 64 returned NULL\n");
        fn_free_sized(grown, 512);
        return 1;
    }
    if (shrunk[0] != 0xA5 || shrunk[31] != 0xA5 || shrunk[32] != 0x3C || shrunk[63] != 0x3C) {
        fprintf(stderr, "FAIL: realloc shrink corrupted data\n");
        fn_free_sized(shrunk, 64);
        return 1;
    }
    fn_free_sized(shrunk, 64);
    printf("PASS: realloc (32 -> 512 -> 64) + free_sized(ptr, 64) succeeded\n");

    /* 5. Zero-sized malloc + free_sized(ptr, 0) */
    void *z = malloc(0);
    fn_free_sized(z, 0);
    printf("PASS: malloc(0) + free_sized(ptr, 0) succeeded\n");

    /* 6. Repeated allocation/deallocation stress loop */
    for (size_t iter = 0; iter < 1000; iter++) {
        size_t sz = 64 + (iter % 128);
        unsigned char *tmp = malloc(sz);
        if (tmp == NULL) {
            fprintf(stderr, "FAIL: malloc(%zu) failed at iteration %zu\n", sz, iter);
            return 1;
        }
        tmp[0] = (unsigned char)(iter & 0xFF);
        tmp[sz - 1] = (unsigned char)((iter ^ 0xFF) & 0xFF);
        if (tmp[0] != (unsigned char)(iter & 0xFF) ||
            tmp[sz - 1] != (unsigned char)((iter ^ 0xFF) & 0xFF)) {
            fprintf(stderr, "FAIL: data mismatch at iteration %zu\n", iter);
            fn_free_sized(tmp, sz);
            return 1;
        }
        fn_free_sized(tmp, sz);
    }
    printf("PASS: 1000-iteration malloc + free_sized loop succeeded\n");

    return 0;
}
