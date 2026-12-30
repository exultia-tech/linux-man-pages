// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <gnu/libc-version.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Verify <stdlib.h> declares memalignment() returning size_t without
   emitting a link-time reference against an older host libc. */
_Static_assert(sizeof(memalignment((const void *)0)) == sizeof(size_t),
               "memalignment must return size_t");

typedef size_t (*memalignment_fn_t)(const void *);

_Static_assert(sizeof(memalignment_fn_t) == sizeof(void *),
               "function pointer size must match void *");

static int
is_power_of_two(size_t v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

int
main(void)
{
    const char *libc_ver = gnu_get_libc_version();
    printf("PASS: running with glibc %s\n", libc_ver);

    dlerror();
    void *sym = dlsym(RTLD_DEFAULT, "memalignment");
    if (sym == NULL) {
        void *libc_handle = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
        if (libc_handle != NULL) {
            sym = dlsym(libc_handle, "memalignment");
            dlclose(libc_handle);
        }
    }
    if (sym == NULL) {
        const char *err = dlerror();
        fprintf(stderr, "FAIL: dlsym(memalignment) failed: %s\n",
                err != NULL ? err : "unknown error");
        return 1;
    }

    memalignment_fn_t fn;
    memcpy(&fn, &sym, sizeof(fn));

    /* Test NULL pointer (both constant and non-constant). */
    size_t a_null = fn(NULL);
    if (a_null != 0) {
        fprintf(stderr, "FAIL: memalignment(NULL) = %zu, expected 0\n", a_null);
        return 1;
    }
    void *volatile vnull = NULL;
    size_t a_vnull = fn(vnull);
    if (a_vnull != 0) {
        fprintf(stderr, "FAIL: memalignment(vnull) = %zu, expected 0\n", a_vnull);
        return 1;
    }
    printf("PASS: memalignment(NULL) == 0\n");

    /* Test exact offsets from a 64-byte-aligned buffer. */
    _Alignas(64) unsigned char buf[128] = { 0 };
    size_t a_base = fn(&buf[0]);
    if (a_base < 64 || !is_power_of_two(a_base)) {
        fprintf(stderr, "FAIL: memalignment(&buf[0]) = %zu, expected power of two >= 64\n",
                a_base);
        return 1;
    }

    static const struct {
        size_t offset;
        size_t expected;
    } cases[] = {
        { 1, 1 },
        { 2, 2 },
        { 3, 1 },
        { 4, 4 },
        { 8, 8 },
        { 16, 16 },
        { 32, 32 },
        { 48, 16 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t got = fn(&buf[cases[i].offset]);
        if (got != cases[i].expected) {
            fprintf(stderr, "FAIL: memalignment(&buf[%zu]) = %zu, expected %zu\n",
                    cases[i].offset, got, cases[i].expected);
            return 1;
        }
    }
    printf("PASS: exact offset alignments from 64-byte aligned buffer verified\n");

    /* Test char array (mirrors glibc stdlib/tst-memalignment.c). */
    char ca[256] = { 0 };
    for (size_t i = 0; i < sizeof(ca); i++) {
        size_t a = fn(&ca[i]);
        if (a < 1 || !is_power_of_two(a)) {
            fprintf(stderr, "FAIL: memalignment(&ca[%zu]) = %zu\n", i, a);
            return 1;
        }
    }
    if (!(fn(&ca[0]) == 1 || fn(&ca[1]) == 1)) {
        fprintf(stderr, "FAIL: neither &ca[0] nor &ca[1] has alignment 1\n");
        return 1;
    }
    if (!(fn(&ca[0]) == 2 || fn(&ca[1]) == 2 || fn(&ca[2]) == 2 || fn(&ca[3]) == 2)) {
        fprintf(stderr, "FAIL: none of &ca[0..3] has alignment 2\n");
        return 1;
    }
    printf("PASS: char array alignment properties verified\n");

    /* Test long long array (mirrors glibc stdlib/tst-memalignment.c). */
    long long lla[256] = { 0 };
    for (size_t i = 0; i < sizeof(lla) / sizeof(lla[0]); i++) {
        size_t a = fn(&lla[i]);
        if (a < _Alignof(long long) || !is_power_of_two(a)) {
            fprintf(stderr, "FAIL: memalignment(&lla[%zu]) = %zu, expected >= %zu\n",
                    i, a, (size_t)_Alignof(long long));
            return 1;
        }
    }
    if (!(fn(&lla[0]) <= sizeof(long long) || fn(&lla[1]) <= sizeof(long long))) {
        fprintf(stderr, "FAIL: neither &lla[0] nor &lla[1] has alignment <= sizeof(long long)\n");
        return 1;
    }
    printf("PASS: long long array alignment properties verified\n");

    /* Test heap-allocated 4096-byte aligned buffer. */
    void *heap_ptr = NULL;
    int rc = posix_memalign(&heap_ptr, 4096, 4096);
    if (rc != 0 || heap_ptr == NULL) {
        fprintf(stderr, "FAIL: posix_memalign failed: %d\n", rc);
        return 1;
    }
    size_t a_heap = fn(heap_ptr);
    if (a_heap < 4096 || !is_power_of_two(a_heap)) {
        fprintf(stderr, "FAIL: memalignment(heap_ptr) = %zu, expected power of two >= 4096\n",
                a_heap);
        free(heap_ptr);
        return 1;
    }
    if (fn((const unsigned char *)heap_ptr + 1) != 1 ||
        fn((const unsigned char *)heap_ptr + 64) != 64 ||
        fn((const unsigned char *)heap_ptr + 1024) != 1024) {
        fprintf(stderr, "FAIL: unexpected offset alignment in 4096-byte aligned heap buffer\n");
        free(heap_ptr);
        return 1;
    }
    free(heap_ptr);
    printf("PASS: 4096-byte aligned heap buffer verified\n");

    /* Verify memalignment does not modify errno. */
    errno = EINVAL;
    (void)fn(NULL);
    (void)fn(&buf[1]);
    if (errno != EINVAL) {
        fprintf(stderr, "FAIL: memalignment modified errno to %d\n", errno);
        return 1;
    }
    printf("PASS: memalignment preserves errno\n");

    return 0;
}
