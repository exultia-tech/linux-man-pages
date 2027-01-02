// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/prctl.h>
#include <linux/rseq.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifdef __x86_64__
#include <asm/prctl.h>
#endif

#if defined(__x86_64__) && defined(__GLIBC__)
extern const ptrdiff_t __rseq_offset;
extern const unsigned int __rseq_size;
#endif

_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT == 4,
               "RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT must be 4");
_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT == 5,
               "RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT must be 5");
_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE ==
                   (1U << RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT),
               "RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE mask mismatch");
_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_ENABLED ==
                   (1U << RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT),
               "RSEQ_CS_FLAG_SLICE_EXT_ENABLED mask mismatch");

#define MY_RSEQ_SIG 0x53053053U

static struct rseq my_rseq;
static unsigned char unaligned_storage[sizeof(struct rseq) + 64]
    __attribute__((aligned(64)));

static int
unregister_glibc_rseq(void)
{
#if defined(__x86_64__) && defined(__GLIBC__)
    unsigned long fs_base = 0;
    void *glibc_rseq;
    uint32_t try_lens[3];
    size_t i;

    if (__rseq_size == 0)
        return 0;
    if (syscall(__NR_arch_prctl, ARCH_GET_FS, &fs_base) != 0)
        return -1;
    glibc_rseq = (char *)(uintptr_t)fs_base + __rseq_offset;

    try_lens[0] = (uint32_t)sizeof(struct rseq);
    try_lens[1] = __rseq_size;
    try_lens[2] = 64U;

    for (i = 0; i < 3; i++) {
        if (try_lens[i] == 0)
            continue;
        if (syscall(__NR_rseq, glibc_rseq, try_lens[i],
                    RSEQ_FLAG_UNREGISTER, MY_RSEQ_SIG) == 0)
            return 0;
    }
    return -1;
#else
    return 0;
#endif
}

int
main(void)
{
    long ret;
    int saved_errno;
    int avail;
    uint32_t flags;
    void *prot_none;

    printf("PASS: UAPI constants RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT=%u (0x%x) "
           "and RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT=%u (0x%x) verified\n",
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT,
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE,
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT,
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_ENABLED);

    if (unregister_glibc_rseq() != 0) {
        fprintf(stderr, "FAIL: could not unregister startup glibc rseq\n");
        return 1;
    }

    errno = 0;
    ret = syscall(__NR_rseq, &my_rseq, (uint32_t)sizeof(my_rseq),
                  RSEQ_FLAG_UNREGISTER | (1 << 30), MY_RSEQ_SIG);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: rseq(invalid flags) expected EINVAL, got ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: rseq() with RSEQ_FLAG_UNREGISTER | (1 << 30) failed with EINVAL\n");

    errno = 0;
    ret = syscall(__NR_rseq, (void *)(unaligned_storage + 1),
                  (uint32_t)sizeof(struct rseq), 0, MY_RSEQ_SIG);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: rseq(misaligned) expected EINVAL, got ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: rseq() with misaligned pointer failed with EINVAL\n");

    prot_none = mmap(NULL, 4096, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (prot_none == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: errno=%d\n", errno);
        return 1;
    }
    errno = 0;
    ret = syscall(__NR_rseq, prot_none, (uint32_t)sizeof(struct rseq),
                  0, MY_RSEQ_SIG);
    saved_errno = errno;
    munmap(prot_none, 4096);
    if (ret != -1 || saved_errno != EFAULT) {
        fprintf(stderr,
                "FAIL: rseq(PROT_NONE) expected EFAULT, got ret=%ld errno=%d\n",
                ret, saved_errno);
        return 1;
    }
    printf("PASS: rseq() with PROT_NONE buffer failed with EFAULT\n");

    memset(&my_rseq, 0, sizeof(my_rseq));
    my_rseq.slice_ctrl.all = 0x01010101U;
    errno = 0;
    ret = syscall(__NR_rseq, &my_rseq, (uint32_t)sizeof(my_rseq),
                  0, MY_RSEQ_SIG);
    if (ret != 0) {
        fprintf(stderr, "FAIL: rseq() registration failed: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    if (my_rseq.slice_ctrl.all != 0 ||
        my_rseq.slice_ctrl.request != 0 ||
        my_rseq.slice_ctrl.granted != 0) {
        fprintf(stderr,
                "FAIL: rseq->slice_ctrl not zeroed on registration: 0x%x\n",
                (unsigned int)my_rseq.slice_ctrl.all);
        return 1;
    }
    flags = my_rseq.flags;
    avail = (flags & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) != 0;
    if ((flags & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
        fprintf(stderr,
                "FAIL: RSEQ_CS_FLAG_SLICE_EXT_ENABLED unexpectedly set before prctl\n");
        return 1;
    }
    printf("PASS: rseq() registration succeeded; slice_ctrl zeroed; flags=0x%x (avail=%d)\n",
           (unsigned int)flags, avail);

    errno = 0;
    ret = syscall(__NR_prctl, PR_RSEQ_SLICE_EXTENSION,
                  PR_RSEQ_SLICE_EXTENSION_GET, 0, 0, 0);
    if (avail) {
        if (ret != 0) {
            fprintf(stderr,
                    "FAIL: PR_RSEQ_SLICE_EXTENSION_GET expected 0, got ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
        errno = 0;
        ret = syscall(__NR_prctl, PR_RSEQ_SLICE_EXTENSION,
                      PR_RSEQ_SLICE_EXTENSION_SET,
                      PR_RSEQ_SLICE_EXT_ENABLE, 0, 0);
        if (ret == 0) {
            if ((my_rseq.flags & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) == 0) {
                fprintf(stderr,
                        "FAIL: RSEQ_CS_FLAG_SLICE_EXT_ENABLED not set after prctl enable\n");
                return 1;
            }
            ret = syscall(__NR_prctl, PR_RSEQ_SLICE_EXTENSION,
                          PR_RSEQ_SLICE_EXTENSION_GET, 0, 0, 0);
            if (ret != PR_RSEQ_SLICE_EXT_ENABLE) {
                fprintf(stderr,
                        "FAIL: PR_RSEQ_SLICE_EXTENSION_GET expected %d, got %ld\n",
                        PR_RSEQ_SLICE_EXT_ENABLE, ret);
                return 1;
            }
            my_rseq.slice_ctrl.request = 1;
            __asm__ volatile("" ::: "memory");
            my_rseq.slice_ctrl.request = 0;
            __asm__ volatile("" ::: "memory");
            ret = syscall(__NR_prctl, PR_RSEQ_SLICE_EXTENSION,
                          PR_RSEQ_SLICE_EXTENSION_SET, 0, 0, 0);
            if (ret != 0 ||
                (my_rseq.flags & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
                fprintf(stderr,
                        "FAIL: PR_RSEQ_SLICE_EXTENSION disable failed: ret=%ld flags=0x%x\n",
                        ret, (unsigned int)my_rseq.flags);
                return 1;
            }
            printf("PASS: PR_RSEQ_SLICE_EXTENSION enable/query/disable matched "
                   "RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT\n");
        } else if (errno == 524) {
            printf("PASS: PR_RSEQ_SLICE_EXTENSION_SET returned kernel ENOTSUPP (524)\n");
        } else {
            fprintf(stderr,
                    "FAIL: PR_RSEQ_SLICE_EXTENSION_SET failed: ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
    } else {
        if (ret != -1 || errno != EINVAL) {
            fprintf(stderr,
                    "FAIL: PR_RSEQ_SLICE_EXTENSION_GET expected EINVAL when unavailable, "
                    "got ret=%ld errno=%d\n", ret, errno);
            return 1;
        }
        printf("PASS: RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT is 0 and "
               "PR_RSEQ_SLICE_EXTENSION_GET returned EINVAL\n");
    }

    errno = 0;
    ret = syscall(__NR_rseq, &my_rseq, (uint32_t)sizeof(my_rseq),
                  RSEQ_FLAG_UNREGISTER, MY_RSEQ_SIG);
    if (ret != 0) {
        fprintf(stderr, "FAIL: rseq() unregistration failed: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: rseq() unregistration succeeded\n");
    return 0;
}
