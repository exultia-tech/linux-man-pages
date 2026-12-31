// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <asm-generic/mman-common.h>

_Static_assert(PKEY_UNRESTRICTED == 0x0, "PKEY_UNRESTRICTED must be 0x0");
_Static_assert(PKEY_DISABLE_ACCESS == 0x1, "PKEY_DISABLE_ACCESS must be 0x1");
_Static_assert(PKEY_DISABLE_WRITE == 0x2, "PKEY_DISABLE_WRITE must be 0x2");
_Static_assert(PKEY_ACCESS_MASK == (PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE),
               "PKEY_ACCESS_MASK mismatch");
_Static_assert((PKEY_UNRESTRICTED & PKEY_ACCESS_MASK) == 0,
               "PKEY_UNRESTRICTED must not set any restriction bits");
_Static_assert((PKEY_UNRESTRICTED & ~PKEY_ACCESS_MASK) == 0,
               "PKEY_UNRESTRICTED must not set unsupported bits");

int main(void)
{
    printf("PASS: PKEY_UNRESTRICTED macro value verified as 0x%x (PKEY_DISABLE_ACCESS=0x%x, PKEY_DISABLE_WRITE=0x%x, PKEY_ACCESS_MASK=0x%x)\n",
           (unsigned int)PKEY_UNRESTRICTED,
           (unsigned int)PKEY_DISABLE_ACCESS,
           (unsigned int)PKEY_DISABLE_WRITE,
           (unsigned int)PKEY_ACCESS_MASK);

    errno = 0;
    long pkey = syscall(__NR_pkey_alloc, 0UL, (unsigned long)PKEY_UNRESTRICTED);
    if (pkey >= 0) {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps <= 0) {
            fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", ps);
            (void)syscall(__NR_pkey_free, pkey);
            return 1;
        }
        size_t page_size = (size_t)ps;
        void *page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) {
            fprintf(stderr, "FAIL: mmap failed: errno=%d (%s)\n",
                    errno, strerror(errno));
            (void)syscall(__NR_pkey_free, pkey);
            return 1;
        }
        errno = 0;
        long mret = syscall(__NR_pkey_mprotect, page, page_size,
                            (long)(PROT_READ | PROT_WRITE), pkey);
        if (mret != 0) {
            fprintf(stderr, "FAIL: pkey_mprotect(pkey=%ld) failed: errno=%d (%s)\n",
                    pkey, errno, strerror(errno));
            (void)munmap(page, page_size);
            (void)syscall(__NR_pkey_free, pkey);
            return 1;
        }
        volatile unsigned char *buf = (volatile unsigned char *)page;
        buf[0] = 0x5a;
        if (buf[0] != 0x5a) {
            fprintf(stderr, "FAIL: readback mismatch on PKEY_UNRESTRICTED page\n");
            (void)munmap(page, page_size);
            (void)syscall(__NR_pkey_free, pkey);
            return 1;
        }
        if (munmap(page, page_size) != 0) {
            fprintf(stderr, "FAIL: munmap failed: errno=%d (%s)\n",
                    errno, strerror(errno));
            (void)syscall(__NR_pkey_free, pkey);
            return 1;
        }
        errno = 0;
        if (syscall(__NR_pkey_free, pkey) != 0) {
            fprintf(stderr, "FAIL: pkey_free(%ld) failed: errno=%d (%s)\n",
                    pkey, errno, strerror(errno));
            return 1;
        }
        printf("PASS: pkey_alloc(0, PKEY_UNRESTRICTED) allocated pkey=%ld and verified unrestricted read/write access\n",
               pkey);
    } else if (errno == ENOSPC) {
        printf("PASS: pkey_alloc(0, PKEY_UNRESTRICTED) accepted by kernel (ENOSPC: no free hardware protection keys)\n");
    } else {
        fprintf(stderr, "FAIL: pkey_alloc(0, PKEY_UNRESTRICTED) failed unexpectedly: errno=%d (%s)\n",
                errno, strerror(errno));
        return 1;
    }

    unsigned long companion_rights[2] = {
        (unsigned long)PKEY_DISABLE_ACCESS,
        (unsigned long)PKEY_DISABLE_WRITE,
    };
    for (size_t i = 0; i < 2; i++) {
        errno = 0;
        long pk = syscall(__NR_pkey_alloc, 0UL, companion_rights[i]);
        if (pk >= 0) {
            if (syscall(__NR_pkey_free, pk) != 0) {
                fprintf(stderr, "FAIL: pkey_free(%ld) failed: errno=%d (%s)\n",
                        pk, errno, strerror(errno));
                return 1;
            }
        } else if (errno != ENOSPC) {
            fprintf(stderr, "FAIL: pkey_alloc(0, 0x%lx) unexpected error: errno=%d (%s)\n",
                    companion_rights[i], errno, strerror(errno));
            return 1;
        }
    }
    printf("PASS: pkey_alloc accepted companion PKEY_DISABLE_ACCESS and PKEY_DISABLE_WRITE macros\n");

    unsigned long invalid_rights = (unsigned long)PKEY_UNRESTRICTED |
                                   ((unsigned long)PKEY_ACCESS_MASK + 1UL);
    errno = 0;
    long ret = syscall(__NR_pkey_alloc, 0UL, invalid_rights);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: pkey_alloc(0, 0x%lx) returned %ld errno=%d (%s), expected -1/EINVAL\n",
                invalid_rights, ret, errno, strerror(errno));
        return 1;
    }
    printf("PASS: pkey_alloc(0, 0x%lx) rejected unsupported access-rights bits with EINVAL\n",
           invalid_rights);

    errno = 0;
    ret = syscall(__NR_pkey_alloc, 1UL, (unsigned long)PKEY_UNRESTRICTED);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: pkey_alloc(1, PKEY_UNRESTRICTED) returned %ld errno=%d (%s), expected -1/EINVAL\n",
                ret, errno, strerror(errno));
        return 1;
    }
    printf("PASS: pkey_alloc(1, PKEY_UNRESTRICTED) rejected nonzero flags with EINVAL\n");

    return 0;
}
