// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/const.h>
#include <linux/prctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(PR_GET_CFI == 80, "PR_GET_CFI must be 80");
_Static_assert(PR_SET_CFI == 81, "PR_SET_CFI must be 81");
_Static_assert(PR_CFI_BRANCH_LANDING_PADS == 0,
               "PR_CFI_BRANCH_LANDING_PADS must be 0");
_Static_assert(PR_CFI_ENABLE == (1UL << 0), "PR_CFI_ENABLE must be bit 0");
_Static_assert(PR_CFI_DISABLE == (1UL << 1), "PR_CFI_DISABLE must be bit 1");
_Static_assert(PR_CFI_LOCK == (1UL << 2), "PR_CFI_LOCK must be bit 2");

static long
sys_prctl(unsigned long opt, unsigned long a2, unsigned long a3,
          unsigned long a4, unsigned long a5)
{
    return syscall(__NR_prctl, opt, a2, a3, a4, a5);
}

int
main(void)
{
    const unsigned long sentinel = 0xdeadbeefUL;
    unsigned long state = 0;
    long ret;

    errno = 0;
    ret = sys_prctl(PR_GET_CFI, 1UL, (unsigned long)(uintptr_t)&state,
                    0UL, 0UL);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_GET_CFI invalid variant: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: PR_GET_CFI rejected invalid variant with EINVAL\n");

    errno = 0;
    ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                    (unsigned long)(uintptr_t)&state, 1UL, 0UL);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_GET_CFI nonzero arg4: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: PR_GET_CFI rejected nonzero arg4 with EINVAL\n");

    errno = 0;
    ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                    (unsigned long)(uintptr_t)&state, 0UL, 1UL);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_GET_CFI nonzero arg5: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: PR_GET_CFI rejected nonzero arg5 with EINVAL\n");

    state = sentinel;
    errno = 0;
    ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                    (unsigned long)(uintptr_t)&state, 0UL, 0UL);
    if (ret == 0) {
        unsigned long valid_mask = PR_CFI_ENABLE | PR_CFI_DISABLE | PR_CFI_LOCK;
        int is_enabled = (state & PR_CFI_ENABLE) != 0;
        int is_disabled = (state & PR_CFI_DISABLE) != 0;

        if ((state & ~valid_mask) != 0) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI returned unknown bits: 0x%lx\n",
                    state);
            return 1;
        }
        if (is_enabled == is_disabled) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI must set exactly one of ENABLE/DISABLE: 0x%lx\n",
                    state);
            return 1;
        }
        printf("PASS: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS) returned state=0x%lx\n",
               state);

        errno = 0;
        ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS, 0UL, 0UL, 0UL);
        if (ret != -1 || errno != EFAULT) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI NULL state pointer: ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
        printf("PASS: PR_GET_CFI rejected NULL state pointer with EFAULT\n");
    } else if (ret == -1 && errno == EINVAL) {
        if (state != sentinel) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI modified state on EINVAL: 0x%lx\n",
                    state);
            return 1;
        }
        printf("PASS: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS) returned documented EINVAL when arch/CPU lacks branch landing pad support\n");
    } else {
        fprintf(stderr,
                "FAIL: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS) unexpected: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }

    return 0;
}
