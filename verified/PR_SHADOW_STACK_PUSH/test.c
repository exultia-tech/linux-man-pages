// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <limits.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

static long do_prctl(int option, unsigned long a2, unsigned long a3,
                     unsigned long a4, unsigned long a5)
{
    errno = 0;
    return syscall(__NR_prctl, option, a2, a3, a4, a5);
}

int main(void)
{
    unsigned long status = 0;
    long ret;

    /* Verify UAPI constant definitions match include/uapi/linux/prctl.h */
    if (PR_GET_SHADOW_STACK_STATUS != 74 ||
        PR_SET_SHADOW_STACK_STATUS != 75 ||
        PR_LOCK_SHADOW_STACK_STATUS != 76 ||
        PR_SHADOW_STACK_ENABLE != (1UL << 0) ||
        PR_SHADOW_STACK_WRITE != (1UL << 1) ||
        PR_SHADOW_STACK_PUSH != (1UL << 2)) {
        fprintf(stderr, "FAIL: unexpected shadow stack UAPI constant values\n");
        return 1;
    }
    printf("PASS: PR_SHADOW_STACK_PUSH UAPI constants verified (0x%lx)\n",
           (unsigned long)PR_SHADOW_STACK_PUSH);

    /* Nonzero arg3, arg4, or arg5 must fail with EINVAL in kernel/sys.c */
    ret = do_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_PUSH, 1, 0, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_SET_SHADOW_STACK_STATUS nonzero arg3: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    ret = do_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_PUSH, 0, 1, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_SET_SHADOW_STACK_STATUS nonzero arg4: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    ret = do_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_PUSH, 0, 0, 1);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_SET_SHADOW_STACK_STATUS nonzero arg5: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    ret = do_prctl(PR_GET_SHADOW_STACK_STATUS, (unsigned long)&status, 1, 0, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_GET_SHADOW_STACK_STATUS nonzero arg3: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    ret = do_prctl(PR_LOCK_SHADOW_STACK_STATUS, PR_SHADOW_STACK_PUSH, 1, 0, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_LOCK_SHADOW_STACK_STATUS nonzero arg3: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: shadow stack prctls with nonzero arg3/arg4/arg5 failed with EINVAL\n");

    /* Unknown/unsupported flags must fail with EINVAL */
    ret = do_prctl(PR_SET_SHADOW_STACK_STATUS, ULONG_MAX, 0, 0, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: PR_SET_SHADOW_STACK_STATUS ULONG_MAX: ret=%ld errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: PR_SET_SHADOW_STACK_STATUS with invalid flags failed with EINVAL\n");

    /* Exercise PR_GET/SET/LOCK_SHADOW_STACK_STATUS with PR_SHADOW_STACK_PUSH */
    ret = do_prctl(PR_GET_SHADOW_STACK_STATUS, (unsigned long)&status, 0, 0, 0);
    if (ret == -1) {
        if (errno == ENOSYS) {
            fprintf(stderr, "FAIL: PR_GET_SHADOW_STACK_STATUS returned ENOSYS\n");
            return 1;
        }
        if (errno != EINVAL) {
            fprintf(stderr,
                    "FAIL: PR_GET_SHADOW_STACK_STATUS unexpected errno=%d\n",
                    errno);
            return 1;
        }
        ret = do_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_PUSH, 0, 0, 0);
        if (ret != -1 || errno != EINVAL) {
            fprintf(stderr,
                    "FAIL: PR_SET_SHADOW_STACK_STATUS(PR_SHADOW_STACK_PUSH) expected EINVAL, got ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
        ret = do_prctl(PR_LOCK_SHADOW_STACK_STATUS, PR_SHADOW_STACK_PUSH, 0, 0, 0);
        if (ret != -1 || errno != EINVAL) {
            fprintf(stderr,
                    "FAIL: PR_LOCK_SHADOW_STACK_STATUS(PR_SHADOW_STACK_PUSH) expected EINVAL, got ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
        printf("PASS: PR_SHADOW_STACK_PUSH prctls returned EINVAL on unsupported architecture\n");
        return 0;
    }

    /* Architecture supports arch-agnostic shadow stack prctls */
    {
        unsigned long orig = status;
        unsigned long target = orig | PR_SHADOW_STACK_PUSH;

        ret = do_prctl(PR_SET_SHADOW_STACK_STATUS, target, 0, 0, 0);
        if (ret != 0) {
            fprintf(stderr,
                    "FAIL: PR_SET_SHADOW_STACK_STATUS(PR_SHADOW_STACK_PUSH): ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
        ret = do_prctl(PR_GET_SHADOW_STACK_STATUS, (unsigned long)&status, 0, 0, 0);
        if (ret != 0 || (status & PR_SHADOW_STACK_PUSH) == 0) {
            fprintf(stderr,
                    "FAIL: PR_SHADOW_STACK_PUSH not reflected in status=0x%lx ret=%ld\n",
                    status, ret);
            return 1;
        }
        printf("PASS: PR_SHADOW_STACK_PUSH enabled and verified via PR_GET_SHADOW_STACK_STATUS\n");

        /* Lock PR_SHADOW_STACK_PUSH and verify toggling fails with EPERM */
        ret = do_prctl(PR_LOCK_SHADOW_STACK_STATUS, PR_SHADOW_STACK_PUSH, 0, 0, 0);
        if (ret != 0) {
            fprintf(stderr,
                    "FAIL: PR_LOCK_SHADOW_STACK_STATUS(PR_SHADOW_STACK_PUSH): ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
        ret = do_prctl(PR_SET_SHADOW_STACK_STATUS, target & ~PR_SHADOW_STACK_PUSH, 0, 0, 0);
        if (ret != -1 || errno != EPERM) {
            fprintf(stderr,
                    "FAIL: clearing locked PR_SHADOW_STACK_PUSH expected EPERM, got ret=%ld errno=%d\n",
                    ret, errno);
            return 1;
        }
        printf("PASS: modifying locked PR_SHADOW_STACK_PUSH failed with EPERM\n");
    }

    return 0;
}
