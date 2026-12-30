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
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(PR_GET_CFI == 80, "PR_GET_CFI value mismatch");
_Static_assert(PR_SET_CFI == 81, "PR_SET_CFI value mismatch");
_Static_assert(PR_CFI_BRANCH_LANDING_PADS == 0,
               "PR_CFI_BRANCH_LANDING_PADS value mismatch");
_Static_assert(PR_CFI_ENABLE == (1UL << 0), "PR_CFI_ENABLE value mismatch");
_Static_assert(PR_CFI_DISABLE == (1UL << 1), "PR_CFI_DISABLE value mismatch");
_Static_assert(PR_CFI_LOCK == (1UL << 2), "PR_CFI_LOCK value mismatch");

static long sys_prctl(unsigned long opt, unsigned long arg2,
                      unsigned long arg3, unsigned long arg4,
                      unsigned long arg5)
{
    errno = 0;
    return syscall(__NR_prctl, opt, arg2, arg3, arg4, arg5);
}

static int expect_einval(const char *desc, unsigned long opt,
                         unsigned long arg2, unsigned long arg3,
                         unsigned long arg4, unsigned long arg5)
{
    long ret = sys_prctl(opt, arg2, arg3, arg4, arg5);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: %s expected EINVAL, got ret=%ld errno=%d (%s)\n",
                desc, ret, errno, strerror(errno));
        return 1;
    }
    printf("PASS: %s failed with EINVAL\n", desc);
    return 0;
}

int main(void)
{
    unsigned long status = 0xdeadbeefUL;
    int supported = 0;
    long ret;

    printf("PASS: UAPI constants verified (PR_GET_CFI=%d, PR_SET_CFI=%d, PR_CFI_BRANCH_LANDING_PADS=%d)\n",
           PR_GET_CFI, PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS);

    ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                    (unsigned long)(uintptr_t)&status, 0, 0);
    if (ret == 0) {
        unsigned long known_mask = PR_CFI_ENABLE | PR_CFI_DISABLE | PR_CFI_LOCK;
        int has_enable = (status & PR_CFI_ENABLE) != 0;
        int has_disable = (status & PR_CFI_DISABLE) != 0;

        supported = 1;
        if ((status & ~known_mask) != 0) {
            fprintf(stderr, "FAIL: PR_GET_CFI returned unknown bits: 0x%lx\n",
                    status);
            return 1;
        }
        if (has_enable == has_disable) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI must set exactly one of ENABLE/DISABLE, got 0x%lx\n",
                    status);
            return 1;
        }
        printf("PASS: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS) succeeded with status=0x%lx\n",
               status);

        ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS, 0, 0, 0);
        if (ret != -1 || errno != EFAULT) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI(NULL) expected EFAULT, got ret=%ld errno=%d (%s)\n",
                    ret, errno, strerror(errno));
            return 1;
        }
        printf("PASS: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS, NULL) failed with EFAULT\n");

        if (!(status & PR_CFI_LOCK)) {
            unsigned long cur_mode = status & (PR_CFI_ENABLE | PR_CFI_DISABLE);
            unsigned long after = 0;

            ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                            cur_mode, 0, 0);
            if (ret != 0) {
                fprintf(stderr,
                        "FAIL: PR_SET_CFI(0x%lx) failed: ret=%ld errno=%d (%s)\n",
                        cur_mode, ret, errno, strerror(errno));
                return 1;
            }
            ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                            (unsigned long)(uintptr_t)&after, 0, 0);
            if (ret != 0 || after != status) {
                fprintf(stderr,
                        "FAIL: PR_GET_CFI after PR_SET_CFI got ret=%ld after=0x%lx expected=0x%lx\n",
                        ret, after, status);
                return 1;
            }
            printf("PASS: PR_SET_CFI(PR_CFI_BRANCH_LANDING_PADS, 0x%lx) round-trip succeeded\n",
                   cur_mode);

            if (status & PR_CFI_ENABLE) {
                int wstatus = 0;
                pid_t pid = fork();
                if (pid < 0) {
                    fprintf(stderr, "FAIL: fork() failed: errno=%d (%s)\n",
                            errno, strerror(errno));
                    return 1;
                }
                if (pid == 0) {
                    unsigned long locked_st = 0;
                    if (sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                                  PR_CFI_ENABLE | PR_CFI_LOCK, 0, 0) != 0)
                        _exit(2);
                    if (sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                                  (unsigned long)(uintptr_t)&locked_st, 0, 0) != 0)
                        _exit(3);
                    if (locked_st != (PR_CFI_ENABLE | PR_CFI_LOCK))
                        _exit(4);
                    if (sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                                  PR_CFI_DISABLE, 0, 0) != -1 || errno != EINVAL)
                        _exit(5);
                    _exit(0);
                }
                if (waitpid(pid, &wstatus, 0) != pid ||
                    !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
                    fprintf(stderr,
                            "FAIL: child lock test failed (wstatus=0x%x)\n",
                            wstatus);
                    return 1;
                }
                printf("PASS: PR_SET_CFI(PR_CFI_BRANCH_LANDING_PADS, PR_CFI_ENABLE | PR_CFI_LOCK) locked state and rejected subsequent disable with EINVAL\n");
            }
        } else {
            if (expect_einval("PR_SET_CFI disable when locked",
                              PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                              PR_CFI_DISABLE, 0, 0))
                return 1;
        }
    } else if (ret == -1 && errno == EINVAL) {
        if (status != 0xdeadbeefUL) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI modified status buffer on EINVAL (0x%lx)\n",
                    status);
            return 1;
        }
        printf("PASS: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS) returned documented EINVAL (not supported by this architecture/CPU)\n");
    } else {
        fprintf(stderr,
                "FAIL: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS) unexpected ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }

    if (expect_einval("PR_GET_CFI invalid variant",
                      PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS + 1UL,
                      (unsigned long)(uintptr_t)&status, 0, 0))
        return 1;
    if (expect_einval("PR_GET_CFI nonzero arg4",
                      PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                      (unsigned long)(uintptr_t)&status, 1, 0))
        return 1;
    if (expect_einval("PR_GET_CFI nonzero arg5",
                      PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                      (unsigned long)(uintptr_t)&status, 0, 1))
        return 1;
    if (expect_einval("PR_SET_CFI invalid variant",
                      PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS + 1UL,
                      PR_CFI_ENABLE, 0, 0))
        return 1;
    if (expect_einval("PR_SET_CFI nonzero arg4",
                      PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE, 1, 0))
        return 1;
    if (expect_einval("PR_SET_CFI nonzero arg5",
                      PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE, 0, 1))
        return 1;
    if (expect_einval("PR_SET_CFI empty status",
                      PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                      0, 0, 0))
        return 1;
    if (expect_einval("PR_SET_CFI conflicting ENABLE|DISABLE",
                      PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE | PR_CFI_DISABLE, 0, 0))
        return 1;
    if (expect_einval("PR_SET_CFI unknown reserved bits",
                      PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE | 0xffff0UL, 0, 0))
        return 1;
    if (!supported) {
        if (expect_einval("PR_SET_CFI enable on unsupported CPU/arch",
                          PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                          PR_CFI_ENABLE, 0, 0))
            return 1;
        if (expect_einval("PR_SET_CFI disable on unsupported CPU/arch",
                          PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                          PR_CFI_DISABLE, 0, 0))
            return 1;
    }

    printf("PASS: all PR_CFI_BRANCH_LANDING_PADS tests passed\n");
    return 0;
}
