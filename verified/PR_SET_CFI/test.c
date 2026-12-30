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

_Static_assert(PR_GET_CFI == 80, "PR_GET_CFI must be 80");
_Static_assert(PR_SET_CFI == 81, "PR_SET_CFI must be 81");
_Static_assert(PR_CFI_BRANCH_LANDING_PADS == 0,
               "PR_CFI_BRANCH_LANDING_PADS must be 0");
_Static_assert(PR_CFI_ENABLE == (1UL << 0), "PR_CFI_ENABLE must be bit 0");
_Static_assert(PR_CFI_DISABLE == (1UL << 1), "PR_CFI_DISABLE must be bit 1");
_Static_assert(PR_CFI_LOCK == (1UL << 2), "PR_CFI_LOCK must be bit 2");

static long sys_prctl(int option, unsigned long arg2, unsigned long arg3,
                      unsigned long arg4, unsigned long arg5)
{
    errno = 0;
    return syscall(SYS_prctl, (long)option, arg2, arg3, arg4, arg5);
}

static void expect_set_einval(const char *desc, unsigned long arg2,
                              unsigned long arg3, unsigned long arg4,
                              unsigned long arg5)
{
    long ret = sys_prctl(PR_SET_CFI, arg2, arg3, arg4, arg5);
    int err = errno;

    if (ret != -1 || err != EINVAL) {
        fprintf(stderr,
                "FAIL: %s: expected ret=-1 errno=EINVAL, got ret=%ld errno=%d (%s)\n",
                desc, ret, err, strerror(err));
        exit(1);
    }
    printf("PASS: PR_SET_CFI %s -> -1 (EINVAL)\n", desc);
}

static void test_supported_transitions(unsigned long initial_status)
{
    pid_t pid = fork();
    int wstatus = 0;

    if (pid < 0) {
        fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
        exit(1);
    }

    if (pid == 0) {
        unsigned long s = 0;
        long ret;

        if (initial_status & PR_CFI_LOCK) {
            ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                            PR_CFI_DISABLE, 0UL, 0UL);
            if (ret != -1 || errno != EINVAL)
                _exit(10);
            _exit(0);
        }

        ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        PR_CFI_DISABLE, 0UL, 0UL);
        if (ret != 0)
            _exit(11);
        ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        (unsigned long)(uintptr_t)&s, 0UL, 0UL);
        if (ret != 0 || s != PR_CFI_DISABLE)
            _exit(12);

        ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        PR_CFI_LOCK, 0UL, 0UL);
        if (ret != -1 || errno != EINVAL)
            _exit(13);

        ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        PR_CFI_ENABLE, 0UL, 0UL);
        if (ret != 0)
            _exit(14);
        ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        (unsigned long)(uintptr_t)&s, 0UL, 0UL);
        if (ret != 0 || s != PR_CFI_ENABLE)
            _exit(15);

        ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        PR_CFI_DISABLE, 0UL, 0UL);
        if (ret != 0)
            _exit(16);
        ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        (unsigned long)(uintptr_t)&s, 0UL, 0UL);
        if (ret != 0 || s != PR_CFI_DISABLE)
            _exit(17);

        ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        PR_CFI_ENABLE | PR_CFI_LOCK, 0UL, 0UL);
        if (ret != 0)
            _exit(18);
        ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        (unsigned long)(uintptr_t)&s, 0UL, 0UL);
        if (ret != 0 || s != (PR_CFI_ENABLE | PR_CFI_LOCK))
            _exit(19);

        ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        PR_CFI_DISABLE, 0UL, 0UL);
        if (ret != -1 || errno != EINVAL)
            _exit(20);
        ret = sys_prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                        PR_CFI_ENABLE, 0UL, 0UL);
        if (ret != -1 || errno != EINVAL)
            _exit(21);

        _exit(0);
    }

    if (waitpid(pid, &wstatus, 0) != pid) {
        fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
        exit(1);
    }
    if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        if (WIFEXITED(wstatus))
            fprintf(stderr, "FAIL: child exited with status %d\n",
                    WEXITSTATUS(wstatus));
        else if (WIFSIGNALED(wstatus))
            fprintf(stderr, "FAIL: child terminated by signal %d\n",
                    WTERMSIG(wstatus));
        else
            fprintf(stderr, "FAIL: child ended abnormally (0x%x)\n", wstatus);
        exit(1);
    }
    printf("PASS: PR_SET_CFI state transitions and lock enforcement verified\n");
}

int main(void)
{
    unsigned long status = 0;
    long ret;
    int err;

    printf("PASS: UAPI constants verified (PR_SET_CFI=%d, PR_GET_CFI=%d)\n",
           PR_SET_CFI, PR_GET_CFI);

    expect_set_einval("invalid variant (arg2=1)", 1UL, PR_CFI_ENABLE, 0UL, 0UL);
    expect_set_einval("invalid variant (arg2=999)", 999UL, PR_CFI_ENABLE, 0UL, 0UL);
    expect_set_einval("nonzero arg4", PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE, 1UL, 0UL);
    expect_set_einval("nonzero arg5", PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE, 0UL, 1UL);
    expect_set_einval("empty state (arg3=0)", PR_CFI_BRANCH_LANDING_PADS,
                      0UL, 0UL, 0UL);
    expect_set_einval("conflicting PR_CFI_ENABLE | PR_CFI_DISABLE",
                      PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE | PR_CFI_DISABLE, 0UL, 0UL);
    expect_set_einval("unknown reserved bits in state",
                      PR_CFI_BRANCH_LANDING_PADS,
                      PR_CFI_ENABLE | 0xffff0UL, 0UL, 0UL);

    ret = sys_prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
                    (unsigned long)(uintptr_t)&status, 0UL, 0UL);
    err = errno;

    if (ret == 0) {
        if (((status & PR_CFI_ENABLE) != 0) == ((status & PR_CFI_DISABLE) != 0)) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI returned inconsistent state 0x%lx\n",
                    status);
            return 1;
        }
        if (status & ~(PR_CFI_ENABLE | PR_CFI_DISABLE | PR_CFI_LOCK)) {
            fprintf(stderr,
                    "FAIL: PR_GET_CFI returned unknown bits 0x%lx\n", status);
            return 1;
        }
        printf("PASS: PR_GET_CFI(PR_CFI_BRANCH_LANDING_PADS) -> 0x%lx\n",
               status);
        test_supported_transitions(status);
    } else if (ret == -1 && err == EINVAL) {
        expect_set_einval("PR_CFI_ENABLE without hardware support",
                          PR_CFI_BRANCH_LANDING_PADS, PR_CFI_ENABLE, 0UL, 0UL);
        expect_set_einval("PR_CFI_DISABLE without hardware support",
                          PR_CFI_BRANCH_LANDING_PADS, PR_CFI_DISABLE, 0UL, 0UL);
        expect_set_einval("PR_CFI_ENABLE | PR_CFI_LOCK without hardware support",
                          PR_CFI_BRANCH_LANDING_PADS,
                          PR_CFI_ENABLE | PR_CFI_LOCK, 0UL, 0UL);
        printf("PASS: PR_SET_CFI and PR_GET_CFI consistently return documented EINVAL on architecture without branch landing pad support\n");
    } else {
        fprintf(stderr,
                "FAIL: PR_GET_CFI returned unexpected ret=%ld errno=%d (%s)\n",
                ret, err, strerror(err));
        return 1;
    }

    return 0;
}
