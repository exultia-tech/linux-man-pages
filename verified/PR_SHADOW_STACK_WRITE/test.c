// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(PR_GET_SHADOW_STACK_STATUS == 74,
               "PR_GET_SHADOW_STACK_STATUS must be 74");
_Static_assert(PR_SET_SHADOW_STACK_STATUS == 75,
               "PR_SET_SHADOW_STACK_STATUS must be 75");
_Static_assert(PR_LOCK_SHADOW_STACK_STATUS == 76,
               "PR_LOCK_SHADOW_STACK_STATUS must be 76");
_Static_assert(PR_SHADOW_STACK_ENABLE == (1UL << 0),
               "PR_SHADOW_STACK_ENABLE must be 1UL << 0");
_Static_assert(PR_SHADOW_STACK_WRITE == (1UL << 1),
               "PR_SHADOW_STACK_WRITE must be 1UL << 1");
_Static_assert(PR_SHADOW_STACK_PUSH == (1UL << 2),
               "PR_SHADOW_STACK_PUSH must be 1UL << 2");

static long raw_prctl(int option, unsigned long arg2, unsigned long arg3,
                      unsigned long arg4, unsigned long arg5)
{
    errno = 0;
    return syscall(__NR_prctl, option, arg2, arg3, arg4, arg5);
}

static int expect_einval(const char *label, long ret, int err)
{
    if (ret != -1 || err != EINVAL) {
        fprintf(stderr, "FAIL: %s: expected -1/EINVAL, got ret=%ld errno=%d (%s)\n",
                label, ret, err, strerror(err));
        return -1;
    }
    return 0;
}

int main(void)
{
    unsigned long status = 0;
    unsigned long bad_flags =
        PR_SHADOW_STACK_WRITE | (1UL << (sizeof(unsigned long) * 8 - 1));
    long ret;

    printf("PASS: UAPI constants verified (PR_SHADOW_STACK_WRITE=0x%lx)\n",
           (unsigned long)PR_SHADOW_STACK_WRITE);

    /* Trailing arguments arg3, arg4, arg5 must be zero -> EINVAL */
    ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_WRITE, 1UL, 0UL, 0UL);
    if (expect_einval("PR_SET_SHADOW_STACK_STATUS arg3!=0", ret, errno) != 0)
        return EXIT_FAILURE;

    ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_WRITE, 0UL, 1UL, 0UL);
    if (expect_einval("PR_SET_SHADOW_STACK_STATUS arg4!=0", ret, errno) != 0)
        return EXIT_FAILURE;

    ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_WRITE, 0UL, 0UL, 1UL);
    if (expect_einval("PR_SET_SHADOW_STACK_STATUS arg5!=0", ret, errno) != 0)
        return EXIT_FAILURE;

    ret = raw_prctl(PR_LOCK_SHADOW_STACK_STATUS, PR_SHADOW_STACK_WRITE, 1UL, 0UL, 0UL);
    if (expect_einval("PR_LOCK_SHADOW_STACK_STATUS arg3!=0", ret, errno) != 0)
        return EXIT_FAILURE;

    ret = raw_prctl(PR_GET_SHADOW_STACK_STATUS, (unsigned long)&status, 1UL, 0UL, 0UL);
    if (expect_einval("PR_GET_SHADOW_STACK_STATUS arg3!=0", ret, errno) != 0)
        return EXIT_FAILURE;

    printf("PASS: nonzero trailing arguments for shadow stack prctl operations with PR_SHADOW_STACK_WRITE returned EINVAL\n");

    /* Unknown status flag bit with PR_SHADOW_STACK_WRITE -> EINVAL */
    ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, bad_flags, 0UL, 0UL, 0UL);
    if (expect_einval("PR_SET_SHADOW_STACK_STATUS unsupported flag bit", ret, errno) != 0)
        return EXIT_FAILURE;

    printf("PASS: PR_SET_SHADOW_STACK_STATUS with unsupported flag bit and PR_SHADOW_STACK_WRITE returned EINVAL\n");

    /* Probe runtime support for shadow stack status prctls */
    ret = raw_prctl(PR_GET_SHADOW_STACK_STATUS, (unsigned long)&status, 0UL, 0UL, 0UL);
    if (ret == -1 && errno == EINVAL) {
        ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, PR_SHADOW_STACK_WRITE, 0UL, 0UL, 0UL);
        if (expect_einval("PR_SET_SHADOW_STACK_STATUS unsupported arch", ret, errno) != 0)
            return EXIT_FAILURE;

        ret = raw_prctl(PR_LOCK_SHADOW_STACK_STATUS, PR_SHADOW_STACK_WRITE, 0UL, 0UL, 0UL);
        if (expect_einval("PR_LOCK_SHADOW_STACK_STATUS unsupported arch", ret, errno) != 0)
            return EXIT_FAILURE;

        printf("PASS: PR_GET_SHADOW_STACK_STATUS, PR_SET_SHADOW_STACK_STATUS, and PR_LOCK_SHADOW_STACK_STATUS with PR_SHADOW_STACK_WRITE consistently returned EINVAL on architecture without shadow stack prctl support\n");
        return EXIT_SUCCESS;
    }

    if (ret != 0) {
        fprintf(stderr, "FAIL: PR_GET_SHADOW_STACK_STATUS unexpected ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return EXIT_FAILURE;
    }

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork failed: errno=%d (%s)\n", errno, strerror(errno));
        return EXIT_FAILURE;
    }

    if (pid == 0) {
        unsigned long enable_write = status | PR_SHADOW_STACK_WRITE;
        unsigned long clear_write = status & ~(unsigned long)PR_SHADOW_STACK_WRITE;
        unsigned long cur = 0;

        ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, enable_write, 0UL, 0UL, 0UL);
        if (ret != 0) {
            fprintf(stderr, "FAIL: PR_SET_SHADOW_STACK_STATUS enable PR_SHADOW_STACK_WRITE failed: ret=%ld errno=%d (%s)\n",
                    ret, errno, strerror(errno));
            _exit(EXIT_FAILURE);
        }

        ret = raw_prctl(PR_GET_SHADOW_STACK_STATUS, (unsigned long)&cur, 0UL, 0UL, 0UL);
        if (ret != 0 || (cur & PR_SHADOW_STACK_WRITE) != PR_SHADOW_STACK_WRITE) {
            fprintf(stderr, "FAIL: PR_GET_SHADOW_STACK_STATUS did not observe PR_SHADOW_STACK_WRITE (ret=%ld cur=0x%lx)\n",
                    ret, cur);
            _exit(EXIT_FAILURE);
        }
        printf("PASS: PR_SET_SHADOW_STACK_STATUS enabled PR_SHADOW_STACK_WRITE and PR_GET_SHADOW_STACK_STATUS observed it\n");

        ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, clear_write, 0UL, 0UL, 0UL);
        if (ret != 0) {
            fprintf(stderr, "FAIL: PR_SET_SHADOW_STACK_STATUS clear PR_SHADOW_STACK_WRITE failed: ret=%ld errno=%d (%s)\n",
                    ret, errno, strerror(errno));
            _exit(EXIT_FAILURE);
        }

        ret = raw_prctl(PR_GET_SHADOW_STACK_STATUS, (unsigned long)&cur, 0UL, 0UL, 0UL);
        if (ret != 0 || (cur & PR_SHADOW_STACK_WRITE) != 0) {
            fprintf(stderr, "FAIL: PR_GET_SHADOW_STACK_STATUS still saw PR_SHADOW_STACK_WRITE (ret=%ld cur=0x%lx)\n",
                    ret, cur);
            _exit(EXIT_FAILURE);
        }
        printf("PASS: PR_SET_SHADOW_STACK_STATUS cleared PR_SHADOW_STACK_WRITE\n");

        ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, enable_write, 0UL, 0UL, 0UL);
        if (ret != 0) {
            fprintf(stderr, "FAIL: PR_SET_SHADOW_STACK_STATUS re-enable failed: ret=%ld errno=%d (%s)\n",
                    ret, errno, strerror(errno));
            _exit(EXIT_FAILURE);
        }

        ret = raw_prctl(PR_LOCK_SHADOW_STACK_STATUS, PR_SHADOW_STACK_WRITE, 0UL, 0UL, 0UL);
        if (ret != 0) {
            fprintf(stderr, "FAIL: PR_LOCK_SHADOW_STACK_STATUS failed: ret=%ld errno=%d (%s)\n",
                    ret, errno, strerror(errno));
            _exit(EXIT_FAILURE);
        }

        ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS, clear_write, 0UL, 0UL, 0UL);
        if (ret != -1 || errno != EPERM) {
            fprintf(stderr, "FAIL: modifying locked PR_SHADOW_STACK_WRITE expected -1/EPERM, got ret=%ld errno=%d (%s)\n",
                    ret, errno, strerror(errno));
            _exit(EXIT_FAILURE);
        }
        printf("PASS: PR_SET_SHADOW_STACK_STATUS modifying locked PR_SHADOW_STACK_WRITE returned EPERM\n");

        fflush(stdout);
        _exit(EXIT_SUCCESS);
    }

    int wstatus = 0;
    if (waitpid(pid, &wstatus, 0) < 0) {
        fprintf(stderr, "FAIL: waitpid failed: errno=%d (%s)\n", errno, strerror(errno));
        return EXIT_FAILURE;
    }
    if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != EXIT_SUCCESS) {
        fprintf(stderr, "FAIL: child exited abnormally (wstatus=0x%x)\n", wstatus);
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
