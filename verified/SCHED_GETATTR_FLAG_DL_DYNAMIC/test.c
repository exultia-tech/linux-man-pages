// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/sched.h>
#include <linux/sched/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

_Static_assert(SCHED_GETATTR_FLAG_DL_DYNAMIC == 0x01,
               "SCHED_GETATTR_FLAG_DL_DYNAMIC must be 0x01");

static int sys_sched_setattr(pid_t pid, const struct sched_attr *attr,
                             unsigned int flags)
{
    return (int)syscall(__NR_sched_setattr, pid, attr, flags);
}

static int sys_sched_getattr(pid_t pid, struct sched_attr *attr,
                             unsigned int size, unsigned int flags)
{
    return (int)syscall(__NR_sched_getattr, pid, attr, size, flags);
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        fprintf(stderr, "FAIL: clock_gettime(CLOCK_MONOTONIC): %s\n",
                strerror(errno));
        exit(EXIT_FAILURE);
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void)
{
    const uint64_t req_runtime = 50ULL * 1000 * 1000;
    const uint64_t req_deadline = 200ULL * 1000 * 1000;
    const uint64_t req_period = 200ULL * 1000 * 1000;
    struct sched_attr attr;
    struct sched_attr set_attr;
    struct sched_attr st_attr;
    struct sched_attr dyn1;
    struct sched_attr dyn2;
    struct sched_attr norm_attr;
    int got_same_period = 0;
    int attempt;

    memset(&attr, 0, sizeof(attr));
    if (sys_sched_getattr(0, &attr, sizeof(attr), 0) != 0) {
        fprintf(stderr, "FAIL: baseline sched_getattr(flags=0) failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    if (attr.sched_policy == SCHED_DEADLINE) {
        fprintf(stderr, "FAIL: expected non-SCHED_DEADLINE initial policy\n");
        return EXIT_FAILURE;
    }

    memset(&attr, 0, sizeof(attr));
    errno = 0;
    if (sys_sched_getattr(0, &attr, sizeof(attr),
                          SCHED_GETATTR_FLAG_DL_DYNAMIC) != -1 ||
        errno != EINVAL) {
        fprintf(stderr,
                "FAIL: expected EINVAL for SCHED_GETATTR_FLAG_DL_DYNAMIC on "
                "non-SCHED_DEADLINE thread (errno=%d: %s)\n",
                errno, strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: sched_getattr(SCHED_GETATTR_FLAG_DL_DYNAMIC) on "
           "non-SCHED_DEADLINE thread failed with EINVAL\n");

    memset(&set_attr, 0, sizeof(set_attr));
    set_attr.size = sizeof(set_attr);
    set_attr.sched_policy = SCHED_DEADLINE;
    set_attr.sched_runtime = req_runtime;
    set_attr.sched_deadline = req_deadline;
    set_attr.sched_period = req_period;

    if (sys_sched_setattr(0, &set_attr, 0) != 0) {
        fprintf(stderr, "FAIL: sched_setattr(SCHED_DEADLINE) failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }

    memset(&st_attr, 0, sizeof(st_attr));
    if (sys_sched_getattr(0, &st_attr, sizeof(st_attr), 0) != 0) {
        fprintf(stderr, "FAIL: sched_getattr(flags=0) on DL task failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    if (st_attr.sched_policy != SCHED_DEADLINE ||
        st_attr.sched_runtime != req_runtime ||
        st_attr.sched_deadline != req_deadline ||
        st_attr.sched_period != req_period) {
        fprintf(stderr,
                "FAIL: static DL params mismatch (policy=%u runtime=%llu "
                "deadline=%llu period=%llu)\n",
                st_attr.sched_policy,
                (unsigned long long)st_attr.sched_runtime,
                (unsigned long long)st_attr.sched_deadline,
                (unsigned long long)st_attr.sched_period);
        return EXIT_FAILURE;
    }
    printf("PASS: sched_getattr(flags=0) returned static SCHED_DEADLINE "
           "parameters (runtime=%llu deadline=%llu period=%llu)\n",
           (unsigned long long)st_attr.sched_runtime,
           (unsigned long long)st_attr.sched_deadline,
           (unsigned long long)st_attr.sched_period);

    memset(&attr, 0, sizeof(attr));
    errno = 0;
    if (sys_sched_getattr(0, &attr, sizeof(attr),
                          SCHED_GETATTR_FLAG_DL_DYNAMIC | 0x02U) != -1 ||
        errno != EINVAL) {
        fprintf(stderr,
                "FAIL: expected EINVAL for invalid combined flags on "
                "SCHED_DEADLINE thread (errno=%d: %s)\n",
                errno, strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: sched_getattr(SCHED_GETATTR_FLAG_DL_DYNAMIC | 0x02) on "
           "SCHED_DEADLINE thread failed with EINVAL\n");

    memset(&attr, 0, sizeof(attr));
    errno = 0;
    if (sys_sched_getattr(0, &attr, sizeof(attr), 0x02U) != -1 ||
        errno != EINVAL) {
        fprintf(stderr,
                "FAIL: expected EINVAL for unrecognized flag 0x02 on "
                "SCHED_DEADLINE thread (errno=%d: %s)\n",
                errno, strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: sched_getattr(0x02) on SCHED_DEADLINE thread failed with "
           "EINVAL\n");

    for (attempt = 0; attempt < 5; attempt++) {
        uint64_t now_before;
        uint64_t now_after;
        uint64_t burn_start;
        volatile uint64_t spin = 0;
        int64_t dl_diff;
        int64_t rt1;
        int64_t rt2;

        memset(&dyn1, 0, sizeof(dyn1));
        memset(&dyn2, 0, sizeof(dyn2));

        now_before = monotonic_ns();
        if (sys_sched_getattr(0, &dyn1, sizeof(dyn1),
                              SCHED_GETATTR_FLAG_DL_DYNAMIC) != 0) {
            fprintf(stderr,
                    "FAIL: sched_getattr(SCHED_GETATTR_FLAG_DL_DYNAMIC) #1 "
                    "failed: %s\n",
                    strerror(errno));
            return EXIT_FAILURE;
        }
        now_after = monotonic_ns();

        burn_start = monotonic_ns();
        while (monotonic_ns() - burn_start < 5000000ULL) {
            spin++;
        }
        (void)spin;

        if (sys_sched_getattr(0, &dyn2, sizeof(dyn2),
                              SCHED_GETATTR_FLAG_DL_DYNAMIC) != 0) {
            fprintf(stderr,
                    "FAIL: sched_getattr(SCHED_GETATTR_FLAG_DL_DYNAMIC) #2 "
                    "failed: %s\n",
                    strerror(errno));
            return EXIT_FAILURE;
        }

        if (dyn1.sched_policy != SCHED_DEADLINE ||
            dyn2.sched_policy != SCHED_DEADLINE ||
            dyn1.sched_period != req_period ||
            dyn2.sched_period != req_period) {
            fprintf(stderr,
                    "FAIL: dynamic DL policy/period mismatch "
                    "(p1=%u p2=%u per1=%llu per2=%llu)\n",
                    dyn1.sched_policy, dyn2.sched_policy,
                    (unsigned long long)dyn1.sched_period,
                    (unsigned long long)dyn2.sched_period);
            return EXIT_FAILURE;
        }

        dl_diff = (int64_t)(dyn2.sched_deadline - dyn1.sched_deadline);
        if (dl_diff < 0) {
            dl_diff = -dl_diff;
        }
        rt1 = (int64_t)dyn1.sched_runtime;
        rt2 = (int64_t)dyn2.sched_runtime;

        if (dl_diff < (int64_t)(req_period / 2) && rt1 > 0 && rt2 > 0) {
            if ((uint64_t)dyn1.sched_deadline <= now_before ||
                (uint64_t)dyn1.sched_deadline >
                    now_after + req_deadline + 50ULL * 1000 * 1000) {
                fprintf(stderr,
                        "FAIL: dynamic abs deadline %llu out of "
                        "CLOCK_MONOTONIC range (%llu .. %llu]\n",
                        (unsigned long long)dyn1.sched_deadline,
                        (unsigned long long)now_before,
                        (unsigned long long)(now_after + req_deadline +
                                             50ULL * 1000 * 1000));
                return EXIT_FAILURE;
            }
            if (rt1 > (int64_t)req_runtime || rt2 >= rt1 ||
                rt2 >= (int64_t)req_runtime) {
                fprintf(stderr,
                        "FAIL: dynamic runtime did not decrease as expected "
                        "(rt1=%lld rt2=%lld static=%llu)\n",
                        (long long)rt1, (long long)rt2,
                        (unsigned long long)req_runtime);
                return EXIT_FAILURE;
            }
            printf("PASS: sched_getattr(SCHED_GETATTR_FLAG_DL_DYNAMIC) "
                   "returned remaining runtime (%lld -> %lld ns < static "
                   "%llu ns) and CLOCK_MONOTONIC abs deadline (%llu ns, "
                   "delta %lld ns)\n",
                   (long long)rt1, (long long)rt2,
                   (unsigned long long)req_runtime,
                   (unsigned long long)dyn1.sched_deadline,
                   (long long)dl_diff);
            got_same_period = 1;
            break;
        }
    }

    if (!got_same_period) {
        fprintf(stderr,
                "FAIL: could not observe two dynamic samples in same period\n");
        return EXIT_FAILURE;
    }

    memset(&norm_attr, 0, sizeof(norm_attr));
    norm_attr.size = sizeof(norm_attr);
    norm_attr.sched_policy = SCHED_NORMAL;
    if (sys_sched_setattr(0, &norm_attr, 0) != 0) {
        fprintf(stderr, "FAIL: failed to restore SCHED_NORMAL: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
