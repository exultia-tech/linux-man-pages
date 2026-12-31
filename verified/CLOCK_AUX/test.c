// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/time.h>
#include <linux/time_types.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(MAX_CLOCKS == 16, "MAX_CLOCKS must be 16");
_Static_assert(CLOCK_AUX == MAX_CLOCKS, "CLOCK_AUX must equal MAX_CLOCKS");
_Static_assert(MAX_AUX_CLOCKS == 8, "MAX_AUX_CLOCKS must be 8");
_Static_assert(CLOCK_AUX_LAST == CLOCK_AUX + MAX_AUX_CLOCKS - 1,
               "CLOCK_AUX_LAST must equal CLOCK_AUX + MAX_AUX_CLOCKS - 1");

static long
sys_clock_getres(int clockid, struct __kernel_timespec *res)
{
    return syscall(SYS_clock_getres, clockid, res);
}

static long
sys_clock_gettime(int clockid, struct __kernel_timespec *ts)
{
    return syscall(SYS_clock_gettime, clockid, ts);
}

static long
sys_clock_settime(int clockid, const struct __kernel_timespec *ts)
{
    return syscall(SYS_clock_settime, clockid, ts);
}

int
main(void)
{
    struct __kernel_timespec ts;
    struct __kernel_timespec res;
    int err;
    long ret;

    if (CLOCK_AUX != 16 || MAX_AUX_CLOCKS != 8 || CLOCK_AUX_LAST != 23) {
        fprintf(stderr, "FAIL: unexpected CLOCK_AUX constants: %d, %d, %d\n",
                CLOCK_AUX, MAX_AUX_CLOCKS, CLOCK_AUX_LAST);
        return 1;
    }
    printf("PASS: UAPI constants CLOCK_AUX=%d MAX_AUX_CLOCKS=%d CLOCK_AUX_LAST=%d\n",
           CLOCK_AUX, MAX_AUX_CLOCKS, CLOCK_AUX_LAST);

    memset(&res, 0, sizeof(res));
    errno = 0;
    if (sys_clock_getres(CLOCK_REALTIME, &res) != 0) {
        err = errno;
        fprintf(stderr, "FAIL: clock_getres(CLOCK_REALTIME) failed: %d (%s)\n",
                err, strerror(err));
        return 1;
    }
    memset(&ts, 0, sizeof(ts));
    errno = 0;
    if (sys_clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        err = errno;
        fprintf(stderr, "FAIL: clock_gettime(CLOCK_REALTIME) failed: %d (%s)\n",
                err, strerror(err));
        return 1;
    }
    if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) {
        fprintf(stderr, "FAIL: CLOCK_REALTIME invalid tv_nsec=%lld\n",
                (long long)ts.tv_nsec);
        return 1;
    }
    printf("PASS: CLOCK_REALTIME getres=(%lld.%09lld) gettime=(%lld.%09lld)\n",
           (long long)res.tv_sec, (long long)res.tv_nsec,
           (long long)ts.tv_sec, (long long)ts.tv_nsec);

    memset(&ts, 0, sizeof(ts));
    errno = 0;
    if (sys_clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        err = errno;
        fprintf(stderr, "FAIL: clock_gettime(CLOCK_MONOTONIC) failed: %d (%s)\n",
                err, strerror(err));
        return 1;
    }
    printf("PASS: CLOCK_MONOTONIC gettime=(%lld.%09lld)\n",
           (long long)ts.tv_sec, (long long)ts.tv_nsec);

    for (int i = 0; i < MAX_AUX_CLOCKS; i++) {
        int id = CLOCK_AUX + i;
        int res_err;
        long res_ret;

        memset(&res, 0, sizeof(res));
        errno = 0;
        res_ret = sys_clock_getres(id, &res);
        res_err = (res_ret == 0) ? 0 : errno;

        if (res_ret == 0) {
            if (res.tv_sec < 0 || res.tv_nsec < 0 || res.tv_nsec >= 1000000000LL) {
                fprintf(stderr,
                        "FAIL: CLOCK_AUX+%d (id=%d) invalid getres=(%lld.%09lld)\n",
                        i, id, (long long)res.tv_sec, (long long)res.tv_nsec);
                return 1;
            }
            printf("PASS: CLOCK_AUX+%d (id=%d) getres=(%lld.%09lld)\n",
                   i, id, (long long)res.tv_sec, (long long)res.tv_nsec);
        } else if (res_err == ENODEV || res_err == EINVAL) {
            printf("PASS: CLOCK_AUX+%d (id=%d) getres inactive errno=%d (%s)\n",
                   i, id, res_err, strerror(res_err));
        } else {
            fprintf(stderr,
                    "FAIL: CLOCK_AUX+%d (id=%d) unexpected clock_getres errno=%d (%s)\n",
                    i, id, res_err, strerror(res_err));
            return 1;
        }

        memset(&ts, 0, sizeof(ts));
        errno = 0;
        ret = sys_clock_gettime(id, &ts);
        err = (ret == 0) ? 0 : errno;

        if (ret == 0) {
            if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) {
                fprintf(stderr,
                        "FAIL: CLOCK_AUX+%d (id=%d) invalid gettime tv_nsec=%lld\n",
                        i, id, (long long)ts.tv_nsec);
                return 1;
            }
            printf("PASS: CLOCK_AUX+%d (id=%d) active gettime=(%lld.%09lld)\n",
                   i, id, (long long)ts.tv_sec, (long long)ts.tv_nsec);
        } else if (err == ENODEV || err == EINVAL) {
            printf("PASS: CLOCK_AUX+%d (id=%d) inactive gettime errno=%d (%s)\n",
                   i, id, err, strerror(err));
        } else {
            fprintf(stderr,
                    "FAIL: CLOCK_AUX+%d (id=%d) unexpected clock_gettime errno=%d (%s)\n",
                    i, id, err, strerror(err));
            return 1;
        }
    }

    memset(&ts, 0, sizeof(ts));
    errno = 0;
    ret = sys_clock_gettime(CLOCK_AUX - 1, &ts);
    err = errno;
    if (ret != -1 || err != EINVAL) {
        fprintf(stderr,
                "FAIL: clock_gettime(CLOCK_AUX - 1=%d) expected EINVAL, got ret=%ld errno=%d (%s)\n",
                CLOCK_AUX - 1, ret, err, strerror(err));
        return 1;
    }
    printf("PASS: clock_gettime(CLOCK_AUX - 1=%d) returned EINVAL\n", CLOCK_AUX - 1);

    memset(&ts, 0, sizeof(ts));
    errno = 0;
    ret = sys_clock_gettime(CLOCK_AUX_LAST + 1, &ts);
    err = errno;
    if (ret != -1 || err != EINVAL) {
        fprintf(stderr,
                "FAIL: clock_gettime(CLOCK_AUX_LAST + 1=%d) expected EINVAL, got ret=%ld errno=%d (%s)\n",
                CLOCK_AUX_LAST + 1, ret, err, strerror(err));
        return 1;
    }
    printf("PASS: clock_gettime(CLOCK_AUX_LAST + 1=%d) returned EINVAL\n",
           CLOCK_AUX_LAST + 1);

    memset(&res, 0, sizeof(res));
    errno = 0;
    ret = sys_clock_getres(CLOCK_AUX_LAST + 1, &res);
    err = errno;
    if (ret != -1 || err != EINVAL) {
        fprintf(stderr,
                "FAIL: clock_getres(CLOCK_AUX_LAST + 1=%d) expected EINVAL, got ret=%ld errno=%d (%s)\n",
                CLOCK_AUX_LAST + 1, ret, err, strerror(err));
        return 1;
    }
    printf("PASS: clock_getres(CLOCK_AUX_LAST + 1=%d) returned EINVAL\n",
           CLOCK_AUX_LAST + 1);

    memset(&ts, 0, sizeof(ts));
    errno = 0;
    ret = sys_clock_settime(CLOCK_AUX_LAST + 1, &ts);
    err = errno;
    if (ret != -1 || err != EINVAL) {
        fprintf(stderr,
                "FAIL: clock_settime(CLOCK_AUX_LAST + 1=%d) expected EINVAL, got ret=%ld errno=%d (%s)\n",
                CLOCK_AUX_LAST + 1, ret, err, strerror(err));
        return 1;
    }
    printf("PASS: clock_settime(CLOCK_AUX_LAST + 1=%d) returned EINVAL\n",
           CLOCK_AUX_LAST + 1);

    return 0;
}
