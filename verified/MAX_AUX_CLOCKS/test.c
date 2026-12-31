// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/time.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(MAX_AUX_CLOCKS == 8, "MAX_AUX_CLOCKS must be 8");
_Static_assert(CLOCK_AUX == MAX_CLOCKS, "CLOCK_AUX must equal MAX_CLOCKS");
_Static_assert(CLOCK_AUX == 16, "CLOCK_AUX must be 16");
_Static_assert(CLOCK_AUX_LAST == CLOCK_AUX + MAX_AUX_CLOCKS - 1,
               "CLOCK_AUX_LAST must equal CLOCK_AUX + MAX_AUX_CLOCKS - 1");
_Static_assert(CLOCK_AUX_LAST == 23, "CLOCK_AUX_LAST must be 23");

static int valid_timespec(const struct timespec *ts)
{
    return ts->tv_sec >= 0 && ts->tv_nsec >= 0 && ts->tv_nsec < 1000000000L;
}

int main(void)
{
    struct timespec res;
    struct timespec ts1;
    struct timespec ts2;
    long ret;
    int i;
    int aux_count = 0;

    for (i = CLOCK_AUX; i <= CLOCK_AUX_LAST; i++)
        aux_count++;
    if (aux_count != MAX_AUX_CLOCKS) {
        fprintf(stderr, "FAIL: aux clock range count %d != MAX_AUX_CLOCKS (%d)\n",
                aux_count, MAX_AUX_CLOCKS);
        return 1;
    }
    printf("PASS: UAPI constants CLOCK_AUX=%d MAX_AUX_CLOCKS=%d CLOCK_AUX_LAST=%d\n",
           CLOCK_AUX, MAX_AUX_CLOCKS, CLOCK_AUX_LAST);

    memset(&res, 0, sizeof(res));
    errno = 0;
    ret = syscall(__NR_clock_getres, CLOCK_REALTIME, &res);
    if (ret != 0 || !valid_timespec(&res) || (res.tv_sec == 0 && res.tv_nsec == 0)) {
        fprintf(stderr, "FAIL: clock_getres(CLOCK_REALTIME) ret=%ld errno=%d (%s) res=%lld.%09ld\n",
                ret, errno, strerror(errno), (long long)res.tv_sec, res.tv_nsec);
        return 1;
    }

    errno = 0;
    ret = syscall(__NR_clock_getres, CLOCK_REALTIME, NULL);
    if (ret != 0) {
        fprintf(stderr, "FAIL: clock_getres(CLOCK_REALTIME, NULL) ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }

    memset(&ts1, 0, sizeof(ts1));
    memset(&ts2, 0, sizeof(ts2));
    errno = 0;
    ret = syscall(__NR_clock_gettime, CLOCK_MONOTONIC, &ts1);
    if (ret != 0 || !valid_timespec(&ts1)) {
        fprintf(stderr, "FAIL: clock_gettime(CLOCK_MONOTONIC) #1 ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    errno = 0;
    ret = syscall(__NR_clock_gettime, CLOCK_MONOTONIC, &ts2);
    if (ret != 0 || !valid_timespec(&ts2)) {
        fprintf(stderr, "FAIL: clock_gettime(CLOCK_MONOTONIC) #2 ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (ts2.tv_sec < ts1.tv_sec ||
        (ts2.tv_sec == ts1.tv_sec && ts2.tv_nsec < ts1.tv_nsec)) {
        fprintf(stderr, "FAIL: CLOCK_MONOTONIC went backwards\n");
        return 1;
    }
    printf("PASS: core clocks below CLOCK_AUX succeed (CLOCK_REALTIME res=%lld.%09lds)\n",
           (long long)res.tv_sec, res.tv_nsec);

    for (i = 0; i < MAX_AUX_CLOCKS; i++) {
        int clkid = CLOCK_AUX + i;

        memset(&res, 0, sizeof(res));
        errno = 0;
        ret = syscall(__NR_clock_getres, clkid, &res);
        if (ret == 0) {
            if (!valid_timespec(&res)) {
                fprintf(stderr, "FAIL: clock_getres(CLOCK_AUX+%d) invalid timespec\n", i);
                return 1;
            }
        } else if (errno != ENODEV && errno != EINVAL) {
            fprintf(stderr, "FAIL: clock_getres(CLOCK_AUX+%d) unexpected errno=%d (%s)\n",
                    i, errno, strerror(errno));
            return 1;
        }

        memset(&ts1, 0, sizeof(ts1));
        errno = 0;
        ret = syscall(__NR_clock_gettime, clkid, &ts1);
        if (ret == 0) {
            if (!valid_timespec(&ts1)) {
                fprintf(stderr, "FAIL: clock_gettime(CLOCK_AUX+%d) invalid timespec\n", i);
                return 1;
            }
        } else if (errno != ENODEV && errno != EINVAL) {
            fprintf(stderr, "FAIL: clock_gettime(CLOCK_AUX+%d) unexpected errno=%d (%s)\n",
                    i, errno, strerror(errno));
            return 1;
        }
    }
    printf("PASS: probed all %d auxiliary clock IDs [CLOCK_AUX..CLOCK_AUX_LAST]\n",
           MAX_AUX_CLOCKS);

    for (i = 0; i < 3; i++) {
        int bad_clkid = CLOCK_AUX + MAX_AUX_CLOCKS + i;
        struct timespec zero_ts;

        memset(&res, 0, sizeof(res));
        errno = 0;
        ret = syscall(__NR_clock_getres, bad_clkid, &res);
        if (ret != -1 || errno != EINVAL) {
            fprintf(stderr, "FAIL: clock_getres(%d) expected -1/EINVAL, got ret=%ld errno=%d (%s)\n",
                    bad_clkid, ret, errno, strerror(errno));
            return 1;
        }

        memset(&ts1, 0, sizeof(ts1));
        errno = 0;
        ret = syscall(__NR_clock_gettime, bad_clkid, &ts1);
        if (ret != -1 || errno != EINVAL) {
            fprintf(stderr, "FAIL: clock_gettime(%d) expected -1/EINVAL, got ret=%ld errno=%d (%s)\n",
                    bad_clkid, ret, errno, strerror(errno));
            return 1;
        }

        memset(&zero_ts, 0, sizeof(zero_ts));
        errno = 0;
        ret = syscall(__NR_clock_settime, bad_clkid, &zero_ts);
        if (ret != -1 || errno != EINVAL) {
            fprintf(stderr, "FAIL: clock_settime(%d) expected -1/EINVAL, got ret=%ld errno=%d (%s)\n",
                    bad_clkid, ret, errno, strerror(errno));
            return 1;
        }
    }
    printf("PASS: clock IDs at/beyond CLOCK_AUX + MAX_AUX_CLOCKS (%d..%d) rejected with EINVAL\n",
           CLOCK_AUX + MAX_AUX_CLOCKS, CLOCK_AUX + MAX_AUX_CLOCKS + 2);

    return 0;
}
