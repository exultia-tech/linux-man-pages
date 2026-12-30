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
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_einval(const char *label, unsigned long a2, unsigned long a3,
                        unsigned long a4, unsigned long a5) {
    errno = 0;
    if (prctl(PR_RSEQ_SLICE_EXTENSION, a2, a3, a4, a5) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: %s expected EINVAL, got errno=%d (%s)\n",
                label, errno, strerror(errno));
        return 1;
    }
    printf("PASS: %s rejected with EINVAL\n", label);
    return 0;
}

int main(void) {
    int val;
    pid_t pid;
    int status = 0;

    if (check_einval("arg4!=0", PR_RSEQ_SLICE_EXTENSION_GET, 0, 1, 0) != 0)
        return 1;
    if (check_einval("arg5!=0", PR_RSEQ_SLICE_EXTENSION_GET, 0, 0, 1) != 0)
        return 1;
    if (check_einval("GET arg3!=0", PR_RSEQ_SLICE_EXTENSION_GET, 1, 0, 0) != 0)
        return 1;
    if (check_einval("invalid op", 99, 0, 0, 0) != 0)
        return 1;
    if (check_einval("SET invalid flag", PR_RSEQ_SLICE_EXTENSION_SET, 0xff, 0, 0) != 0)
        return 1;

    val = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_GET, 0, 0, 0);
    if (val != 0) {
        fprintf(stderr, "FAIL: initial GET expected 0, got %d (errno=%d)\n", val, errno);
        return 1;
    }
    printf("PASS: initial PR_RSEQ_SLICE_EXTENSION_GET returned 0\n");

    /* Spawn a child, unregister static glibc's rseq area, and assert ENXIO on SET. */
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
        return 1;
    }
    if (pid == 0) {
        /* Unregister glibc's rseq registration if present (best-effort probe via known __rseq_offset). */
        extern ptrdiff_t __rseq_offset __attribute__((weak));
        extern unsigned int __rseq_size __attribute__((weak));
        if (&__rseq_offset && &__rseq_size && __rseq_size >= 32) {
            void *tp = __builtin_thread_pointer();
            void *rseq_ptr = (char *)tp + __rseq_offset;
            long ur = syscall(__NR_rseq, rseq_ptr, __rseq_size, RSEQ_FLAG_UNREGISTER, 0x53053053);
            if (ur != 0 && errno != EINVAL) {
                fprintf(stderr, "FAIL: child rseq unregister failed: errno=%d (%s)\n", errno, strerror(errno));
                _exit(3);
            }
        }
        errno = 0;
        if (prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
                  PR_RSEQ_SLICE_EXT_ENABLE, 0, 0) != -1 || errno != ENXIO) {
            fprintf(stderr, "FAIL: SET without rseq expected ENXIO, got errno=%d (%s)\n",
                    errno, strerror(errno));
            _exit(2);
        }
        printf("PASS: SET without registered rseq rejected with ENXIO\n");
        fflush(stdout);
        _exit(0);
    }

    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child failed (status=0x%x)\n", status);
        return 1;
    }
    return 0;
}
