// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/close_range.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLOSE_RANGE_EXCEPT
#error "CLOSE_RANGE_EXCEPT must be defined by <linux/close_range.h>"
#endif

enum {
    NFDS = 16,
};

struct unshare_ctx {
    const int *fds;
    int        count;
    int        keep_lo_idx;
    int        keep_hi_idx;
    int        stderr_was_open;
};

static unsigned char child_stack[65536] __attribute__((aligned(16)));

static int
sys_close_range(unsigned int first, unsigned int last, unsigned int flags)
{
    return (int)syscall(__NR_close_range, first, last, flags);
}

static int
unshare_child_fn(void *arg)
{
    const struct unshare_ctx *ctx = (const struct unshare_ctx *)arg;
    unsigned int lo = (unsigned int)ctx->fds[ctx->keep_lo_idx];
    unsigned int hi = (unsigned int)ctx->fds[ctx->keep_hi_idx];
    int ret;
    int i;

    ret = sys_close_range(lo, hi, CLOSE_RANGE_UNSHARE | CLOSE_RANGE_EXCEPT);
    if (ret != 0)
        return 10;

    for (i = 0; i < ctx->count; i++) {
        int kept = (i >= ctx->keep_lo_idx && i <= ctx->keep_hi_idx);
        int flags = fcntl(ctx->fds[i], F_GETFD);

        if (kept) {
            if (flags == -1)
                return 11;
        } else {
            if (flags != -1 || errno != EBADF)
                return 12;
        }
    }

    if (ctx->stderr_was_open) {
        if (fcntl(STDERR_FILENO, F_GETFD) != -1 || errno != EBADF)
            return 13;
    }

    return 0;
}

int
main(void)
{
    int fds[NFDS];
    int i;
    int ret;
    int status;
    int stderr_was_open;
    pid_t pid;
    struct unshare_ctx ctx;

    stderr_was_open = (fcntl(STDERR_FILENO, F_GETFD) != -1);

    for (i = 0; i < NFDS; i++) {
        fds[i] = open("/dev/null", O_RDONLY);
        if (fds[i] < 0) {
            fprintf(stderr, "FAIL: open(/dev/null) #%d failed: errno=%d\n", i, errno);
            return 1;
        }
    }

    /* 1. Negative path: first > last must fail with EINVAL even with CLOSE_RANGE_EXCEPT. */
    errno = 0;
    ret = sys_close_range((unsigned int)fds[10], (unsigned int)fds[5], CLOSE_RANGE_EXCEPT);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected -1/EINVAL for first > last, got ret=%d errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: close_range(first > last, CLOSE_RANGE_EXCEPT) rejected with EINVAL\n");

    /* 2. Negative path: unknown flag bit must fail with EINVAL. */
    errno = 0;
    ret = sys_close_range(0, UINT_MAX, CLOSE_RANGE_EXCEPT | (1U << 31));
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected -1/EINVAL for invalid flag, got ret=%d errno=%d\n",
                ret, errno);
        return 1;
    }
    printf("PASS: close_range with invalid flag bit rejected with EINVAL\n");

    /* 3. Positive path: [0, UINT_MAX] keeps everything open. */
    ret = sys_close_range(0, UINT_MAX, CLOSE_RANGE_EXCEPT);
    if (ret != 0) {
        fprintf(stderr, "FAIL: close_range(0, UINT_MAX, CLOSE_RANGE_EXCEPT) failed: errno=%d\n",
                errno);
        return 1;
    }
    for (i = 0; i < NFDS; i++) {
        if (fcntl(fds[i], F_GETFD) == -1) {
            fprintf(stderr, "FAIL: fd %d unexpectedly closed by [0, UINT_MAX]\n", fds[i]);
            return 1;
        }
    }
    printf("PASS: close_range(0, UINT_MAX, CLOSE_RANGE_EXCEPT) kept all fds open\n");

    /* 4. Positive path: CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_EXCEPT on middle window. */
    for (i = 0; i < NFDS; i++) {
        if (fcntl(fds[i], F_SETFD, 0) != 0) {
            fprintf(stderr, "FAIL: F_SETFD(0) failed on fd %d: errno=%d\n", fds[i], errno);
            return 1;
        }
    }
    ret = sys_close_range((unsigned int)fds[4], (unsigned int)fds[8],
                          CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_EXCEPT);
    if (ret != 0) {
        fprintf(stderr, "FAIL: CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_EXCEPT failed: errno=%d\n",
                errno);
        return 1;
    }
    for (i = 0; i < NFDS; i++) {
        int inside = (i >= 4 && i <= 8);
        int fl = fcntl(fds[i], F_GETFD);

        if (fl == -1) {
            fprintf(stderr, "FAIL: fd %d unexpectedly closed with CLOSE_RANGE_CLOEXEC\n", fds[i]);
            return 1;
        }
        if ((fl & FD_CLOEXEC) != (inside ? 0 : FD_CLOEXEC)) {
            fprintf(stderr, "FAIL: fd %d (idx %d) unexpected FD_CLOEXEC state: 0x%x\n",
                    fds[i], i, fl);
            return 1;
        }
    }
    if (stderr_was_open) {
        int fl = fcntl(STDERR_FILENO, F_GETFD);
        if (fl == -1 || (fl & FD_CLOEXEC) != FD_CLOEXEC) {
            fprintf(stderr, "FAIL: stderr did not receive FD_CLOEXEC\n");
            return 1;
        }
        (void)fcntl(STDERR_FILENO, F_SETFD, 0);
    }
    (void)fcntl(STDIN_FILENO, F_SETFD, 0);
    (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
    printf("PASS: CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_EXCEPT marked only fds outside window\n");

    /* 5. Positive path: closing everything above fds[10] while keeping [0, fds[10]]. */
    ret = sys_close_range(0, (unsigned int)fds[10], CLOSE_RANGE_EXCEPT);
    if (ret != 0) {
        fprintf(stderr, "FAIL: close_range(0, fds[10], CLOSE_RANGE_EXCEPT) failed: errno=%d\n",
                errno);
        return 1;
    }
    for (i = 0; i < NFDS; i++) {
        int fl = fcntl(fds[i], F_GETFD);
        if (i <= 10) {
            if (fl == -1) {
                fprintf(stderr, "FAIL: fd %d (idx %d) unexpectedly closed\n", fds[i], i);
                return 1;
            }
        } else {
            if (fl != -1 || errno != EBADF) {
                fprintf(stderr, "FAIL: fd %d (idx %d) still open after CLOSE_RANGE_EXCEPT\n",
                        fds[i], i);
                return 1;
            }
        }
    }
    printf("PASS: close_range(0, fds[10], CLOSE_RANGE_EXCEPT) closed only fds above window\n");

    /* 6. Positive path: closing outside middle window [fds[3], fds[6]] in a forked child. */
    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork() failed: errno=%d\n", errno);
        return 1;
    }
    if (pid == 0) {
        if (sys_close_range((unsigned int)fds[3], (unsigned int)fds[6], CLOSE_RANGE_EXCEPT) != 0)
            _exit(20);
        for (i = 0; i <= 10; i++) {
            int kept = (i >= 3 && i <= 6);
            int fl = fcntl(fds[i], F_GETFD);
            if (kept) {
                if (fl == -1)
                    _exit(21);
            } else {
                if (fl != -1 || errno != EBADF)
                    _exit(22);
            }
        }
        if (stderr_was_open && (fcntl(STDERR_FILENO, F_GETFD) != -1 || errno != EBADF))
            _exit(23);
        _exit(0);
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: fork child failed (status=0x%x)\n", status);
        return 1;
    }
    printf("PASS: close_range(lo, hi, CLOSE_RANGE_EXCEPT) closed both below and above window\n");

    /* 7. Positive path: CLOSE_RANGE_UNSHARE | CLOSE_RANGE_EXCEPT with shared CLONE_FILES. */
    ctx.fds = fds;
    ctx.count = 11;
    ctx.keep_lo_idx = 3;
    ctx.keep_hi_idx = 6;
    ctx.stderr_was_open = stderr_was_open;

    fflush(stdout);
    fflush(stderr);
    pid = clone(unshare_child_fn, child_stack + sizeof(child_stack),
                CLONE_FILES | CLONE_VM | CLONE_VFORK | SIGCHLD, &ctx);
    if (pid < 0) {
        fprintf(stderr, "FAIL: clone() failed: errno=%d\n", errno);
        return 1;
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: clone child failed (status=0x%x)\n", status);
        return 1;
    }
    for (i = 0; i <= 10; i++) {
        if (fcntl(fds[i], F_GETFD) == -1) {
            fprintf(stderr, "FAIL: parent fd %d closed despite CLOSE_RANGE_UNSHARE\n", fds[i]);
            return 1;
        }
    }
    if (stderr_was_open && fcntl(STDERR_FILENO, F_GETFD) == -1) {
        fprintf(stderr, "FAIL: parent stderr closed despite CLOSE_RANGE_UNSHARE\n");
        return 1;
    }
    printf("PASS: CLOSE_RANGE_UNSHARE | CLOSE_RANGE_EXCEPT isolated child without affecting parent\n");

    for (i = 0; i <= 10; i++)
        (void)close(fds[i]);

    printf("PASS: all CLOSE_RANGE_EXCEPT verification checks passed\n");
    return 0;
}
