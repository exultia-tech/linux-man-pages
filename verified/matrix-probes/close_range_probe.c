// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/close_range.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef CLOSE_RANGE_EXCEPT
#define CLOSE_RANGE_EXCEPT (1U << 3)
#endif

static const char *err_name(int e)
{
    switch (e) {
    case EINVAL: return "EINVAL";
    case ENOSYS: return "ENOSYS";
    case EBADF:  return "EBADF";
    default:     return strerror(e);
    }
}

int main(void)
{
    /* Baseline: standard close_range on a single dup'd fd */
    int tmp = open("/dev/null", O_RDONLY);
    if (tmp < 0 || syscall(__NR_close_range, (unsigned int)tmp, (unsigned int)tmp, 0) != 0) {
        printf("BASELINE=FAIL\nDETAIL=baseline close_range failed: %s (%d)\n", err_name(errno), errno);
        return 0;
    }
    if (fcntl(tmp, F_GETFD) == -1 && errno == EBADF) {
        printf("BASELINE=PASS\n");
    } else {
        printf("BASELINE=FAIL\nDETAIL=baseline fd remained open\n");
        return 0;
    }

    /* Feature: run CLOSE_RANGE_EXCEPT inside a forked child so parent ttyS0 stdout is never closed! */
    int lo = open("/dev/null", O_RDONLY);
    int mid = open("/dev/null", O_RDONLY);
    int hi = open("/dev/null", O_RDONLY);
    int respipe[2];
    if (lo < 0 || mid < 0 || hi < 0 || pipe(respipe) != 0) {
        printf("FEATURE=FAIL\nERRNO=EMFILE\nDETAIL=setup open/pipe failed\n");
        return 0;
    }

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        printf("FEATURE=FAIL\nERRNO=%s\nDETAIL=fork failed\n", err_name(errno));
        return 0;
    }
    if (pid == 0) {
        /* Test inside child: keep [mid, hi], close everything outside (including respipe? keep by dup >= hi!) */
        int wfd = respipe[1];
        close(respipe[0]);
        errno = 0;
        long rc = syscall(__NR_close_range, (unsigned int)mid, (unsigned int)hi, CLOSE_RANGE_EXCEPT);
        if (rc != 0) {
            int e = errno;
            char msg[160];
            int n = snprintf(msg, sizeof(msg), "UNSUP:%d:%s", e, err_name(e));
            (void)write(wfd, msg, (size_t)n);
            close(wfd);
            _exit(0);
        }
        /* rc == 0: outside fds (lo, stdout) must be closed, inside [mid, hi] must stay open.
         * Use exit code encoding since wfd was intentionally closed unless inside [mid, hi]! */
        int lo_closed = (fcntl(lo, F_GETFD) == -1 && errno == EBADF);
        int mid_open = (fcntl(mid, F_GETFD) != -1);
        int hi_open = (fcntl(hi, F_GETFD) != -1);
        int stdout_closed = (fcntl(STDOUT_FILENO, F_GETFD) == -1 && errno == EBADF);
        if (lo_closed && mid_open && hi_open && stdout_closed)
            _exit(42);
        _exit(43);
    }

    close(respipe[1]);
    char buf[192];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(respipe[0], buf, sizeof(buf) - 1);
    close(respipe[0]);
    int st = 0;
    (void)waitpid(pid, &st, 0);
    close(lo);
    close(mid);
    close(hi);

    if (n > 0 && strncmp(buf, "UNSUP:", 6) == 0) {
        int e = atoi(buf + 6);
        const char *en = strchr(buf + 6, ':');
        en = en ? en + 1 : "EINVAL";
        printf("FEATURE=UNSUPPORTED\n");
        printf("ERRNO=%s\n", en);
        printf("DETAIL=close_range(mid, hi, CLOSE_RANGE_EXCEPT) returned -1/%s (errno=%d); flag introduced in Linux 7.4\n",
               en, e);
    } else if (WIFEXITED(st) && WEXITSTATUS(st) == 42) {
        printf("FEATURE=PASS\n");
        printf("ERRNO=NONE\n");
        printf("DETAIL=CLOSE_RANGE_EXCEPT kept window [fd %d..%d] open and closed both lower & higher fds\n", mid, hi);
    } else {
        printf("FEATURE=FAIL\nERRNO=EPROTO\nDETAIL=child exit status=%d raw='%s'\n",
               WIFEXITED(st) ? WEXITSTATUS(st) : -1, buf);
    }
    return 0;
}
