// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_AUTOREAP
#define CLONE_AUTOREAP (1ULL << 32)
#endif

static const char *err_name(int e)
{
    switch (e) {
    case EINVAL: return "EINVAL";
    case ENOSYS: return "ENOSYS";
    case ECHILD: return "ECHILD";
    case EPERM:  return "EPERM";
    default:     return strerror(e);
    }
}

static long sys_clone3(struct clone_args *args, size_t size)
{
    return syscall(SYS_clone3, args, size);
}

int main(void)
{
    struct clone_args args;

    /* Baseline: standard clone3 with exit_signal = SIGCHLD */
    memset(&args, 0, sizeof(args));
    args.exit_signal = SIGCHLD;
    fflush(stdout);
    long bpid = sys_clone3(&args, sizeof(args));
    if (bpid == 0)
        _exit(0);
    if (bpid > 0) {
        int st = 0;
        (void)waitpid((pid_t)bpid, &st, 0);
        printf("BASELINE=PASS\n");
    } else {
        printf("BASELINE=FAIL\nDETAIL=baseline clone3 failed: %s (%d)\n", err_name(errno), errno);
        return 0;
    }

    /* Feature: clone3 with CLONE_AUTOREAP (Linux 7.1+) */
    memset(&args, 0, sizeof(args));
    args.flags = CLONE_AUTOREAP;
    args.exit_signal = 0;
    fflush(stdout);
    errno = 0;
    long pid = sys_clone3(&args, sizeof(args));
    if (pid == 0)
        _exit(0);
    if (pid < 0) {
        int e = errno;
        printf("FEATURE=UNSUPPORTED\n");
        printf("ERRNO=%s\n", err_name(e));
        printf("DETAIL=clone3(CLONE_AUTOREAP) returned -1/%s (errno=%d); flag introduced in Linux 7.1\n",
               err_name(e), e);
        return 0;
    }

    int reaped = 0;
    for (int i = 0; i < 200; i++) {
        errno = 0;
        pid_t w = waitpid((pid_t)pid, NULL, WNOHANG);
        if (w == -1 && errno == ECHILD) {
            reaped = 1;
            break;
        }
        if (w > 0) {
            printf("FEATURE=FAIL\nERRNO=NONE\nDETAIL=child %ld remained waitable instead of auto-reaping\n", pid);
            return 0;
        }
        usleep(10000);
    }
    if (reaped) {
        printf("FEATURE=PASS\n");
        printf("ERRNO=NONE\n");
        printf("DETAIL=clone3(CLONE_AUTOREAP) spawned child %ld which auto-reaped (waitpid -> ECHILD)\n", pid);
    } else {
        printf("FEATURE=FAIL\nERRNO=ETIMEDOUT\nDETAIL=timed out waiting for auto-reap\n");
    }
    return 0;
}
