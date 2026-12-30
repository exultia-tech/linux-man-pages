// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t sys_clone3(struct clone_args *args, size_t size)
{
    return (pid_t)syscall(SYS_clone3, args, size);
}

static int wait_for_autoreap(pid_t pid, const char *label)
{
    int i;

    for (i = 0; i < 200; i++) {
        pid_t ret = waitpid(pid, NULL, WNOHANG);
        if (ret == -1 && errno == ECHILD)
            return 0;
        if (ret > 0) {
            fprintf(stderr, "FAIL: %s: child %ld became waitable instead of auto-reaping\n",
                    label, (long)pid);
            return -1;
        }
        if (ret == -1 && errno != EINTR) {
            fprintf(stderr, "FAIL: %s: unexpected waitpid error: %d (%s)\n",
                    label, errno, strerror(errno));
            return -1;
        }
        usleep(10000);
    }
    fprintf(stderr, "FAIL: %s: timed out waiting for child %ld to auto-reap\n",
            label, (long)pid);
    return -1;
}

static int poll_pidfd(int pidfd, const char *label)
{
    struct pollfd pfd = { .fd = pidfd, .events = POLLIN, .revents = 0 };
    int ret;

    do {
        ret = poll(&pfd, 1, 5000);
    } while (ret == -1 && errno == EINTR);

    if (ret != 1 || (pfd.revents & POLLIN) == 0) {
        fprintf(stderr, "FAIL: %s: poll(pidfd) returned %d (revents=0x%x, errno=%d)\n",
                label, ret, (unsigned int)pfd.revents, errno);
        return -1;
    }
    return 0;
}

static int test_autoreap_without_pidfd(void)
{
    struct clone_args args;
    pid_t pid;

    memset(&args, 0, sizeof(args));
    args.flags = CLONE_AUTOREAP;
    args.exit_signal = 0;

    fflush(stdout);
    pid = sys_clone3(&args, sizeof(args));
    if (pid < 0) {
        fprintf(stderr, "FAIL: autoreap_without_pidfd: clone3 failed: %d (%s)\n",
                errno, strerror(errno));
        return -1;
    }
    if (pid == 0)
        _exit(0);

    if (wait_for_autoreap(pid, "autoreap_without_pidfd") != 0)
        return -1;

    printf("PASS: CLONE_AUTOREAP without CLONE_PIDFD auto-reaped child (waitpid -> ECHILD)\n");
    return 0;
}

static int test_autoreap_with_pidfd(void)
{
    struct clone_args args;
    int pidfd = -1;
    pid_t pid;

    memset(&args, 0, sizeof(args));
    args.flags = CLONE_AUTOREAP | CLONE_PIDFD;
    args.exit_signal = 0;
    args.pidfd = (uint64_t)(uintptr_t)&pidfd;

    fflush(stdout);
    pid = sys_clone3(&args, sizeof(args));
    if (pid < 0) {
        fprintf(stderr, "FAIL: autoreap_with_pidfd: clone3 failed: %d (%s)\n",
                errno, strerror(errno));
        return -1;
    }
    if (pid == 0)
        _exit(42);

    if (pidfd < 0) {
        fprintf(stderr, "FAIL: autoreap_with_pidfd: invalid pidfd %d\n", pidfd);
        return -1;
    }

    if (poll_pidfd(pidfd, "autoreap_with_pidfd") != 0) {
        close(pidfd);
        return -1;
    }
    close(pidfd);

    if (wait_for_autoreap(pid, "autoreap_with_pidfd") != 0)
        return -1;

    printf("PASS: CLONE_AUTOREAP with CLONE_PIDFD notified via poll() and auto-reaped child\n");
    return 0;
}

static int test_reject_invalid_combinations(void)
{
    struct clone_args args;
    pid_t pid;

    memset(&args, 0, sizeof(args));
    args.flags = CLONE_AUTOREAP;
    args.exit_signal = SIGCHLD;
    pid = sys_clone3(&args, sizeof(args));
    if (pid != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: exit_signal=SIGCHLD expected -1/EINVAL, got %ld/%d\n",
                (long)pid, errno);
        return -1;
    }
    printf("PASS: CLONE_AUTOREAP with nonzero exit_signal rejected with EINVAL\n");

    memset(&args, 0, sizeof(args));
    args.flags = CLONE_AUTOREAP | CLONE_PARENT;
    args.exit_signal = 0;
    pid = sys_clone3(&args, sizeof(args));
    if (pid != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: CLONE_PARENT expected -1/EINVAL, got %ld/%d\n",
                (long)pid, errno);
        return -1;
    }
    printf("PASS: CLONE_AUTOREAP with CLONE_PARENT rejected with EINVAL\n");

    memset(&args, 0, sizeof(args));
    args.flags = CLONE_AUTOREAP | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM;
    args.exit_signal = 0;
    pid = sys_clone3(&args, sizeof(args));
    if (pid != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: CLONE_THREAD expected -1/EINVAL, got %ld/%d\n",
                (long)pid, errno);
        return -1;
    }
    printf("PASS: CLONE_AUTOREAP with CLONE_THREAD rejected with EINVAL\n");

    return 0;
}

static int test_child_parent_rejection_and_non_inheritance(void)
{
    struct clone_args args;
    int pipefd[2];
    int pidfd = -1;
    pid_t pid;
    char status_byte = 0;
    ssize_t n;

    if (pipe(pipefd) != 0) {
        fprintf(stderr, "FAIL: pipe failed: %d (%s)\n", errno, strerror(errno));
        return -1;
    }

    memset(&args, 0, sizeof(args));
    args.flags = CLONE_AUTOREAP | CLONE_PIDFD;
    args.exit_signal = 0;
    args.pidfd = (uint64_t)(uintptr_t)&pidfd;

    fflush(stdout);
    pid = sys_clone3(&args, sizeof(args));
    if (pid < 0) {
        fprintf(stderr, "FAIL: child_behavior: clone3 failed: %d (%s)\n",
                errno, strerror(errno));
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }

    if (pid == 0) {
        struct clone_args gc_args;
        pid_t gc_pid;
        int wstatus = 0;
        char res = 'O';

        close(pipefd[0]);

        memset(&gc_args, 0, sizeof(gc_args));
        gc_args.flags = CLONE_PARENT;
        gc_args.exit_signal = 0;
        gc_pid = sys_clone3(&gc_args, sizeof(gc_args));
        if (gc_pid == 0)
            _exit(0);
        if (gc_pid != -1 || errno != EINVAL)
            res = 'P';

        if (res == 'O') {
            gc_pid = fork();
            if (gc_pid == 0)
                _exit(7);
            if (gc_pid < 0) {
                res = 'F';
            } else {
                pid_t w;
                do {
                    w = waitpid(gc_pid, &wstatus, 0);
                } while (w == -1 && errno == EINTR);
                if (w != gc_pid || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 7)
                    res = 'W';
            }
        }

        if (write(pipefd[1], &res, 1) != 1)
            _exit(2);
        close(pipefd[1]);
        _exit(0);
    }

    close(pipefd[1]);
    do {
        n = read(pipefd[0], &status_byte, 1);
    } while (n == -1 && errno == EINTR);
    close(pipefd[0]);

    if (poll_pidfd(pidfd, "child_behavior") != 0) {
        close(pidfd);
        return -1;
    }
    close(pidfd);

    if (wait_for_autoreap(pid, "child_behavior") != 0)
        return -1;

    if (n != 1 || status_byte != 'O') {
        fprintf(stderr, "FAIL: child_behavior: read=%ld status_byte='%c'\n",
                (long)n, status_byte ? status_byte : '?');
        return -1;
    }

    printf("PASS: CLONE_AUTOREAP child rejects CLONE_PARENT (EINVAL) and does not inherit autoreap to its own children\n");
    return 0;
}

int main(void)
{
    if (test_autoreap_without_pidfd() != 0)
        return EXIT_FAILURE;
    if (test_autoreap_with_pidfd() != 0)
        return EXIT_FAILURE;
    if (test_reject_invalid_combinations() != 0)
        return EXIT_FAILURE;
    if (test_child_parent_rejection_and_non_inheritance() != 0)
        return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
