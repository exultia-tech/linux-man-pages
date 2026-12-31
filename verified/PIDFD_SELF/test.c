// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/pidfd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t got_sig;
static volatile sig_atomic_t got_signo;
static volatile sig_atomic_t got_code;
static volatile sig_atomic_t got_val;

static void usr1_handler(int signo, siginfo_t *info, void *ucontext)
{
    (void)ucontext;
    got_signo = signo;
    if (info) {
        got_code = info->si_code;
        got_val = info->si_value.sival_int;
    }
    got_sig++;
}

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int sys_pidfd_send_signal(int pidfd, int sig, siginfo_t *info,
                                 unsigned int flags)
{
    return (int)syscall(__NR_pidfd_send_signal, pidfd, sig, info, flags);
}

static ssize_t sys_process_madvise(int pidfd, const struct iovec *iovec,
                                   size_t vlen, int advice,
                                   unsigned int flags)
{
    return (ssize_t)syscall(__NR_process_madvise, pidfd, iovec, vlen,
                            advice, flags);
}

int main(void)
{
    int ret = 1;
    void *buf = MAP_FAILED;
    void *noaccess = MAP_FAILED;
    long ps;
    size_t page_size;
    struct sigaction sa;
    siginfo_t info;
    struct iovec iov;
    struct iovec zero_iov;
    ssize_t advised;
    pid_t child;
    int status;
    struct rlimit old_rl, zero_rl;
    int fd, saved_errno;

    /* 1. Verify sentinel constant aliases and invariants. */
    if (PIDFD_SELF != PIDFD_SELF_THREAD ||
        PIDFD_SELF_PROCESS != PIDFD_SELF_THREAD_GROUP ||
        PIDFD_SELF >= 0 || PIDFD_SELF_PROCESS >= 0 ||
        PIDFD_SELF == PIDFD_SELF_PROCESS) {
        fprintf(stderr, "FAIL: unexpected sentinel constants PIDFD_SELF=%d PIDFD_SELF_PROCESS=%d\n",
                PIDFD_SELF, PIDFD_SELF_PROCESS);
        return 1;
    }
    printf("PASS: PIDFD_SELF (%d) == PIDFD_SELF_THREAD and PIDFD_SELF_PROCESS (%d) == PIDFD_SELF_THREAD_GROUP\n",
           PIDFD_SELF, PIDFD_SELF_PROCESS);

    /* 2. Positive pidfd_send_signal() tests with PIDFD_SELF and PIDFD_SELF_PROCESS. */
    if (sys_pidfd_send_signal(PIDFD_SELF, 0, NULL, 0) != 0) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, 0) failed: %s\n",
                strerror(errno));
        return 1;
    }
    if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, 0) != 0) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, 0) failed: %s\n",
                strerror(errno));
        return 1;
    }
    if (sys_pidfd_send_signal(PIDFD_SELF, 0, NULL, PIDFD_SIGNAL_THREAD) != 0 ||
        sys_pidfd_send_signal(PIDFD_SELF, 0, NULL, PIDFD_SIGNAL_THREAD_GROUP) != 0) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, 0) with scope flag failed: %s\n",
                strerror(errno));
        return 1;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = usr1_handler;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        fprintf(stderr, "FAIL: sigaction(SIGUSR1) failed: %s\n", strerror(errno));
        return 1;
    }

    got_sig = 0;
    got_signo = 0;
    got_code = 0;
    got_val = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, SIGUSR1, NULL, 0) != 0 ||
        got_sig != 1 || got_signo != SIGUSR1) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, SIGUSR1, NULL) failed\n");
        return 1;
    }

    memset(&info, 0, sizeof(info));
    info.si_signo = SIGUSR1;
    info.si_code = SI_QUEUE;
    info.si_pid = getpid();
    info.si_uid = getuid();
    info.si_value.sival_int = 42;
    got_sig = 0;
    got_signo = 0;
    got_code = 0;
    got_val = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, SIGUSR1, &info, 0) != 0 ||
        got_sig != 1 || got_signo != SIGUSR1 ||
        got_code != SI_QUEUE || got_val != 42) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, SIGUSR1, SI_QUEUE) failed\n");
        return 1;
    }

    info.si_code = SI_TKILL;
    got_sig = 0;
    got_signo = 0;
    got_code = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, SIGUSR1, &info, 0) != 0 ||
        got_sig != 1 || got_signo != SIGUSR1 || got_code != SI_TKILL) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, SIGUSR1, SI_TKILL) failed\n");
        return 1;
    }

    got_sig = 0;
    got_signo = 0;
    got_code = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, SIGUSR1, &info,
                              PIDFD_SIGNAL_THREAD_GROUP) != 0 ||
        got_sig != 1 || got_signo != SIGUSR1 || got_code != SI_TKILL) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, SIGUSR1, SI_TKILL, THREAD_GROUP) failed\n");
        return 1;
    }

    got_sig = 0;
    got_signo = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, NULL, 0) != 0 ||
        got_sig != 1 || got_signo != SIGUSR1) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1) failed\n");
        return 1;
    }
    printf("PASS: pidfd_send_signal positive delivery verified for PIDFD_SELF and PIDFD_SELF_PROCESS\n");

    /* 3. Positive process_madvise() tests with PIDFD_SELF and PIDFD_SELF_PROCESS. */
    ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", ps);
        return 1;
    }
    page_size = (size_t)ps;

    buf = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap buf failed: %s\n", strerror(errno));
        return 1;
    }
    iov.iov_base = buf;
    iov.iov_len = page_size;

    advised = sys_process_madvise(PIDFD_SELF, &iov, 1, MADV_WILLNEED, 0);
    if (advised != (ssize_t)page_size) {
        fprintf(stderr, "FAIL: process_madvise(PIDFD_SELF) returned %zd (errno=%d)\n",
                advised, errno);
        goto cleanup;
    }
    advised = sys_process_madvise(PIDFD_SELF_PROCESS, &iov, 1, MADV_WILLNEED, 0);
    if (advised != (ssize_t)page_size) {
        fprintf(stderr, "FAIL: process_madvise(PIDFD_SELF_PROCESS) returned %zd (errno=%d)\n",
                advised, errno);
        goto cleanup;
    }
    printf("PASS: process_madvise(PIDFD_SELF / PIDFD_SELF_PROCESS) advised %zu bytes\n",
           page_size);

    /* 4. EINVAL tests. */
    errno = 0;
    fd = sys_pidfd_open(PIDFD_SELF, 0);
    if (fd != -1 || errno != EINVAL) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "FAIL: pidfd_open(PIDFD_SELF, 0) expected EINVAL, got fd=%d errno=%d\n",
                fd, errno);
        goto cleanup;
    }
    errno = 0;
    fd = sys_pidfd_open(PIDFD_SELF_PROCESS, 0);
    if (fd != -1 || errno != EINVAL) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "FAIL: pidfd_open(PIDFD_SELF_PROCESS, 0) expected EINVAL, got fd=%d errno=%d\n",
                fd, errno);
        goto cleanup;
    }
    errno = 0;
    fd = sys_pidfd_open(getpid(), ~0U);
    if (fd != -1 || errno != EINVAL) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "FAIL: pidfd_open(getpid(), ~0U) expected EINVAL, got fd=%d errno=%d\n",
                fd, errno);
        goto cleanup;
    }
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, 0, NULL, ~0U) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: pidfd_send_signal unknown flags expected EINVAL, got errno=%d\n",
                errno);
        goto cleanup;
    }
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, 0, NULL,
                              PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_THREAD_GROUP) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: pidfd_send_signal multiple scope flags expected EINVAL, got errno=%d\n",
                errno);
        goto cleanup;
    }
    memset(&info, 0, sizeof(info));
    info.si_signo = SIGUSR2;
    info.si_code = SI_QUEUE;
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, SIGUSR1, &info, 0) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: pidfd_send_signal mismatched si_signo expected EINVAL, got errno=%d\n",
                errno);
        goto cleanup;
    }
    errno = 0;
    if (sys_process_madvise(PIDFD_SELF, &iov, 1, -1, 0) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: process_madvise invalid advice expected EINVAL, got errno=%d\n",
                errno);
        goto cleanup;
    }
    zero_iov.iov_base = buf;
    zero_iov.iov_len = 0;
    errno = 0;
    if (sys_process_madvise(PIDFD_SELF, &zero_iov, 1, -1, 0) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: process_madvise zero-length invalid advice expected EINVAL, got errno=%d\n",
                errno);
        goto cleanup;
    }
    printf("PASS: EINVAL verified for pidfd_open(PIDFD_SELF), pidfd_send_signal, and process_madvise\n");

    /* 5. EBADF tests for unrecognized negative sentinel values. */
    errno = 0;
    if (sys_pidfd_send_signal(-12345, 0, NULL, 0) != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: pidfd_send_signal(-12345) expected EBADF, got errno=%d\n",
                errno);
        goto cleanup;
    }
    errno = 0;
    if (sys_process_madvise(-12345, &iov, 1, MADV_WILLNEED, 0) != -1 ||
        errno != EBADF) {
        fprintf(stderr, "FAIL: process_madvise(-12345) expected EBADF, got errno=%d\n",
                errno);
        goto cleanup;
    }
    printf("PASS: EBADF verified for unrecognized negative sentinel values\n");

    /* 6. EFAULT test for invalid non-NULL info pointer. */
    noaccess = mmap(NULL, page_size, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (noaccess == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap PROT_NONE failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, 0, (siginfo_t *)noaccess, 0) != -1 ||
        errno != EFAULT) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, PROT_NONE) expected EFAULT, got errno=%d\n",
                errno);
        goto cleanup;
    }
    printf("PASS: EFAULT verified for invalid non-NULL info pointer with PIDFD_SELF\n");

    /* 7. EPERM test for PIDFD_SELF with PIDFD_SIGNAL_PROCESS_GROUP and si_code SI_TKILL / >= 0. */
    memset(&info, 0, sizeof(info));
    info.si_signo = 0;
    info.si_code = SI_TKILL;
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, 0, &info,
                              PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
        errno != EPERM) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, SI_TKILL, PGID) expected EPERM, got errno=%d\n",
                errno);
        goto cleanup;
    }
    info.si_code = 0;
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF, 0, &info,
                              PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
        errno != EPERM) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF, si_code=0, PGID) expected EPERM, got errno=%d\n",
                errno);
        goto cleanup;
    }
    printf("PASS: EPERM verified for PIDFD_SELF with PIDFD_SIGNAL_PROCESS_GROUP and restricted si_code\n");

    /* 8. ESRCH test (non-pgrp-leader PIDFD_SIGNAL_PROCESS_GROUP and reaped pidfd_open). */
    fflush(stdout);
    fflush(stderr);
    child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if (child == 0) {
        if (getpid() == getpgrp())
            _exit(2);
        errno = 0;
        if (sys_pidfd_send_signal(PIDFD_SELF, 0, NULL,
                                  PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
            errno != ESRCH)
            _exit(3);
        if (setpgid(0, 0) != 0)
            _exit(4);
        if (sys_pidfd_send_signal(PIDFD_SELF, 0, NULL,
                                  PIDFD_SIGNAL_PROCESS_GROUP) != 0)
            _exit(5);
        _exit(0);
    }
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
            goto cleanup;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child process failed with status=0x%x (exit=%d)\n",
                status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        goto cleanup;
    }
    errno = 0;
    fd = sys_pidfd_open(child, 0);
    if (fd != -1 || errno != ESRCH) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "FAIL: pidfd_open(reaped_child) expected ESRCH, got fd=%d errno=%d\n",
                fd, errno);
        goto cleanup;
    }
    printf("PASS: ESRCH verified for PIDFD_SELF with PIDFD_SIGNAL_PROCESS_GROUP and reaped pidfd_open\n");

    /* 9. EMFILE test for pidfd_open() when RLIMIT_NOFILE is reached. */
    if (getrlimit(RLIMIT_NOFILE, &old_rl) != 0) {
        fprintf(stderr, "FAIL: getrlimit(RLIMIT_NOFILE) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    zero_rl.rlim_cur = 0;
    zero_rl.rlim_max = old_rl.rlim_max;
    if (setrlimit(RLIMIT_NOFILE, &zero_rl) != 0) {
        fprintf(stderr, "FAIL: setrlimit(RLIMIT_NOFILE=0) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    fd = sys_pidfd_open(getpid(), 0);
    saved_errno = errno;
    if (setrlimit(RLIMIT_NOFILE, &old_rl) != 0) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "FAIL: restore setrlimit(RLIMIT_NOFILE) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if (fd != -1 || saved_errno != EMFILE) {
        if (fd >= 0)
            close(fd);
        fprintf(stderr, "FAIL: pidfd_open under RLIMIT_NOFILE=0 expected EMFILE, got fd=%d errno=%d\n",
                fd, saved_errno);
        goto cleanup;
    }
    fd = sys_pidfd_open(getpid(), 0);
    if (fd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(getpid(), 0) after RLIMIT_NOFILE restore failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    close(fd);
    printf("PASS: EMFILE verified for pidfd_open when RLIMIT_NOFILE is reached\n");

    ret = 0;

cleanup:
    if (noaccess != MAP_FAILED)
        munmap(noaccess, page_size);
    if (buf != MAP_FAILED)
        munmap(buf, page_size);
    return ret;
}
