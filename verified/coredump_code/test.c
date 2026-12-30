// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/pidfd.h>

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

#define SOCK_PATH "/tmp/coredump.sock"
#define CORE_PATTERN "@/tmp/coredump.sock\n"

_Static_assert(PIDFD_INFO_SIZE_VER3 == 88, "PIDFD_INFO_SIZE_VER3 must be 88");
_Static_assert(sizeof(struct pidfd_info) >= (size_t)PIDFD_INFO_SIZE_VER3,
               "struct pidfd_info smaller than PIDFD_INFO_SIZE_VER3");

static int open_pidfd(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int read_core_pattern(char *buf, size_t size)
{
    int fd;
    ssize_t n;

    fd = (int)syscall(__NR_openat, AT_FDCWD, "/proc/sys/kernel/core_pattern",
                      O_RDONLY, 0);
    if (fd < 0)
        return -1;
    n = read(fd, buf, size - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = '\0';
    return 0;
}

static int write_core_pattern(const char *pattern)
{
    int fd;
    size_t len = strlen(pattern);
    ssize_t n;

    fd = (int)syscall(__NR_openat, AT_FDCWD, "/proc/sys/kernel/core_pattern",
                      O_WRONLY, 0);
    if (fd < 0)
        return -1;
    n = write(fd, pattern, len);
    close(fd);
    if (n != (ssize_t)len)
        return -1;
    return 0;
}

static int run_coredump_case(int srv_fd, int trigger_accerr,
                             __u32 expected_code, const char *label)
{
    int sync_fd[2];
    pid_t child;
    int child_pidfd = -1;
    int conn_fd = -1;
    struct pollfd pfd;
    struct pidfd_info info;
    int status = 0;
    char ch = 'x';
    int ret = -1;

    if (pipe(sync_fd) != 0) {
        fprintf(stderr, "FAIL [%s]: pipe: %s\n", label, strerror(errno));
        return -1;
    }

    child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL [%s]: fork: %s\n", label, strerror(errno));
        close(sync_fd[0]);
        close(sync_fd[1]);
        return -1;
    }

    if (child == 0) {
        void *page;
        char c;

        close(srv_fd);
        close(sync_fd[1]);

        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0)
            _exit(90);

        if (trigger_accerr) {
            page = mmap(NULL, 4096, PROT_READ,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (page == MAP_FAILED)
                _exit(91);
        } else {
            page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (page == MAP_FAILED)
                _exit(92);
            if (munmap(page, 4096) != 0)
                _exit(93);
        }

        if (read(sync_fd[0], &c, 1) != 1)
            _exit(94);
        close(sync_fd[0]);

        *(volatile char *)page = 1;
        _exit(95);
    }

    close(sync_fd[0]);

    child_pidfd = open_pidfd(child, 0);
    if (child_pidfd < 0) {
        fprintf(stderr, "FAIL [%s]: pidfd_open(%ld): %s\n",
                label, (long)child, strerror(errno));
        close(sync_fd[1]);
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
        return -1;
    }

    if (write(sync_fd[1], &ch, 1) != 1) {
        fprintf(stderr, "FAIL [%s]: write sync pipe: %s\n",
                label, strerror(errno));
        close(sync_fd[1]);
        goto out;
    }
    close(sync_fd[1]);

    pfd.fd = srv_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 5000) <= 0 || !(pfd.revents & POLLIN)) {
        fprintf(stderr,
                "FAIL [%s]: timed out waiting for coredump socket (revents=%#x)\n",
                label, (unsigned int)pfd.revents);
        goto out;
    }

    conn_fd = accept(srv_fd, NULL, NULL);
    if (conn_fd < 0) {
        fprintf(stderr, "FAIL [%s]: accept: %s\n", label, strerror(errno));
        goto out;
    }
    close(conn_fd);
    conn_fd = -1;

    pfd.fd = child_pidfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 5000) <= 0 || !(pfd.revents & POLLIN)) {
        fprintf(stderr,
                "FAIL [%s]: timed out waiting for child exit (revents=%#x)\n",
                label, (unsigned int)pfd.revents);
        goto out;
    }

    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP;
    if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL [%s]: ioctl(PIDFD_GET_INFO): %s\n",
                label, strerror(errno));
        goto out;
    }

    if (!(info.mask & PIDFD_INFO_COREDUMP)) {
        fprintf(stderr, "FAIL [%s]: PIDFD_INFO_COREDUMP not set in mask (%#llx)\n",
                label, (unsigned long long)info.mask);
        goto out;
    }
    if (!(info.coredump_mask & PIDFD_COREDUMPED)) {
        fprintf(stderr,
                "FAIL [%s]: PIDFD_COREDUMPED not set in coredump_mask (%#x)\n",
                label, (unsigned int)info.coredump_mask);
        goto out;
    }
    if (!(info.mask & PIDFD_INFO_COREDUMP_SIGNAL)) {
        fprintf(stderr,
                "FAIL [%s]: PIDFD_INFO_COREDUMP_SIGNAL not set in mask (%#llx)\n",
                label, (unsigned long long)info.mask);
        goto out;
    }
    if (info.coredump_signal != (__u32)SIGSEGV) {
        fprintf(stderr, "FAIL [%s]: coredump_signal=%u, expected SIGSEGV=%u\n",
                label, (unsigned int)info.coredump_signal,
                (unsigned int)SIGSEGV);
        goto out;
    }
    if (!(info.mask & PIDFD_INFO_COREDUMP_CODE)) {
        fprintf(stderr,
                "FAIL [%s]: PIDFD_INFO_COREDUMP_CODE not set in mask (%#llx)\n",
                label, (unsigned long long)info.mask);
        goto out;
    }
    if (info.coredump_code != expected_code) {
        fprintf(stderr, "FAIL [%s]: coredump_code=%u, expected=%u\n",
                label, (unsigned int)info.coredump_code,
                (unsigned int)expected_code);
        goto out;
    }

    if (waitpid(child, &status, 0) != child) {
        fprintf(stderr, "FAIL [%s]: waitpid: %s\n", label, strerror(errno));
        goto out_no_wait;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fprintf(stderr, "FAIL [%s]: unexpected wait status %#x\n",
                label, (unsigned int)status);
        goto out_no_wait;
    }

    printf("PASS [%s]: coredump_signal=%u coredump_code=%u\n",
           label, (unsigned int)info.coredump_signal,
           (unsigned int)info.coredump_code);
    ret = 0;
    goto out_no_wait;

out:
    kill(child, SIGKILL);
    waitpid(child, &status, 0);
out_no_wait:
    if (conn_fd >= 0)
        close(conn_fd);
    if (child_pidfd >= 0)
        close(child_pidfd);
    return ret;
}

int main(void)
{
    int self_pidfd = -1;
    int srv_fd = -1;
    int have_orig_pattern = 0;
    char orig_pattern[256];
    struct pidfd_info info;
    struct sockaddr_un addr;
    struct rlimit rl;
    void *prot_none_page = MAP_FAILED;
    unsigned int cmd_ver0;
    unsigned int cmd_small;
    int rc = 1;

    self_pidfd = open_pidfd(getpid(), 0);
    if (self_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(self): %s\n", strerror(errno));
        return 1;
    }

    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_SUPPORTED_MASK | PIDFD_INFO_COREDUMP;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO, supported_mask): %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (!(info.mask & PIDFD_INFO_SUPPORTED_MASK) ||
        !(info.supported_mask & PIDFD_INFO_COREDUMP_CODE)) {
        fprintf(stderr,
                "FAIL: PIDFD_INFO_COREDUMP_CODE not in supported_mask (%#llx)\n",
                (unsigned long long)info.supported_mask);
        goto cleanup;
    }
    if (info.mask & PIDFD_INFO_COREDUMP_CODE) {
        fprintf(stderr,
                "FAIL: PIDFD_INFO_COREDUMP_CODE unexpectedly set for live task\n");
        goto cleanup;
    }
    printf("PASS: supported_mask includes PIDFD_INFO_COREDUMP_CODE (%#llx)\n",
           (unsigned long long)info.supported_mask);

    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    info.coredump_mask = 0xdeadbeefU;
    info.coredump_signal = 0xdeadbeefU;
    info.coredump_code = 0xdeadbeefU;
    info.supported_mask = 0xdeadbeefdeadbeefULL;
    cmd_ver0 = _IOC(_IOC_READ | _IOC_WRITE, PIDFS_IOCTL_MAGIC, 11,
                    PIDFD_INFO_SIZE_VER0);
    if (ioctl(self_pidfd, cmd_ver0, &info) != 0) {
        fprintf(stderr, "FAIL: ioctl(VER0): %s\n", strerror(errno));
        goto cleanup;
    }
    if ((info.mask & (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL |
                      PIDFD_INFO_COREDUMP_CODE | PIDFD_INFO_SUPPORTED_MASK)) ||
        info.coredump_code != 0xdeadbeefU ||
        info.supported_mask != 0xdeadbeefdeadbeefULL) {
        fprintf(stderr,
                "FAIL: VER0 ioctl reported or modified out-of-range fields\n");
        goto cleanup;
    }
    printf("PASS: VER0 ioctl leaves coredump_code untouched and unreported\n");

    errno = 0;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: NULL arg expected EINVAL, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: NULL arg returns EINVAL\n");

    prot_none_page = mmap(NULL, 4096, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (prot_none_page == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE): %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, prot_none_page) != -1 ||
        errno != EFAULT) {
        fprintf(stderr, "FAIL: PROT_NONE arg expected EFAULT, got errno=%d\n",
                errno);
        goto cleanup;
    }
    munmap(prot_none_page, 4096);
    prot_none_page = MAP_FAILED;
    printf("PASS: invalid non-NULL user pointer returns EFAULT\n");

    memset(&info, 0, sizeof(info));
    cmd_small = _IOC(_IOC_READ | _IOC_WRITE, PIDFS_IOCTL_MAGIC, 11,
                     PIDFD_INFO_SIZE_VER0 - 8);
    errno = 0;
    if (ioctl(self_pidfd, cmd_small, &info) != -1 || errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: undersized ioctl expected ENOTTY, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: undersized ioctl command returns ENOTTY\n");

    if (read_core_pattern(orig_pattern, sizeof(orig_pattern)) == 0)
        have_orig_pattern = 1;

    unlink(SOCK_PATH);
    srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv_fd < 0) {
        fprintf(stderr, "FAIL: socket: %s\n", strerror(errno));
        goto cleanup;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, SOCK_PATH, sizeof(SOCK_PATH));
    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "FAIL: bind(%s): %s\n", SOCK_PATH, strerror(errno));
        goto cleanup;
    }
    if (listen(srv_fd, 4) != 0) {
        fprintf(stderr, "FAIL: listen: %s\n", strerror(errno));
        goto cleanup;
    }
    if (write_core_pattern(CORE_PATTERN) != 0) {
        fprintf(stderr, "FAIL: write core_pattern: %s\n", strerror(errno));
        goto cleanup;
    }

    rl.rlim_cur = RLIM_INFINITY;
    rl.rlim_max = RLIM_INFINITY;
    if (setrlimit(RLIMIT_CORE, &rl) != 0) {
        fprintf(stderr, "FAIL: setrlimit(RLIMIT_CORE): %s\n", strerror(errno));
        goto cleanup;
    }

    if (run_coredump_case(srv_fd, 1, (__u32)SEGV_ACCERR, "SEGV_ACCERR") != 0)
        goto cleanup;
    if (run_coredump_case(srv_fd, 0, (__u32)SEGV_MAPERR, "SEGV_MAPERR") != 0)
        goto cleanup;

    rc = 0;

cleanup:
    if (have_orig_pattern)
        (void)write_core_pattern(orig_pattern);
    if (prot_none_page != MAP_FAILED)
        munmap(prot_none_page, 4096);
    if (srv_fd >= 0)
        close(srv_fd);
    unlink(SOCK_PATH);
    if (self_pidfd >= 0)
        close(self_pidfd);
    return rc;
}
