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

_Static_assert(PIDFD_INFO_SIZE_VER3 == 88, "PIDFD_INFO_SIZE_VER3 must be 88");
_Static_assert(sizeof(struct pidfd_info) == PIDFD_INFO_SIZE_VER3,
               "sizeof(struct pidfd_info) must equal PIDFD_INFO_SIZE_VER3");

static int
sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

int
main(void)
{
    if (_IOC_SIZE(PIDFD_GET_INFO) != PIDFD_INFO_SIZE_VER3) {
        fprintf(stderr, "FAIL: _IOC_SIZE(PIDFD_GET_INFO)=%u != %u\n",
                (unsigned int)_IOC_SIZE(PIDFD_GET_INFO),
                (unsigned int)PIDFD_INFO_SIZE_VER3);
        return 1;
    }
    printf("PASS: PIDFD_INFO_SIZE_VER3=%u matches sizeof(struct pidfd_info) and PIDFD_GET_INFO\n",
           (unsigned int)PIDFD_INFO_SIZE_VER3);

    int self_fd = sys_pidfd_open(getpid(), 0);
    if (self_fd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(self) failed: %s\n", strerror(errno));
        return 1;
    }

    /* Positive path 1: PIDFD_GET_INFO with VER3 struct and PIDFD_INFO_SUPPORTED_MASK */
    struct pidfd_info info;
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(self_fd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO) on self failed: %s\n",
                strerror(errno));
        close(self_fd);
        return 1;
    }
    if (!(info.mask & PIDFD_INFO_PID) || info.pid != (uint32_t)getpid()) {
        fprintf(stderr, "FAIL: unexpected PIDFD_INFO_PID: mask=%#llx pid=%u\n",
                (unsigned long long)info.mask, (unsigned int)info.pid);
        close(self_fd);
        return 1;
    }
    if (!(info.mask & PIDFD_INFO_SUPPORTED_MASK) ||
        !(info.supported_mask & PIDFD_INFO_COREDUMP_CODE)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP_CODE missing in supported_mask (%#llx)\n",
                (unsigned long long)info.supported_mask);
        close(self_fd);
        return 1;
    }
    printf("PASS: PIDFD_GET_INFO (VER3) reports PIDFD_INFO_COREDUMP_CODE in supported_mask\n");

    /* Error case 1: NULL arg -> EINVAL */
    errno = 0;
    if (ioctl(self_fd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n",
                errno, strerror(errno));
        close(self_fd);
        return 1;
    }
    printf("PASS: ioctl(PIDFD_GET_INFO, NULL) returned EINVAL\n");

    /* Error case 2: invalid non-NULL pointer -> EFAULT */
    errno = 0;
    if (ioctl(self_fd, PIDFD_GET_INFO, (void *)(uintptr_t)0x1000) != -1 ||
        errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for invalid pointer, got errno=%d (%s)\n",
                errno, strerror(errno));
        close(self_fd);
        return 1;
    }
    printf("PASS: ioctl(PIDFD_GET_INFO, invalid_ptr) returned EFAULT\n");

    /* Error case 3: undersized ioctl command (< PIDFD_INFO_SIZE_VER0) -> ENOTTY */
    unsigned long undersized_cmd = _IOC(_IOC_READ | _IOC_WRITE,
                                        _IOC_TYPE(PIDFD_GET_INFO),
                                        _IOC_NR(PIDFD_GET_INFO),
                                        PIDFD_INFO_SIZE_VER0 - 8);
    errno = 0;
    if (ioctl(self_fd, undersized_cmd, &info) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: expected ENOTTY for undersized cmd, got errno=%d (%s)\n",
                errno, strerror(errno));
        close(self_fd);
        return 1;
    }
    printf("PASS: ioctl(PIDFD_GET_INFO) with size < PIDFD_INFO_SIZE_VER0 returned ENOTTY\n");
    close(self_fd);

    /* Positive path 2: coredump populates coredump_signal and coredump_code in VER3 struct */
    const char *sock_path = "/tmp/pidfd_ver3_core.sock";
    unlink(sock_path);

    int listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "FAIL: socket(AF_UNIX) failed: %s\n", strerror(errno));
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "FAIL: bind(%s) failed: %s\n", sock_path, strerror(errno));
        close(listen_fd);
        return 1;
    }
    if (listen(listen_fd, 4) != 0) {
        fprintf(stderr, "FAIL: listen failed: %s\n", strerror(errno));
        close(listen_fd);
        unlink(sock_path);
        return 1;
    }

    int cp_fd = (int)syscall(__NR_openat, AT_FDCWD,
                             "/proc/sys/kernel/core_pattern", O_WRONLY, 0);
    if (cp_fd < 0) {
        fprintf(stderr, "FAIL: openat(core_pattern) failed: %s\n", strerror(errno));
        close(listen_fd);
        unlink(sock_path);
        return 1;
    }
    const char pattern[] = "@/tmp/pidfd_ver3_core.sock\n";
    ssize_t nw = write(cp_fd, pattern, sizeof(pattern) - 1);
    int saved_errno = errno;
    close(cp_fd);
    if (nw != (ssize_t)(sizeof(pattern) - 1)) {
        fprintf(stderr, "FAIL: write(core_pattern) failed: %s\n", strerror(saved_errno));
        close(listen_fd);
        unlink(sock_path);
        return 1;
    }

    struct rlimit rl;
    rl.rlim_cur = RLIM_INFINITY;
    rl.rlim_max = RLIM_INFINITY;
    if (setrlimit(RLIMIT_CORE, &rl) != 0) {
        fprintf(stderr, "FAIL: setrlimit(RLIMIT_CORE) failed: %s\n", strerror(errno));
        close(listen_fd);
        unlink(sock_path);
        return 1;
    }

    pid_t child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
        close(listen_fd);
        unlink(sock_path);
        return 1;
    }
    if (child == 0) {
        close(listen_fd);
        (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
        void *page = mmap(NULL, 4096, PROT_READ,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED)
            _exit(2);
        *(volatile char *)page = 1;
        _exit(3);
    }

    int child_fd = sys_pidfd_open(child, 0);
    if (child_fd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(child) failed: %s\n", strerror(errno));
        close(listen_fd);
        unlink(sock_path);
        waitpid(child, NULL, 0);
        return 1;
    }

    int conn_fd = accept(listen_fd, NULL, NULL);
    if (conn_fd < 0) {
        fprintf(stderr, "FAIL: accept coredump socket failed: %s\n", strerror(errno));
        close(child_fd);
        close(listen_fd);
        unlink(sock_path);
        waitpid(child, NULL, 0);
        return 1;
    }
    close(conn_fd);

    struct pollfd pfd;
    pfd.fd = child_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 5000) <= 0) {
        fprintf(stderr, "FAIL: poll(child_fd) timed out or failed: %s\n", strerror(errno));
        close(child_fd);
        close(listen_fd);
        unlink(sock_path);
        waitpid(child, NULL, 0);
        return 1;
    }

    struct pidfd_info cinfo;
    memset(&cinfo, 0, sizeof(cinfo));
    cinfo.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP;
    if (ioctl(child_fd, PIDFD_GET_INFO, &cinfo) != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO) on coredumped child failed: %s\n",
                strerror(errno));
        close(child_fd);
        close(listen_fd);
        unlink(sock_path);
        waitpid(child, NULL, 0);
        return 1;
    }

    int status = 0;
    (void)waitpid(child, &status, 0);
    close(child_fd);
    close(listen_fd);
    unlink(sock_path);

    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fprintf(stderr, "FAIL: child did not terminate with SIGSEGV (status=%#x)\n",
                (unsigned int)status);
        return 1;
    }
    if (!(cinfo.mask & PIDFD_INFO_COREDUMP) ||
        !(cinfo.mask & PIDFD_INFO_COREDUMP_SIGNAL) ||
        !(cinfo.mask & PIDFD_INFO_COREDUMP_CODE)) {
        fprintf(stderr, "FAIL: expected COREDUMP/SIGNAL/CODE flags in mask=%#llx\n",
                (unsigned long long)cinfo.mask);
        return 1;
    }
    if (cinfo.coredump_signal != SIGSEGV || cinfo.coredump_code != SEGV_ACCERR) {
        fprintf(stderr, "FAIL: expected signal=%d code=%d, got signal=%u code=%u\n",
                SIGSEGV, SEGV_ACCERR,
                (unsigned int)cinfo.coredump_signal,
                (unsigned int)cinfo.coredump_code);
        return 1;
    }
    printf("PASS: PIDFD_GET_INFO (VER3) returned coredump_signal=%u (SIGSEGV) and coredump_code=%u (SEGV_ACCERR)\n",
           (unsigned int)cinfo.coredump_signal,
           (unsigned int)cinfo.coredump_code);

    return 0;
}
