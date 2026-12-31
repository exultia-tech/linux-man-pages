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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

static int
sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(SYS_pidfd_open, pid, flags);
}

static int
sys_openat(const char *path, int flags, unsigned int mode)
{
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

static int
write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int
read_file_buf(const char *path, char *buf, size_t cap, size_t *out_len)
{
    int fd;
    ssize_t n;

    fd = sys_openat(path, O_RDONLY, 0);
    if (fd < 0)
        return -1;

    n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0)
        return -1;

    buf[n] = '\0';
    *out_len = (size_t)n;
    return 0;
}

static int
write_file_buf(const char *path, const char *buf, size_t len)
{
    int fd;
    int rc;

    fd = sys_openat(path, O_WRONLY | O_TRUNC, 0);
    if (fd < 0)
        return -1;

    rc = write_all(fd, buf, len);
    if (close(fd) < 0 && rc == 0)
        rc = -1;
    return rc;
}

int
main(void)
{
    static const char sock_path[] = "/tmp/coredump_signal_test.sock";
    static const char pattern_path[] = "/proc/sys/kernel/core_pattern";
    static const char new_pattern[] = "@/tmp/coredump_signal_test.sock\n";
    char orig_pattern[256];
    size_t orig_len = 0;
    int have_orig = 0;
    int self_pidfd = -1;
    int srv_fd = -1;
    int conn_fd = -1;
    int child_pidfd = -1;
    int sync_pipe[2] = { -1, -1 };
    pid_t child = -1;
    int rc = EXIT_FAILURE;
    struct pidfd_info info;
    struct pidfd_info *null_ptr = NULL;
    void *prot_none_page = MAP_FAILED;
    long pagesize;
    unsigned long cmd_bad;
    unsigned long cmd_ver0;
    unsigned long cmd_ver1;
    struct sockaddr_un addr;
    struct timeval tv;
    int status = 0;
    int exit_code;
    char sync_byte = 'g';

    pagesize = sysconf(_SC_PAGESIZE);
    if (pagesize <= 0)
        pagesize = 4096;

    /* 1. Verify live task supported_mask and omission of PIDFD_INFO_COREDUMP_SIGNAL */
    self_pidfd = sys_pidfd_open(getpid(), 0);
    if (self_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(self): %s\n", strerror(errno));
        goto cleanup;
    }

    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_GET_INFO on self: %s\n", strerror(errno));
        goto cleanup;
    }

    if (!(info.mask & PIDFD_INFO_SUPPORTED_MASK)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_SUPPORTED_MASK not returned\n");
        goto cleanup;
    }
    if (!(info.supported_mask & PIDFD_INFO_COREDUMP_SIGNAL)) {
        fprintf(stderr, "FAIL: supported_mask (%#llx) missing PIDFD_INFO_COREDUMP_SIGNAL\n",
                (unsigned long long)info.supported_mask);
        goto cleanup;
    }
    if (!(info.mask & PIDFD_INFO_COREDUMP)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not returned for live task\n");
        goto cleanup;
    }
    if (info.coredump_mask & PIDFD_COREDUMPED) {
        fprintf(stderr, "FAIL: live task unexpectedly has PIDFD_COREDUMPED set\n");
        goto cleanup;
    }
    if (info.mask & PIDFD_INFO_COREDUMP_SIGNAL) {
        fprintf(stderr, "FAIL: live non-coredumped task unexpectedly set PIDFD_INFO_COREDUMP_SIGNAL\n");
        goto cleanup;
    }
    printf("PASS: live task reports PIDFD_INFO_COREDUMP_SIGNAL in supported_mask and omits it from mask\n");

    /* 2. Verify error cases: EINVAL (NULL arg), ENOTTY (undersized cmd), EFAULT (bad pointer) */
    errno = 0;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, null_ptr) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: NULL arg expected EINVAL, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with NULL arg returns EINVAL\n");

    cmd_bad = (unsigned long)_IOC(_IOC_READ | _IOC_WRITE, PIDFS_IOCTL_MAGIC, 11,
                                  PIDFD_INFO_SIZE_VER0 - 8);
    memset(&info, 0, sizeof(info));
    errno = 0;
    if (ioctl(self_pidfd, cmd_bad, &info) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: undersized ioctl expected ENOTTY, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with size < PIDFD_INFO_SIZE_VER0 returns ENOTTY\n");

    prot_none_page = mmap(NULL, (size_t)pagesize, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (prot_none_page == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap PROT_NONE: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, prot_none_page) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: PROT_NONE pointer expected EFAULT, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with inaccessible user pointer returns EFAULT\n");

    /* 3. Set up AF_UNIX coredump socket and trigger real SIGSEGV coredump in child */
    if (read_file_buf(pattern_path, orig_pattern, sizeof(orig_pattern), &orig_len) == 0)
        have_orig = 1;

    (void)unlink(sock_path);
    srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv_fd < 0) {
        fprintf(stderr, "FAIL: socket(AF_UNIX): %s\n", strerror(errno));
        goto cleanup;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, sizeof(sock_path));
    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "FAIL: bind(%s): %s\n", sock_path, strerror(errno));
        goto cleanup;
    }
    if (listen(srv_fd, 4) != 0) {
        fprintf(stderr, "FAIL: listen: %s\n", strerror(errno));
        goto cleanup;
    }

    tv.tv_sec = 5;
    tv.tv_usec = 0;
    if (setsockopt(srv_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        fprintf(stderr, "FAIL: setsockopt(SO_RCVTIMEO): %s\n", strerror(errno));
        goto cleanup;
    }

    if (write_file_buf(pattern_path, new_pattern, sizeof(new_pattern) - 1) != 0) {
        fprintf(stderr, "FAIL: writing %s: %s\n", pattern_path, strerror(errno));
        goto cleanup;
    }

    if (pipe(sync_pipe) != 0) {
        fprintf(stderr, "FAIL: pipe: %s\n", strerror(errno));
        goto cleanup;
    }

    child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork: %s\n", strerror(errno));
        goto cleanup;
    }

    if (child == 0) {
        struct rlimit rl;
        void *ro_page;
        char c;

        close(sync_pipe[1]);
        if (read(sync_pipe[0], &c, 1) != 1)
            _exit(91);
        close(sync_pipe[0]);

        rl.rlim_cur = RLIM_INFINITY;
        rl.rlim_max = RLIM_INFINITY;
        if (setrlimit(RLIMIT_CORE, &rl) != 0)
            _exit(92);

        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0)
            _exit(93);

        signal(SIGSEGV, SIG_DFL);

        ro_page = mmap(NULL, (size_t)pagesize, PROT_READ,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (ro_page == MAP_FAILED)
            _exit(94);

        *(volatile char *)ro_page = 1;
        _exit(95);
    }

    close(sync_pipe[0]);
    sync_pipe[0] = -1;

    child_pidfd = sys_pidfd_open(child, 0);
    if (child_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(child=%ld): %s\n",
                (long)child, strerror(errno));
        kill(child, SIGKILL);
        goto cleanup;
    }

    if (write_all(sync_pipe[1], &sync_byte, 1) != 0) {
        fprintf(stderr, "FAIL: write sync_pipe: %s\n", strerror(errno));
        kill(child, SIGKILL);
        goto cleanup;
    }
    close(sync_pipe[1]);
    sync_pipe[1] = -1;

    conn_fd = accept(srv_fd, NULL, NULL);
    if (conn_fd < 0) {
        fprintf(stderr, "FAIL: accept coredump connection: %s\n", strerror(errno));
        kill(child, SIGKILL);
        goto cleanup;
    }

    /* Query coredump_signal BEFORE closing conn_fd and BEFORE reaping child */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP;
    if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_GET_INFO on coredumping child: %s\n",
                strerror(errno));
        goto cleanup;
    }

    if (!(info.mask & PIDFD_INFO_COREDUMP)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not set in mask (%#llx)\n",
                (unsigned long long)info.mask);
        goto cleanup;
    }
    if (!(info.coredump_mask & PIDFD_COREDUMPED)) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMPED not set in coredump_mask (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto cleanup;
    }
    if (!(info.mask & PIDFD_INFO_COREDUMP_SIGNAL)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP_SIGNAL not set in mask (%#llx)\n",
                (unsigned long long)info.mask);
        goto cleanup;
    }
    if (info.coredump_signal != (uint32_t)SIGSEGV) {
        fprintf(stderr, "FAIL: coredump_signal=%u, expected SIGSEGV (%u)\n",
                (unsigned int)info.coredump_signal, (unsigned int)SIGSEGV);
        goto cleanup;
    }
    printf("PASS: coredump_signal exposes SIGSEGV (%u) before child is reaped\n",
           (unsigned int)info.coredump_signal);

    /* 4. Verify PIDFD_INFO_SIZE_VER1 returns coredump_signal */
    cmd_ver1 = (unsigned long)_IOC(_IOC_READ | _IOC_WRITE, PIDFS_IOCTL_MAGIC, 11,
                                   PIDFD_INFO_SIZE_VER1);
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP;
    if (ioctl(child_pidfd, cmd_ver1, &info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_GET_INFO (VER1): %s\n", strerror(errno));
        goto cleanup;
    }
    if (!(info.mask & PIDFD_INFO_COREDUMP_SIGNAL) ||
        info.coredump_signal != (uint32_t)SIGSEGV) {
        fprintf(stderr, "FAIL: VER1 expected PIDFD_INFO_COREDUMP_SIGNAL=SIGSEGV, mask=%#llx sig=%u\n",
                (unsigned long long)info.mask, (unsigned int)info.coredump_signal);
        goto cleanup;
    }
    printf("PASS: PIDFD_INFO_SIZE_VER1 returns PIDFD_INFO_COREDUMP_SIGNAL=SIGSEGV\n");

    /* 5. Verify PIDFD_INFO_SIZE_VER0 neither reports nor writes coredump_signal */
    cmd_ver0 = (unsigned long)_IOC(_IOC_READ | _IOC_WRITE, PIDFS_IOCTL_MAGIC, 11,
                                   PIDFD_INFO_SIZE_VER0);
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    info.coredump_mask = 0xdeadbeefU;
    info.coredump_signal = 0xdeadbeefU;
    if (ioctl(child_pidfd, cmd_ver0, &info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_GET_INFO (VER0): %s\n", strerror(errno));
        goto cleanup;
    }
    if (info.mask & (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL)) {
        fprintf(stderr, "FAIL: VER0 unexpectedly set coredump bits in mask (%#llx)\n",
                (unsigned long long)info.mask);
        goto cleanup;
    }
    if (info.coredump_mask != 0xdeadbeefU || info.coredump_signal != 0xdeadbeefU) {
        fprintf(stderr, "FAIL: VER0 modified out-of-range fields (%#x, %#x)\n",
                (unsigned int)info.coredump_mask, (unsigned int)info.coredump_signal);
        goto cleanup;
    }
    printf("PASS: PIDFD_INFO_SIZE_VER0 neither reports nor overwrites coredump_signal\n");

    /* Close coredump socket connection so child finishes exiting, then reap */
    close(conn_fd);
    conn_fd = -1;

    if (waitpid(child, &status, 0) != child) {
        fprintf(stderr, "FAIL: waitpid(child): %s\n", strerror(errno));
        goto cleanup;
    }
    child = -1;

    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fprintf(stderr, "FAIL: child wait status=%#x, expected SIGSEGV\n", status);
        goto cleanup;
    }

    /* 6. After reaping, verify both coredump_signal and PIDFD_INFO_EXIT exit_code match */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP;
    if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_GET_INFO after reap: %s\n", strerror(errno));
        goto cleanup;
    }
    if (!(info.mask & PIDFD_INFO_COREDUMP_SIGNAL) ||
        info.coredump_signal != (uint32_t)SIGSEGV) {
        fprintf(stderr, "FAIL: post-reap coredump_signal mismatch: mask=%#llx sig=%u\n",
                (unsigned long long)info.mask, (unsigned int)info.coredump_signal);
        goto cleanup;
    }
    exit_code = info.exit_code;
    if (!(info.mask & PIDFD_INFO_EXIT) ||
        !WIFSIGNALED(exit_code) || WTERMSIG(exit_code) != SIGSEGV) {
        fprintf(stderr, "FAIL: post-reap exit_code mismatch: mask=%#llx exit_code=%#x\n",
                (unsigned long long)info.mask, (unsigned int)exit_code);
        goto cleanup;
    }
    printf("PASS: post-reap coredump_signal and PIDFD_INFO_EXIT exit_code both report SIGSEGV\n");

    rc = EXIT_SUCCESS;

cleanup:
    if (conn_fd >= 0)
        close(conn_fd);
    if (child > 0)
        (void)waitpid(child, NULL, 0);
    if (child_pidfd >= 0)
        close(child_pidfd);
    if (sync_pipe[0] >= 0)
        close(sync_pipe[0]);
    if (sync_pipe[1] >= 0)
        close(sync_pipe[1]);
    if (srv_fd >= 0)
        close(srv_fd);
    (void)unlink(sock_path);
    if (have_orig)
        (void)write_file_buf(pattern_path, orig_pattern, orig_len);
    if (prot_none_page != MAP_FAILED)
        (void)munmap(prot_none_page, (size_t)pagesize);
    if (self_pidfd >= 0)
        close(self_pidfd);

    return rc;
}
