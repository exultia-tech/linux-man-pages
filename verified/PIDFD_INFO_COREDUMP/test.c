// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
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
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int
write_file_str(const char *path, const char *buf, size_t len)
{
    int fd;
    size_t off = 0;

    fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_WRONLY, 0);
    if (fd < 0)
        return -1;

    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        off += (size_t)n;
    }

    if (close(fd) < 0)
        return -1;
    return 0;
}

static ssize_t
read_file_buf(const char *path, char *buf, size_t cap)
{
    int fd;
    size_t total = 0;

    fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0)
        return -1;

    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }

    if (close(fd) < 0)
        return -1;
    return (ssize_t)total;
}

int
main(void)
{
    const char *core_pattern_path = "/proc/sys/kernel/core_pattern";
    const char *sock_path = "/tmp/coredump_pidfd_test.sock";
    const char *new_pattern = "@/tmp/coredump_pidfd_test.sock\n";
    char orig_pattern[256];
    ssize_t orig_len = -1;
    int pattern_modified = 0;
    int listen_fd = -1;
    int conn_fd = -1;
    int pidfd = -1;
    int sync_pipe[2] = { -1, -1 };
    pid_t child = -1;
    int reaped = 0;
    void *bad_ptr = MAP_FAILED;
    long pagesz = sysconf(_SC_PAGESIZE);
    size_t map_len = (pagesz > 0) ? (size_t)pagesz : 4096;
    struct sockaddr_un addr;
    struct timeval tv;
    struct rlimit rl;
    struct pidfd_info info;
    unsigned long cmd_ver0;
    unsigned long cmd_small;
    int status = 0;
    int rc = 1;

    orig_len = read_file_buf(core_pattern_path, orig_pattern, sizeof(orig_pattern));
    if (orig_len < 0) {
        fprintf(stderr, "FAIL: read %s: %s\n", core_pattern_path, strerror(errno));
        goto cleanup;
    }

    if (unlink(sock_path) < 0 && errno != ENOENT) {
        fprintf(stderr, "FAIL: unlink %s: %s\n", sock_path, strerror(errno));
        goto cleanup;
    }

    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "FAIL: socket(AF_UNIX): %s\n", strerror(errno));
        goto cleanup;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "FAIL: bind(%s): %s\n", sock_path, strerror(errno));
        goto cleanup;
    }

    if (listen(listen_fd, 4) < 0) {
        fprintf(stderr, "FAIL: listen: %s\n", strerror(errno));
        goto cleanup;
    }

    tv.tv_sec = 5;
    tv.tv_usec = 0;
    if (setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        fprintf(stderr, "FAIL: setsockopt(SO_RCVTIMEO): %s\n", strerror(errno));
        goto cleanup;
    }

    if (write_file_str(core_pattern_path, new_pattern, strlen(new_pattern)) < 0) {
        fprintf(stderr, "FAIL: write %s: %s\n", core_pattern_path, strerror(errno));
        goto cleanup;
    }
    pattern_modified = 1;

    rl.rlim_cur = RLIM_INFINITY;
    rl.rlim_max = RLIM_INFINITY;
    if (setrlimit(RLIMIT_CORE, &rl) < 0) {
        fprintf(stderr, "FAIL: setrlimit(RLIMIT_CORE): %s\n", strerror(errno));
        goto cleanup;
    }

    if (pipe(sync_pipe) < 0) {
        fprintf(stderr, "FAIL: pipe: %s\n", strerror(errno));
        goto cleanup;
    }

    child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork: %s\n", strerror(errno));
        goto cleanup;
    }

    if (child == 0) {
        char ch = 0;
        void *ro_page;
        ssize_t n;

        close(listen_fd);
        close(sync_pipe[1]);

        do {
            n = read(sync_pipe[0], &ch, 1);
        } while (n < 0 && errno == EINTR);
        close(sync_pipe[0]);
        if (n != 1)
            _exit(119);

        if (setrlimit(RLIMIT_CORE, &rl) < 0)
            _exit(118);
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) < 0)
            _exit(117);

        ro_page = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (ro_page == MAP_FAILED)
            _exit(116);

        *(volatile char *)ro_page = 1;
        _exit(115);
    }

    close(sync_pipe[0]);
    sync_pipe[0] = -1;

    pidfd = (int)syscall(__NR_pidfd_open, child, 0U);
    if (pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(%d): %s\n", (int)child, strerror(errno));
        goto cleanup;
    }

    {
        char go = 'g';
        ssize_t n;

        do {
            n = write(sync_pipe[1], &go, 1);
        } while (n < 0 && errno == EINTR);
        close(sync_pipe[1]);
        sync_pipe[1] = -1;
        if (n != 1) {
            fprintf(stderr, "FAIL: write sync_pipe: %s\n", strerror(errno));
            goto cleanup;
        }
    }

    do {
        conn_fd = accept(listen_fd, NULL, NULL);
    } while (conn_fd < 0 && errno == EINTR);
    if (conn_fd < 0) {
        fprintf(stderr, "FAIL: accept coredump connection: %s\n", strerror(errno));
        goto cleanup;
    }
    close(conn_fd);
    conn_fd = -1;

    /* Positive test 1: query PIDFD_INFO_COREDUMP before reaping the child. */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP;
    if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO, PIDFD_INFO_COREDUMP): %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (!(info.mask & PIDFD_INFO_COREDUMP)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not set in returned mask (%#llx)\n",
                (unsigned long long)info.mask);
        goto cleanup;
    }
    if (!(info.coredump_mask & PIDFD_COREDUMPED)) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMPED not set in coredump_mask (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto cleanup;
    }
    if (!(info.coredump_mask & PIDFD_COREDUMP_USER)) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMP_USER not set in coredump_mask (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto cleanup;
    }
    if (info.coredump_mask & (PIDFD_COREDUMP_ROOT | PIDFD_COREDUMP_SKIP)) {
        fprintf(stderr, "FAIL: unexpected flags in coredump_mask (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto cleanup;
    }
    printf("PASS: PIDFD_INFO_COREDUMP returned coredump_mask=%#x (PIDFD_COREDUMPED | PIDFD_COREDUMP_USER)\n",
           (unsigned int)info.coredump_mask);

    /* Positive test 2: PIDFD_INFO_COREDUMP is only returned if requested. */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_PID;
    if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO, PIDFD_INFO_PID): %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (info.mask & PIDFD_INFO_COREDUMP) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP returned when not requested (mask=%#llx)\n",
                (unsigned long long)info.mask);
        goto cleanup;
    }
    printf("PASS: PIDFD_INFO_COREDUMP omitted when not requested\n");

    /* Positive test 3: PIDFD_INFO_SUPPORTED_MASK advertises PIDFD_INFO_COREDUMP. */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO, PIDFD_INFO_SUPPORTED_MASK): %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (!(info.mask & PIDFD_INFO_SUPPORTED_MASK) ||
        !(info.supported_mask & PIDFD_INFO_COREDUMP)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP missing from supported_mask (%#llx)\n",
                (unsigned long long)info.supported_mask);
        goto cleanup;
    }
    printf("PASS: PIDFD_INFO_SUPPORTED_MASK reports PIDFD_INFO_COREDUMP\n");

    /* Positive test 4: VER0 struct size neither reports nor writes coredump_mask. */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP;
    info.coredump_mask = 0xdeadbeefU;
    cmd_ver0 = _IOC(_IOC_READ | _IOC_WRITE, PIDFS_IOCTL_MAGIC,
                    _IOC_NR(PIDFD_GET_INFO), PIDFD_INFO_SIZE_VER0);
    if (ioctl(pidfd, cmd_ver0, &info) != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO ver0): %s\n", strerror(errno));
        goto cleanup;
    }
    if ((info.mask & PIDFD_INFO_COREDUMP) || info.coredump_mask != 0xdeadbeefU) {
        fprintf(stderr, "FAIL: ver0 unexpectedly reported/wrote coredump_mask (mask=%#llx, val=%#x)\n",
                (unsigned long long)info.mask, (unsigned int)info.coredump_mask);
        goto cleanup;
    }
    printf("PASS: PIDFD_INFO_SIZE_VER0 leaves coredump_mask unreported and untouched\n");

    /* Error case 1: NULL arg fails with EINVAL. */
    errno = 0;
    if (ioctl(pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: NULL arg expected EINVAL, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with NULL arg failed with EINVAL\n");

    /* Error case 2: invalid non-NULL pointer fails with EFAULT. */
    bad_ptr = mmap(NULL, map_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_ptr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE): %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(pidfd, PIDFD_GET_INFO, bad_ptr) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: invalid pointer expected EFAULT, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with invalid pointer failed with EFAULT\n");

    /* Error case 3: undersized ioctl command (< VER0) fails with ENOTTY. */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP;
    cmd_small = _IOC(_IOC_READ | _IOC_WRITE, PIDFS_IOCTL_MAGIC,
                     _IOC_NR(PIDFD_GET_INFO), PIDFD_INFO_SIZE_VER0 - 8);
    errno = 0;
    if (ioctl(pidfd, cmd_small, &info) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: undersized ioctl expected ENOTTY, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with undersized struct failed with ENOTTY\n");

    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR)
            continue;
        fprintf(stderr, "FAIL: waitpid: %s\n", strerror(errno));
        goto cleanup;
    }
    reaped = 1;
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fprintf(stderr, "FAIL: child did not terminate with SIGSEGV (status=%#x)\n", status);
        goto cleanup;
    }
    printf("PASS: child terminated with SIGSEGV and reaped\n");
    rc = 0;

cleanup:
    if (bad_ptr != MAP_FAILED)
        munmap(bad_ptr, map_len);
    if (sync_pipe[0] >= 0)
        close(sync_pipe[0]);
    if (sync_pipe[1] >= 0)
        close(sync_pipe[1]);
    if (conn_fd >= 0)
        close(conn_fd);
    if (pidfd >= 0)
        close(pidfd);
    if (listen_fd >= 0)
        close(listen_fd);
    if (child > 0 && !reaped) {
        kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
        }
    }
    unlink(sock_path);
    if (pattern_modified && orig_len > 0)
        (void)write_file_str(core_pattern_path, orig_pattern, (size_t)orig_len);
    return rc;
}
