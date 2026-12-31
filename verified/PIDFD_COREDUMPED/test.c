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

#define CORE_PATTERN_PATH "/proc/sys/kernel/core_pattern"
#define COREDUMP_SOCK_PATH "/tmp/coredump.sock"
#define COREDUMP_PATTERN "@/tmp/coredump.sock\n"

struct small_pidfd_info {
    __u64 mask;
};

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int sys_openat(const char *path, int flags)
{
    return (int)syscall(__NR_openat, AT_FDCWD, path, flags, 0);
}

static ssize_t read_file_buf(const char *path, char *buf, size_t cap)
{
    int fd = sys_openat(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, cap);
    int saved = errno;
    close(fd);
    errno = saved;
    return n;
}

static int write_file_buf(const char *path, const char *buf, size_t len)
{
    int fd = sys_openat(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t off = 0;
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
    close(fd);
    return 0;
}

int main(void)
{
    int rc = 1;
    int server_fd = -1;
    int conn_fd = -1;
    int child_pidfd = -1;
    int normal_pidfd = -1;
    int self_pidfd = -1;
    int sync_pipe[2] = { -1, -1 };
    int sync_pipe2[2] = { -1, -1 };
    void *bad_ptr = MAP_FAILED;
    pid_t crash_child = -1;
    pid_t normal_child = -1;
    char orig_pattern[256];
    ssize_t orig_len = -1;
    int pattern_changed = 0;

    orig_len = read_file_buf(CORE_PATTERN_PATH, orig_pattern, sizeof(orig_pattern));
    if (orig_len < 0) {
        fprintf(stderr, "FAIL: read %s: %s\n", CORE_PATTERN_PATH, strerror(errno));
        goto out;
    }

    server_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (server_fd < 0) {
        fprintf(stderr, "FAIL: socket(AF_UNIX): %s\n", strerror(errno));
        goto out;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", COREDUMP_SOCK_PATH);
    unlink(COREDUMP_SOCK_PATH);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "FAIL: bind(%s): %s\n", COREDUMP_SOCK_PATH, strerror(errno));
        goto out;
    }
    if (listen(server_fd, 16) < 0) {
        fprintf(stderr, "FAIL: listen(%s): %s\n", COREDUMP_SOCK_PATH, strerror(errno));
        goto out;
    }

    if (write_file_buf(CORE_PATTERN_PATH, COREDUMP_PATTERN, strlen(COREDUMP_PATTERN)) < 0) {
        fprintf(stderr, "FAIL: write %s: %s\n", CORE_PATTERN_PATH, strerror(errno));
        goto out;
    }
    pattern_changed = 1;

    struct rlimit rl;
    rl.rlim_cur = RLIM_INFINITY;
    rl.rlim_max = RLIM_INFINITY;
    if (setrlimit(RLIMIT_CORE, &rl) < 0) {
        fprintf(stderr, "FAIL: setrlimit(RLIMIT_CORE): %s\n", strerror(errno));
        goto out;
    }

    /* Test 1: Crashing child triggers coredump and sets PIDFD_COREDUMPED */
    if (pipe2(sync_pipe, O_CLOEXEC) < 0) {
        fprintf(stderr, "FAIL: pipe2: %s\n", strerror(errno));
        goto out;
    }

    crash_child = fork();
    if (crash_child < 0) {
        fprintf(stderr, "FAIL: fork(crash_child): %s\n", strerror(errno));
        goto out;
    }
    if (crash_child == 0) {
        close(sync_pipe[1]);
        close(server_fd);
        if (prctl(PR_SET_DUMPABLE, 1) < 0)
            _exit(2);
        if (setrlimit(RLIMIT_CORE, &rl) < 0)
            _exit(3);
        void *ro_page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (ro_page == MAP_FAILED)
            _exit(4);
        char tok = 0;
        if (read(sync_pipe[0], &tok, 1) != 1)
            _exit(5);
        close(sync_pipe[0]);
        *(volatile char *)ro_page = 1;
        _exit(6);
    }
    close(sync_pipe[0]);
    sync_pipe[0] = -1;

    child_pidfd = sys_pidfd_open(crash_child, 0);
    if (child_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(crash_child): %s\n", strerror(errno));
        goto out;
    }

    {
        char go = '1';
        if (write(sync_pipe[1], &go, 1) != 1) {
            fprintf(stderr, "FAIL: write sync_pipe: %s\n", strerror(errno));
            goto out;
        }
        close(sync_pipe[1]);
        sync_pipe[1] = -1;
    }

    struct pollfd pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = server_fd;
    pfd.events = POLLIN;
    int pret;
    do {
        pret = poll(&pfd, 1, 5000);
    } while (pret < 0 && errno == EINTR);
    if (pret <= 0) {
        fprintf(stderr, "FAIL: poll on coredump socket failed/timed out (pret=%d, errno=%d)\n", pret, errno);
        goto out;
    }

    conn_fd = accept(server_fd, NULL, NULL);
    if (conn_fd < 0) {
        fprintf(stderr, "FAIL: accept on coredump socket: %s\n", strerror(errno));
        goto out;
    }
    close(conn_fd);
    conn_fd = -1;

    struct pidfd_info info;
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP;
    if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) < 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO) on coredumped child: %s\n", strerror(errno));
        goto out;
    }
    if ((info.mask & PIDFD_INFO_COREDUMP) == 0) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not set in info.mask (%#llx)\n",
                (unsigned long long)info.mask);
        goto out;
    }
    if ((info.coredump_mask & PIDFD_COREDUMPED) == 0) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMPED not set in coredump_mask (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto out;
    }
    if ((info.coredump_mask & PIDFD_COREDUMP_USER) == 0) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMP_USER not set in coredump_mask (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto out;
    }
    if ((info.coredump_mask & (PIDFD_COREDUMP_SKIP | PIDFD_COREDUMP_ROOT)) != 0) {
        fprintf(stderr, "FAIL: unexpected SKIP/ROOT bits in coredump_mask (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto out;
    }
    printf("PASS: coredumped child reports PIDFD_INFO_COREDUMP with PIDFD_COREDUMPED|PIDFD_COREDUMP_USER (%#x)\n",
           (unsigned int)info.coredump_mask);

    int status = 0;
    if (waitpid(crash_child, &status, 0) < 0) {
        fprintf(stderr, "FAIL: waitpid(crash_child): %s\n", strerror(errno));
        goto out;
    }
    crash_child = -1;
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fprintf(stderr, "FAIL: expected SIGSEGV termination, got status=%#x\n", status);
        goto out;
    }
    close(child_pidfd);
    child_pidfd = -1;

    /* Test 2: Normally exiting child does not set PIDFD_COREDUMPED */
    if (pipe2(sync_pipe2, O_CLOEXEC) < 0) {
        fprintf(stderr, "FAIL: pipe2(sync_pipe2): %s\n", strerror(errno));
        goto out;
    }
    normal_child = fork();
    if (normal_child < 0) {
        fprintf(stderr, "FAIL: fork(normal_child): %s\n", strerror(errno));
        goto out;
    }
    if (normal_child == 0) {
        close(sync_pipe2[1]);
        close(server_fd);
        char tok = 0;
        if (read(sync_pipe2[0], &tok, 1) != 1)
            _exit(2);
        close(sync_pipe2[0]);
        _exit(0);
    }
    close(sync_pipe2[0]);
    sync_pipe2[0] = -1;

    normal_pidfd = sys_pidfd_open(normal_child, 0);
    if (normal_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(normal_child): %s\n", strerror(errno));
        goto out;
    }
    {
        char go = '1';
        if (write(sync_pipe2[1], &go, 1) != 1) {
            fprintf(stderr, "FAIL: write sync_pipe2: %s\n", strerror(errno));
            goto out;
        }
        close(sync_pipe2[1]);
        sync_pipe2[1] = -1;
    }

    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = normal_pidfd;
    pfd.events = POLLIN;
    do {
        pret = poll(&pfd, 1, 5000);
    } while (pret < 0 && errno == EINTR);
    if (pret <= 0) {
        fprintf(stderr, "FAIL: poll on normal_pidfd failed/timed out (pret=%d, errno=%d)\n", pret, errno);
        goto out;
    }

    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP;
    if (ioctl(normal_pidfd, PIDFD_GET_INFO, &info) < 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO) on normal child: %s\n", strerror(errno));
        goto out;
    }
    if ((info.mask & PIDFD_INFO_COREDUMP) != 0 && (info.coredump_mask & PIDFD_COREDUMPED) != 0) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMPED unexpectedly set on normally exited child (%#x)\n",
                (unsigned int)info.coredump_mask);
        goto out;
    }
    printf("PASS: normally exited child does not set PIDFD_COREDUMPED (mask=%#llx, coredump_mask=%#x)\n",
           (unsigned long long)info.mask, (unsigned int)info.coredump_mask);

    if (waitpid(normal_child, &status, 0) < 0) {
        fprintf(stderr, "FAIL: waitpid(normal_child): %s\n", strerror(errno));
        goto out;
    }
    normal_child = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: expected normal child exit 0, got status=%#x\n", status);
        goto out;
    }
    close(normal_pidfd);
    normal_pidfd = -1;

    /* Test 3: Error cases for PIDFD_GET_INFO (EINVAL, EFAULT, ENOTTY) */
    self_pidfd = sys_pidfd_open(getpid(), 0);
    if (self_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(self): %s\n", strerror(errno));
        goto out;
    }

    errno = 0;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n", errno, strerror(errno));
        goto out;
    }
    printf("PASS: PIDFD_GET_INFO with NULL arg returns EINVAL\n");

    bad_ptr = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_ptr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE): %s\n", strerror(errno));
        goto out;
    }
    errno = 0;
    if (ioctl(self_pidfd, PIDFD_GET_INFO, bad_ptr) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE arg, got errno=%d (%s)\n", errno, strerror(errno));
        goto out;
    }
    printf("PASS: PIDFD_GET_INFO with invalid non-NULL arg returns EFAULT\n");

    {
        struct small_pidfd_info small_info;
        memset(&small_info, 0, sizeof(small_info));
        unsigned long small_cmd = _IOC(_IOC_DIR(PIDFD_GET_INFO),
                                       _IOC_TYPE(PIDFD_GET_INFO),
                                       _IOC_NR(PIDFD_GET_INFO),
                                       sizeof(small_info));
        errno = 0;
        if (ioctl(self_pidfd, small_cmd, &small_info) != -1 || errno != ENOTTY) {
            fprintf(stderr, "FAIL: expected ENOTTY for undersized struct, got errno=%d (%s)\n",
                    errno, strerror(errno));
            goto out;
        }
        printf("PASS: PIDFD_GET_INFO with undersized structure returns ENOTTY\n");
    }

    rc = 0;
out:
    if (bad_ptr != MAP_FAILED)
        munmap(bad_ptr, 4096);
    if (self_pidfd >= 0)
        close(self_pidfd);
    if (normal_pidfd >= 0)
        close(normal_pidfd);
    if (child_pidfd >= 0)
        close(child_pidfd);
    if (conn_fd >= 0)
        close(conn_fd);
    if (sync_pipe[0] >= 0)
        close(sync_pipe[0]);
    if (sync_pipe[1] >= 0)
        close(sync_pipe[1]);
    if (sync_pipe2[0] >= 0)
        close(sync_pipe2[0]);
    if (sync_pipe2[1] >= 0)
        close(sync_pipe2[1]);
    if (crash_child > 0) {
        kill(crash_child, SIGKILL);
        waitpid(crash_child, NULL, 0);
    }
    if (normal_child > 0) {
        kill(normal_child, SIGKILL);
        waitpid(normal_child, NULL, 0);
    }
    if (server_fd >= 0)
        close(server_fd);
    unlink(COREDUMP_SOCK_PATH);
    if (pattern_changed && orig_len > 0)
        (void)write_file_buf(CORE_PATTERN_PATH, orig_pattern, (size_t)orig_len);
    return rc;
}
