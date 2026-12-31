// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/pidfd.h>
#include <sched.h>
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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define SOCK_PATH "/tmp/coredump.sock"
#define CORE_PATTERN_PATH "/proc/sys/kernel/core_pattern"
#define SUID_DUMPABLE_PATH "/proc/sys/fs/suid_dumpable"

struct pidfd_info_ver0 {
    uint64_t mask;
    unsigned char rest[PIDFD_INFO_SIZE_VER0 - sizeof(uint64_t)];
};

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int sys_open_ro(const char *path)
{
    return (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY, 0);
}

static int sys_open_wo(const char *path)
{
    return (int)syscall(__NR_openat, AT_FDCWD, path, O_WRONLY, 0);
}

static int read_file_str(const char *path, char *buf, size_t cap)
{
    int fd = sys_open_ro(path);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, cap - 1);
    int saved = errno;
    close(fd);
    if (n < 0) {
        errno = saved;
        return -1;
    }
    buf[n] = '\0';
    return 0;
}

static int write_file_str(const char *path, const char *str)
{
    int fd = sys_open_wo(path);
    if (fd < 0)
        return -1;
    size_t len = strlen(str);
    ssize_t n = write(fd, str, len);
    int saved = errno;
    close(fd);
    if (n != (ssize_t)len) {
        errno = saved;
        return -1;
    }
    return 0;
}

static int run_coredump_case(int listen_fd, int root_dumpable,
                             struct pidfd_info *out_info,
                             uint64_t *out_ver0_mask)
{
    int pfd[2];
    if (pipe(pfd) != 0) {
        perror("FAIL: pipe");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("FAIL: fork");
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    if (pid == 0) {
        close(listen_fd);
        close(pfd[1]);
        char go = 0;
        if (read(pfd[0], &go, 1) != 1)
            _exit(10);
        close(pfd[0]);

        if (root_dumpable) {
            if (seteuid(65534) != 0)
                _exit(11);
            int dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
            if (dumpable != 2)
                _exit(12);
        } else {
            if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0)
                _exit(13);
        }

        void *p = mmap(NULL, 4096, PROT_READ,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            _exit(14);
        *(volatile unsigned char *)p = 0x42;
        _exit(15);
    }

    close(pfd[0]);
    int pidfd = sys_pidfd_open(pid, 0);
    if (pidfd < 0) {
        perror("FAIL: pidfd_open(child)");
        close(pfd[1]);
        waitpid(pid, NULL, 0);
        return -1;
    }

    char go = 'G';
    if (write(pfd[1], &go, 1) != 1) {
        perror("FAIL: write sync pipe");
        close(pfd[1]);
        close(pidfd);
        waitpid(pid, NULL, 0);
        return -1;
    }
    close(pfd[1]);

    int conn_fd = accept(listen_fd, NULL, NULL);
    if (conn_fd < 0) {
        int saved = errno;
        int status = 0;
        waitpid(pid, &status, 0);
        fprintf(stderr,
                "FAIL: accept(coredump.sock) errno=%d (%s) child_status=0x%x\n",
                saved, strerror(saved), status);
        close(pidfd);
        return -1;
    }

    memset(out_info, 0, sizeof(*out_info));
    out_info->mask = PIDFD_INFO_COREDUMP;
    int ret = ioctl(pidfd, PIDFD_GET_INFO, out_info);
    int saved_ioctl = errno;

    if (out_ver0_mask != NULL && ret == 0) {
        struct pidfd_info_ver0 v0;
        memset(&v0, 0, sizeof(v0));
        v0.mask = PIDFD_INFO_COREDUMP;
        unsigned long cmd_ver0 = _IOWR(PIDFS_IOCTL_MAGIC,
                                       _IOC_NR(PIDFD_GET_INFO),
                                       struct pidfd_info_ver0);
        if (ioctl(pidfd, cmd_ver0, &v0) != 0) {
            perror("FAIL: ioctl(PIDFD_GET_INFO ver0)");
            ret = -1;
            saved_ioctl = errno;
        } else {
            *out_ver0_mask = v0.mask;
        }
    }

    close(conn_fd);

    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
        perror("FAIL: waitpid");
        close(pidfd);
        return -1;
    }
    close(pidfd);

    if (ret != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO) errno=%d (%s)\n",
                saved_ioctl, strerror(saved_ioctl));
        return -1;
    }

    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fprintf(stderr, "FAIL: child did not terminate with SIGSEGV (status=0x%x)\n",
                status);
        return -1;
    }

    return 0;
}

static int test_negative_errnos(void)
{
    int self_pidfd = sys_pidfd_open(getpid(), 0);
    if (self_pidfd < 0) {
        perror("FAIL: pidfd_open(self)");
        return -1;
    }

    /* EINVAL: invalid pid, invalid flags, and NULL arg to PIDFD_GET_INFO */
    if (sys_pidfd_open(-1, 0) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for pid=-1, got errno=%d\n", errno);
        close(self_pidfd);
        return -1;
    }
    if (sys_pidfd_open(getpid(), ~0U) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for invalid flags, got errno=%d\n", errno);
        close(self_pidfd);
        return -1;
    }
    if (ioctl(self_pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d\n", errno);
        close(self_pidfd);
        return -1;
    }
    printf("PASS: EINVAL for invalid pid/flags and NULL PIDFD_GET_INFO arg\n");

    /* EFAULT: invalid non-NULL user pointer to PIDFD_GET_INFO */
    if (ioctl(self_pidfd, PIDFD_GET_INFO, (void *)(uintptr_t)1) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for invalid pointer, got errno=%d\n", errno);
        close(self_pidfd);
        return -1;
    }
    printf("PASS: EFAULT for invalid non-NULL pointer in PIDFD_GET_INFO\n");

    /* ENOTTY: undersized command (< PIDFD_INFO_SIZE_VER0) */
    uint64_t tiny = 0;
    unsigned long cmd_small = _IOWR(PIDFS_IOCTL_MAGIC,
                                    _IOC_NR(PIDFD_GET_INFO),
                                    uint64_t);
    if (ioctl(self_pidfd, cmd_small, &tiny) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: expected ENOTTY for undersized struct, got errno=%d\n", errno);
        close(self_pidfd);
        return -1;
    }
    printf("PASS: ENOTTY for undersized structure in PIDFD_GET_INFO\n");

    /* ESRCH: nonexistent (reaped) PID */
    pid_t dead = fork();
    if (dead < 0) {
        perror("FAIL: fork(dead)");
        close(self_pidfd);
        return -1;
    }
    if (dead == 0)
        _exit(0);
    int st = 0;
    if (waitpid(dead, &st, 0) != dead) {
        perror("FAIL: waitpid(dead)");
        close(self_pidfd);
        return -1;
    }
    if (sys_pidfd_open(dead, 0) != -1 || errno != ESRCH) {
        fprintf(stderr, "FAIL: expected ESRCH for reaped pid, got errno=%d\n", errno);
        close(self_pidfd);
        return -1;
    }
    printf("PASS: ESRCH for nonexistent pid in pidfd_open\n");

    /* EREMOTE: PIDFD_GET_INFO on task outside caller's PID namespace */
    pid_t ns_helper = fork();
    if (ns_helper < 0) {
        perror("FAIL: fork(ns_helper)");
        close(self_pidfd);
        return -1;
    }
    if (ns_helper == 0) {
        if (unshare(CLONE_NEWPID) != 0)
            _exit(20);
        pid_t gc = fork();
        if (gc < 0)
            _exit(21);
        if (gc == 0) {
            struct pidfd_info info;
            memset(&info, 0, sizeof(info));
            info.mask = PIDFD_INFO_COREDUMP;
            int r = ioctl(self_pidfd, PIDFD_GET_INFO, &info);
            int e = errno;
            close(self_pidfd);
            _exit((r == -1 && e == EREMOTE) ? 0 : 22);
        }
        int gc_st = 0;
        if (waitpid(gc, &gc_st, 0) != gc)
            _exit(23);
        close(self_pidfd);
        _exit(WIFEXITED(gc_st) ? WEXITSTATUS(gc_st) : 24);
    }
    if (waitpid(ns_helper, &st, 0) != ns_helper ||
        !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: expected EREMOTE across PID namespace (status=0x%x)\n", st);
        close(self_pidfd);
        return -1;
    }
    printf("PASS: EREMOTE for PIDFD_GET_INFO outside caller PID namespace\n");

    /* EMFILE: RLIMIT_NOFILE exhausted in child */
    pid_t emfile_child = fork();
    if (emfile_child < 0) {
        perror("FAIL: fork(emfile)");
        close(self_pidfd);
        return -1;
    }
    if (emfile_child == 0) {
        close(self_pidfd);
        struct rlimit rl = { .rlim_cur = 64, .rlim_max = 64 };
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
            _exit(30);
        int fds[64];
        int n = 0;
        for (;;) {
            int d = dup(0);
            if (d < 0)
                break;
            if (n < 64)
                fds[n++] = d;
        }
        int fd = sys_pidfd_open(getpid(), 0);
        int saved = errno;
        for (int i = 0; i < n; i++)
            close(fds[i]);
        if (fd >= 0)
            close(fd);
        _exit((fd == -1 && saved == EMFILE) ? 0 : 31);
    }
    if (waitpid(emfile_child, &st, 0) != emfile_child ||
        !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: expected EMFILE when RLIMIT_NOFILE exhausted (status=0x%x)\n", st);
        close(self_pidfd);
        return -1;
    }
    printf("PASS: EMFILE for pidfd_open when RLIMIT_NOFILE reached\n");

    close(self_pidfd);
    return 0;
}

int main(void)
{
    int rc = EXIT_FAILURE;
    int listen_fd = -1;
    char orig_pattern[256] = { 0 };
    char orig_dumpable[64] = { 0 };
    int have_pattern = (read_file_str(CORE_PATTERN_PATH, orig_pattern, sizeof(orig_pattern)) == 0);
    int have_dumpable = (read_file_str(SUID_DUMPABLE_PATH, orig_dumpable, sizeof(orig_dumpable)) == 0);

    struct rlimit core_rl = { .rlim_cur = RLIM_INFINITY, .rlim_max = RLIM_INFINITY };
    if (setrlimit(RLIMIT_CORE, &core_rl) != 0) {
        perror("FAIL: setrlimit(RLIMIT_CORE)");
        goto cleanup;
    }

    if (write_file_str(SUID_DUMPABLE_PATH, "2\n") != 0) {
        perror("FAIL: write suid_dumpable=2");
        goto cleanup;
    }

    unlink(SOCK_PATH);
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("FAIL: socket(AF_UNIX)");
        goto cleanup;
    }

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    if (setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        perror("FAIL: setsockopt(SO_RCVTIMEO)");
        goto cleanup;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, SOCK_PATH, sizeof(SOCK_PATH));

    mode_t old_umask = umask(0);
    int bind_rc = bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old_umask);
    if (bind_rc != 0) {
        perror("FAIL: bind");
        goto cleanup;
    }
    if (listen(listen_fd, 4) != 0) {
        perror("FAIL: listen");
        goto cleanup;
    }

    if (write_file_str(CORE_PATTERN_PATH, "@" SOCK_PATH "\n") != 0) {
        perror("FAIL: write core_pattern");
        goto cleanup;
    }

    /* Positive test 1: root-only dumpability sets PIDFD_COREDUMPED | PIDFD_COREDUMP_ROOT */
    struct pidfd_info root_info;
    uint64_t ver0_mask = ~0ULL;
    if (run_coredump_case(listen_fd, 1, &root_info, &ver0_mask) != 0)
        goto cleanup;

    if (!(root_info.mask & PIDFD_INFO_COREDUMP)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not set in mask (%#llx)\n",
                (unsigned long long)root_info.mask);
        goto cleanup;
    }
    if (!(root_info.coredump_mask & PIDFD_COREDUMPED) ||
        !(root_info.coredump_mask & PIDFD_COREDUMP_ROOT) ||
        (root_info.coredump_mask & PIDFD_COREDUMP_USER) ||
        (root_info.coredump_mask & PIDFD_COREDUMP_SKIP)) {
        fprintf(stderr,
                "FAIL: unexpected root coredump_mask=%#x (expected PIDFD_COREDUMPED|PIDFD_COREDUMP_ROOT)\n",
                (unsigned int)root_info.coredump_mask);
        goto cleanup;
    }
    if (ver0_mask & PIDFD_INFO_COREDUMP) {
        fprintf(stderr, "FAIL: VER0 struct unexpectedly returned PIDFD_INFO_COREDUMP (%#llx)\n",
                (unsigned long long)ver0_mask);
        goto cleanup;
    }
    printf("PASS: PIDFD_COREDUMP_ROOT set with PIDFD_COREDUMPED on root coredump (coredump_mask=%#x)\n",
           (unsigned int)root_info.coredump_mask);

    /* Positive contrast test 2: regular dumpability sets PIDFD_COREDUMP_USER, not PIDFD_COREDUMP_ROOT */
    struct pidfd_info user_info;
    if (run_coredump_case(listen_fd, 0, &user_info, NULL) != 0)
        goto cleanup;

    if (!(user_info.mask & PIDFD_INFO_COREDUMP) ||
        !(user_info.coredump_mask & PIDFD_COREDUMPED) ||
        !(user_info.coredump_mask & PIDFD_COREDUMP_USER) ||
        (user_info.coredump_mask & PIDFD_COREDUMP_ROOT) ||
        (user_info.coredump_mask & PIDFD_COREDUMP_SKIP)) {
        fprintf(stderr,
                "FAIL: unexpected user coredump_mask=%#x (expected PIDFD_COREDUMPED|PIDFD_COREDUMP_USER)\n",
                (unsigned int)user_info.coredump_mask);
        goto cleanup;
    }
    printf("PASS: PIDFD_COREDUMP_USER set without PIDFD_COREDUMP_ROOT on user coredump (coredump_mask=%#x)\n",
           (unsigned int)user_info.coredump_mask);

    /* Negative errno tests */
    if (test_negative_errnos() != 0)
        goto cleanup;

    rc = EXIT_SUCCESS;

cleanup:
    if (listen_fd >= 0)
        close(listen_fd);
    unlink(SOCK_PATH);
    if (have_pattern && orig_pattern[0] != '\0')
        (void)write_file_str(CORE_PATTERN_PATH, orig_pattern);
    if (have_dumpable && orig_dumpable[0] != '\0')
        (void)write_file_str(SUID_DUMPABLE_PATH, orig_dumpable);
    return rc;
}
