// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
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
#define AT_FDCWD -100
#endif

_Static_assert(PIDFD_INFO_SIZE_VER0 == 64, "PIDFD_INFO_SIZE_VER0 must be 64");
_Static_assert(PIDFD_INFO_SIZE_VER1 == 72, "PIDFD_INFO_SIZE_VER1 must be 72");
_Static_assert(sizeof(struct pidfd_info) >= PIDFD_INFO_SIZE_VER1,
               "struct pidfd_info must be at least PIDFD_INFO_SIZE_VER1");
_Static_assert(offsetof(struct pidfd_info, exit_code) +
               sizeof(((struct pidfd_info *)0)->exit_code) == PIDFD_INFO_SIZE_VER0,
               "exit_code must end at PIDFD_INFO_SIZE_VER0");
_Static_assert(offsetof(struct pidfd_info, coredump_mask) +
               sizeof(((struct pidfd_info *)0)->coredump_mask) <= PIDFD_INFO_SIZE_VER1,
               "coredump_mask must fit in PIDFD_INFO_SIZE_VER1");
_Static_assert(offsetof(struct pidfd_info, coredump_signal) +
               sizeof(((struct pidfd_info *)0)->coredump_signal) == PIDFD_INFO_SIZE_VER1,
               "coredump_signal must end at PIDFD_INFO_SIZE_VER1");

#define PIDFD_GET_INFO_SZ(sz) \
    _IOC(_IOC_READ | _IOC_WRITE, _IOC_TYPE(PIDFD_GET_INFO), _IOC_NR(PIDFD_GET_INFO), (sz))

union pidfd_info_buf {
    struct pidfd_info info;
    unsigned char bytes[sizeof(struct pidfd_info) + 16];
};

static int
sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int
read_file_str(const char *path, char *buf, size_t sz, size_t *out_len)
{
    int fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0)
        return -1;

    size_t total = 0;
    while (total + 1 < sz) {
        ssize_t n = read(fd, buf + total, sz - 1 - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    *out_len = total;
    return 0;
}

static int
write_file_all(const char *path, const char *buf, size_t len)
{
    int fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_WRONLY | O_TRUNC, 0);
    if (fd < 0)
        return -1;

    size_t total = 0;
    while (total < len) {
        ssize_t n = write(fd, buf + total, len - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        total += (size_t)n;
    }
    if (close(fd) < 0)
        return -1;
    return 0;
}

static int
check_sentinel(const unsigned char *bytes, size_t start, size_t end, unsigned char val)
{
    for (size_t i = start; i < end; i++) {
        if (bytes[i] != val) {
            fprintf(stderr, "FAIL: byte at offset %zu modified: got 0x%02x expected 0x%02x\n",
                    i, (unsigned int)bytes[i], (unsigned int)val);
            return -1;
        }
    }
    return 0;
}

int
main(void)
{
    static const char core_pattern_path[] = "/proc/sys/kernel/core_pattern";
    static const char sock_path[] = "/tmp/coredump.sock";
    static const char new_pattern[] = "@/tmp/coredump.sock\n";
    const unsigned long cmd_ver0 = PIDFD_GET_INFO_SZ(PIDFD_INFO_SIZE_VER0);
    const unsigned long cmd_ver1 = PIDFD_GET_INFO_SZ(PIDFD_INFO_SIZE_VER1);
    const unsigned long cmd_too_small = PIDFD_GET_INFO_SZ(PIDFD_INFO_SIZE_VER0 - 8);

    int rc = 1;
    int self_pidfd = -1;
    int listen_fd = -1;
    int child_pidfd = -1;
    pid_t child = -1;
    int child_reaped = 0;
    int core_pattern_saved = 0;
    char orig_pattern[256];
    size_t orig_pattern_len = 0;
    union pidfd_info_buf buf;

    /* 1. Positive path on self with PIDFD_INFO_SIZE_VER1 */
    self_pidfd = sys_pidfd_open(getpid(), 0);
    if (self_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(self) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    memset(buf.bytes, 0xA5, sizeof(buf.bytes));
    memset(buf.bytes, 0, PIDFD_INFO_SIZE_VER1);
    buf.info.mask = PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(self_pidfd, cmd_ver1, &buf.info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_GET_INFO(VER1) on self failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) !=
        (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) {
        fprintf(stderr, "FAIL: self VER1 mask missing PID/CREDS: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if ((buf.info.mask & PIDFD_INFO_SUPPORTED_MASK) != 0) {
        fprintf(stderr, "FAIL: self VER1 unexpectedly set PIDFD_INFO_SUPPORTED_MASK: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if (buf.info.pid != (uint32_t)getpid() || buf.info.tgid != (uint32_t)getpid()) {
        fprintf(stderr, "FAIL: self VER1 pid/tgid mismatch: pid=%u tgid=%u expected=%u\n",
                buf.info.pid, buf.info.tgid, (uint32_t)getpid());
        goto cleanup;
    }
    if (check_sentinel(buf.bytes, PIDFD_INFO_SIZE_VER1, sizeof(buf.bytes), 0xA5) != 0)
        goto cleanup;
    printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER1 (72 bytes) succeeded on self and preserved tail bytes\n");

    /* 2. Error paths: EINVAL, EFAULT, ENOTTY */
    errno = 0;
    if (ioctl(self_pidfd, cmd_ver1, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER1 and NULL arg failed with EINVAL\n");

    void *noaccess = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (noaccess == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    int efault_ret = ioctl(self_pidfd, cmd_ver1, noaccess);
    int efault_err = errno;
    munmap(noaccess, 4096);
    if (efault_ret != -1 || efault_err != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for inaccessible arg, got ret=%d errno=%d (%s)\n",
                efault_ret, efault_err, strerror(efault_err));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER1 and inaccessible arg failed with EFAULT\n");

    memset(buf.bytes, 0, sizeof(buf.bytes));
    errno = 0;
    if (ioctl(self_pidfd, cmd_too_small, &buf.info) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: expected ENOTTY for size < VER0, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with encoded size < PIDFD_INFO_SIZE_VER0 failed with ENOTTY\n");

    close(self_pidfd);
    self_pidfd = -1;

    /* 3. Coredumped child: verify VER0 (64) vs VER1 (72) vs full struct (88) */
    if (read_file_str(core_pattern_path, orig_pattern, sizeof(orig_pattern),
                      &orig_pattern_len) != 0) {
        fprintf(stderr, "FAIL: reading %s failed: %s\n", core_pattern_path, strerror(errno));
        goto cleanup;
    }
    core_pattern_saved = 1;

    unlink(sock_path);
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "FAIL: socket(AF_UNIX) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, sizeof(sock_path));
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "FAIL: bind(%s) failed: %s\n", sock_path, strerror(errno));
        goto cleanup;
    }
    if (listen(listen_fd, 4) != 0) {
        fprintf(stderr, "FAIL: listen failed: %s\n", strerror(errno));
        goto cleanup;
    }

    if (write_file_all(core_pattern_path, new_pattern, sizeof(new_pattern) - 1) != 0) {
        fprintf(stderr, "FAIL: writing %s failed: %s\n", core_pattern_path, strerror(errno));
        goto cleanup;
    }

    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    if (setrlimit(RLIMIT_CORE, &rl) != 0) {
        fprintf(stderr, "FAIL: setrlimit(RLIMIT_CORE) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    int sync_pipe[2];
    if (pipe(sync_pipe) != 0) {
        fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
        goto cleanup;
    }

    child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        goto cleanup;
    }
    if (child == 0) {
        close(sync_pipe[1]);
        close(listen_fd);
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0)
            _exit(123);
        char go = 0;
        if (read(sync_pipe[0], &go, 1) != 1)
            _exit(124);
        close(sync_pipe[0]);
        void *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (ro == MAP_FAILED)
            _exit(125);
        *(volatile char *)ro = 1;
        _exit(126);
    }

    close(sync_pipe[0]);
    child_pidfd = sys_pidfd_open(child, 0);
    if (child_pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(child) failed: %s\n", strerror(errno));
        close(sync_pipe[1]);
        goto cleanup;
    }
    char go = 'G';
    if (write(sync_pipe[1], &go, 1) != 1) {
        fprintf(stderr, "FAIL: sync pipe write failed: %s\n", strerror(errno));
        close(sync_pipe[1]);
        goto cleanup;
    }
    close(sync_pipe[1]);

    struct pollfd lpoll = { .fd = listen_fd, .events = POLLIN };
    int lready = poll(&lpoll, 1, 5000);
    if (lready != 1) {
        fprintf(stderr, "FAIL: timed out waiting for coredump socket connection (ret=%d)\n", lready);
        goto cleanup;
    }
    int conn_fd = accept(listen_fd, NULL, NULL);
    if (conn_fd < 0) {
        fprintf(stderr, "FAIL: accept failed: %s\n", strerror(errno));
        goto cleanup;
    }
    char dump_buf[8192];
    for (;;) {
        ssize_t n = read(conn_fd, dump_buf, sizeof(dump_buf));
        if (n > 0)
            continue;
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    close(conn_fd);

    struct pollfd cpoll = { .fd = child_pidfd, .events = POLLIN };
    int cready = poll(&cpoll, 1, 5000);
    if (cready != 1 || (cpoll.revents & POLLIN) == 0) {
        fprintf(stderr, "FAIL: child pidfd did not become readable (ret=%d revents=0x%x)\n",
                cready, (unsigned int)cpoll.revents);
        goto cleanup;
    }

    /* Before reap: VER0 (64 bytes) must exclude coredump fields */
    memset(buf.bytes, 0xA5, sizeof(buf.bytes));
    memset(buf.bytes, 0, PIDFD_INFO_SIZE_VER0);
    buf.info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(child_pidfd, cmd_ver0, &buf.info) != 0) {
        fprintf(stderr, "FAIL: pre-reap VER0 ioctl failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) !=
        (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) {
        fprintf(stderr, "FAIL: pre-reap VER0 missing PID/CREDS: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL |
                          PIDFD_INFO_COREDUMP_CODE | PIDFD_INFO_SUPPORTED_MASK)) != 0) {
        fprintf(stderr, "FAIL: pre-reap VER0 unexpectedly reported extended fields: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if (check_sentinel(buf.bytes, PIDFD_INFO_SIZE_VER0, sizeof(buf.bytes), 0xA5) != 0)
        goto cleanup;
    printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER0 (64 bytes) excluded coredump fields before reap\n");

    /* Before reap: VER1 (72 bytes) must include coredump_mask and coredump_signal, exclude VER2/VER3 */
    memset(buf.bytes, 0xA5, sizeof(buf.bytes));
    memset(buf.bytes, 0, PIDFD_INFO_SIZE_VER1);
    buf.info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(child_pidfd, cmd_ver1, &buf.info) != 0) {
        fprintf(stderr, "FAIL: pre-reap VER1 ioctl failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL)) !=
        (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL)) {
        fprintf(stderr, "FAIL: pre-reap VER1 missing COREDUMP/COREDUMP_SIGNAL: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_SUPPORTED_MASK | PIDFD_INFO_COREDUMP_CODE)) != 0) {
        fprintf(stderr, "FAIL: pre-reap VER1 unexpectedly reported VER2/VER3 fields: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if ((buf.info.coredump_mask & PIDFD_COREDUMPED) == 0) {
        fprintf(stderr, "FAIL: pre-reap VER1 coredump_mask missing PIDFD_COREDUMPED: 0x%x\n",
                buf.info.coredump_mask);
        goto cleanup;
    }
    if (buf.info.coredump_signal != (uint32_t)SIGSEGV) {
        fprintf(stderr, "FAIL: pre-reap VER1 coredump_signal=%u expected=%u\n",
                buf.info.coredump_signal, (uint32_t)SIGSEGV);
        goto cleanup;
    }
    if (check_sentinel(buf.bytes, PIDFD_INFO_SIZE_VER1, sizeof(buf.bytes), 0xA5) != 0)
        goto cleanup;
    printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER1 (72 bytes) returned coredump_mask and coredump_signal before reap\n");

    /* Before reap: full struct returns VER2/VER3 fields as well */
    memset(buf.bytes, 0, sizeof(buf.bytes));
    buf.info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(child_pidfd, PIDFD_GET_INFO, &buf.info) != 0) {
        fprintf(stderr, "FAIL: pre-reap full PIDFD_GET_INFO failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL |
                          PIDFD_INFO_SUPPORTED_MASK | PIDFD_INFO_COREDUMP_CODE)) !=
        (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL |
         PIDFD_INFO_SUPPORTED_MASK | PIDFD_INFO_COREDUMP_CODE)) {
        fprintf(stderr, "FAIL: pre-reap full mask missing expected flags: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    printf("PASS: PIDFD_GET_INFO with full struct returned coredump and supported_mask fields before reap\n");

    /* Reap child and verify post-reap VER0 vs VER1 behavior */
    int wstatus = 0;
    if (waitpid(child, &wstatus, 0) != child) {
        fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
        goto cleanup;
    }
    child_reaped = 1;
    if (!WIFSIGNALED(wstatus) || WTERMSIG(wstatus) != SIGSEGV) {
        fprintf(stderr, "FAIL: unexpected child wait status: 0x%x\n", (unsigned int)wstatus);
        goto cleanup;
    }

    memset(buf.bytes, 0xA5, sizeof(buf.bytes));
    memset(buf.bytes, 0, PIDFD_INFO_SIZE_VER0);
    buf.info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(child_pidfd, cmd_ver0, &buf.info) != 0) {
        fprintf(stderr, "FAIL: post-reap VER0 ioctl failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if ((buf.info.mask & PIDFD_INFO_EXIT) == 0) {
        fprintf(stderr, "FAIL: post-reap VER0 missing PIDFD_INFO_EXIT: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL |
                          PIDFD_INFO_COREDUMP_CODE | PIDFD_INFO_SUPPORTED_MASK)) != 0) {
        fprintf(stderr, "FAIL: post-reap VER0 unexpectedly reported extended fields: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if (!WIFSIGNALED((int)buf.info.exit_code) || WTERMSIG((int)buf.info.exit_code) != SIGSEGV) {
        fprintf(stderr, "FAIL: post-reap VER0 exit_code unexpected: 0x%x\n",
                (unsigned int)buf.info.exit_code);
        goto cleanup;
    }
    if (check_sentinel(buf.bytes, PIDFD_INFO_SIZE_VER0, sizeof(buf.bytes), 0xA5) != 0)
        goto cleanup;
    printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER0 (64 bytes) returned exit_code and excluded coredump fields after reap\n");

    memset(buf.bytes, 0xA5, sizeof(buf.bytes));
    memset(buf.bytes, 0, PIDFD_INFO_SIZE_VER1);
    buf.info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
    if (ioctl(child_pidfd, cmd_ver1, &buf.info) != 0) {
        fprintf(stderr, "FAIL: post-reap VER1 ioctl failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL)) !=
        (PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL)) {
        fprintf(stderr, "FAIL: post-reap VER1 missing EXIT/COREDUMP/COREDUMP_SIGNAL: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if ((buf.info.mask & (PIDFD_INFO_SUPPORTED_MASK | PIDFD_INFO_COREDUMP_CODE)) != 0) {
        fprintf(stderr, "FAIL: post-reap VER1 unexpectedly reported VER2/VER3 fields: 0x%llx\n",
                (unsigned long long)buf.info.mask);
        goto cleanup;
    }
    if (!WIFSIGNALED((int)buf.info.exit_code) || WTERMSIG((int)buf.info.exit_code) != SIGSEGV) {
        fprintf(stderr, "FAIL: post-reap VER1 exit_code unexpected: 0x%x\n",
                (unsigned int)buf.info.exit_code);
        goto cleanup;
    }
    if ((buf.info.coredump_mask & PIDFD_COREDUMPED) == 0 ||
        buf.info.coredump_signal != (uint32_t)SIGSEGV) {
        fprintf(stderr, "FAIL: post-reap VER1 coredump mismatch: mask=0x%x sig=%u\n",
                buf.info.coredump_mask, buf.info.coredump_signal);
        goto cleanup;
    }
    if (check_sentinel(buf.bytes, PIDFD_INFO_SIZE_VER1, sizeof(buf.bytes), 0xA5) != 0)
        goto cleanup;
    printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER1 (72 bytes) returned exit_code, coredump_mask, and coredump_signal after reap\n");

    rc = 0;

cleanup:
    if (child > 0 && !child_reaped) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
    if (core_pattern_saved)
        (void)write_file_all(core_pattern_path, orig_pattern, orig_pattern_len);
    if (child_pidfd >= 0)
        close(child_pidfd);
    if (self_pidfd >= 0)
        close(self_pidfd);
    if (listen_fd >= 0)
        close(listen_fd);
    unlink(sock_path);
    return rc;
}
