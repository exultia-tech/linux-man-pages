// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int test_basic_read_write(void)
{
    int efd = eventfd(5, 0);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(5, 0): %s\n", strerror(errno));
        return 1;
    }

    int fl = fcntl(efd, F_GETFL);
    if (fl < 0 || (fl & O_ACCMODE) != O_RDWR || (fl & O_NONBLOCK) != 0) {
        fprintf(stderr, "FAIL: unexpected F_GETFL=0x%x\n", (unsigned int)fl);
        close(efd);
        return 1;
    }

    int fdfl = fcntl(efd, F_GETFD);
    if (fdfl < 0 || (fdfl & FD_CLOEXEC) != 0) {
        fprintf(stderr, "FAIL: unexpected F_GETFD=0x%x\n", (unsigned int)fdfl);
        close(efd);
        return 1;
    }

    uint64_t add1 = 10;
    uint64_t add2 = 27;
    if (write(efd, &add1, sizeof(add1)) != (ssize_t)sizeof(add1) ||
        write(efd, &add2, sizeof(add2)) != (ssize_t)sizeof(add2)) {
        fprintf(stderr, "FAIL: write to eventfd: %s\n", strerror(errno));
        close(efd);
        return 1;
    }

    uint64_t val = 0;
    if (read(efd, &val, sizeof(val)) != (ssize_t)sizeof(val)) {
        fprintf(stderr, "FAIL: read from eventfd: %s\n", strerror(errno));
        close(efd);
        return 1;
    }
    if (val != 42) {
        fprintf(stderr, "FAIL: expected counter 42, got %" PRIu64 "\n", val);
        close(efd);
        return 1;
    }

    close(efd);
    printf("PASS: eventfd(5, 0) basic create, O_RDWR, write accumulation, and read reset verified\n");
    return 0;
}

static int test_flags_and_nonblock(void)
{
    int efd = eventfd(0, EFD_CLOEXEC);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0, EFD_CLOEXEC): %s\n", strerror(errno));
        return 1;
    }
    int fdfl = fcntl(efd, F_GETFD);
    int fl = fcntl(efd, F_GETFL);
    close(efd);
    if (fdfl < 0 || (fdfl & FD_CLOEXEC) == 0 || fl < 0 || (fl & O_NONBLOCK) != 0) {
        fprintf(stderr, "FAIL: EFD_CLOEXEC flags mismatch (fdfl=0x%x fl=0x%x)\n",
                (unsigned int)fdfl, (unsigned int)fl);
        return 1;
    }

    efd = eventfd(0, EFD_NONBLOCK);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0, EFD_NONBLOCK): %s\n", strerror(errno));
        return 1;
    }
    fdfl = fcntl(efd, F_GETFD);
    fl = fcntl(efd, F_GETFL);
    close(efd);
    if (fdfl < 0 || (fdfl & FD_CLOEXEC) != 0 || fl < 0 || (fl & O_NONBLOCK) == 0 ||
        (fl & O_ACCMODE) != O_RDWR) {
        fprintf(stderr, "FAIL: EFD_NONBLOCK flags mismatch (fdfl=0x%x fl=0x%x)\n",
                (unsigned int)fdfl, (unsigned int)fl);
        return 1;
    }

    efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0, EFD_CLOEXEC|EFD_NONBLOCK): %s\n", strerror(errno));
        return 1;
    }
    fdfl = fcntl(efd, F_GETFD);
    fl = fcntl(efd, F_GETFL);
    if (fdfl < 0 || (fdfl & FD_CLOEXEC) == 0 || fl < 0 || (fl & O_NONBLOCK) == 0 ||
        (fl & O_ACCMODE) != O_RDWR) {
        fprintf(stderr, "FAIL: combined flags mismatch (fdfl=0x%x fl=0x%x)\n",
                (unsigned int)fdfl, (unsigned int)fl);
        close(efd);
        return 1;
    }

    uint64_t val = 0;
    errno = 0;
    ssize_t nr = read(efd, &val, sizeof(val));
    if (nr != -1 || errno != EAGAIN) {
        fprintf(stderr, "FAIL: nonblocking read on zero counter expected EAGAIN, got nr=%zd errno=%d\n",
                nr, errno);
        close(efd);
        return 1;
    }

    close(efd);
    printf("PASS: eventfd() EFD_CLOEXEC, EFD_NONBLOCK, and nonblocking read EAGAIN verified\n");
    return 0;
}

static int test_semaphore(void)
{
    int efd = eventfd(3, EFD_SEMAPHORE | EFD_NONBLOCK);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(3, EFD_SEMAPHORE|EFD_NONBLOCK): %s\n", strerror(errno));
        return 1;
    }

    for (int i = 0; i < 3; i++) {
        uint64_t val = 0;
        if (read(efd, &val, sizeof(val)) != (ssize_t)sizeof(val) || val != 1) {
            fprintf(stderr, "FAIL: semaphore read %d expected 1, got %" PRIu64 "\n", i, val);
            close(efd);
            return 1;
        }
    }

    uint64_t val = 0;
    errno = 0;
    if (read(efd, &val, sizeof(val)) != -1 || errno != EAGAIN) {
        fprintf(stderr, "FAIL: semaphore empty read expected EAGAIN, got errno=%d\n", errno);
        close(efd);
        return 1;
    }

    uint64_t add = 2;
    if (write(efd, &add, sizeof(add)) != (ssize_t)sizeof(add)) {
        fprintf(stderr, "FAIL: semaphore write(2): %s\n", strerror(errno));
        close(efd);
        return 1;
    }

    for (int i = 0; i < 2; i++) {
        val = 0;
        if (read(efd, &val, sizeof(val)) != (ssize_t)sizeof(val) || val != 1) {
            fprintf(stderr, "FAIL: semaphore post-write read %d expected 1, got %" PRIu64 "\n", i, val);
            close(efd);
            return 1;
        }
    }

    errno = 0;
    if (read(efd, &val, sizeof(val)) != -1 || errno != EAGAIN) {
        fprintf(stderr, "FAIL: semaphore post-write empty read expected EAGAIN, got errno=%d\n", errno);
        close(efd);
        return 1;
    }

    close(efd);
    printf("PASS: eventfd() EFD_SEMAPHORE decrement-by-1 semantics and EAGAIN verified\n");
    return 0;
}

static int test_write_limits_and_io_einval(void)
{
    int efd = eventfd(0, EFD_NONBLOCK);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0, EFD_NONBLOCK): %s\n", strerror(errno));
        return 1;
    }

    uint32_t small = 1;
    errno = 0;
    if (write(efd, &small, sizeof(small)) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: short write expected EINVAL, got errno=%d\n", errno);
        close(efd);
        return 1;
    }

    uint64_t u64max = UINT64_MAX;
    errno = 0;
    if (write(efd, &u64max, sizeof(u64max)) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: write(UINT64_MAX) expected EINVAL, got errno=%d\n", errno);
        close(efd);
        return 1;
    }

    errno = 0;
    if (read(efd, &small, sizeof(small)) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: short read expected EINVAL, got errno=%d\n", errno);
        close(efd);
        return 1;
    }

    uint64_t max_allowed = UINT64_MAX - 1;
    if (write(efd, &max_allowed, sizeof(max_allowed)) != (ssize_t)sizeof(max_allowed)) {
        fprintf(stderr, "FAIL: write(UINT64_MAX-1): %s\n", strerror(errno));
        close(efd);
        return 1;
    }

    uint64_t one = 1;
    errno = 0;
    if (write(efd, &one, sizeof(one)) != -1 || errno != EAGAIN) {
        fprintf(stderr, "FAIL: write past max expected EAGAIN, got errno=%d\n", errno);
        close(efd);
        return 1;
    }

    uint64_t val = 0;
    if (read(efd, &val, sizeof(val)) != (ssize_t)sizeof(val) || val != max_allowed) {
        fprintf(stderr, "FAIL: read max counter got %#" PRIx64 "\n", val);
        close(efd);
        return 1;
    }

    if (write(efd, &one, sizeof(one)) != (ssize_t)sizeof(one)) {
        fprintf(stderr, "FAIL: write(1) after drain: %s\n", strerror(errno));
        close(efd);
        return 1;
    }

    close(efd);
    printf("PASS: eventfd() read/write EINVAL (<8 bytes, UINT64_MAX) and counter-max EAGAIN verified\n");
    return 0;
}

static int test_poll_readiness(void)
{
    int efd = eventfd(0, EFD_NONBLOCK);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0, EFD_NONBLOCK): %s\n", strerror(errno));
        return 1;
    }

    struct pollfd pfd = { .fd = efd, .events = POLLIN | POLLOUT, .revents = 0 };
    int pr = poll(&pfd, 1, 0);
    if (pr != 1 || pfd.revents != POLLOUT) {
        fprintf(stderr, "FAIL: poll(counter=0) expected POLLOUT, got pr=%d revents=0x%x\n",
                pr, (unsigned int)pfd.revents);
        close(efd);
        return 1;
    }

    uint64_t one = 1;
    if (write(efd, &one, sizeof(one)) != (ssize_t)sizeof(one)) {
        fprintf(stderr, "FAIL: write(1): %s\n", strerror(errno));
        close(efd);
        return 1;
    }

    pfd.revents = 0;
    pr = poll(&pfd, 1, 0);
    if (pr != 1 || pfd.revents != (POLLIN | POLLOUT)) {
        fprintf(stderr, "FAIL: poll(counter=1) expected POLLIN|POLLOUT, got pr=%d revents=0x%x\n",
                pr, (unsigned int)pfd.revents);
        close(efd);
        return 1;
    }

    uint64_t fill = UINT64_MAX - 2;
    if (write(efd, &fill, sizeof(fill)) != (ssize_t)sizeof(fill)) {
        fprintf(stderr, "FAIL: write(fill): %s\n", strerror(errno));
        close(efd);
        return 1;
    }

    pfd.revents = 0;
    pr = poll(&pfd, 1, 0);
    if (pr != 1 || pfd.revents != POLLIN) {
        fprintf(stderr, "FAIL: poll(counter=max) expected POLLIN only, got pr=%d revents=0x%x\n",
                pr, (unsigned int)pfd.revents);
        close(efd);
        return 1;
    }

    uint64_t val = 0;
    if (read(efd, &val, sizeof(val)) != (ssize_t)sizeof(val) || val != UINT64_MAX - 1) {
        fprintf(stderr, "FAIL: read after max poll got %#" PRIx64 "\n", val);
        close(efd);
        return 1;
    }

    pfd.revents = 0;
    pr = poll(&pfd, 1, 0);
    if (pr != 1 || pfd.revents != POLLOUT) {
        fprintf(stderr, "FAIL: poll(after drain) expected POLLOUT, got pr=%d revents=0x%x\n",
                pr, (unsigned int)pfd.revents);
        close(efd);
        return 1;
    }

    close(efd);
    printf("PASS: eventfd() poll() POLLIN and POLLOUT readiness transitions verified\n");
    return 0;
}

static int test_fork_inheritance(void)
{
    int efd = eventfd(0, 0);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0, 0): %s\n", strerror(errno));
        return 1;
    }

    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork: %s\n", strerror(errno));
        close(efd);
        return 1;
    }
    if (pid == 0) {
        uint64_t vals[3] = { 1, 2, 4 };
        for (size_t i = 0; i < 3; i++) {
            if (write(efd, &vals[i], sizeof(vals[i])) != (ssize_t)sizeof(vals[i])) {
                close(efd);
                _exit(2);
            }
        }
        close(efd);
        _exit(0);
    }

    uint64_t total = 0;
    while (total < 7) {
        uint64_t v = 0;
        ssize_t nr = read(efd, &v, sizeof(v));
        if (nr < 0 && errno == EINTR)
            continue;
        if (nr != (ssize_t)sizeof(v)) {
            fprintf(stderr, "FAIL: parent read from eventfd: nr=%zd errno=%d\n", nr, errno);
            close(efd);
            (void)waitpid(pid, NULL, 0);
            return 1;
        }
        total += v;
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child wait status=0x%x\n", (unsigned int)status);
        close(efd);
        return 1;
    }
    if (total != 7) {
        fprintf(stderr, "FAIL: expected total 7 from child, got %" PRIu64 "\n", total);
        close(efd);
        return 1;
    }

    close(efd);
    printf("PASS: eventfd() fork() inheritance and cross-process wakeup verified\n");
    return 0;
}

static int test_glibc_helpers(void)
{
    int efd = eventfd(0, EFD_NONBLOCK);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0, EFD_NONBLOCK): %s\n", strerror(errno));
        return 1;
    }

    if (eventfd_write(efd, 123) != 0) {
        fprintf(stderr, "FAIL: eventfd_write(123): %s\n", strerror(errno));
        close(efd);
        return 1;
    }

    eventfd_t val = 0;
    if (eventfd_read(efd, &val) != 0 || val != 123) {
        fprintf(stderr, "FAIL: eventfd_read expected 123, got %" PRIu64 "\n", (uint64_t)val);
        close(efd);
        return 1;
    }

    errno = 0;
    if (eventfd_read(efd, &val) != -1 || errno != EAGAIN) {
        fprintf(stderr, "FAIL: empty eventfd_read expected EAGAIN, got errno=%d\n", errno);
        close(efd);
        return 1;
    }

    close(efd);
    printf("PASS: eventfd_write() and eventfd_read() glibc helpers verified\n");
    return 0;
}

static int test_proc_fdinfo(void)
{
    int efd = eventfd(0x1a, EFD_CLOEXEC);
    if (efd < 0) {
        fprintf(stderr, "FAIL: eventfd(0x1a, EFD_CLOEXEC): %s\n", strerror(errno));
        return 1;
    }

    char path[64];
    int plen = snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", efd);
    if (plen < 0 || (size_t)plen >= sizeof(path)) {
        fprintf(stderr, "FAIL: snprintf fdinfo path\n");
        close(efd);
        return 1;
    }

    int fdi = open(path, O_RDONLY);
    if (fdi < 0) {
        fprintf(stderr, "FAIL: open(%s): %s\n", path, strerror(errno));
        close(efd);
        return 1;
    }

    char buf[1024];
    ssize_t nr = read(fdi, buf, sizeof(buf) - 1);
    int saved_errno = errno;
    close(fdi);
    close(efd);
    if (nr < 0) {
        fprintf(stderr, "FAIL: read(%s): %s\n", path, strerror(saved_errno));
        return 1;
    }
    buf[nr] = '\0';

    const char *p = strstr(buf, "eventfd-count:");
    if (!p) {
        fprintf(stderr, "FAIL: eventfd-count missing from %s\n", path);
        return 1;
    }
    p += strlen("eventfd-count:");
    char *endp = NULL;
    errno = 0;
    unsigned long long count = strtoull(p, &endp, 16);
    if (errno != 0 || endp == p || count != 0x1aULL) {
        fprintf(stderr, "FAIL: expected fdinfo eventfd-count 0x1a, got %#llx\n", count);
        return 1;
    }

    printf("PASS: /proc/self/fdinfo eventfd-count verified\n");
    return 0;
}

static int test_einval_flags(void)
{
    int bad_flags = (int)(~(unsigned int)(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE));

    errno = 0;
    int fd = eventfd(0, bad_flags);
    if (fd >= 0) {
        close(fd);
        fprintf(stderr, "FAIL: eventfd(0, 0x%x) unexpectedly succeeded\n", (unsigned int)bad_flags);
        return 1;
    }
    if (errno != EINVAL) {
        fprintf(stderr, "FAIL: eventfd(0, 0x%x) expected EINVAL, got %d (%s)\n",
                (unsigned int)bad_flags, errno, strerror(errno));
        return 1;
    }

    errno = 0;
    long sfd = syscall(__NR_eventfd2, 0U, bad_flags);
    if (sfd >= 0) {
        close((int)sfd);
        fprintf(stderr, "FAIL: eventfd2(0, 0x%x) unexpectedly succeeded\n", (unsigned int)bad_flags);
        return 1;
    }
    if (errno != EINVAL) {
        fprintf(stderr, "FAIL: eventfd2(0, 0x%x) expected EINVAL, got %d (%s)\n",
                (unsigned int)bad_flags, errno, strerror(errno));
        return 1;
    }

    printf("PASS: eventfd() and eventfd2() returned EINVAL on unsupported flags\n");
    return 0;
}

static int test_emfile(void)
{
    int probe = eventfd(0, EFD_CLOEXEC);
    if (probe < 0) {
        fprintf(stderr, "FAIL: probe eventfd: %s\n", strerror(errno));
        return 1;
    }
    close(probe);

    struct rlimit orig_rl;
    if (getrlimit(RLIMIT_NOFILE, &orig_rl) != 0) {
        fprintf(stderr, "FAIL: getrlimit(RLIMIT_NOFILE): %s\n", strerror(errno));
        return 1;
    }

    struct rlimit low_rl = orig_rl;
    low_rl.rlim_cur = (rlim_t)probe;
    if (setrlimit(RLIMIT_NOFILE, &low_rl) != 0) {
        fprintf(stderr, "FAIL: setrlimit(RLIMIT_NOFILE, %d): %s\n", probe, strerror(errno));
        return 1;
    }

    errno = 0;
    int fd = eventfd(0, 0);
    int saved_errno = errno;

    int restore_rc = setrlimit(RLIMIT_NOFILE, &orig_rl);
    if (fd >= 0)
        close(fd);

    if (restore_rc != 0) {
        fprintf(stderr, "FAIL: restore RLIMIT_NOFILE: %s\n", strerror(errno));
        return 1;
    }
    if (fd != -1 || saved_errno != EMFILE) {
        fprintf(stderr, "FAIL: expected EMFILE, got fd=%d errno=%d (%s)\n",
                fd, saved_errno, strerror(saved_errno));
        return 1;
    }

    printf("PASS: eventfd() returned EMFILE when RLIMIT_NOFILE (%d) reached\n", probe);
    return 0;
}

int main(void)
{
    if (test_basic_read_write() != 0)
        return 1;
    if (test_flags_and_nonblock() != 0)
        return 1;
    if (test_semaphore() != 0)
        return 1;
    if (test_write_limits_and_io_einval() != 0)
        return 1;
    if (test_poll_readiness() != 0)
        return 1;
    if (test_fork_inheritance() != 0)
        return 1;
    if (test_glibc_helpers() != 0)
        return 1;
    if (test_proc_fdinfo() != 0)
        return 1;
    if (test_einval_flags() != 0)
        return 1;
    if (test_emfile() != 0)
        return 1;

    printf("PASS: all eventfd(2) baseline verification tests succeeded\n");
    return 0;
}
