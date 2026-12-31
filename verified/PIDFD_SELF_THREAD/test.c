// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/pidfd.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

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
                                   size_t vlen, int advice, unsigned int flags)
{
    return (ssize_t)syscall(__NR_process_madvise, pidfd, iovec, vlen,
                            advice, flags);
}

static void expect_sigusr1(const sigset_t *set, int check_code,
                           int expected_code, int check_val, int expected_val)
{
    siginfo_t got;
    struct timespec ts = { .tv_sec = 2, .tv_nsec = 0 };
    int sig;

    memset(&got, 0, sizeof(got));
    sig = sigtimedwait(set, &got, &ts);
    if (sig != SIGUSR1) {
        fprintf(stderr, "FAIL: sigtimedwait returned %d (errno=%d)\n",
                sig, errno);
        exit(EXIT_FAILURE);
    }
    if (check_code && got.si_code != expected_code) {
        fprintf(stderr, "FAIL: expected si_code=%d, got %d\n",
                expected_code, got.si_code);
        exit(EXIT_FAILURE);
    }
    if (check_val && got.si_value.sival_int != expected_val) {
        fprintf(stderr, "FAIL: expected sival_int=%d, got %d\n",
                expected_val, got.si_value.sival_int);
        exit(EXIT_FAILURE);
    }
}

static void test_sentinel_constants(void)
{
    if (PIDFD_SELF != PIDFD_SELF_THREAD) {
        fprintf(stderr, "FAIL: PIDFD_SELF (%d) != PIDFD_SELF_THREAD (%d)\n",
                PIDFD_SELF, PIDFD_SELF_THREAD);
        exit(EXIT_FAILURE);
    }
    if (PIDFD_SELF_PROCESS != PIDFD_SELF_THREAD_GROUP) {
        fprintf(stderr,
                "FAIL: PIDFD_SELF_PROCESS (%d) != PIDFD_SELF_THREAD_GROUP (%d)\n",
                PIDFD_SELF_PROCESS, PIDFD_SELF_THREAD_GROUP);
        exit(EXIT_FAILURE);
    }
    if (PIDFD_SELF_THREAD >= 0 || PIDFD_SELF_THREAD_GROUP >= 0 ||
        PIDFD_SELF_THREAD == PIDFD_SELF_THREAD_GROUP) {
        fprintf(stderr, "FAIL: invalid sentinel values (%d, %d)\n",
                PIDFD_SELF_THREAD, PIDFD_SELF_THREAD_GROUP);
        exit(EXIT_FAILURE);
    }
    printf("PASS: PIDFD_SELF_THREAD=%d PIDFD_SELF_THREAD_GROUP=%d aliases verified\n",
           PIDFD_SELF_THREAD, PIDFD_SELF_THREAD_GROUP);
}

static void test_pidfd_open_positive(void)
{
    int fd = sys_pidfd_open(getpid(), 0U);
    if (fd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(getpid(), 0) failed (errno=%d)\n",
                errno);
        exit(EXIT_FAILURE);
    }
    close(fd);
    printf("PASS: pidfd_open(getpid(), 0) returned valid pidfd\n");
}

static void test_main_thread_send_signal(const sigset_t *usr1_set)
{
    int sentinels[4] = {
        PIDFD_SELF_THREAD,
        PIDFD_SELF,
        PIDFD_SELF_THREAD_GROUP,
        PIDFD_SELF_PROCESS,
    };
    siginfo_t si;

    for (size_t i = 0; i < sizeof(sentinels) / sizeof(sentinels[0]); i++) {
        errno = 0;
        if (sys_pidfd_send_signal(sentinels[i], 0, NULL, 0U) != 0) {
            fprintf(stderr,
                    "FAIL: pidfd_send_signal(sentinel=%d, 0) failed (errno=%d)\n",
                    sentinels[i], errno);
            exit(EXIT_FAILURE);
        }
    }
    printf("PASS: pidfd_send_signal null probe succeeded for all PIDFD_SELF* sentinels\n");

    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_QUEUE;
    si.si_value.sival_int = 4242;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, &si, 0U) != 0) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, SI_QUEUE) failed (errno=%d)\n",
                errno);
        exit(EXIT_FAILURE);
    }
    expect_sigusr1(usr1_set, 1, SI_QUEUE, 1, 4242);

    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_USER;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, &si, 0U) != 0) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, SI_USER) failed (errno=%d)\n",
                errno);
        exit(EXIT_FAILURE);
    }
    expect_sigusr1(usr1_set, 1, SI_USER, 0, 0);

    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, NULL, 0U) != 0) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1) failed (errno=%d)\n",
                errno);
        exit(EXIT_FAILURE);
    }
    expect_sigusr1(usr1_set, 0, 0, 0, 0);

    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, NULL,
                              (unsigned int)PIDFD_SIGNAL_THREAD_GROUP) != 0) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, PIDFD_SIGNAL_THREAD_GROUP) failed (errno=%d)\n",
                errno);
        exit(EXIT_FAILURE);
    }
    expect_sigusr1(usr1_set, 0, 0, 0, 0);

    printf("PASS: pidfd_send_signal delivered SIGUSR1 via PIDFD_SELF_THREAD and PIDFD_SELF_THREAD_GROUP\n");
}

struct worker_ctx {
    int to_main_wr;
    int to_worker_rd;
    sigset_t usr1_set;
    int fail_code;
    int eperm_errno;
};

static void *worker_fn(void *arg)
{
    struct worker_ctx *ctx = (struct worker_ctx *)arg;
    siginfo_t si;
    sigset_t pending;
    char ch = 'A';
    int ret;

    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_USER;

    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, &si, 0U) != 0) {
        ctx->fail_code = 1;
        return NULL;
    }
    if (sigpending(&pending) != 0 || sigismember(&pending, SIGUSR1) != 1) {
        ctx->fail_code = 2;
        return NULL;
    }
    if (write(ctx->to_main_wr, &ch, 1) != 1) {
        ctx->fail_code = 3;
        return NULL;
    }
    if (read(ctx->to_worker_rd, &ch, 1) != 1) {
        ctx->fail_code = 4;
        return NULL;
    }
    expect_sigusr1(&ctx->usr1_set, 1, SI_USER, 0, 0);

    errno = 0;
    ret = sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, &si, 0U);
    ctx->eperm_errno = errno;
    if (ret != -1 || ctx->eperm_errno != EPERM) {
        ctx->fail_code = 5;
        return NULL;
    }

    ctx->fail_code = 0;
    return NULL;
}

static void test_worker_thread_isolation(const sigset_t *usr1_set)
{
    int to_main[2];
    int to_worker[2];
    pthread_t th;
    struct worker_ctx ctx;
    sigset_t main_pending;
    char ch = 0;

    if (pipe(to_main) != 0) {
        perror("FAIL: pipe(to_main)");
        exit(EXIT_FAILURE);
    }
    if (pipe(to_worker) != 0) {
        close(to_main[0]);
        close(to_main[1]);
        perror("FAIL: pipe(to_worker)");
        exit(EXIT_FAILURE);
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.to_main_wr = to_main[1];
    ctx.to_worker_rd = to_worker[0];
    ctx.usr1_set = *usr1_set;
    ctx.fail_code = -1;

    if (pthread_create(&th, NULL, worker_fn, &ctx) != 0) {
        close(to_main[0]);
        close(to_main[1]);
        close(to_worker[0]);
        close(to_worker[1]);
        fprintf(stderr, "FAIL: pthread_create failed\n");
        exit(EXIT_FAILURE);
    }

    if (read(to_main[0], &ch, 1) != 1) {
        close(to_main[0]);
        close(to_main[1]);
        close(to_worker[0]);
        close(to_worker[1]);
        fprintf(stderr, "FAIL: read from worker failed\n");
        exit(EXIT_FAILURE);
    }

    if (sigpending(&main_pending) != 0 ||
        sigismember(&main_pending, SIGUSR1) != 0) {
        close(to_main[0]);
        close(to_main[1]);
        close(to_worker[0]);
        close(to_worker[1]);
        fprintf(stderr,
                "FAIL: SIGUSR1 sent to worker PIDFD_SELF_THREAD leaked to main thread\n");
        exit(EXIT_FAILURE);
    }

    ch = 'B';
    if (write(to_worker[1], &ch, 1) != 1) {
        close(to_main[0]);
        close(to_main[1]);
        close(to_worker[0]);
        close(to_worker[1]);
        fprintf(stderr, "FAIL: write to worker failed\n");
        exit(EXIT_FAILURE);
    }

    if (pthread_join(th, NULL) != 0) {
        close(to_main[0]);
        close(to_main[1]);
        close(to_worker[0]);
        close(to_worker[1]);
        fprintf(stderr, "FAIL: pthread_join failed\n");
        exit(EXIT_FAILURE);
    }

    close(to_main[0]);
    close(to_main[1]);
    close(to_worker[0]);
    close(to_worker[1]);

    if (ctx.fail_code != 0) {
        fprintf(stderr, "FAIL: worker thread failed with code=%d (errno=%d)\n",
                ctx.fail_code, ctx.eperm_errno);
        exit(EXIT_FAILURE);
    }

    printf("PASS: PIDFD_SELF_THREAD targeted worker thread privately without signaling main thread\n");
    printf("PASS: EPERM verified for worker thread pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SI_USER)\n");
}

static void test_process_madvise_self(void)
{
    long ps = sysconf(_SC_PAGESIZE);
    size_t len;
    void *buf;
    struct iovec iov;
    int sentinels[4] = {
        PIDFD_SELF_THREAD,
        PIDFD_SELF,
        PIDFD_SELF_THREAD_GROUP,
        PIDFD_SELF_PROCESS,
    };

    if (ps <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", ps);
        exit(EXIT_FAILURE);
    }
    len = (size_t)ps;
    buf = mmap(NULL, len, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        perror("FAIL: mmap for process_madvise");
        exit(EXIT_FAILURE);
    }
    memset(buf, 0x5a, len);

    iov.iov_base = buf;
    iov.iov_len = len;
    for (size_t i = 0; i < sizeof(sentinels) / sizeof(sentinels[0]); i++) {
        errno = 0;
        ssize_t n = sys_process_madvise(sentinels[i], &iov, 1,
                                        MADV_WILLNEED, 0U);
        if (n != (ssize_t)len) {
            fprintf(stderr,
                    "FAIL: process_madvise(sentinel=%d) returned %zd (errno=%d)\n",
                    sentinels[i], n, errno);
            munmap(buf, len);
            exit(EXIT_FAILURE);
        }
    }
    munmap(buf, len);
    printf("PASS: process_madvise succeeded with PIDFD_SELF_THREAD and all PIDFD_SELF* sentinels\n");
}

static void test_error_cases(void)
{
    siginfo_t si;
    long ps;
    void *bad_page;
    int ret;

    /* EINVAL: negative sentinel passed as pid to pidfd_open() */
    errno = 0;
    ret = sys_pidfd_open(PIDFD_SELF_THREAD, 0U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: pidfd_open(PIDFD_SELF_THREAD, 0) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }

    /* EINVAL: invalid flags to pidfd_open() */
    errno = 0;
    ret = sys_pidfd_open(getpid(), ~0U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: pidfd_open(getpid(), ~0U) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }

    /* EINVAL: unknown flags to pidfd_send_signal(PIDFD_SELF_THREAD) */
    errno = 0;
    ret = sys_pidfd_send_signal(PIDFD_SELF_THREAD, 0, NULL, ~0U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, flags=~0U) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }

    /* EINVAL: multiple scope flags to pidfd_send_signal(PIDFD_SELF_THREAD) */
    errno = 0;
    ret = sys_pidfd_send_signal(PIDFD_SELF_THREAD, 0, NULL,
                                (unsigned int)(PIDFD_SIGNAL_THREAD |
                                               PIDFD_SIGNAL_THREAD_GROUP));
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, multi scope) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }

    /* EINVAL: mismatched si_signo */
    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR2;
    si.si_code = SI_QUEUE;
    errno = 0;
    ret = sys_pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, &si, 0U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, mismatched si_signo) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }
    printf("PASS: EINVAL verified for pidfd_open(PIDFD_SELF_THREAD) and invalid pidfd_send_signal args\n");

    /* EFAULT: inaccessible non-NULL info pointer */
    ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", ps);
        exit(EXIT_FAILURE);
    }
    bad_page = mmap(NULL, (size_t)ps, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_page == MAP_FAILED) {
        perror("FAIL: mmap PROT_NONE");
        exit(EXIT_FAILURE);
    }
    errno = 0;
    ret = sys_pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1,
                                (siginfo_t *)bad_page, 0U);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, bad info) returned %d (errno=%d)\n",
                ret, errno);
        munmap(bad_page, (size_t)ps);
        exit(EXIT_FAILURE);
    }
    munmap(bad_page, (size_t)ps);
    printf("PASS: EFAULT verified for pidfd_send_signal(PIDFD_SELF_THREAD) with inaccessible info pointer\n");

    /* EPERM: si_code >= 0 with PIDFD_SIGNAL_PROCESS_GROUP */
    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_USER;
    errno = 0;
    ret = sys_pidfd_send_signal(PIDFD_SELF_THREAD, SIGUSR1, &si,
                                (unsigned int)PIDFD_SIGNAL_PROCESS_GROUP);
    if (ret != -1 || errno != EPERM) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD, PGID, SI_USER) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }
    printf("PASS: EPERM verified for pidfd_send_signal(PIDFD_SELF_THREAD, PIDFD_SIGNAL_PROCESS_GROUP, SI_USER)\n");

    /* EBADF: unrecognized negative sentinel */
    errno = 0;
    ret = sys_pidfd_send_signal(-10099, 0, NULL, 0U);
    if (ret != -1 || errno != EBADF) {
        fprintf(stderr,
                "FAIL: pidfd_send_signal(-10099, 0) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }
    printf("PASS: EBADF verified for pidfd_send_signal with unrecognized negative sentinel\n");
}

static void test_esrch(void)
{
    pid_t child = fork();
    int status = 0;
    int ret;

    if (child < 0) {
        perror("FAIL: fork for ESRCH");
        exit(EXIT_FAILURE);
    }
    if (child == 0)
        _exit(0);

    if (waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: waitpid for ESRCH child failed\n");
        exit(EXIT_FAILURE);
    }

    errno = 0;
    ret = sys_pidfd_open(child, 0U);
    if (ret != -1 || errno != ESRCH) {
        fprintf(stderr,
                "FAIL: pidfd_open(reaped_pid) returned %d (errno=%d)\n",
                ret, errno);
        exit(EXIT_FAILURE);
    }
    printf("PASS: ESRCH verified for pidfd_open on reaped pid\n");
}

static void test_emfile(void)
{
    pid_t child = fork();
    int status = 0;

    if (child < 0) {
        perror("FAIL: fork for EMFILE");
        exit(EXIT_FAILURE);
    }
    if (child == 0) {
        struct rlimit rl = { .rlim_cur = 32, .rlim_max = 32 };
        int fds[33];
        int n = 0;
        int got_emfile = 0;

        if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
            _exit(2);

        while (n < 33) {
            errno = 0;
            int fd = sys_pidfd_open(getpid(), 0U);
            if (fd < 0) {
                if (errno == EMFILE)
                    got_emfile = 1;
                break;
            }
            fds[n++] = fd;
        }
        for (int i = 0; i < n; i++)
            close(fds[i]);
        _exit(got_emfile ? 0 : 3);
    }

    if (waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: EMFILE child failed (status=%d)\n", status);
        exit(EXIT_FAILURE);
    }
    printf("PASS: EMFILE verified for pidfd_open when RLIMIT_NOFILE is reached\n");
}

int main(void)
{
    sigset_t usr1_set;

    sigemptyset(&usr1_set);
    sigaddset(&usr1_set, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &usr1_set, NULL) != 0) {
        perror("FAIL: sigprocmask");
        return EXIT_FAILURE;
    }

    test_sentinel_constants();
    test_pidfd_open_positive();
    test_main_thread_send_signal(&usr1_set);
    test_worker_thread_isolation(&usr1_set);
    test_process_madvise_self();
    test_error_cases();
    test_esrch();
    test_emfile();

    printf("PASS: all PIDFD_SELF_THREAD tests passed\n");
    return EXIT_SUCCESS;
}
