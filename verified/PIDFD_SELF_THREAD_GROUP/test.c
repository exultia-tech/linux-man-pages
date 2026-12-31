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
#include <unistd.h>

static volatile sig_atomic_t g_sig_count = 0;
static volatile sig_atomic_t g_sig_code = 0;
static volatile sig_atomic_t g_sig_val = 0;

static void
sigusr1_handler(int sig, siginfo_t *info, void *ucontext)
{
    (void)sig;
    (void)ucontext;
    g_sig_count++;
    if (info != NULL) {
        g_sig_code = info->si_code;
        g_sig_val = info->si_value.sival_int;
    }
}

static int
sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int
sys_pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_send_signal, pidfd, sig, info, flags);
}

static ssize_t
sys_process_madvise(int pidfd, const struct iovec *iovec, size_t vlen,
                    int advice, unsigned int flags)
{
    return (ssize_t)syscall(__NR_process_madvise, pidfd, iovec, vlen,
                            advice, flags);
}

struct worker_result {
    int ok;
    char msg[256];
};

static void *
worker_fn(void *arg)
{
    struct worker_result *res = (struct worker_result *)arg;
    siginfo_t si;

    res->ok = 0;
    res->msg[0] = '\0';

    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL, 0) != 0) {
        snprintf(res->msg, sizeof(res->msg),
                 "worker null signal failed: %s", strerror(errno));
        return NULL;
    }

    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL,
                              (unsigned int)PIDFD_SIGNAL_THREAD) != 0) {
        snprintf(res->msg, sizeof(res->msg),
                 "worker PIDFD_SIGNAL_THREAD failed: %s", strerror(errno));
        return NULL;
    }

    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_QUEUE;
    si.si_value.sival_int = 77;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, &si, 0) != 0) {
        snprintf(res->msg, sizeof(res->msg),
                 "worker SI_QUEUE failed: %s", strerror(errno));
        return NULL;
    }

    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_TKILL;
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, &si, 0) != -1 ||
        errno != EPERM) {
        snprintf(res->msg, sizeof(res->msg),
                 "worker SI_TKILL expected EPERM, got errno=%d (%s)",
                 errno, strerror(errno));
        return NULL;
    }

    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = 0;
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, &si, 0) != -1 ||
        errno != EPERM) {
        snprintf(res->msg, sizeof(res->msg),
                 "worker si_code=0 expected EPERM, got errno=%d (%s)",
                 errno, strerror(errno));
        return NULL;
    }

    res->ok = 1;
    return NULL;
}

static int
test_process_group_scope(void)
{
    pid_t child;
    int status = 0;

    fflush(stdout);
    fflush(stderr);
    child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork for process group test: %s\n", strerror(errno));
        return 1;
    }
    if (child == 0) {
        siginfo_t si;

        /* Fresh child inherits parent PGID, so its PID is not a PGID. */
        errno = 0;
        if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL,
                                  (unsigned int)PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
            errno != ESRCH) {
            _exit(10);
        }

        /* Become process group leader so PID == PGID. */
        if (setpgid(0, 0) != 0) {
            _exit(11);
        }

        if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL,
                                  (unsigned int)PIDFD_SIGNAL_PROCESS_GROUP) != 0) {
            _exit(12);
        }

        /* Process-group scope with SI_TKILL must fail with EPERM. */
        memset(&si, 0, sizeof(si));
        si.si_signo = SIGUSR1;
        si.si_code = SI_TKILL;
        errno = 0;
        if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, &si,
                                  (unsigned int)PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
            errno != EPERM) {
            _exit(13);
        }

        _exit(0);
    }

    if (waitpid(child, &status, 0) != child) {
        fprintf(stderr, "FAIL: waitpid for process group child: %s\n", strerror(errno));
        return 1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: process group child failed (status=%d, code=%d)\n",
                status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return 1;
    }

    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, PIDFD_SIGNAL_PROCESS_GROUP) on non-leader failed with ESRCH\n");
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, PIDFD_SIGNAL_PROCESS_GROUP) on PGID leader succeeded\n");
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SI_TKILL, PIDFD_SIGNAL_PROCESS_GROUP) failed with EPERM\n");

    /* Reaped child PID no longer exists; pidfd_open must fail with ESRCH. */
    errno = 0;
    int pfd = sys_pidfd_open(child, 0);
    int saved = errno;
    if (pfd >= 0) {
        close(pfd);
    }
    if (pfd != -1 || saved != ESRCH) {
        fprintf(stderr, "FAIL: pidfd_open(reaped_pid, 0) expected ESRCH, got fd=%d errno=%d\n",
                pfd, saved);
        return 1;
    }
    printf("PASS: pidfd_open(reaped_pid, 0) failed with ESRCH\n");
    return 0;
}

static int
test_pidfd_open_emfile(void)
{
    pid_t child;
    int status = 0;

    fflush(stdout);
    fflush(stderr);
    child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork for EMFILE test: %s\n", strerror(errno));
        return 1;
    }
    if (child == 0) {
        int fds[64];
        int nfds = 0;
        int rc = 0;
        struct rlimit rl;
        int probe = dup(STDOUT_FILENO);
        if (probe < 0) {
            _exit(20);
        }
        close(probe);

        if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
            _exit(21);
        }
        rlim_t limit = (rlim_t)probe + 4;
        if (limit > rl.rlim_max) {
            limit = rl.rlim_max;
        }
        rl.rlim_cur = limit;
        rl.rlim_max = limit;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
            _exit(22);
        }

        while (nfds < 64) {
            int d = dup(STDOUT_FILENO);
            if (d < 0) {
                if (errno != EMFILE) {
                    rc = 23;
                }
                break;
            }
            fds[nfds++] = d;
        }

        if (rc == 0) {
            errno = 0;
            int pfd = sys_pidfd_open(getpid(), 0);
            int saved = errno;
            if (pfd >= 0) {
                close(pfd);
            }
            if (pfd != -1 || saved != EMFILE) {
                rc = 24;
            }
        }

        for (int i = 0; i < nfds; i++) {
            close(fds[i]);
        }
        _exit(rc);
    }

    if (waitpid(child, &status, 0) != child) {
        fprintf(stderr, "FAIL: waitpid for EMFILE child: %s\n", strerror(errno));
        return 1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: EMFILE child failed (code=%d)\n",
                WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return 1;
    }
    printf("PASS: pidfd_open(getpid(), 0) at RLIMIT_NOFILE failed with EMFILE\n");
    return 0;
}

int
main(void)
{
    struct sigaction sa;
    siginfo_t si;
    pthread_t thr;
    struct worker_result wres;
    long pg_long;
    size_t pg;
    void *buf;
    void *inval;
    struct iovec iov;
    ssize_t adv;
    int pfd;
    int saved;

    if (PIDFD_SELF_THREAD_GROUP != -10001 ||
        PIDFD_SELF_PROCESS != PIDFD_SELF_THREAD_GROUP) {
        fprintf(stderr, "FAIL: unexpected PIDFD_SELF_THREAD_GROUP=%d PIDFD_SELF_PROCESS=%d\n",
                PIDFD_SELF_THREAD_GROUP, PIDFD_SELF_PROCESS);
        return EXIT_FAILURE;
    }
    printf("PASS: PIDFD_SELF_THREAD_GROUP (%d) matches PIDFD_SELF_PROCESS (%d)\n",
           PIDFD_SELF_THREAD_GROUP, PIDFD_SELF_PROCESS);

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigusr1_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        fprintf(stderr, "FAIL: sigaction(SIGUSR1): %s\n", strerror(errno));
        return EXIT_FAILURE;
    }

    /* Positive: null signals with PIDFD_SELF_THREAD_GROUP and PIDFD_SELF_PROCESS. */
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL, 0) != 0) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0): %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0) succeeded\n");

    if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, 0) != 0) {
        fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, 0): %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, 0) succeeded\n");

    /* Positive: deliver SIGUSR1 via PIDFD_SELF_THREAD_GROUP. */
    g_sig_count = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, NULL, 0) != 0 ||
        g_sig_count != 1) {
        fprintf(stderr, "FAIL: SIGUSR1 delivery via PIDFD_SELF_THREAD_GROUP failed (count=%d, errno=%s)\n",
                (int)g_sig_count, strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1) delivered signal\n");

    /* Positive: deliver SIGUSR1 with SI_QUEUE via PIDFD_SELF_PROCESS. */
    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_QUEUE;
    si.si_value.sival_int = 0x1234;
    if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, &si, 0) != 0 ||
        g_sig_count != 2 || g_sig_code != SI_QUEUE || g_sig_val != 0x1234) {
        fprintf(stderr, "FAIL: SI_QUEUE via PIDFD_SELF_PROCESS failed (count=%d, code=%d, val=%#x)\n",
                (int)g_sig_count, (int)g_sig_code, (unsigned int)g_sig_val);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, SI_QUEUE) delivered payload\n");

    /* Positive: thread-group leader sending SI_TKILL to PIDFD_SELF_THREAD_GROUP. */
    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR1;
    si.si_code = SI_TKILL;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, &si, 0) != 0 ||
        g_sig_count != 3 || g_sig_code != SI_TKILL) {
        fprintf(stderr, "FAIL: leader SI_TKILL via PIDFD_SELF_THREAD_GROUP failed (errno=%s)\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: leader pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SI_TKILL) succeeded\n");

    /* Positive: scope overrides PIDFD_SIGNAL_THREAD and PIDFD_SIGNAL_THREAD_GROUP. */
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL,
                              (unsigned int)PIDFD_SIGNAL_THREAD) != 0 ||
        sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL,
                              (unsigned int)PIDFD_SIGNAL_THREAD_GROUP) != 0) {
        fprintf(stderr, "FAIL: pidfd_send_signal thread/tgid scope override: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP) thread and thread-group scope overrides succeeded\n");

    /* Positive & negative: PIDFD_SIGNAL_PROCESS_GROUP (ESRCH, success, EPERM) and reaped pid ESRCH. */
    if (test_process_group_scope() != 0) {
        return EXIT_FAILURE;
    }

    /* Multi-threaded worker: positive calls and EPERM on SI_TKILL / si_code >= 0. */
    if (pthread_create(&thr, NULL, worker_fn, &wres) != 0) {
        fprintf(stderr, "FAIL: pthread_create failed\n");
        return EXIT_FAILURE;
    }
    if (pthread_join(thr, NULL) != 0) {
        fprintf(stderr, "FAIL: pthread_join failed\n");
        return EXIT_FAILURE;
    }
    if (!wres.ok) {
        fprintf(stderr, "FAIL: %s\n", wres.msg);
        return EXIT_FAILURE;
    }
    printf("PASS: worker thread pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SI_TKILL) failed with EPERM\n");

    /* Positive & negative: process_madvise with PIDFD_SELF_THREAD_GROUP / PIDFD_SELF_PROCESS / -20000. */
    pg_long = sysconf(_SC_PAGESIZE);
    pg = (pg_long > 0) ? (size_t)pg_long : 4096U;
    buf = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(buf): %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    iov.iov_base = buf;
    iov.iov_len = pg;

    adv = sys_process_madvise(PIDFD_SELF_THREAD_GROUP, &iov, 1, MADV_WILLNEED, 0);
    if (adv != (ssize_t)pg) {
        fprintf(stderr, "FAIL: process_madvise(PIDFD_SELF_THREAD_GROUP): ret=%zd errno=%s\n",
                adv, strerror(errno));
        munmap(buf, pg);
        return EXIT_FAILURE;
    }
    printf("PASS: process_madvise(PIDFD_SELF_THREAD_GROUP, MADV_WILLNEED) succeeded\n");

    adv = sys_process_madvise(PIDFD_SELF_PROCESS, &iov, 1, MADV_WILLNEED, 0);
    if (adv != (ssize_t)pg) {
        fprintf(stderr, "FAIL: process_madvise(PIDFD_SELF_PROCESS): ret=%zd errno=%s\n",
                adv, strerror(errno));
        munmap(buf, pg);
        return EXIT_FAILURE;
    }
    printf("PASS: process_madvise(PIDFD_SELF_PROCESS, MADV_WILLNEED) succeeded\n");

    errno = 0;
    adv = sys_process_madvise(-20000, &iov, 1, MADV_WILLNEED, 0);
    saved = errno;
    if (munmap(buf, pg) != 0) {
        fprintf(stderr, "FAIL: munmap(buf): %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    if (adv != -1 || saved != EBADF) {
        fprintf(stderr, "FAIL: process_madvise(-20000) expected EBADF, got ret=%zd errno=%d\n",
                adv, saved);
        return EXIT_FAILURE;
    }
    printf("PASS: process_madvise(-20000) failed with EBADF\n");

    /* Negative: EINVAL for pidfd_open(PIDFD_SELF_THREAD_GROUP, 0) and invalid flags. */
    errno = 0;
    pfd = sys_pidfd_open(PIDFD_SELF_THREAD_GROUP, 0);
    saved = errno;
    if (pfd >= 0) {
        close(pfd);
    }
    if (pfd != -1 || saved != EINVAL) {
        fprintf(stderr, "FAIL: pidfd_open(PIDFD_SELF_THREAD_GROUP, 0) expected EINVAL, got fd=%d errno=%d\n",
                pfd, saved);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_open(PIDFD_SELF_THREAD_GROUP, 0) failed with EINVAL\n");

    errno = 0;
    pfd = sys_pidfd_open(getpid(), ~0U);
    saved = errno;
    if (pfd >= 0) {
        close(pfd);
    }
    if (pfd != -1 || saved != EINVAL) {
        fprintf(stderr, "FAIL: pidfd_open(getpid(), ~0U) expected EINVAL, got fd=%d errno=%d\n",
                pfd, saved);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_open(getpid(), ~0U) failed with EINVAL\n");

    /* Negative: EINVAL for unknown flags, multiple scope flags, and si_signo mismatch. */
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL, ~0U) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: unknown flags expected EINVAL, got errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, unknown flags) failed with EINVAL\n");

    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, 0, NULL,
                              (unsigned int)(PIDFD_SIGNAL_THREAD |
                                             PIDFD_SIGNAL_THREAD_GROUP)) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: multiple scope flags expected EINVAL, got errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, multiple scope flags) failed with EINVAL\n");

    memset(&si, 0, sizeof(si));
    si.si_signo = SIGUSR2;
    si.si_code = SI_QUEUE;
    errno = 0;
    if (sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1, &si, 0) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: mismatched si_signo expected EINVAL, got errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, mismatched si_signo) failed with EINVAL\n");

    /* Negative: EFAULT for unreadable non-NULL siginfo_t pointer. */
    inval = mmap(NULL, pg, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (inval == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(inval): %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    errno = 0;
    pfd = sys_pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, SIGUSR1,
                                (siginfo_t *)inval, 0);
    saved = errno;
    if (munmap(inval, pg) != 0) {
        fprintf(stderr, "FAIL: munmap(inval): %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    if (pfd != -1 || saved != EFAULT) {
        fprintf(stderr, "FAIL: invalid siginfo pointer expected EFAULT, got ret=%d errno=%d\n",
                pfd, saved);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(PIDFD_SELF_THREAD_GROUP, invalid info) failed with EFAULT\n");

    /* Negative: EBADF for unrecognized negative sentinel values (including old -20000). */
    errno = 0;
    if (sys_pidfd_send_signal(-20000, 0, NULL, 0) != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: pidfd_send_signal(-20000) expected EBADF, got errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(-20000, 0) failed with EBADF\n");

    errno = 0;
    if (sys_pidfd_send_signal(-10099, 0, NULL, 0) != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: pidfd_send_signal(-10099) expected EBADF, got errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    printf("PASS: pidfd_send_signal(-10099, 0) failed with EBADF\n");

    /* Negative: EMFILE from pidfd_open() at RLIMIT_NOFILE. */
    if (test_pidfd_open_emfile() != 0) {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
