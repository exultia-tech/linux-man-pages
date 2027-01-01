// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

_Static_assert(FUTEX_UNLOCK_PI_LIST32 ==
                   (FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32),
               "FUTEX_UNLOCK_PI_LIST32 constant mismatch");
_Static_assert(FUTEX_UNLOCK_PI_LIST32_PRIVATE ==
                   (FUTEX_UNLOCK_PI_LIST32 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_PI_LIST32_PRIVATE constant mismatch");

struct shared_pi_state {
    uint32_t futex_word;
    uint32_t child_tid;
    uint32_t child_observed_val;
    uint32_t child_stage;
    _Alignas(8) uint32_t child_pending[2];
};

static long sys_futex(uint32_t *uaddr, int op, uint32_t val,
                      const struct timespec *timeout,
                      void *uaddr2, uint32_t val3)
{
    return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

static int test_uncontended_unlock(void)
{
    uint32_t futex_word = 0;
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    _Alignas(8) uint32_t pending[2] = { 0x12345678U, 0xCAFEBABEU };
    long ret;

    ret = sys_futex(&futex_word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    if (ret != 0) {
        fprintf(stderr, "FAIL: FUTEX_LOCK_PI failed: ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if ((futex_word & FUTEX_TID_MASK) != tid) {
        fprintf(stderr, "FAIL: expected futex_word tid=%u, got 0x%x\n",
                tid, futex_word);
        return 1;
    }

    ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST32, 0, NULL,
                    &pending[0], 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_PI_LIST32 uncontended failed: ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (futex_word != 0) {
        fprintf(stderr, "FAIL: expected futex_word=0 after unlock, got 0x%x\n",
                futex_word);
        return 1;
    }
    if (pending[0] != 0 || pending[1] != 0xCAFEBABEU) {
        fprintf(stderr,
                "FAIL: unexpected pending words after 32-bit clear: [0]=0x%x [1]=0x%x\n",
                pending[0], pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST32 uncontended unlock cleared 32-bit pending op and preserved upper 32 bits\n");
    return 0;
}

static int test_private_unlock(void)
{
    uint32_t futex_word = 0;
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    _Alignas(8) uint32_t pending[2] = { 0xAABBCCDDU, 0x11223344U };
    long ret;

    ret = sys_futex(&futex_word, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: FUTEX_LOCK_PI_PRIVATE failed: ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if ((futex_word & FUTEX_TID_MASK) != tid) {
        fprintf(stderr, "FAIL: expected private futex_word tid=%u, got 0x%x\n",
                tid, futex_word);
        return 1;
    }

    ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST32_PRIVATE, 0, NULL,
                    &pending[0], 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_PI_LIST32_PRIVATE failed: ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (futex_word != 0 || pending[0] != 0 || pending[1] != 0x11223344U) {
        fprintf(stderr,
                "FAIL: private unlock post-state mismatch: futex=0x%x [0]=0x%x [1]=0x%x\n",
                futex_word, pending[0], pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST32_PRIVATE uncontended unlock cleared 32-bit pending op and preserved upper 32 bits\n");
    return 0;
}

static int test_contended_unlock(void)
{
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz;
    struct shared_pi_state *sh;
    uint32_t parent_tid = (uint32_t)syscall(SYS_gettid);
    _Alignas(8) uint32_t parent_pending[2] = { 0xDEADBEEFU, 0x55AA33CCU };
    pid_t pid;
    pid_t w;
    int status = 0;
    int waiter_seen = 0;
    int iter;
    long ret;

    if (ps <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed\n");
        return 1;
    }
    page_sz = (size_t)ps;
    sh = mmap(NULL, page_sz, PROT_READ | PROT_WRITE,
              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap MAP_SHARED failed: %s\n", strerror(errno));
        return 1;
    }
    memset(sh, 0, sizeof(*sh));

    ret = sys_futex(&sh->futex_word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    if (ret != 0) {
        fprintf(stderr, "FAIL: parent FUTEX_LOCK_PI failed: ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        munmap(sh, page_sz);
        return 1;
    }
    if ((__atomic_load_n(&sh->futex_word, __ATOMIC_ACQUIRE) & FUTEX_TID_MASK) != parent_tid) {
        fprintf(stderr, "FAIL: parent did not acquire PI futex\n");
        munmap(sh, page_sz);
        return 1;
    }

    fflush(stdout);
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
        (void)sys_futex(&sh->futex_word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
        munmap(sh, page_sz);
        return 1;
    }

    if (pid == 0) {
        uint32_t ctid = (uint32_t)syscall(SYS_gettid);
        uint32_t observed;
        long cret;

        __atomic_store_n(&sh->child_tid, ctid, __ATOMIC_RELEASE);
        __atomic_store_n(&sh->child_stage, 1U, __ATOMIC_RELEASE);

        cret = sys_futex(&sh->futex_word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
        if (cret != 0)
            _exit(10);

        observed = __atomic_load_n(&sh->futex_word, __ATOMIC_ACQUIRE);
        __atomic_store_n(&sh->child_observed_val, observed, __ATOMIC_RELEASE);
        if ((observed & FUTEX_TID_MASK) != ctid)
            _exit(11);

        sh->child_pending[0] = 0x13579BDFU;
        sh->child_pending[1] = 0x2468ACE0U;
        cret = sys_futex(&sh->futex_word, FUTEX_UNLOCK_PI_LIST32, 0, NULL,
                         &sh->child_pending[0], 0);
        if (cret != 0)
            _exit(12);
        if (sh->child_pending[0] != 0 || sh->child_pending[1] != 0x2468ACE0U)
            _exit(13);

        __atomic_store_n(&sh->child_stage, 2U, __ATOMIC_RELEASE);
        _exit(0);
    }

    for (iter = 0; iter < 5000; iter++) {
        struct timespec ts = { 0, 1000000L };
        uint32_t val = __atomic_load_n(&sh->futex_word, __ATOMIC_ACQUIRE);
        if ((val & FUTEX_WAITERS) != 0) {
            waiter_seen = 1;
            break;
        }
        if (waitpid(pid, &status, WNOHANG) == pid) {
            fprintf(stderr, "FAIL: child exited early before blocking (status=0x%x)\n",
                    status);
            munmap(sh, page_sz);
            return 1;
        }
        nanosleep(&ts, NULL);
    }

    if (!waiter_seen) {
        fprintf(stderr, "FAIL: timed out waiting for FUTEX_WAITERS bit\n");
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        munmap(sh, page_sz);
        return 1;
    }

    ret = sys_futex(&sh->futex_word, FUTEX_UNLOCK_PI_LIST32, 0, NULL,
                    &parent_pending[0], 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: contended FUTEX_UNLOCK_PI_LIST32 failed: ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        munmap(sh, page_sz);
        return 1;
    }
    if (parent_pending[0] != 0 || parent_pending[1] != 0x55AA33CCU) {
        fprintf(stderr,
                "FAIL: contended parent pending mismatch: [0]=0x%x [1]=0x%x\n",
                parent_pending[0], parent_pending[1]);
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        munmap(sh, page_sz);
        return 1;
    }

    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    if (w != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child waiter failed (w=%d status=0x%x)\n",
                (int)w, status);
        munmap(sh, page_sz);
        return 1;
    }
    if (sh->child_stage != 2U ||
        (sh->child_observed_val & FUTEX_TID_MASK) != sh->child_tid ||
        sh->child_pending[0] != 0 ||
        sh->child_pending[1] != 0x2468ACE0U ||
        sh->futex_word != 0) {
        fprintf(stderr,
                "FAIL: contended post-state mismatch: stage=%u obs=0x%x ctid=%u cpend=[0x%x,0x%x] futex=0x%x\n",
                sh->child_stage, sh->child_observed_val, sh->child_tid,
                sh->child_pending[0], sh->child_pending[1], sh->futex_word);
        munmap(sh, page_sz);
        return 1;
    }

    munmap(sh, page_sz);
    printf("PASS: FUTEX_UNLOCK_PI_LIST32 contended unlock woke waiter, handed off PI ownership, and cleared 32-bit pending op\n");
    return 0;
}

#if __SIZEOF_POINTER__ == 8
static int test_list64_width_contrast(void)
{
    uint32_t futex_word = 0;
    _Alignas(8) uint32_t pending[2] = { 0x11223344U, 0x55667788U };
    long ret;

    ret = sys_futex(&futex_word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    if (ret != 0) {
        fprintf(stderr, "FAIL: FUTEX_LOCK_PI for LIST64 contrast failed: %s\n",
                strerror(errno));
        return 1;
    }
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST64, 0, NULL,
                    &pending[0], 0);
    if (ret != 0) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_PI_LIST64 failed: ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (futex_word != 0 || pending[0] != 0 || pending[1] != 0) {
        fprintf(stderr,
                "FAIL: LIST64 expected full 64-bit clear, got futex=0x%x [0]=0x%x [1]=0x%x\n",
                futex_word, pending[0], pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST64 cleared full 64-bit pending op in contrast to FUTEX_UNLOCK_PI_LIST32\n");
    return 0;
}
#endif

static int test_eperm_not_owner(void)
{
    uint32_t futex_word = 0;
    _Alignas(8) uint32_t pending[2] = { 0xCAFE0005U, 0xBEEF0006U };
    long ret;

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST32, 0, NULL,
                    &pending[0], 0);
    if (ret != -1 || errno != EPERM) {
        fprintf(stderr,
                "FAIL: non-owner unlock expected -1/EPERM, got ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (futex_word != 0 || pending[0] != 0xCAFE0005U || pending[1] != 0xBEEF0006U) {
        fprintf(stderr,
                "FAIL: EPERM path modified state: futex=0x%x [0]=0x%x [1]=0x%x\n",
                futex_word, pending[0], pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST32 failed with EPERM when caller does not own PI futex and preserved pending op\n");
    return 0;
}

static int test_einval_unaligned_uaddr(void)
{
    _Alignas(8) unsigned char buf[16];
    _Alignas(8) uint32_t pending[2] = { 0xCAFE0001U, 0xBEEF0002U };
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    uint32_t *unaligned_uaddr;
    long ret;

    memset(buf, 0, sizeof(buf));
    memcpy(buf + 1, &tid, sizeof(tid));
    unaligned_uaddr = (uint32_t *)(void *)(buf + 1);

    errno = 0;
    ret = sys_futex(unaligned_uaddr, FUTEX_UNLOCK_PI_LIST32, 0, NULL,
                    &pending[0], 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: unaligned uaddr expected -1/EINVAL, got ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (pending[0] != 0xCAFE0001U || pending[1] != 0xBEEF0002U) {
        fprintf(stderr,
                "FAIL: EINVAL path modified pending op: [0]=0x%x [1]=0x%x\n",
                pending[0], pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST32 failed with EINVAL on unaligned uaddr and preserved pending op\n");
    return 0;
}

static int test_efault_inaccessible_uaddr(void)
{
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz;
    void *page;
    _Alignas(8) uint32_t pending[2] = { 0xCAFE0003U, 0xBEEF0004U };
    long ret;

    if (ps <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed\n");
        return 1;
    }
    page_sz = (size_t)ps;
    page = mmap(NULL, page_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap PROT_NONE failed: %s\n", strerror(errno));
        return 1;
    }

    errno = 0;
    ret = sys_futex((uint32_t *)page, FUTEX_UNLOCK_PI_LIST32, 0, NULL,
                    &pending[0], 0);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr,
                "FAIL: PROT_NONE uaddr expected -1/EFAULT, got ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        munmap(page, page_sz);
        return 1;
    }
    if (pending[0] != 0xCAFE0003U || pending[1] != 0xBEEF0004U) {
        fprintf(stderr,
                "FAIL: EFAULT path modified pending op: [0]=0x%x [1]=0x%x\n",
                pending[0], pending[1]);
        munmap(page, page_sz);
        return 1;
    }

    munmap(page, page_sz);
    printf("PASS: FUTEX_UNLOCK_PI_LIST32 failed with EFAULT on inaccessible uaddr and preserved pending op\n");
    return 0;
}

int main(void)
{
    printf("PASS: FUTEX_UNLOCK_PI_LIST32 macro matches FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32\n");

    if (test_uncontended_unlock() != 0)
        return EXIT_FAILURE;
    if (test_private_unlock() != 0)
        return EXIT_FAILURE;
    if (test_contended_unlock() != 0)
        return EXIT_FAILURE;
#if __SIZEOF_POINTER__ == 8
    if (test_list64_width_contrast() != 0)
        return EXIT_FAILURE;
#endif
    if (test_eperm_not_owner() != 0)
        return EXIT_FAILURE;
    if (test_einval_unaligned_uaddr() != 0)
        return EXIT_FAILURE;
    if (test_efault_inaccessible_uaddr() != 0)
        return EXIT_FAILURE;

    return EXIT_SUCCESS;
}
