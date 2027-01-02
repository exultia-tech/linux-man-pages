// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

_Static_assert(FUTEX_UNLOCK_BITSET_LIST64 ==
               (FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK),
               "FUTEX_UNLOCK_BITSET_LIST64 definition mismatch");
_Static_assert(FUTEX_UNLOCK_BITSET_LIST64_PRIVATE ==
               (FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_BITSET_LIST64_PRIVATE definition mismatch");

struct test_mutex {
    struct robust_list list;
    uint32_t futex;
};

static struct robust_list_head robust_head;
static struct test_mutex mtx;

struct waiter_arg {
    uint32_t *futex_word;
    uint32_t expected;
    uint32_t bitset;
    pid_t tid;
    int ready;
    int done;
    long ret;
    int saved_errno;
};

static void *waiter_fn(void *arg)
{
    struct waiter_arg *w = arg;
    struct timespec ts;

    __atomic_store_n(&w->tid, (pid_t)syscall(SYS_gettid), __ATOMIC_RELEASE);

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        w->ret = -1;
        w->saved_errno = errno;
        __atomic_store_n(&w->ready, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
        return NULL;
    }
    ts.tv_sec += 5;

    __atomic_store_n(&w->ready, 1, __ATOMIC_RELEASE);
    w->ret = syscall(SYS_futex, w->futex_word, FUTEX_WAIT_BITSET_PRIVATE,
                     w->expected, &ts, NULL, w->bitset);
    w->saved_errno = (w->ret == -1) ? errno : 0;
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int wait_for_sleeping(struct waiter_arg *w)
{
    struct timespec req = { .tv_sec = 0, .tv_nsec = 1000000L };
    char path[64];
    char buf[256];
    pid_t tid;
    int i;

    for (i = 0; i < 1000; i++) {
        if (__atomic_load_n(&w->ready, __ATOMIC_ACQUIRE) != 0)
            break;
        (void)nanosleep(&req, NULL);
    }
    if (__atomic_load_n(&w->ready, __ATOMIC_ACQUIRE) == 0)
        return -1;

    tid = __atomic_load_n(&w->tid, __ATOMIC_ACQUIRE);
    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)tid);

    for (i = 0; i < 1000; i++) {
        int fd;
        ssize_t n;
        char *rparen;

        if (__atomic_load_n(&w->done, __ATOMIC_ACQUIRE) != 0)
            return -1;

        fd = open(path, O_RDONLY);
        if (fd >= 0) {
            n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n > 0) {
                buf[n] = '\0';
                rparen = strrchr(buf, ')');
                if (rparen != NULL && rparen[1] == ' ' && rparen[2] == 'S') {
                    (void)nanosleep(&req, NULL);
                    return 0;
                }
            }
        }
        (void)nanosleep(&req, NULL);
    }

    return -1;
}

int main(void)
{
    pid_t self_tid;
    uint32_t locked_val;
    uint32_t observed;
    uint32_t aligned_words[2] = { 0, 0 };
    struct waiter_arg w_a;
    struct waiter_arg w_b;
    pthread_t th_a;
    pthread_t th_b;
    long page_sz;
    void *bad_addr;
    long ret;
    int err;

    self_tid = (pid_t)syscall(SYS_gettid);
    if (self_tid <= 0) {
        fprintf(stderr, "FAIL: gettid failed: %s\n", strerror(errno));
        return 1;
    }

    robust_head.list.next = &robust_head.list;
    robust_head.futex_offset = (long)offsetof(struct test_mutex, futex) -
                               (long)offsetof(struct test_mutex, list);
    robust_head.list_op_pending = NULL;

    if (syscall(SYS_set_robust_list, &robust_head, sizeof(robust_head)) != 0) {
        fprintf(stderr, "FAIL: set_robust_list failed: %s\n", strerror(errno));
        return 1;
    }

    locked_val = (uint32_t)self_tid | FUTEX_WAITERS;

    /* Positive test 1: unlock and clear pending op with no waiters. */
    __atomic_store_n(&mtx.futex, locked_val, __ATOMIC_RELEASE);
    robust_head.list_op_pending = &mtx.list;
    ret = syscall(SYS_futex, &mtx.futex, FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
                  1U, NULL, &robust_head.list_op_pending, 0x1U);
    err = errno;
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: no-waiter FUTEX_UNLOCK_BITSET_LIST64_PRIVATE returned %ld (errno=%d: %s)\n",
                ret, err, strerror(err));
        robust_head.list_op_pending = NULL;
        return 1;
    }
    observed = __atomic_load_n(&mtx.futex, __ATOMIC_ACQUIRE);
    if (observed != 0 || robust_head.list_op_pending != NULL) {
        fprintf(stderr,
                "FAIL: no-waiter unlock left futex=0x%x pending=%p\n",
                observed, (void *)robust_head.list_op_pending);
        robust_head.list_op_pending = NULL;
        return 1;
    }
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64_PRIVATE (0 waiters) unlocked futex and cleared list_op_pending\n");

    /* Positive test 2: selective bitset wakeup with two waiting threads. */
    __atomic_store_n(&mtx.futex, locked_val, __ATOMIC_RELEASE);

    memset(&w_a, 0, sizeof(w_a));
    w_a.futex_word = &mtx.futex;
    w_a.expected = locked_val;
    w_a.bitset = 0x2U;

    memset(&w_b, 0, sizeof(w_b));
    w_b.futex_word = &mtx.futex;
    w_b.expected = locked_val;
    w_b.bitset = 0x4U;

    if (pthread_create(&th_a, NULL, waiter_fn, &w_a) != 0) {
        fprintf(stderr, "FAIL: pthread_create for waiter A failed\n");
        return 1;
    }
    if (pthread_create(&th_b, NULL, waiter_fn, &w_b) != 0) {
        fprintf(stderr, "FAIL: pthread_create for waiter B failed\n");
        __atomic_store_n(&mtx.futex, 0U, __ATOMIC_RELEASE);
        (void)syscall(SYS_futex, &mtx.futex, FUTEX_WAKE_BITSET_PRIVATE,
                      2U, NULL, NULL, FUTEX_BITSET_MATCH_ANY);
        (void)pthread_join(th_a, NULL);
        return 1;
    }

    if (wait_for_sleeping(&w_a) != 0 || wait_for_sleeping(&w_b) != 0) {
        fprintf(stderr, "FAIL: waiters did not enter sleeping state (A ret=%ld errno=%d, B ret=%ld errno=%d)\n",
                w_a.ret, w_a.saved_errno, w_b.ret, w_b.saved_errno);
        __atomic_store_n(&mtx.futex, 0U, __ATOMIC_RELEASE);
        (void)syscall(SYS_futex, &mtx.futex, FUTEX_WAKE_BITSET_PRIVATE,
                      2U, NULL, NULL, FUTEX_BITSET_MATCH_ANY);
        (void)pthread_join(th_a, NULL);
        (void)pthread_join(th_b, NULL);
        return 1;
    }

    /* Wake only waiter A (bitset 0x2). */
    robust_head.list_op_pending = &mtx.list;
    ret = syscall(SYS_futex, &mtx.futex, FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
                  1U, NULL, &robust_head.list_op_pending, 0x2U);
    err = errno;
    if (ret != 1) {
        fprintf(stderr,
                "FAIL: bitset 0x2 unlock expected ret=1, got %ld (errno=%d: %s)\n",
                ret, err, strerror(err));
        robust_head.list_op_pending = NULL;
        __atomic_store_n(&mtx.futex, 0U, __ATOMIC_RELEASE);
        (void)syscall(SYS_futex, &mtx.futex, FUTEX_WAKE_BITSET_PRIVATE,
                      2U, NULL, NULL, FUTEX_BITSET_MATCH_ANY);
        (void)pthread_join(th_a, NULL);
        (void)pthread_join(th_b, NULL);
        return 1;
    }
    observed = __atomic_load_n(&mtx.futex, __ATOMIC_ACQUIRE);
    if (observed != 0 || robust_head.list_op_pending != NULL) {
        fprintf(stderr,
                "FAIL: bitset 0x2 unlock left futex=0x%x pending=%p\n",
                observed, (void *)robust_head.list_op_pending);
        robust_head.list_op_pending = NULL;
        (void)syscall(SYS_futex, &mtx.futex, FUTEX_WAKE_BITSET_PRIVATE,
                      2U, NULL, NULL, FUTEX_BITSET_MATCH_ANY);
        (void)pthread_join(th_a, NULL);
        (void)pthread_join(th_b, NULL);
        return 1;
    }

    if (pthread_join(th_a, NULL) != 0 || w_a.ret != 0) {
        fprintf(stderr, "FAIL: waiter A failed (ret=%ld errno=%d)\n",
                w_a.ret, w_a.saved_errno);
        (void)syscall(SYS_futex, &mtx.futex, FUTEX_WAKE_BITSET_PRIVATE,
                      1U, NULL, NULL, FUTEX_BITSET_MATCH_ANY);
        (void)pthread_join(th_b, NULL);
        return 1;
    }
    if (__atomic_load_n(&w_b.done, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "FAIL: waiter B woke unexpectedly on non-matching bitset 0x2\n");
        (void)pthread_join(th_b, NULL);
        return 1;
    }

    /* Re-lock and wake waiter B (bitset 0x4). */
    __atomic_store_n(&mtx.futex, locked_val, __ATOMIC_RELEASE);
    robust_head.list_op_pending = &mtx.list;
    ret = syscall(SYS_futex, &mtx.futex, FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
                  1U, NULL, &robust_head.list_op_pending, 0x4U);
    err = errno;
    if (ret != 1) {
        fprintf(stderr,
                "FAIL: bitset 0x4 unlock expected ret=1, got %ld (errno=%d: %s)\n",
                ret, err, strerror(err));
        robust_head.list_op_pending = NULL;
        __atomic_store_n(&mtx.futex, 0U, __ATOMIC_RELEASE);
        (void)syscall(SYS_futex, &mtx.futex, FUTEX_WAKE_BITSET_PRIVATE,
                      1U, NULL, NULL, FUTEX_BITSET_MATCH_ANY);
        (void)pthread_join(th_b, NULL);
        return 1;
    }
    observed = __atomic_load_n(&mtx.futex, __ATOMIC_ACQUIRE);
    if (observed != 0 || robust_head.list_op_pending != NULL) {
        fprintf(stderr,
                "FAIL: bitset 0x4 unlock left futex=0x%x pending=%p\n",
                observed, (void *)robust_head.list_op_pending);
        robust_head.list_op_pending = NULL;
        (void)pthread_join(th_b, NULL);
        return 1;
    }
    if (pthread_join(th_b, NULL) != 0 || w_b.ret != 0) {
        fprintf(stderr, "FAIL: waiter B failed (ret=%ld errno=%d)\n",
                w_b.ret, w_b.saved_errno);
        return 1;
    }
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64_PRIVATE selectively woke bitset waiters, unlocked futex, and cleared list_op_pending\n");

    /* Negative test 1: zero bitset -> EINVAL, lock and pending_op preserved. */
    __atomic_store_n(&mtx.futex, locked_val, __ATOMIC_RELEASE);
    robust_head.list_op_pending = &mtx.list;
    ret = syscall(SYS_futex, &mtx.futex, FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
                  1U, NULL, &robust_head.list_op_pending, 0U);
    err = errno;
    if (ret != -1 || err != EINVAL) {
        fprintf(stderr,
                "FAIL: zero bitset expected EINVAL, got ret=%ld errno=%d (%s)\n",
                ret, err, strerror(err));
        robust_head.list_op_pending = NULL;
        return 1;
    }
    observed = __atomic_load_n(&mtx.futex, __ATOMIC_ACQUIRE);
    if (observed != locked_val || robust_head.list_op_pending != &mtx.list) {
        fprintf(stderr,
                "FAIL: zero bitset modified futex=0x%x or pending=%p\n",
                observed, (void *)robust_head.list_op_pending);
        robust_head.list_op_pending = NULL;
        return 1;
    }
    robust_head.list_op_pending = NULL;
    __atomic_store_n(&mtx.futex, 0U, __ATOMIC_RELEASE);
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64_PRIVATE with zero bitset returned EINVAL and preserved lock/list_op_pending\n");

    /* Negative test 2: unaligned uaddr -> EINVAL. */
    robust_head.list_op_pending = &mtx.list;
    ret = syscall(SYS_futex, (char *)aligned_words + 1,
                  FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
                  1U, NULL, &robust_head.list_op_pending, 0x1U);
    err = errno;
    if (ret != -1 || err != EINVAL) {
        fprintf(stderr,
                "FAIL: unaligned uaddr expected EINVAL, got ret=%ld errno=%d (%s)\n",
                ret, err, strerror(err));
        robust_head.list_op_pending = NULL;
        return 1;
    }
    if (robust_head.list_op_pending != &mtx.list) {
        fprintf(stderr, "FAIL: unaligned uaddr cleared list_op_pending\n");
        robust_head.list_op_pending = NULL;
        return 1;
    }
    robust_head.list_op_pending = NULL;
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64_PRIVATE with unaligned uaddr returned EINVAL\n");

    /* Negative test 3: unmapped uaddr -> EFAULT, pending_op preserved. */
    page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed\n");
        return 1;
    }
    bad_addr = mmap(NULL, (size_t)page_sz, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_addr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap failed: %s\n", strerror(errno));
        return 1;
    }
    if (munmap(bad_addr, (size_t)page_sz) != 0) {
        fprintf(stderr, "FAIL: munmap failed: %s\n", strerror(errno));
        return 1;
    }

    robust_head.list_op_pending = &mtx.list;
    ret = syscall(SYS_futex, bad_addr, FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
                  1U, NULL, &robust_head.list_op_pending, 0x1U);
    err = errno;
    if (ret != -1 || err != EFAULT) {
        fprintf(stderr,
                "FAIL: unmapped uaddr expected EFAULT, got ret=%ld errno=%d (%s)\n",
                ret, err, strerror(err));
        robust_head.list_op_pending = NULL;
        return 1;
    }
    if (robust_head.list_op_pending != &mtx.list) {
        fprintf(stderr, "FAIL: unmapped uaddr cleared list_op_pending\n");
        robust_head.list_op_pending = NULL;
        return 1;
    }
    robust_head.list_op_pending = NULL;
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64_PRIVATE with unmapped uaddr returned EFAULT and preserved list_op_pending\n");

    return 0;
}
