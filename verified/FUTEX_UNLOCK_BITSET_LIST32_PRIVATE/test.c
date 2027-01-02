// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

_Static_assert(FUTEX_UNLOCK_BITSET_LIST32_PRIVATE ==
               (FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK |
                FUTEX_ROBUST_LIST32 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_BITSET_LIST32_PRIVATE macro mismatch");

struct list32_slot {
    uint32_t pending_op;
    uint32_t canary;
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct list32_slot) == 8, "list32_slot size");
_Static_assert(__builtin_offsetof(struct list32_slot, canary) == 4,
               "canary offset");

static long sys_futex(uint32_t *uaddr, int op, uint32_t val,
                      const struct timespec *timeout,
                      uint32_t *uaddr2, uint32_t val3)
{
    return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

static uint32_t get_tid_u32(void)
{
    return (uint32_t)syscall(SYS_gettid);
}

struct waiter_ctx {
    uint32_t *futex_word;
    uint32_t expected;
    uint32_t bitset;
    _Atomic int tid;
    _Atomic int ready;
    _Atomic int done;
    long ret;
    int err;
};

static void *waiter_thread(void *arg)
{
    struct waiter_ctx *w = arg;
    struct timespec deadline;

    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        w->ret = -1;
        w->err = errno;
        atomic_store(&w->ready, 1);
        atomic_store(&w->done, 1);
        return NULL;
    }
    deadline.tv_sec += 5;

    atomic_store(&w->tid, (int)syscall(SYS_gettid));
    atomic_store(&w->ready, 1);

    errno = 0;
    w->ret = sys_futex(w->futex_word, FUTEX_WAIT_BITSET_PRIVATE,
                       w->expected, &deadline, NULL, w->bitset);
    w->err = errno;
    atomic_store(&w->done, 1);
    return NULL;
}

static int wait_for_sleeping(struct waiter_ctx *w)
{
    char path[64];
    char buf[512];
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };

    for (int i = 0; i < 2000; i++) {
        if (atomic_load(&w->done))
            return -1;
        if (atomic_load(&w->ready)) {
            int tid = atomic_load(&w->tid);
            if (tid > 0) {
                snprintf(path, sizeof(path), "/proc/self/task/%d/stat", tid);
                int fd = open(path, O_RDONLY);
                if (fd >= 0) {
                    ssize_t n = read(fd, buf, sizeof(buf) - 1);
                    close(fd);
                    if (n > 0) {
                        buf[n] = '\0';
                        char *rparen = strrchr(buf, ')');
                        if (rparen != NULL && rparen[1] == ' ' &&
                            rparen[2] == 'S') {
                            struct timespec grace = {
                                .tv_sec = 0,
                                .tv_nsec = 5000000
                            };
                            nanosleep(&grace, NULL);
                            return 0;
                        }
                    }
                }
            }
        }
        nanosleep(&ts, NULL);
    }
    return -1;
}

static int test_unlock_no_waiters(void)
{
    uint32_t futex_word = get_tid_u32() | FUTEX_WAITERS;
    struct list32_slot slot = {
        .pending_op = 0x12345670U,
        .canary = 0xdeadbeefU,
    };
    long ret;

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_BITSET_LIST32_PRIVATE,
                    1U, NULL, &slot.pending_op, 0x1U);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: unlock with 0 waiters returned %ld (errno=%d: %s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (futex_word != 0U) {
        fprintf(stderr,
                "FAIL: futex_word was not unlocked (got 0x%" PRIx32 ")\n",
                futex_word);
        return 1;
    }
    if (slot.pending_op != 0U) {
        fprintf(stderr,
                "FAIL: 32-bit pending_op was not cleared (got 0x%" PRIx32 ")\n",
                slot.pending_op);
        return 1;
    }
    if (slot.canary != 0xdeadbeefU) {
        fprintf(stderr,
                "FAIL: adjacent upper 32-bit canary clobbered (got 0x%" PRIx32 ")\n",
                slot.canary);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_BITSET_LIST32_PRIVATE unlocked futex word, cleared 32-bit pending_op, and preserved upper 32-bit canary (0 waiters)\n");
    return 0;
}

static int test_unlock_selective_bitset_wake(void)
{
    uint32_t expected = get_tid_u32() | FUTEX_WAITERS;
    uint32_t futex_word = expected;
    struct list32_slot slot = {
        .pending_op = 0xabcdef00U,
        .canary = 0xcafebabeU,
    };
    struct waiter_ctx wa = {
        .futex_word = &futex_word,
        .expected = expected,
        .bitset = 0x1U,
        .tid = 0,
        .ready = 0,
        .done = 0,
        .ret = -1,
        .err = 0,
    };
    struct waiter_ctx wb = {
        .futex_word = &futex_word,
        .expected = expected,
        .bitset = 0x2U,
        .tid = 0,
        .ready = 0,
        .done = 0,
        .ret = -1,
        .err = 0,
    };
    pthread_t ta;
    pthread_t tb;
    struct timespec settle = { .tv_sec = 0, .tv_nsec = 10000000 };
    long ret;
    int rc = 0;

    if (pthread_create(&ta, NULL, waiter_thread, &wa) != 0) {
        fprintf(stderr, "FAIL: pthread_create waiter A failed\n");
        return 1;
    }
    if (pthread_create(&tb, NULL, waiter_thread, &wb) != 0) {
        fprintf(stderr, "FAIL: pthread_create waiter B failed\n");
        sys_futex(&futex_word, FUTEX_WAKE_BITSET_PRIVATE, 1U, NULL, NULL, 0xffffffffU);
        pthread_join(ta, NULL);
        return 1;
    }

    if (wait_for_sleeping(&wa) != 0 || wait_for_sleeping(&wb) != 0) {
        fprintf(stderr, "FAIL: waiters did not enter FUTEX_WAIT_BITSET_PRIVATE\n");
        sys_futex(&futex_word, FUTEX_WAKE_BITSET_PRIVATE, 2U, NULL, NULL, 0xffffffffU);
        pthread_join(ta, NULL);
        pthread_join(tb, NULL);
        return 1;
    }

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_BITSET_LIST32_PRIVATE,
                    1U, NULL, &slot.pending_op, 0x1U);
    if (ret != 1) {
        fprintf(stderr,
                "FAIL: selective bitset unlock returned %ld, expected 1 (errno=%d: %s)\n",
                ret, errno, strerror(errno));
        rc = 1;
        goto cleanup_both;
    }
    if (futex_word != 0U) {
        fprintf(stderr,
                "FAIL: futex_word was not cleared on contended unlock (got 0x%" PRIx32 ")\n",
                futex_word);
        rc = 1;
        goto cleanup_both;
    }
    if (slot.pending_op != 0U || slot.canary != 0xcafebabeU) {
        fprintf(stderr,
                "FAIL: pending_op=0x%" PRIx32 " canary=0x%" PRIx32 " after contended unlock\n",
                slot.pending_op, slot.canary);
        rc = 1;
        goto cleanup_both;
    }

    pthread_join(ta, NULL);
    if (wa.ret != 0) {
        fprintf(stderr,
                "FAIL: waiter A returned %ld (errno=%d)\n",
                wa.ret, wa.err);
        sys_futex(&futex_word, FUTEX_WAKE_BITSET_PRIVATE, 1U, NULL, NULL, 0x2U);
        pthread_join(tb, NULL);
        return 1;
    }

    nanosleep(&settle, NULL);
    if (atomic_load(&wb.done) != 0) {
        fprintf(stderr,
                "FAIL: waiter B with non-matching bitset 0x2 woke unexpectedly\n");
        pthread_join(tb, NULL);
        return 1;
    }

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_WAKE_BITSET_PRIVATE,
                    1U, NULL, NULL, 0x2U);
    pthread_join(tb, NULL);
    if (ret != 1 || wb.ret != 0) {
        fprintf(stderr,
                "FAIL: waking waiter B failed (wake=%ld errno=%d wb.ret=%ld wb.err=%d)\n",
                ret, errno, wb.ret, wb.err);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_BITSET_LIST32_PRIVATE unlocked futex, cleared 32-bit pending_op, preserved canary, and selectively woke bitset 0x1 waiter\n");
    return 0;

cleanup_both:
    sys_futex(&futex_word, FUTEX_WAKE_BITSET_PRIVATE, 2U, NULL, NULL, 0xffffffffU);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    return rc;
}

static int test_einval_zero_bitset(void)
{
    uint32_t initial = get_tid_u32() | FUTEX_WAITERS;
    uint32_t futex_word = initial;
    struct list32_slot slot = {
        .pending_op = 0x11223340U,
        .canary = 0x55667788U,
    };
    long ret;

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_BITSET_LIST32_PRIVATE,
                    1U, NULL, &slot.pending_op, 0U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: bitset 0 returned %ld (errno=%d: %s), expected -1/EINVAL\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (futex_word != initial || slot.pending_op != 0x11223340U ||
        slot.canary != 0x55667788U) {
        fprintf(stderr,
                "FAIL: bitset 0 modified state (futex=0x%" PRIx32 " pending=0x%" PRIx32 " canary=0x%" PRIx32 ")\n",
                futex_word, slot.pending_op, slot.canary);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_BITSET_LIST32_PRIVATE with bitset 0 returned EINVAL and left futex and pending_op unchanged\n");
    return 0;
}

static int test_einval_unaligned_uaddr(void)
{
    unsigned char raw[16] __attribute__((aligned(8)));
    uint32_t *unaligned;
    struct list32_slot slot = {
        .pending_op = 0x22334450U,
        .canary = 0x66778899U,
    };
    long ret;

    memset(raw, 0, sizeof(raw));
    unaligned = (uint32_t *)(void *)(raw + 1);

    errno = 0;
    ret = sys_futex(unaligned, FUTEX_UNLOCK_BITSET_LIST32_PRIVATE,
                    1U, NULL, &slot.pending_op, 0x1U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: unaligned uaddr returned %ld (errno=%d: %s), expected -1/EINVAL\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (slot.pending_op != 0x22334450U || slot.canary != 0x66778899U) {
        fprintf(stderr,
                "FAIL: unaligned uaddr modified pending_op=0x%" PRIx32 " canary=0x%" PRIx32 "\n",
                slot.pending_op, slot.canary);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_BITSET_LIST32_PRIVATE with unaligned uaddr returned EINVAL and left pending_op unchanged\n");
    return 0;
}

static int test_efault_prot_none_uaddr(void)
{
    long pg = sysconf(_SC_PAGESIZE);
    void *addr;
    struct list32_slot slot = {
        .pending_op = 0x33445560U,
        .canary = 0x778899aaU,
    };
    long ret;
    int saved_errno;

    if (pg <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", pg);
        return 1;
    }
    addr = mmap(NULL, (size_t)pg, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
        return 1;
    }

    errno = 0;
    ret = sys_futex((uint32_t *)addr, FUTEX_UNLOCK_BITSET_LIST32_PRIVATE,
                    1U, NULL, &slot.pending_op, 0x1U);
    saved_errno = errno;
    munmap(addr, (size_t)pg);

    if (ret != -1 || saved_errno != EFAULT) {
        fprintf(stderr,
                "FAIL: PROT_NONE uaddr returned %ld (errno=%d: %s), expected -1/EFAULT\n",
                ret, saved_errno, strerror(saved_errno));
        return 1;
    }
    if (slot.pending_op != 0x33445560U || slot.canary != 0x778899aaU) {
        fprintf(stderr,
                "FAIL: PROT_NONE uaddr modified pending_op=0x%" PRIx32 " canary=0x%" PRIx32 "\n",
                slot.pending_op, slot.canary);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_BITSET_LIST32_PRIVATE with PROT_NONE uaddr returned EFAULT and left pending_op unchanged\n");
    return 0;
}

int main(void)
{
    if (test_unlock_no_waiters() != 0)
        return EXIT_FAILURE;
    if (test_unlock_selective_bitset_wake() != 0)
        return EXIT_FAILURE;
    if (test_einval_zero_bitset() != 0)
        return EXIT_FAILURE;
    if (test_einval_unaligned_uaddr() != 0)
        return EXIT_FAILURE;
    if (test_efault_prot_none_uaddr() != 0)
        return EXIT_FAILURE;

    printf("PASS: all FUTEX_UNLOCK_BITSET_LIST32_PRIVATE checks passed\n");
    return EXIT_SUCCESS;
}
