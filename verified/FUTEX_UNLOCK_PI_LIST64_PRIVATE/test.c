// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

_Static_assert(
    FUTEX_UNLOCK_PI_LIST64_PRIVATE ==
        (FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK | FUTEX_PRIVATE_FLAG),
    "FUTEX_UNLOCK_PI_LIST64_PRIVATE must combine UNLOCK_PI, ROBUST_UNLOCK, and PRIVATE");
_Static_assert(
    FUTEX_UNLOCK_PI_LIST64_PRIVATE ==
        (FUTEX_UNLOCK_PI_LIST64 | FUTEX_PRIVATE_FLAG),
    "FUTEX_UNLOCK_PI_LIST64_PRIVATE must equal FUTEX_UNLOCK_PI_LIST64 | FUTEX_PRIVATE_FLAG");
_Static_assert(
    (FUTEX_UNLOCK_PI_LIST64_PRIVATE & FUTEX_ROBUST_LIST32) == 0,
    "FUTEX_UNLOCK_PI_LIST64_PRIVATE must not set FUTEX_ROBUST_LIST32");
_Static_assert(
    (FUTEX_UNLOCK_PI_LIST64_PRIVATE & FUTEX_CMD_MASK) == FUTEX_UNLOCK_PI,
    "FUTEX_UNLOCK_PI_LIST64_PRIVATE base command must be FUTEX_UNLOCK_PI");

static long sys_futex(uint32_t *uaddr, int op, uint32_t val,
                      const struct timespec *timeout, void *uaddr2,
                      uint32_t val3)
{
    return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

static void test_clock_realtime_rejected(void)
{
    uint32_t my_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t futex_word = my_tid;
    uint64_t pending = 0x1122334455667788ULL;
    long ret;

    errno = 0;
    ret = sys_futex(&futex_word,
                    FUTEX_UNLOCK_PI_LIST64_PRIVATE | FUTEX_CLOCK_REALTIME,
                    0, NULL, &pending, 0);
    if (ret != -1 || errno != ENOSYS) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_PI_LIST64_PRIVATE | FUTEX_CLOCK_REALTIME "
                "returned %ld (errno=%d, expected -1/ENOSYS)\n",
                ret, errno);
        exit(1);
    }
    if (futex_word != my_tid) {
        fprintf(stderr,
                "FAIL: futex_word modified on ENOSYS error (got 0x%x, expected 0x%x)\n",
                futex_word, my_tid);
        exit(1);
    }
    if (pending != 0x1122334455667788ULL) {
        fprintf(stderr,
                "FAIL: pending op cleared on ENOSYS error (got 0x%llx)\n",
                (unsigned long long)pending);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_PI_LIST64_PRIVATE with FUTEX_CLOCK_REALTIME "
           "returned ENOSYS and preserved pending op\n");
}

static void test_uncontended_unlock(void)
{
    uint32_t my_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t futex_word = 0;
    uint64_t pending = 0xdeadbeef12345678ULL;
    long ret;

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: FUTEX_LOCK_PI_PRIVATE failed: ret=%ld errno=%d\n",
                ret, errno);
        exit(1);
    }
    if ((futex_word & FUTEX_TID_MASK) != my_tid) {
        fprintf(stderr,
                "FAIL: expected futex owner %u after LOCK_PI, got 0x%x\n",
                my_tid, futex_word);
        exit(1);
    }

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                    0, NULL, &pending, 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: uncontended FUTEX_UNLOCK_PI_LIST64_PRIVATE failed: "
                "ret=%ld errno=%d\n",
                ret, errno);
        exit(1);
    }
    if (futex_word != 0) {
        fprintf(stderr,
                "FAIL: uncontended FUTEX_UNLOCK_PI_LIST64_PRIVATE left "
                "futex_word=0x%x (expected 0)\n",
                futex_word);
        exit(1);
    }
    if (pending != 0) {
        fprintf(stderr,
                "FAIL: uncontended FUTEX_UNLOCK_PI_LIST64_PRIVATE did not "
                "clear full 64-bit pending op (got 0x%llx)\n",
                (unsigned long long)pending);
        exit(1);
    }
    printf("PASS: uncontended FUTEX_UNLOCK_PI_LIST64_PRIVATE unlocked PI futex "
           "and cleared full 64-bit pending op\n");
}

struct pi_waiter_ctx {
    uint32_t futex_word;
    int waiter_done;
    int waiter_err;
    uint32_t waiter_tid;
};

static void *pi_waiter_thread(void *arg)
{
    struct pi_waiter_ctx *ctx = arg;
    uint32_t my_tid = (uint32_t)syscall(SYS_gettid);
    long ret;

    __atomic_store_n(&ctx->waiter_tid, my_tid, __ATOMIC_RELEASE);

    errno = 0;
    ret = sys_futex(&ctx->futex_word, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
    if (ret != 0) {
        __atomic_store_n(&ctx->waiter_err, errno ? errno : EIO, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->waiter_done, 1, __ATOMIC_RELEASE);
        return NULL;
    }

    if ((__atomic_load_n(&ctx->futex_word, __ATOMIC_ACQUIRE) & FUTEX_TID_MASK) != my_tid) {
        __atomic_store_n(&ctx->waiter_err, EPROTO, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->waiter_done, 1, __ATOMIC_RELEASE);
        return NULL;
    }

    errno = 0;
    ret = sys_futex(&ctx->futex_word, FUTEX_UNLOCK_PI_PRIVATE, 0, NULL, NULL, 0);
    if (ret != 0) {
        __atomic_store_n(&ctx->waiter_err, errno ? errno : EIO, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->waiter_done, 1, __ATOMIC_RELEASE);
        return NULL;
    }

    __atomic_store_n(&ctx->waiter_done, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void test_contended_unlock(void)
{
    static struct robust_list_head head;
    static struct robust_list dummy_entry;
    struct pi_waiter_ctx ctx;
    uint32_t my_tid = (uint32_t)syscall(SYS_gettid);
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };
    pthread_t thr;
    long ret;
    int rc;
    int waited = 0;

    memset(&ctx, 0, sizeof(ctx));
    head.list.next = &head.list;
    head.futex_offset = 0;
    head.list_op_pending = NULL;

    errno = 0;
    ret = syscall(SYS_set_robust_list, &head, sizeof(head));
    if (ret != 0) {
        fprintf(stderr, "FAIL: set_robust_list failed: ret=%ld errno=%d\n",
                ret, errno);
        exit(1);
    }

    errno = 0;
    ret = sys_futex(&ctx.futex_word, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
    if (ret != 0 || (ctx.futex_word & FUTEX_TID_MASK) != my_tid) {
        fprintf(stderr,
                "FAIL: initial FUTEX_LOCK_PI_PRIVATE failed: ret=%ld errno=%d val=0x%x\n",
                ret, errno, ctx.futex_word);
        exit(1);
    }

    rc = pthread_create(&thr, NULL, pi_waiter_thread, &ctx);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_create failed: rc=%d\n", rc);
        exit(1);
    }

    while ((__atomic_load_n(&ctx.futex_word, __ATOMIC_ACQUIRE) & FUTEX_WAITERS) == 0) {
        if (__atomic_load_n(&ctx.waiter_done, __ATOMIC_ACQUIRE) != 0) {
            fprintf(stderr, "FAIL: waiter exited before setting FUTEX_WAITERS (err=%d)\n",
                    __atomic_load_n(&ctx.waiter_err, __ATOMIC_ACQUIRE));
            pthread_join(thr, NULL);
            exit(1);
        }
        if (++waited > 5000) {
            fprintf(stderr, "FAIL: timed out waiting for FUTEX_WAITERS bit\n");
            sys_futex(&ctx.futex_word, FUTEX_UNLOCK_PI_PRIVATE, 0, NULL, NULL, 0);
            pthread_join(thr, NULL);
            exit(1);
        }
        nanosleep(&ts, NULL);
    }

    head.list_op_pending =
        (struct robust_list *)((uintptr_t)&dummy_entry | FUTEX_ROBUST_MOD_PI);

    errno = 0;
    ret = sys_futex(&ctx.futex_word, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                    0, NULL, &head.list_op_pending, 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: contended FUTEX_UNLOCK_PI_LIST64_PRIVATE failed: "
                "ret=%ld errno=%d\n",
                ret, errno);
        head.list_op_pending = NULL;
        pthread_join(thr, NULL);
        exit(1);
    }
    if (head.list_op_pending != NULL) {
        fprintf(stderr,
                "FAIL: contended FUTEX_UNLOCK_PI_LIST64_PRIVATE did not clear "
                "head.list_op_pending (got %p)\n",
                (void *)head.list_op_pending);
        head.list_op_pending = NULL;
        pthread_join(thr, NULL);
        exit(1);
    }

    rc = pthread_join(thr, NULL);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_join failed: rc=%d\n", rc);
        exit(1);
    }
    if (__atomic_load_n(&ctx.waiter_err, __ATOMIC_ACQUIRE) != 0 ||
        __atomic_load_n(&ctx.waiter_done, __ATOMIC_ACQUIRE) != 1) {
        fprintf(stderr, "FAIL: waiter thread failed: done=%d err=%d\n",
                ctx.waiter_done, ctx.waiter_err);
        exit(1);
    }
    if (__atomic_load_n(&ctx.futex_word, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "FAIL: futex_word not zero after waiter unlock: 0x%x\n",
                ctx.futex_word);
        exit(1);
    }
    printf("PASS: contended FUTEX_UNLOCK_PI_LIST64_PRIVATE unlocked PI futex, "
           "woke waiter, and cleared robust_list_head::list_op_pending\n");
}

static void test_eperm_not_owner(void)
{
    uint32_t my_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t other_tid = (my_tid == 1U) ? 2U : 1U;
    uint32_t futex_word = 0;
    uint64_t pending = 0xabcdef0123456789ULL;
    long ret;

    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                    0, NULL, &pending, 0);
    if (ret != -1 || errno != EPERM) {
        fprintf(stderr,
                "FAIL: unlock of zero futex returned %ld (errno=%d, expected -1/EPERM)\n",
                ret, errno);
        exit(1);
    }
    if (futex_word != 0 || pending != 0xabcdef0123456789ULL) {
        fprintf(stderr,
                "FAIL: zero futex EPERM mutated state (futex=0x%x pending=0x%llx)\n",
                futex_word, (unsigned long long)pending);
        exit(1);
    }

    futex_word = other_tid;
    errno = 0;
    ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                    0, NULL, &pending, 0);
    if (ret != -1 || errno != EPERM) {
        fprintf(stderr,
                "FAIL: unlock of foreign-TID futex returned %ld (errno=%d, expected -1/EPERM)\n",
                ret, errno);
        exit(1);
    }
    if (futex_word != other_tid || pending != 0xabcdef0123456789ULL) {
        fprintf(stderr,
                "FAIL: foreign-TID EPERM mutated state (futex=0x%x pending=0x%llx)\n",
                futex_word, (unsigned long long)pending);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_PI_LIST64_PRIVATE returned EPERM when caller "
           "does not own futex and preserved pending op\n");
}

static void test_einval_unaligned(void)
{
    uint8_t buf[8] __attribute__((aligned(8)));
    uint32_t my_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t *unaligned_uaddr = (uint32_t *)(void *)(buf + 1);
    uint64_t pending = 0xfedcba9876543210ULL;
    long ret;

    memset(buf, 0, sizeof(buf));
    memcpy(buf + 1, &my_tid, sizeof(my_tid));

    errno = 0;
    ret = sys_futex(unaligned_uaddr, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                    0, NULL, &pending, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: unaligned uaddr returned %ld (errno=%d, expected -1/EINVAL)\n",
                ret, errno);
        exit(1);
    }
    if (pending != 0xfedcba9876543210ULL) {
        fprintf(stderr,
                "FAIL: pending op cleared on EINVAL error (got 0x%llx)\n",
                (unsigned long long)pending);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_PI_LIST64_PRIVATE with unaligned uaddr "
           "returned EINVAL and preserved pending op\n");
}

static void test_efault_invalid_uaddr(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    void *prot_none;
    uint64_t pending = 0x55aa55aa55aa55aaULL;
    long ret;
    int saved_errno;

    if (page_size <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", page_size);
        exit(1);
    }

    prot_none = mmap(NULL, (size_t)page_size, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (prot_none == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: errno=%d\n", errno);
        exit(1);
    }

    errno = 0;
    ret = sys_futex((uint32_t *)prot_none, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                    0, NULL, &pending, 0);
    saved_errno = errno;
    munmap(prot_none, (size_t)page_size);

    if (ret != -1 || saved_errno != EFAULT) {
        fprintf(stderr,
                "FAIL: PROT_NONE uaddr returned %ld (errno=%d, expected -1/EFAULT)\n",
                ret, saved_errno);
        exit(1);
    }
    if (pending != 0x55aa55aa55aa55aaULL) {
        fprintf(stderr,
                "FAIL: pending op cleared on EFAULT error (got 0x%llx)\n",
                (unsigned long long)pending);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_PI_LIST64_PRIVATE with PROT_NONE uaddr "
           "returned EFAULT and preserved pending op\n");
}

int main(void)
{
    test_clock_realtime_rejected();
    test_uncontended_unlock();
    test_contended_unlock();
    test_eperm_not_owner();
    test_einval_unaligned();
    test_efault_invalid_uaddr();
    printf("PASS: all FUTEX_UNLOCK_PI_LIST64_PRIVATE tests passed\n");
    return 0;
}
