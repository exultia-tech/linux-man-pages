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

_Static_assert(FUTEX_UNLOCK_PI_LIST32_PRIVATE ==
               (FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK |
                FUTEX_ROBUST_LIST32 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_PI_LIST32_PRIVATE bitmask mismatch");
_Static_assert(FUTEX_UNLOCK_PI_LIST32_PRIVATE ==
               (FUTEX_UNLOCK_PI_LIST32 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_PI_LIST32_PRIVATE composition mismatch");

struct waiter_ctx {
    uint32_t futex_word;
    uint32_t waiter_tid;
    int waiter_err;
    int waiter_owner_ok;
    int waiter_unlock_err;
};

static long sys_futex_call(void *uaddr, int op, uint32_t val,
                           const struct timespec *timeout,
                           void *uaddr2, uint32_t val3)
{
    return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

static void *waiter_thread(void *arg)
{
    struct waiter_ctx *ctx = arg;
    uint32_t wtid = (uint32_t)syscall(SYS_gettid);
    long rc;

    __atomic_store_n(&ctx->waiter_tid, wtid, __ATOMIC_RELEASE);

    do {
        errno = 0;
        rc = sys_futex_call(&ctx->futex_word, FUTEX_LOCK_PI_PRIVATE,
                            0, NULL, NULL, 0);
    } while (rc == -1 && errno == EINTR);

    if (rc != 0) {
        ctx->waiter_err = errno;
        return NULL;
    }

    if ((__atomic_load_n(&ctx->futex_word, __ATOMIC_ACQUIRE) & FUTEX_TID_MASK) == wtid)
        ctx->waiter_owner_ok = 1;

    errno = 0;
    if (sys_futex_call(&ctx->futex_word, FUTEX_UNLOCK_PI_PRIVATE,
                       0, NULL, NULL, 0) != 0) {
        ctx->waiter_unlock_err = errno;
    }

    return NULL;
}

static int test_uncontended_unlock(uint32_t my_tid)
{
    uint32_t futex_word = 0;
    uint32_t pending[2] __attribute__((aligned(8))) = { 0xdeadbeefU, 0x12345678U };
    long rc;

    errno = 0;
    rc = sys_futex_call(&futex_word, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
    if (rc != 0) {
        fprintf(stderr, "FAIL: FUTEX_LOCK_PI_PRIVATE failed: rc=%ld errno=%d (%s)\n",
                rc, errno, strerror(errno));
        return 1;
    }
    if ((futex_word & FUTEX_TID_MASK) != my_tid) {
        fprintf(stderr, "FAIL: expected owner tid %u, got 0x%x\n",
                (unsigned int)my_tid, (unsigned int)futex_word);
        return 1;
    }

    errno = 0;
    rc = sys_futex_call(&futex_word, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
                        0, NULL, &pending[0], 0);
    if (rc != 0) {
        fprintf(stderr, "FAIL: uncontended FUTEX_UNLOCK_PI_LIST32_PRIVATE failed: rc=%ld errno=%d (%s)\n",
                rc, errno, strerror(errno));
        return 1;
    }
    if (futex_word != 0) {
        fprintf(stderr, "FAIL: futex_word not unlocked: 0x%x\n",
                (unsigned int)futex_word);
        return 1;
    }
    if (pending[0] != 0) {
        fprintf(stderr, "FAIL: 32-bit pending slot was not cleared: 0x%x\n",
                (unsigned int)pending[0]);
        return 1;
    }
    if (pending[1] != 0x12345678U) {
        fprintf(stderr, "FAIL: adjacent 32-bit word was corrupted: 0x%x\n",
                (unsigned int)pending[1]);
        return 1;
    }

    printf("PASS: uncontended FUTEX_UNLOCK_PI_LIST32_PRIVATE unlocked futex and cleared only 32-bit pending slot\n");
    return 0;
}

static int test_contended_unlock(uint32_t my_tid)
{
    struct waiter_ctx ctx;
    uint32_t pending[2] __attribute__((aligned(8))) = { 0xcafebabeU, 0x55aa1234U };
    pthread_t thr;
    long rc;
    int waited = 0;

    memset(&ctx, 0, sizeof(ctx));

    errno = 0;
    rc = sys_futex_call(&ctx.futex_word, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
    if (rc != 0) {
        fprintf(stderr, "FAIL: contended setup FUTEX_LOCK_PI_PRIVATE failed: rc=%ld errno=%d (%s)\n",
                rc, errno, strerror(errno));
        return 1;
    }
    if ((ctx.futex_word & FUTEX_TID_MASK) != my_tid) {
        fprintf(stderr, "FAIL: contended setup expected owner tid %u, got 0x%x\n",
                (unsigned int)my_tid, (unsigned int)ctx.futex_word);
        return 1;
    }

    int perr = pthread_create(&thr, NULL, waiter_thread, &ctx);
    if (perr != 0) {
        fprintf(stderr, "FAIL: pthread_create failed: %d (%s)\n", perr, strerror(perr));
        (void)sys_futex_call(&ctx.futex_word, FUTEX_UNLOCK_PI_PRIVATE, 0, NULL, NULL, 0);
        return 1;
    }

    for (int i = 0; i < 5000; i++) {
        if (__atomic_load_n(&ctx.futex_word, __ATOMIC_ACQUIRE) & FUTEX_WAITERS) {
            waited = 1;
            break;
        }
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };
        nanosleep(&ts, NULL);
    }

    if (!waited) {
        fprintf(stderr, "FAIL: waiter thread did not set FUTEX_WAITERS (futex_word=0x%x)\n",
                (unsigned int)__atomic_load_n(&ctx.futex_word, __ATOMIC_ACQUIRE));
        (void)sys_futex_call(&ctx.futex_word, FUTEX_UNLOCK_PI_PRIVATE, 0, NULL, NULL, 0);
        pthread_join(thr, NULL);
        return 1;
    }

    errno = 0;
    rc = sys_futex_call(&ctx.futex_word, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
                        0, NULL, &pending[0], 0);
    if (rc != 0) {
        fprintf(stderr, "FAIL: contended FUTEX_UNLOCK_PI_LIST32_PRIVATE failed: rc=%ld errno=%d (%s)\n",
                rc, errno, strerror(errno));
        (void)sys_futex_call(&ctx.futex_word, FUTEX_UNLOCK_PI_PRIVATE, 0, NULL, NULL, 0);
        pthread_join(thr, NULL);
        return 1;
    }

    pthread_join(thr, NULL);

    if (pending[0] != 0) {
        fprintf(stderr, "FAIL: contended 32-bit pending slot was not cleared: 0x%x\n",
                (unsigned int)pending[0]);
        return 1;
    }
    if (pending[1] != 0x55aa1234U) {
        fprintf(stderr, "FAIL: contended adjacent 32-bit word was corrupted: 0x%x\n",
                (unsigned int)pending[1]);
        return 1;
    }
    if (ctx.waiter_err != 0) {
        fprintf(stderr, "FAIL: waiter FUTEX_LOCK_PI_PRIVATE failed with errno=%d (%s)\n",
                ctx.waiter_err, strerror(ctx.waiter_err));
        return 1;
    }
    if (!ctx.waiter_owner_ok) {
        fprintf(stderr, "FAIL: waiter did not observe ownership after handover\n");
        return 1;
    }
    if (ctx.waiter_unlock_err != 0) {
        fprintf(stderr, "FAIL: waiter FUTEX_UNLOCK_PI_PRIVATE failed with errno=%d (%s)\n",
                ctx.waiter_unlock_err, strerror(ctx.waiter_unlock_err));
        return 1;
    }
    if (__atomic_load_n(&ctx.futex_word, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "FAIL: futex_word not zero after waiter unlock: 0x%x\n",
                (unsigned int)ctx.futex_word);
        return 1;
    }

    printf("PASS: contended FUTEX_UNLOCK_PI_LIST32_PRIVATE handed off PI lock to waiter and cleared only 32-bit pending slot\n");
    return 0;
}

static int test_eperm(void)
{
    uint32_t unowned = 0;
    uint32_t pending[2] __attribute__((aligned(8))) = { 0xdeadbeefU, 0x12345678U };
    long rc;

    errno = 0;
    rc = sys_futex_call(&unowned, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
                        0, NULL, &pending[0], 0);
    if (rc != -1 || errno != EPERM) {
        fprintf(stderr, "FAIL: expected EPERM for non-owner unlock, got rc=%ld errno=%d (%s)\n",
                rc, errno, strerror(errno));
        return 1;
    }
    if (pending[0] != 0xdeadbeefU || pending[1] != 0x12345678U) {
        fprintf(stderr, "FAIL: pending slot modified on EPERM: [0]=0x%x [1]=0x%x\n",
                (unsigned int)pending[0], (unsigned int)pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST32_PRIVATE returned EPERM for non-owner and preserved pending slot\n");
    return 0;
}

static int test_einval_unaligned(uint32_t my_tid)
{
    unsigned char buf[16] __attribute__((aligned(8)));
    uint32_t pending[2] __attribute__((aligned(8))) = { 0xdeadbeefU, 0x12345678U };
    long rc;

    memset(buf, 0, sizeof(buf));
    memcpy(buf + 1, &my_tid, sizeof(my_tid));

    errno = 0;
    rc = sys_futex_call(buf + 1, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
                        0, NULL, &pending[0], 0);
    if (rc != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for unaligned uaddr, got rc=%ld errno=%d (%s)\n",
                rc, errno, strerror(errno));
        return 1;
    }
    if (pending[0] != 0xdeadbeefU || pending[1] != 0x12345678U) {
        fprintf(stderr, "FAIL: pending slot modified on EINVAL: [0]=0x%x [1]=0x%x\n",
                (unsigned int)pending[0], (unsigned int)pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST32_PRIVATE returned EINVAL for unaligned uaddr and preserved pending slot\n");
    return 0;
}

static int test_efault(void)
{
    uint32_t pending[2] __attribute__((aligned(8))) = { 0xdeadbeefU, 0x12345678U };
    void *bad_page = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long rc;

    if (bad_page == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap PROT_NONE failed: %d (%s)\n",
                errno, strerror(errno));
        return 1;
    }

    errno = 0;
    rc = sys_futex_call(bad_page, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
                        0, NULL, &pending[0], 0);
    int saved_errno = errno;
    munmap(bad_page, 4096);

    if (rc != -1 || saved_errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE uaddr, got rc=%ld errno=%d (%s)\n",
                rc, saved_errno, strerror(saved_errno));
        return 1;
    }
    if (pending[0] != 0xdeadbeefU || pending[1] != 0x12345678U) {
        fprintf(stderr, "FAIL: pending slot modified on EFAULT: [0]=0x%x [1]=0x%x\n",
                (unsigned int)pending[0], (unsigned int)pending[1]);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_PI_LIST32_PRIVATE returned EFAULT for inaccessible uaddr and preserved pending slot\n");
    return 0;
}

int main(void)
{
    uint32_t my_tid = (uint32_t)syscall(SYS_gettid);

    if (test_uncontended_unlock(my_tid) != 0)
        return EXIT_FAILURE;
    if (test_contended_unlock(my_tid) != 0)
        return EXIT_FAILURE;
    if (test_eperm() != 0)
        return EXIT_FAILURE;
    if (test_einval_unaligned(my_tid) != 0)
        return EXIT_FAILURE;
    if (test_efault() != 0)
        return EXIT_FAILURE;

    printf("PASS: all FUTEX_UNLOCK_PI_LIST32_PRIVATE tests succeeded\n");
    return EXIT_SUCCESS;
}
