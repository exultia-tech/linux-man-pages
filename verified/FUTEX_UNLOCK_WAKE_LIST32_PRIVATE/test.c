// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

_Static_assert(FUTEX_UNLOCK_WAKE_LIST32_PRIVATE ==
               (FUTEX_WAKE | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32 |
                FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_WAKE_LIST32_PRIVATE bitmask mismatch");
_Static_assert((FUTEX_UNLOCK_WAKE_LIST32_PRIVATE & FUTEX_CMD_MASK) ==
               FUTEX_WAKE,
               "FUTEX_UNLOCK_WAKE_LIST32_PRIVATE cmd mask mismatch");

static long sys_futex_call(void *uaddr, int op, uint32_t val,
                           const struct timespec *timeout,
                           void *uaddr2, uint32_t val3)
{
    return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

static void test_clock_realtime_reject(void)
{
    uint32_t owner_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t expected_word = owner_tid | FUTEX_WAITERS;
    uint32_t futex_word = expected_word;
    uint32_t pending_pair[2] = { 0x12345678U, 0xdeadbeefU };
    long ret;

    errno = 0;
    ret = sys_futex_call(&futex_word,
                         FUTEX_UNLOCK_WAKE_LIST32_PRIVATE | FUTEX_CLOCK_REALTIME,
                         1, NULL, &pending_pair[0], 0);
    if (ret != -1 || errno != ENOSYS) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE | FUTEX_CLOCK_REALTIME "
                "expected -1/ENOSYS, got ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        exit(1);
    }
    if (futex_word != expected_word ||
        pending_pair[0] != 0x12345678U ||
        pending_pair[1] != 0xdeadbeefU) {
        fprintf(stderr,
                "FAIL: state modified on ENOSYS: futex=0x%x pending=0x%x canary=0x%x\n",
                futex_word, pending_pair[0], pending_pair[1]);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE | FUTEX_CLOCK_REALTIME "
           "failed with ENOSYS without modifying futex or pending_op\n");
}

static void test_unaligned_uaddr_einval(void)
{
    uint8_t raw[16] __attribute__((aligned(8)));
    uint32_t pending_pair[2] = { 0xabcdef01U, 0xdeadbeefU };
    long ret;

    memset(raw, 0, sizeof(raw));
    errno = 0;
    ret = sys_futex_call(raw + 1, FUTEX_UNLOCK_WAKE_LIST32_PRIVATE,
                         1, NULL, &pending_pair[0], 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE unaligned uaddr "
                "expected -1/EINVAL, got ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        exit(1);
    }
    if (pending_pair[0] != 0xabcdef01U || pending_pair[1] != 0xdeadbeefU) {
        fprintf(stderr,
                "FAIL: pending_op modified on EINVAL: pending=0x%x canary=0x%x\n",
                pending_pair[0], pending_pair[1]);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE with unaligned uaddr "
           "failed with EINVAL and preserved pending_op\n");
}

static void test_fault_uaddr_efault(void)
{
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_size = (ps > 0) ? (size_t)ps : 4096U;
    void *no_access;
    uint32_t pending_pair[2] = { 0x2468ace0U, 0xdeadbeefU };
    long ret;
    int saved_errno;

    no_access = mmap(NULL, page_size, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (no_access == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap PROT_NONE failed: %d (%s)\n",
                errno, strerror(errno));
        exit(1);
    }

    errno = 0;
    ret = sys_futex_call(no_access, FUTEX_UNLOCK_WAKE_LIST32_PRIVATE,
                         1, NULL, &pending_pair[0], 0);
    saved_errno = errno;

    if (munmap(no_access, page_size) != 0) {
        fprintf(stderr, "FAIL: munmap failed: %d (%s)\n",
                errno, strerror(errno));
        exit(1);
    }

    if (ret != -1 || saved_errno != EFAULT) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE PROT_NONE uaddr "
                "expected -1/EFAULT, got ret=%ld errno=%d (%s)\n",
                ret, saved_errno, strerror(saved_errno));
        exit(1);
    }
    if (pending_pair[0] != 0x2468ace0U || pending_pair[1] != 0xdeadbeefU) {
        fprintf(stderr,
                "FAIL: pending_op modified on EFAULT: pending=0x%x canary=0x%x\n",
                pending_pair[0], pending_pair[1]);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE with PROT_NONE uaddr "
           "failed with EFAULT and preserved pending_op\n");
}

static void test_unlock_no_waiters(void)
{
    uint32_t owner_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t futex_word = owner_tid | FUTEX_WAITERS;
    uint32_t pending_pair[2] = { 0x13579bdfU, 0xfeedfaceU };
    long ret;

    errno = 0;
    ret = sys_futex_call(&futex_word, FUTEX_UNLOCK_WAKE_LIST32_PRIVATE,
                         1, NULL, &pending_pair[0], 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE (no waiters) "
                "expected 0, got ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        exit(1);
    }
    if (futex_word != 0U) {
        fprintf(stderr,
                "FAIL: futex_word not unlocked to 0: got 0x%x\n",
                futex_word);
        exit(1);
    }
    if (pending_pair[0] != 0U) {
        fprintf(stderr,
                "FAIL: 32-bit pending_op not cleared: got 0x%x\n",
                pending_pair[0]);
        exit(1);
    }
    if (pending_pair[1] != 0xfeedfaceU) {
        fprintf(stderr,
                "FAIL: upper 32-bit canary clobbered: got 0x%x\n",
                pending_pair[1]);
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE (no waiters) returned 0, "
           "unlocked futex_word to 0, cleared 32-bit pending_op, and preserved canary\n");
}

static int is_thread_sleeping(pid_t tid)
{
    char path[64];
    char buf[512];
    int fd;
    ssize_t n;
    char *rparen;

    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)tid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    rparen = strrchr(buf, ')');
    if (rparen == NULL || rparen[1] != ' ')
        return 0;
    return rparen[2] == 'S';
}

struct waiter_ctx {
    uint32_t futex_word;
    uint32_t expected_val;
    pid_t waiter_tid;
    int ready;
    int wake_ret;
    int wake_errno;
};

static void *waiter_thread(void *arg)
{
    struct waiter_ctx *ctx = arg;
    struct timespec ts = { .tv_sec = 5, .tv_nsec = 0 };
    long ret;

    __atomic_store_n(&ctx->waiter_tid, (pid_t)syscall(SYS_gettid),
                     __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->ready, 1, __ATOMIC_RELEASE);

    errno = 0;
    ret = sys_futex_call(&ctx->futex_word, FUTEX_WAIT_PRIVATE,
                         ctx->expected_val, &ts, NULL, 0);
    ctx->wake_ret = (int)ret;
    ctx->wake_errno = (ret == -1) ? errno : 0;
    return NULL;
}

static void test_unlock_wakes_waiter(void)
{
    struct waiter_ctx ctx;
    pthread_t thr;
    uint32_t owner_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t pending_pair[2] = { 0x87654321U, 0xcafebabeU };
    struct timespec sleep_step = { .tv_sec = 0, .tv_nsec = 2000000L };
    int rc;
    int waited = 0;
    pid_t wtid;
    long ret;
    uint32_t post_val;

    memset(&ctx, 0, sizeof(ctx));
    ctx.expected_val = owner_tid | FUTEX_WAITERS;
    ctx.futex_word = ctx.expected_val;

    rc = pthread_create(&thr, NULL, waiter_thread, &ctx);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_create failed: %d (%s)\n",
                rc, strerror(rc));
        exit(1);
    }

    while (__atomic_load_n(&ctx.ready, __ATOMIC_ACQUIRE) == 0) {
        nanosleep(&sleep_step, NULL);
        if (++waited > 500) {
            fprintf(stderr, "FAIL: waiter thread did not become ready\n");
            exit(1);
        }
    }

    wtid = __atomic_load_n(&ctx.waiter_tid, __ATOMIC_ACQUIRE);
    waited = 0;
    while (!is_thread_sleeping(wtid)) {
        nanosleep(&sleep_step, NULL);
        if (++waited > 500) {
            fprintf(stderr,
                    "FAIL: waiter thread did not enter FUTEX_WAIT_PRIVATE\n");
            exit(1);
        }
    }

    errno = 0;
    ret = sys_futex_call(&ctx.futex_word, FUTEX_UNLOCK_WAKE_LIST32_PRIVATE,
                         1, NULL, &pending_pair[0], 0);
    if (ret != 1) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE (1 waiter) "
                "expected 1, got ret=%ld errno=%d (%s)\n",
                ret, errno, strerror(errno));
        exit(1);
    }

    post_val = __atomic_load_n(&ctx.futex_word, __ATOMIC_ACQUIRE);
    if (post_val != 0U) {
        fprintf(stderr,
                "FAIL: futex_word not unlocked to 0 after wake: got 0x%x\n",
                post_val);
        exit(1);
    }
    if (pending_pair[0] != 0U) {
        fprintf(stderr,
                "FAIL: 32-bit pending_op not cleared after wake: got 0x%x\n",
                pending_pair[0]);
        exit(1);
    }
    if (pending_pair[1] != 0xcafebabeU) {
        fprintf(stderr,
                "FAIL: upper 32-bit canary clobbered after wake: got 0x%x\n",
                pending_pair[1]);
        exit(1);
    }

    rc = pthread_join(thr, NULL);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_join failed: %d (%s)\n",
                rc, strerror(rc));
        exit(1);
    }
    if (ctx.wake_ret != 0) {
        fprintf(stderr,
                "FAIL: waiter FUTEX_WAIT_PRIVATE returned %d errno=%d (%s)\n",
                ctx.wake_ret, ctx.wake_errno, strerror(ctx.wake_errno));
        exit(1);
    }
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE unlocked futex_word to 0, "
           "woke 1 waiter, cleared 32-bit pending_op, and preserved upper 32-bit canary\n");
}

int main(void)
{
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE macro value verified (0x%x)\n",
           (unsigned int)FUTEX_UNLOCK_WAKE_LIST32_PRIVATE);

    test_clock_realtime_reject();
    test_unaligned_uaddr_einval();
    test_fault_uaddr_efault();
    test_unlock_no_waiters();
    test_unlock_wakes_waiter();

    printf("PASS: all FUTEX_UNLOCK_WAKE_LIST32_PRIVATE tests passed\n");
    return 0;
}
