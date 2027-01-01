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
#include <unistd.h>

_Static_assert(FUTEX_ROBUST_UNLOCK == 512, "FUTEX_ROBUST_UNLOCK must be 512");
_Static_assert(FUTEX_ROBUST_LIST32 == 1024, "FUTEX_ROBUST_LIST32 must be 1024");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST64 == (FUTEX_WAKE | FUTEX_ROBUST_UNLOCK),
               "FUTEX_UNLOCK_WAKE_LIST64 definition mismatch");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST64_PRIVATE ==
               (FUTEX_UNLOCK_WAKE_LIST64 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_WAKE_LIST64_PRIVATE definition mismatch");

struct robust_mutex {
    struct robust_list node;
    uint32_t futex_word;
};

struct waiter_ctx {
    struct robust_mutex mtx;
    uint32_t expected_val;
    int waiter_tid;
    int waiter_ready;
    long wait_ret;
    int wait_errno;
};

static struct robust_list_head g_robust_head;

static int wait_until_thread_sleeping(int tid)
{
    char path[64];
    char buf[512];
    int i;

    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", tid);
    for (i = 0; i < 2000; i++) {
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n > 0) {
                buf[n] = '\0';
                char *rparen = strrchr(buf, ')');
                if (rparen != NULL && rparen[1] == ' ' && rparen[2] == 'S')
                    return 0;
            }
        }
        usleep(1000);
    }
    return -1;
}

static void *waiter_fn(void *arg)
{
    struct waiter_ctx *ctx = (struct waiter_ctx *)arg;
    int my_tid = (int)syscall(SYS_gettid);

    __atomic_store_n(&ctx->waiter_tid, my_tid, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->waiter_ready, 1, __ATOMIC_RELEASE);

    errno = 0;
    ctx->wait_ret = syscall(SYS_futex, &ctx->mtx.futex_word,
                            FUTEX_WAIT_PRIVATE, ctx->expected_val,
                            NULL, NULL, 0);
    ctx->wait_errno = errno;
    return NULL;
}

static int test_no_waiters_list64_clear(void)
{
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    uint32_t futex_word = tid | FUTEX_WAITERS;
    uint64_t pending = 0xdeadbeef12345678ULL;
    long ret;

    errno = 0;
    ret = syscall(SYS_futex, &futex_word, FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
                  1, NULL, &pending, 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: no-waiter FUTEX_UNLOCK_WAKE_LIST64_PRIVATE returned %ld (errno=%d: %s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (futex_word != 0) {
        fprintf(stderr,
                "FAIL: futex_word not unlocked to 0 (got 0x%x)\n",
                futex_word);
        return 1;
    }
    if (pending != 0ULL) {
        fprintf(stderr,
                "FAIL: 64-bit list_op_pending not cleared to 0 (got 0x%llx)\n",
                (unsigned long long)pending);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_WAKE_LIST64_PRIVATE unlocks futex word and clears full 64-bit pending pointer with 0 waiters\n");
    return 0;
}

static int test_contended_unlock_and_wake(void)
{
    struct waiter_ctx ctx;
    uint32_t owner_tid = (uint32_t)syscall(SYS_gettid);
    pthread_t thr;
    int rc;
    int wtid;
    int spins;
    long woken;

    memset(&ctx, 0, sizeof(ctx));
    ctx.expected_val = owner_tid | FUTEX_WAITERS;
    __atomic_store_n(&ctx.mtx.futex_word, ctx.expected_val, __ATOMIC_RELEASE);

    g_robust_head.list.next = &g_robust_head.list;
    g_robust_head.futex_offset =
        (long)offsetof(struct robust_mutex, futex_word) -
        (long)offsetof(struct robust_mutex, node);
    g_robust_head.list_op_pending = NULL;

    errno = 0;
    if (syscall(SYS_set_robust_list, &g_robust_head, sizeof(g_robust_head)) != 0) {
        fprintf(stderr, "FAIL: set_robust_list failed (errno=%d: %s)\n",
                errno, strerror(errno));
        return 1;
    }

    rc = pthread_create(&thr, NULL, waiter_fn, &ctx);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_create failed: %s\n", strerror(rc));
        return 1;
    }

    for (spins = 0; spins < 2000; spins++) {
        if (__atomic_load_n(&ctx.waiter_ready, __ATOMIC_ACQUIRE) != 0)
            break;
        usleep(1000);
    }
    wtid = __atomic_load_n(&ctx.waiter_tid, __ATOMIC_ACQUIRE);
    if (wtid <= 0 || wait_until_thread_sleeping(wtid) != 0) {
        fprintf(stderr, "FAIL: waiter thread did not enter sleeping state in time\n");
        __atomic_store_n(&ctx.mtx.futex_word, 0, __ATOMIC_RELEASE);
        syscall(SYS_futex, &ctx.mtx.futex_word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
        pthread_join(thr, NULL);
        return 1;
    }

    g_robust_head.list_op_pending = &ctx.mtx.node;
    errno = 0;
    woken = syscall(SYS_futex, &ctx.mtx.futex_word,
                    FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
                    1, NULL, &g_robust_head.list_op_pending, 0);
    if (woken != 1) {
        fprintf(stderr,
                "FAIL: contended FUTEX_UNLOCK_WAKE_LIST64_PRIVATE expected 1 woken, got %ld (errno=%d: %s)\n",
                woken, errno, strerror(errno));
        __atomic_store_n(&ctx.mtx.futex_word, 0, __ATOMIC_RELEASE);
        syscall(SYS_futex, &ctx.mtx.futex_word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
        g_robust_head.list_op_pending = NULL;
        pthread_join(thr, NULL);
        return 1;
    }

    if (__atomic_load_n(&ctx.mtx.futex_word, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "FAIL: contended futex_word not cleared to 0 (got 0x%x)\n",
                __atomic_load_n(&ctx.mtx.futex_word, __ATOMIC_ACQUIRE));
        g_robust_head.list_op_pending = NULL;
        pthread_join(thr, NULL);
        return 1;
    }

    if (g_robust_head.list_op_pending != NULL) {
        fprintf(stderr,
                "FAIL: robust_list_head.list_op_pending not cleared (got %p)\n",
                (void *)g_robust_head.list_op_pending);
        g_robust_head.list_op_pending = NULL;
        pthread_join(thr, NULL);
        return 1;
    }

    rc = pthread_join(thr, NULL);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_join failed: %s\n", strerror(rc));
        return 1;
    }
    if (ctx.wait_ret != 0) {
        fprintf(stderr, "FAIL: waiter FUTEX_WAIT_PRIVATE returned %ld (errno=%d: %s)\n",
                ctx.wait_ret, ctx.wait_errno, strerror(ctx.wait_errno));
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_WAKE_LIST64_PRIVATE unlocks contended robust futex, clears list_op_pending, and wakes 1 waiter\n");
    return 0;
}

static int test_einval_misaligned_uaddr(void)
{
    unsigned char raw_buf[16] __attribute__((aligned(8)));
    uint32_t *misaligned_uaddr;
    uint64_t pending = 0x1122334455667788ULL;
    long ret;

    memset(raw_buf, 0, sizeof(raw_buf));
    misaligned_uaddr = (uint32_t *)(void *)(raw_buf + 1);

    errno = 0;
    ret = syscall(SYS_futex, misaligned_uaddr, FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
                  1, NULL, &pending, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: misaligned uaddr expected -1/EINVAL, got %ld (errno=%d: %s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    if (pending != 0x1122334455667788ULL) {
        fprintf(stderr,
                "FAIL: list_op_pending modified on EINVAL (got 0x%llx)\n",
                (unsigned long long)pending);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_WAKE_LIST64_PRIVATE rejects misaligned uaddr with EINVAL\n");
    return 0;
}

static int test_efault_prot_none_uaddr(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    void *noaccess;
    uint64_t pending = 0x2233445566778899ULL;
    long ret;
    int saved_errno;

    if (page_size <= 0)
        page_size = 4096;

    noaccess = mmap(NULL, (size_t)page_size, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (noaccess == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
        return 1;
    }

    errno = 0;
    ret = syscall(SYS_futex, (uint32_t *)noaccess,
                  FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
                  1, NULL, &pending, 0);
    saved_errno = errno;
    munmap(noaccess, (size_t)page_size);

    if (ret != -1 || saved_errno != EFAULT) {
        fprintf(stderr,
                "FAIL: PROT_NONE uaddr expected -1/EFAULT, got %ld (errno=%d: %s)\n",
                ret, saved_errno, strerror(saved_errno));
        return 1;
    }
    if (pending != 0x2233445566778899ULL) {
        fprintf(stderr,
                "FAIL: list_op_pending modified on EFAULT (got 0x%llx)\n",
                (unsigned long long)pending);
        return 1;
    }

    printf("PASS: FUTEX_UNLOCK_WAKE_LIST64_PRIVATE rejects PROT_NONE uaddr with EFAULT\n");
    return 0;
}

int main(void)
{
    if (test_no_waiters_list64_clear() != 0)
        return EXIT_FAILURE;
    if (test_contended_unlock_and_wake() != 0)
        return EXIT_FAILURE;
    if (test_einval_misaligned_uaddr() != 0)
        return EXIT_FAILURE;
    if (test_efault_prot_none_uaddr() != 0)
        return EXIT_FAILURE;

    printf("PASS: all FUTEX_UNLOCK_WAKE_LIST64_PRIVATE checks succeeded\n");
    return EXIT_SUCCESS;
}
