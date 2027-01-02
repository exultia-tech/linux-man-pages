// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

_Static_assert(FUTEX_UNLOCK_BITSET_LIST64 ==
               (FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK),
               "FUTEX_UNLOCK_BITSET_LIST64 must equal FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK");

struct shared_state {
    struct robust_list node;
    uint32_t futex;
    int waiter1_ready;
    int waiter2_ready;
    int waiter1_done;
    int waiter2_done;
    int waiter1_ret;
    int waiter1_err;
    int waiter2_ret;
    int waiter2_err;
};

static struct robust_list_head test_head;

static void sleep_ms(long ms)
{
    struct timespec req = {
        .tv_sec = ms / 1000,
        .tv_nsec = (ms % 1000) * 1000000L,
    };
    nanosleep(&req, NULL);
}

static int wait_until_sleeping(pid_t pid, const int *ready_flag)
{
    char path[64];
    char buf[512];
    int i;

    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);

    for (i = 0; i < 2000; i++) {
        if (__atomic_load_n(ready_flag, __ATOMIC_ACQUIRE) != 0)
            break;
        sleep_ms(1);
    }
    if (__atomic_load_n(ready_flag, __ATOMIC_ACQUIRE) == 0)
        return -1;

    for (i = 0; i < 2000; i++) {
        int fd = open(path, O_RDONLY);
        if (fd < 0)
            return -1;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            char *rparen = strrchr(buf, ')');
            if (rparen != NULL && rparen[1] == ' ' && rparen[2] == 'S')
                return 0;
        }
        sleep_ms(1);
    }
    return -1;
}

static pid_t spawn_waiter(struct shared_state *sh, uint32_t expected,
                          uint32_t bitset, int *ready_flag, int *done_flag,
                          int *out_ret, int *out_err)
{
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
            _exit(10);
        ts.tv_sec += 5;
        __atomic_store_n(ready_flag, 1, __ATOMIC_RELEASE);
        errno = 0;
        long r = syscall(SYS_futex, &sh->futex, FUTEX_WAIT_BITSET,
                         expected, &ts, (void *)NULL, bitset);
        int err = (r < 0) ? errno : 0;
        __atomic_store_n(out_ret, (int)r, __ATOMIC_RELEASE);
        __atomic_store_n(out_err, err, __ATOMIC_RELEASE);
        __atomic_store_n(done_flag, 1, __ATOMIC_RELEASE);
        _exit(r == 0 ? 0 : 11);
    }
    return pid;
}

int main(void)
{
    int rc = EXIT_FAILURE;
    pid_t pid1 = -1;
    pid_t pid2 = -1;
    struct robust_list_head *orig_head = NULL;
    size_t orig_len = 0;
    int robust_changed = 0;
    struct shared_state *sh = MAP_FAILED;
    uint32_t tid;
    uint32_t locked_val;
    uint32_t fval;
    long ret;
    int status;
    void *unmapped_page;
    uint32_t aligned_buf[2] = { 0, 0 };

    sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap shared_state failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }

    if (syscall(SYS_get_robust_list, 0, &orig_head, &orig_len) != 0) {
        orig_head = NULL;
        orig_len = 0;
    }

    test_head.list.next = &test_head.list;
    test_head.futex_offset = (long)offsetof(struct shared_state, futex) -
                             (long)offsetof(struct shared_state, node);
    __atomic_store_n(&test_head.list_op_pending,
                     (struct robust_list *)NULL, __ATOMIC_RELEASE);

    if (syscall(SYS_set_robust_list, &test_head, sizeof(test_head)) != 0) {
        fprintf(stderr, "FAIL: set_robust_list failed: %s\n", strerror(errno));
        goto cleanup;
    }
    robust_changed = 1;

    tid = (uint32_t)syscall(SYS_gettid);
    locked_val = tid | FUTEX_WAITERS;

    /* Positive test 1: unlock futex, clear 64-bit list_op_pending, wake matching bitset waiter only */
    __atomic_store_n(&sh->futex, locked_val, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->waiter1_ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->waiter2_ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->waiter1_done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->waiter2_done, 0, __ATOMIC_RELEASE);

    pid1 = spawn_waiter(sh, locked_val, 0x1U, &sh->waiter1_ready,
                        &sh->waiter1_done, &sh->waiter1_ret, &sh->waiter1_err);
    if (pid1 < 0) {
        fprintf(stderr, "FAIL: fork waiter1 failed: %s\n", strerror(errno));
        goto cleanup;
    }
    pid2 = spawn_waiter(sh, locked_val, 0x2U, &sh->waiter2_ready,
                        &sh->waiter2_done, &sh->waiter2_ret, &sh->waiter2_err);
    if (pid2 < 0) {
        fprintf(stderr, "FAIL: fork waiter2 failed: %s\n", strerror(errno));
        goto cleanup;
    }

    if (wait_until_sleeping(pid1, &sh->waiter1_ready) != 0 ||
        wait_until_sleeping(pid2, &sh->waiter2_ready) != 0) {
        fprintf(stderr, "FAIL: waiters did not enter sleeping state\n");
        goto cleanup;
    }
    sleep_ms(5);

    __atomic_store_n(&test_head.list_op_pending, &sh->node, __ATOMIC_RELEASE);
    errno = 0;
    ret = syscall(SYS_futex, &sh->futex, FUTEX_UNLOCK_BITSET_LIST64,
                  (uint32_t)1, (const struct timespec *)NULL,
                  &test_head.list_op_pending, (uint32_t)0x2U);
    if (ret != 1) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_BITSET_LIST64 returned %ld (errno=%d: %s), expected 1\n",
                ret, errno, strerror(errno));
        goto cleanup;
    }

    fval = __atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE);
    if (fval != 0) {
        fprintf(stderr, "FAIL: futex word after FUTEX_UNLOCK_BITSET_LIST64 is 0x%x, expected 0\n",
                fval);
        goto cleanup;
    }

    if (__atomic_load_n(&test_head.list_op_pending, __ATOMIC_ACQUIRE) != NULL) {
        fprintf(stderr, "FAIL: list_op_pending was not cleared by FUTEX_UNLOCK_BITSET_LIST64\n");
        goto cleanup;
    }

    if (waitpid(pid2, &status, 0) != pid2) {
        fprintf(stderr, "FAIL: waitpid(waiter2) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    pid2 = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: waiter2 exited abnormally (status=0x%x, ret=%d, err=%d)\n",
                status, __atomic_load_n(&sh->waiter2_ret, __ATOMIC_ACQUIRE),
                __atomic_load_n(&sh->waiter2_err, __ATOMIC_ACQUIRE));
        goto cleanup;
    }

    if (__atomic_load_n(&sh->waiter1_done, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "FAIL: non-matching bitset waiter1 woke unexpectedly\n");
        goto cleanup;
    }

    errno = 0;
    ret = syscall(SYS_futex, &sh->futex, FUTEX_WAKE_BITSET,
                  (uint32_t)1, (const struct timespec *)NULL,
                  (void *)NULL, (uint32_t)0x1U);
    if (ret != 1) {
        fprintf(stderr, "FAIL: FUTEX_WAKE_BITSET for waiter1 returned %ld (errno=%d)\n",
                ret, errno);
        goto cleanup;
    }

    if (waitpid(pid1, &status, 0) != pid1) {
        fprintf(stderr, "FAIL: waitpid(waiter1) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    pid1 = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: waiter1 exited abnormally (status=0x%x, ret=%d, err=%d)\n",
                status, __atomic_load_n(&sh->waiter1_ret, __ATOMIC_ACQUIRE),
                __atomic_load_n(&sh->waiter1_err, __ATOMIC_ACQUIRE));
        goto cleanup;
    }

    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64 unlocked futex, cleared 64-bit list_op_pending, and woke matching bitset waiter\n");

    /* Positive test 2: no waiters queued still unlocks futex and clears list_op_pending */
    __atomic_store_n(&sh->futex, locked_val, __ATOMIC_RELEASE);
    __atomic_store_n(&test_head.list_op_pending, &sh->node, __ATOMIC_RELEASE);
    errno = 0;
    ret = syscall(SYS_futex, &sh->futex, FUTEX_UNLOCK_BITSET_LIST64,
                  (uint32_t)1, (const struct timespec *)NULL,
                  &test_head.list_op_pending, (uint32_t)0x1U);
    if (ret != 0) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_BITSET_LIST64 with no waiters returned %ld (errno=%d)\n",
                ret, errno);
        goto cleanup;
    }
    fval = __atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE);
    if (fval != 0 || __atomic_load_n(&test_head.list_op_pending, __ATOMIC_ACQUIRE) != NULL) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_BITSET_LIST64 with no waiters did not unlock/clear (futex=0x%x)\n",
                fval);
        goto cleanup;
    }
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64 with no waiters returned 0, unlocked futex, and cleared list_op_pending\n");

    /* Negative test 1: EINVAL on zero bitset (val3 == 0) */
    __atomic_store_n(&sh->futex, locked_val, __ATOMIC_RELEASE);
    __atomic_store_n(&test_head.list_op_pending, &sh->node, __ATOMIC_RELEASE);
    errno = 0;
    ret = syscall(SYS_futex, &sh->futex, FUTEX_UNLOCK_BITSET_LIST64,
                  (uint32_t)1, (const struct timespec *)NULL,
                  &test_head.list_op_pending, (uint32_t)0U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for val3=0, got ret=%ld errno=%d\n", ret, errno);
        goto cleanup;
    }
    if (__atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE) != locked_val ||
        __atomic_load_n(&test_head.list_op_pending, __ATOMIC_ACQUIRE) != &sh->node) {
        fprintf(stderr, "FAIL: futex or list_op_pending modified on EINVAL (val3=0)\n");
        goto cleanup;
    }
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64 with zero bitset failed with EINVAL\n");

    /* Negative test 2: EINVAL on misaligned uaddr */
    __atomic_store_n(&test_head.list_op_pending, &sh->node, __ATOMIC_RELEASE);
    errno = 0;
    ret = syscall(SYS_futex, (void *)((uintptr_t)aligned_buf + 1U),
                  FUTEX_UNLOCK_BITSET_LIST64, (uint32_t)1,
                  (const struct timespec *)NULL,
                  &test_head.list_op_pending, (uint32_t)0x1U);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for misaligned uaddr, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    if (__atomic_load_n(&test_head.list_op_pending, __ATOMIC_ACQUIRE) != &sh->node) {
        fprintf(stderr, "FAIL: list_op_pending modified on EINVAL (misaligned uaddr)\n");
        goto cleanup;
    }
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64 with misaligned uaddr failed with EINVAL\n");

    /* Negative test 3: EFAULT on unmapped uaddr */
    unmapped_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unmapped_page == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap for unmapped_page failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if (munmap(unmapped_page, 4096) != 0) {
        fprintf(stderr, "FAIL: munmap for unmapped_page failed: %s\n", strerror(errno));
        goto cleanup;
    }
    __atomic_store_n(&test_head.list_op_pending, &sh->node, __ATOMIC_RELEASE);
    errno = 0;
    ret = syscall(SYS_futex, unmapped_page, FUTEX_UNLOCK_BITSET_LIST64,
                  (uint32_t)1, (const struct timespec *)NULL,
                  &test_head.list_op_pending, (uint32_t)0x1U);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for unmapped uaddr, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    if (__atomic_load_n(&test_head.list_op_pending, __ATOMIC_ACQUIRE) != &sh->node) {
        fprintf(stderr, "FAIL: list_op_pending modified on EFAULT\n");
        goto cleanup;
    }
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64 with unmapped uaddr failed with EFAULT\n");

    /* Negative test 4: ENOSYS when combined with FUTEX_CLOCK_REALTIME */
    __atomic_store_n(&sh->futex, locked_val, __ATOMIC_RELEASE);
    __atomic_store_n(&test_head.list_op_pending, &sh->node, __ATOMIC_RELEASE);
    errno = 0;
    ret = syscall(SYS_futex, &sh->futex,
                  FUTEX_UNLOCK_BITSET_LIST64 | FUTEX_CLOCK_REALTIME,
                  (uint32_t)1, (const struct timespec *)NULL,
                  &test_head.list_op_pending, (uint32_t)0x1U);
    if (ret != -1 || errno != ENOSYS) {
        fprintf(stderr, "FAIL: expected ENOSYS for FUTEX_CLOCK_REALTIME, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    if (__atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE) != locked_val ||
        __atomic_load_n(&test_head.list_op_pending, __ATOMIC_ACQUIRE) != &sh->node) {
        fprintf(stderr, "FAIL: futex or list_op_pending modified on ENOSYS\n");
        goto cleanup;
    }
    printf("PASS: FUTEX_UNLOCK_BITSET_LIST64 | FUTEX_CLOCK_REALTIME failed with ENOSYS\n");

    rc = EXIT_SUCCESS;

cleanup:
    if (pid1 > 0) {
        kill(pid1, SIGKILL);
        waitpid(pid1, NULL, 0);
    }
    if (pid2 > 0) {
        kill(pid2, SIGKILL);
        waitpid(pid2, NULL, 0);
    }
    __atomic_store_n(&test_head.list_op_pending,
                     (struct robust_list *)NULL, __ATOMIC_RELEASE);
    if (robust_changed && orig_head != NULL && orig_len > 0)
        (void)syscall(SYS_set_robust_list, orig_head, orig_len);
    if (sh != MAP_FAILED)
        munmap(sh, 4096);
    return rc;
}
