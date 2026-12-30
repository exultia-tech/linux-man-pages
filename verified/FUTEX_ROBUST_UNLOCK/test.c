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
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(SYS_futex) && defined(SYS_futex_time64)
#define SYS_futex SYS_futex_time64
#endif

_Static_assert(FUTEX_ROBUST_UNLOCK == 512, "FUTEX_ROBUST_UNLOCK value mismatch");
_Static_assert(FUTEX_ROBUST_LIST32 == 1024, "FUTEX_ROBUST_LIST32 value mismatch");
_Static_assert(FUTEX_UNLOCK_PI_LIST64 == (FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK),
               "FUTEX_UNLOCK_PI_LIST64 mismatch");
_Static_assert(FUTEX_UNLOCK_PI_LIST64_PRIVATE == (FUTEX_UNLOCK_PI_LIST64 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_PI_LIST64_PRIVATE mismatch");
_Static_assert(FUTEX_UNLOCK_PI_LIST32 == (FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32),
               "FUTEX_UNLOCK_PI_LIST32 mismatch");
_Static_assert(FUTEX_UNLOCK_PI_LIST32_PRIVATE == (FUTEX_UNLOCK_PI_LIST32 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_PI_LIST32_PRIVATE mismatch");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST64 == (FUTEX_WAKE | FUTEX_ROBUST_UNLOCK),
               "FUTEX_UNLOCK_WAKE_LIST64 mismatch");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST64_PRIVATE == (FUTEX_UNLOCK_WAKE_LIST64 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_WAKE_LIST64_PRIVATE mismatch");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST32 == (FUTEX_WAKE | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32),
               "FUTEX_UNLOCK_WAKE_LIST32 mismatch");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST32_PRIVATE == (FUTEX_UNLOCK_WAKE_LIST32 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_WAKE_LIST32_PRIVATE mismatch");
_Static_assert(FUTEX_UNLOCK_BITSET_LIST64 == (FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK),
               "FUTEX_UNLOCK_BITSET_LIST64 mismatch");
_Static_assert(FUTEX_UNLOCK_BITSET_LIST64_PRIVATE == (FUTEX_UNLOCK_BITSET_LIST64 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_BITSET_LIST64_PRIVATE mismatch");
_Static_assert(FUTEX_UNLOCK_BITSET_LIST32 == (FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32),
               "FUTEX_UNLOCK_BITSET_LIST32 mismatch");
_Static_assert(FUTEX_UNLOCK_BITSET_LIST32_PRIVATE == (FUTEX_UNLOCK_BITSET_LIST32 | FUTEX_PRIVATE_FLAG),
               "FUTEX_UNLOCK_BITSET_LIST32_PRIVATE mismatch");

struct lock_struct {
    uint32_t futex;
    struct robust_list list;
};

struct shared_wake_state {
    uint32_t futex;
    int ready;
};

struct shared_pi_state {
    uint32_t futex;
    uint32_t child_tid;
};

static struct robust_list_head g_head;

static pid_t my_gettid(void)
{
    return (pid_t)syscall(SYS_gettid);
}

static long sys_futex_robust_unlock(void *uaddr, int op, uint32_t val,
                                    void *pending, uint32_t val3)
{
    return syscall(SYS_futex, uaddr, op, val, NULL, pending, val3);
}

static int wait_for_child_sleep(pid_t child)
{
    char path[64];
    char buf[512];
    struct timespec poll_ts = { .tv_sec = 0, .tv_nsec = 2000000 };

    snprintf(path, sizeof(path), "/proc/%d/stat", (int)child);
    for (int i = 0; i < 500; i++) {
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n > 0) {
                buf[n] = '\0';
                char *rparen = strrchr(buf, ')');
                if (rparen != NULL && rparen[1] == ' ' && rparen[2] == 'S') {
                    struct timespec settle = { .tv_sec = 0, .tv_nsec = 10000000 };
                    nanosleep(&settle, NULL);
                    return 0;
                }
            }
        }
        nanosleep(&poll_ts, NULL);
    }
    return -1;
}

static int test_uncontended_list64(uint32_t tid, const char *name, int op, uint32_t val3)
{
    struct lock_struct lock;
    memset(&lock, 0, sizeof(lock));
    lock.futex = tid | FUTEX_WAITERS;
    g_head.list_op_pending = &lock.list;

    errno = 0;
    long ret = sys_futex_robust_unlock(&lock.futex, op, tid, &g_head.list_op_pending, val3);
    if (ret != 0) {
        fprintf(stderr, "FAIL: %s returned %ld (errno=%d: %s)\n", name, ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (lock.futex != 0) {
        fprintf(stderr, "FAIL: %s did not clear futex (got 0x%x)\n", name, (unsigned int)lock.futex);
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (g_head.list_op_pending != NULL) {
        fprintf(stderr, "FAIL: %s did not clear list_op_pending (got %p)\n",
                name, (void *)g_head.list_op_pending);
        g_head.list_op_pending = NULL;
        return -1;
    }
    printf("PASS: %s uncontended robust unlock cleared futex and 64-bit list_op_pending\n", name);
    return 0;
}

static int test_uncontended_list32(uint32_t tid, const char *name, int op, uint32_t val3)
{
    struct lock_struct lock;
    uint32_t before[2] = { 0, 0 };
    uint32_t after[2] = { 0, 0 };

    memset(&lock, 0, sizeof(lock));
    lock.futex = tid | FUTEX_WAITERS;

    if (sizeof(g_head.list_op_pending) == 8) {
        uint64_t sentinel = 0x123456789abcdef0ULL;
        memcpy(&g_head.list_op_pending, &sentinel, sizeof(sentinel));
        memcpy(before, &g_head.list_op_pending, sizeof(before));
    } else {
        g_head.list_op_pending = &lock.list;
    }

    errno = 0;
    long ret = sys_futex_robust_unlock(&lock.futex, op, tid, &g_head.list_op_pending, val3);
    if (ret != 0) {
        g_head.list_op_pending = NULL;
        fprintf(stderr, "FAIL: %s returned %ld (errno=%d: %s)\n", name, ret, errno, strerror(errno));
        return -1;
    }
    if (lock.futex != 0) {
        g_head.list_op_pending = NULL;
        fprintf(stderr, "FAIL: %s did not clear futex (got 0x%x)\n", name, (unsigned int)lock.futex);
        return -1;
    }

    if (sizeof(g_head.list_op_pending) == 8) {
        memcpy(after, &g_head.list_op_pending, sizeof(after));
        g_head.list_op_pending = NULL;
        if (after[0] != 0 || after[1] != before[1] || after[1] == 0) {
            fprintf(stderr, "FAIL: %s list32 clear mismatch (before=[0x%x,0x%x], after=[0x%x,0x%x])\n",
                    name, (unsigned int)before[0], (unsigned int)before[1],
                    (unsigned int)after[0], (unsigned int)after[1]);
            return -1;
        }
    } else {
        struct robust_list *cur = g_head.list_op_pending;
        g_head.list_op_pending = NULL;
        if (cur != NULL) {
            fprintf(stderr, "FAIL: %s did not clear 32-bit list_op_pending\n", name);
            return -1;
        }
    }

    printf("PASS: %s robust unlock cleared futex and 32-bit pending slot only\n", name);
    return 0;
}

static int test_contended_wake(uint32_t tid, int use_bitset)
{
    const char *name = use_bitset ? "FUTEX_UNLOCK_BITSET_LIST64" : "FUTEX_UNLOCK_WAKE_LIST64";
    const uint32_t bitset = 0x4U;
    struct lock_struct lock;
    struct shared_wake_state *sh;

    memset(&lock, 0, sizeof(lock));
    sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap for %s failed: %s\n", name, strerror(errno));
        return -1;
    }

    __atomic_store_n(&sh->futex, tid | FUTEX_WAITERS, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->ready, 0, __ATOMIC_RELEASE);

    pid_t child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork for %s failed: %s\n", name, strerror(errno));
        munmap(sh, 4096);
        return -1;
    }
    if (child == 0) {
        long r;
        __atomic_store_n(&sh->ready, 1, __ATOMIC_RELEASE);
        if (use_bitset)
            r = syscall(SYS_futex, &sh->futex, FUTEX_WAIT_BITSET, tid | FUTEX_WAITERS, NULL, NULL, bitset);
        else
            r = syscall(SYS_futex, &sh->futex, FUTEX_WAIT, tid | FUTEX_WAITERS, NULL, NULL, 0);
        if (r != 0)
            _exit(20);
        if (__atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE) != 0)
            _exit(21);
        _exit(0);
    }

    struct timespec spin_ts = { .tv_sec = 0, .tv_nsec = 1000000 };
    for (int i = 0; i < 500; i++) {
        if (__atomic_load_n(&sh->ready, __ATOMIC_ACQUIRE) == 1)
            break;
        nanosleep(&spin_ts, NULL);
    }
    if (wait_for_child_sleep(child) != 0) {
        fprintf(stderr, "FAIL: %s child did not enter sleep state\n", name);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(sh, 4096);
        return -1;
    }

    g_head.list_op_pending = &lock.list;
    errno = 0;
    long ret = sys_futex_robust_unlock(&sh->futex,
                                       use_bitset ? FUTEX_UNLOCK_BITSET_LIST64 : FUTEX_UNLOCK_WAKE_LIST64,
                                       tid, &g_head.list_op_pending,
                                       use_bitset ? bitset : 0);
    if (ret != 1) {
        fprintf(stderr, "FAIL: %s expected wake count 1, got %ld (errno=%d: %s)\n",
                name, ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(sh, 4096);
        return -1;
    }
    if (__atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "FAIL: %s did not unlock shared futex\n", name);
        g_head.list_op_pending = NULL;
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(sh, 4096);
        return -1;
    }
    if (g_head.list_op_pending != NULL) {
        fprintf(stderr, "FAIL: %s did not clear list_op_pending\n", name);
        g_head.list_op_pending = NULL;
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(sh, 4096);
        return -1;
    }

    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: %s child exited abnormally (status=0x%x)\n", name, status);
        munmap(sh, 4096);
        return -1;
    }

    munmap(sh, 4096);
    printf("PASS: %s unlocked futex, cleared list_op_pending, and woke waiting child\n", name);
    return 0;
}

static int test_contended_unlock_pi(uint32_t tid)
{
    struct lock_struct lock;
    struct shared_pi_state *sh;

    memset(&lock, 0, sizeof(lock));
    sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap for FUTEX_UNLOCK_PI_LIST64 failed: %s\n", strerror(errno));
        return -1;
    }

    __atomic_store_n(&sh->futex, tid, __ATOMIC_RELEASE);
    __atomic_store_n(&sh->child_tid, 0, __ATOMIC_RELEASE);

    pid_t child = fork();
    if (child < 0) {
        fprintf(stderr, "FAIL: fork for FUTEX_UNLOCK_PI_LIST64 failed: %s\n", strerror(errno));
        munmap(sh, 4096);
        return -1;
    }
    if (child == 0) {
        uint32_t ctid = (uint32_t)my_gettid();
        __atomic_store_n(&sh->child_tid, ctid, __ATOMIC_RELEASE);
        if (syscall(SYS_futex, &sh->futex, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0)
            _exit(30);
        if ((__atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE) & FUTEX_TID_MASK) != ctid)
            _exit(31);
        if (syscall(SYS_futex, &sh->futex, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0) != 0)
            _exit(32);
        _exit(0);
    }

    int has_waiter = 0;
    struct timespec spin_ts = { .tv_sec = 0, .tv_nsec = 2000000 };
    for (int i = 0; i < 1000; i++) {
        if ((__atomic_load_n(&sh->futex, __ATOMIC_ACQUIRE) & FUTEX_WAITERS) != 0) {
            has_waiter = 1;
            break;
        }
        nanosleep(&spin_ts, NULL);
    }
    if (!has_waiter) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_PI_LIST64 child never set FUTEX_WAITERS\n");
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(sh, 4096);
        return -1;
    }

    g_head.list_op_pending = &lock.list;
    errno = 0;
    long ret = sys_futex_robust_unlock(&sh->futex, FUTEX_UNLOCK_PI_LIST64, tid,
                                       &g_head.list_op_pending, 0);
    if (ret != 0) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_PI_LIST64 returned %ld (errno=%d: %s)\n",
                ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(sh, 4096);
        return -1;
    }
    if (g_head.list_op_pending != NULL) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_PI_LIST64 did not clear list_op_pending\n");
        g_head.list_op_pending = NULL;
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(sh, 4096);
        return -1;
    }

    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: FUTEX_UNLOCK_PI_LIST64 child exited abnormally (status=0x%x)\n", status);
        munmap(sh, 4096);
        return -1;
    }

    munmap(sh, 4096);
    printf("PASS: FUTEX_UNLOCK_PI_LIST64 handed PI lock to waiter and cleared list_op_pending\n");
    return 0;
}

static int test_error_cases(uint32_t tid)
{
    struct lock_struct lock;
    uint32_t aligned_buf[2] = { 0, 0 };
    long ret;

    memset(&lock, 0, sizeof(lock));

    /* 1. EINVAL: unaligned uaddr */
    g_head.list_op_pending = &lock.list;
    errno = 0;
    ret = sys_futex_robust_unlock((char *)aligned_buf + 1, FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
                                  tid, &g_head.list_op_pending, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: unaligned uaddr expected -1/EINVAL, got %ld/%d (%s)\n",
                ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (g_head.list_op_pending != &lock.list) {
        fprintf(stderr, "FAIL: unaligned uaddr unexpectedly modified list_op_pending\n");
        g_head.list_op_pending = NULL;
        return -1;
    }
    printf("PASS: unaligned uaddr returned EINVAL and preserved list_op_pending\n");

    /* 2. EINVAL: zero bitset for FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK */
    lock.futex = tid | FUTEX_WAITERS;
    g_head.list_op_pending = &lock.list;
    errno = 0;
    ret = sys_futex_robust_unlock(&lock.futex, FUTEX_UNLOCK_BITSET_LIST64_PRIVATE,
                                  tid, &g_head.list_op_pending, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: zero bitset expected -1/EINVAL, got %ld/%d (%s)\n",
                ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (lock.futex != (tid | FUTEX_WAITERS) || g_head.list_op_pending != &lock.list) {
        fprintf(stderr, "FAIL: zero bitset modified futex or list_op_pending on error\n");
        g_head.list_op_pending = NULL;
        return -1;
    }
    printf("PASS: zero bitset returned EINVAL and preserved futex and list_op_pending\n");

    /* 3. EFAULT: unmapped (but page-aligned) uaddr for WAKE and UNLOCK_PI */
    void *unmapped = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unmapped == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap for EFAULT probe failed: %s\n", strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (munmap(unmapped, 4096) != 0) {
        fprintf(stderr, "FAIL: munmap for EFAULT probe failed: %s\n", strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }

    g_head.list_op_pending = &lock.list;
    errno = 0;
    ret = sys_futex_robust_unlock(unmapped, FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
                                  tid, &g_head.list_op_pending, 0);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: unmapped uaddr (WAKE) expected -1/EFAULT, got %ld/%d (%s)\n",
                ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (g_head.list_op_pending != &lock.list) {
        fprintf(stderr, "FAIL: unmapped uaddr (WAKE) modified list_op_pending\n");
        g_head.list_op_pending = NULL;
        return -1;
    }

    errno = 0;
    ret = sys_futex_robust_unlock(unmapped, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                                  tid, &g_head.list_op_pending, 0);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: unmapped uaddr (UNLOCK_PI) expected -1/EFAULT, got %ld/%d (%s)\n",
                ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (g_head.list_op_pending != &lock.list) {
        fprintf(stderr, "FAIL: unmapped uaddr (UNLOCK_PI) modified list_op_pending\n");
        g_head.list_op_pending = NULL;
        return -1;
    }
    printf("PASS: unmapped uaddr returned EFAULT and preserved list_op_pending\n");

    /* 4. EPERM: FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK when caller does not own futex */
    uint32_t other_tid = (tid + 1U) & FUTEX_TID_MASK;
    if (other_tid == 0 || other_tid == tid)
        other_tid = 2U;
    lock.futex = other_tid | FUTEX_WAITERS;
    g_head.list_op_pending = &lock.list;
    errno = 0;
    ret = sys_futex_robust_unlock(&lock.futex, FUTEX_UNLOCK_PI_LIST64_PRIVATE,
                                  tid, &g_head.list_op_pending, 0);
    if (ret != -1 || errno != EPERM) {
        fprintf(stderr, "FAIL: non-owner UNLOCK_PI expected -1/EPERM, got %ld/%d (%s)\n",
                ret, errno, strerror(errno));
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (lock.futex != (other_tid | FUTEX_WAITERS) || g_head.list_op_pending != &lock.list) {
        fprintf(stderr, "FAIL: non-owner UNLOCK_PI modified futex or list_op_pending\n");
        g_head.list_op_pending = NULL;
        return -1;
    }
    printf("PASS: non-owner FUTEX_UNLOCK_PI_LIST64_PRIVATE returned EPERM and preserved state\n");

    /* 5. Unsupported operations with FUTEX_ROBUST_UNLOCK (e.g., FUTEX_WAIT, FUTEX_WAKE_OP) */
    lock.futex = tid | FUTEX_WAITERS;
    g_head.list_op_pending = &lock.list;
    errno = 0;
    ret = sys_futex_robust_unlock(&lock.futex, FUTEX_WAIT | FUTEX_ROBUST_UNLOCK | FUTEX_PRIVATE_FLAG,
                                  tid, &g_head.list_op_pending, 0);
    if (ret != -1 || (errno != EINVAL && errno != ENOSYS)) {
        fprintf(stderr, "FAIL: FUTEX_WAIT|FUTEX_ROBUST_UNLOCK expected -1/(EINVAL|ENOSYS), got %ld/%d\n",
                ret, errno);
        g_head.list_op_pending = NULL;
        return -1;
    }
    errno = 0;
    ret = sys_futex_robust_unlock(&lock.futex, FUTEX_WAKE_OP | FUTEX_ROBUST_UNLOCK | FUTEX_PRIVATE_FLAG,
                                  tid, &g_head.list_op_pending, 0);
    if (ret != -1 || (errno != EINVAL && errno != ENOSYS)) {
        fprintf(stderr, "FAIL: FUTEX_WAKE_OP|FUTEX_ROBUST_UNLOCK expected -1/(EINVAL|ENOSYS), got %ld/%d\n",
                ret, errno);
        g_head.list_op_pending = NULL;
        return -1;
    }
    if (g_head.list_op_pending != &lock.list) {
        fprintf(stderr, "FAIL: unsupported op modified list_op_pending\n");
        g_head.list_op_pending = NULL;
        return -1;
    }
    g_head.list_op_pending = NULL;
    printf("PASS: unsupported ops with FUTEX_ROBUST_UNLOCK rejected (errno=%d)\n", errno);
    return 0;
}

int main(void)
{
    struct robust_list_head *orig_head = NULL;
    size_t orig_len = 0;
    int have_orig = (syscall(SYS_get_robust_list, 0, &orig_head, &orig_len) == 0);
    uint32_t tid = (uint32_t)my_gettid();
    int rc = 0;

    memset(&g_head, 0, sizeof(g_head));
    g_head.list.next = &g_head.list;
    g_head.futex_offset = (long)offsetof(struct lock_struct, futex) -
                          (long)offsetof(struct lock_struct, list);
    g_head.list_op_pending = NULL;

    if (syscall(SYS_set_robust_list, &g_head, sizeof(g_head)) != 0) {
        fprintf(stderr, "FAIL: set_robust_list failed: %s\n", strerror(errno));
        return 1;
    }

    if (sizeof(void *) == 8) {
        if (test_uncontended_list64(tid, "FUTEX_UNLOCK_WAKE_LIST64",
                                    FUTEX_UNLOCK_WAKE_LIST64, 0) != 0)
            rc = 1;
        if (test_uncontended_list64(tid, "FUTEX_UNLOCK_WAKE_LIST64_PRIVATE",
                                    FUTEX_UNLOCK_WAKE_LIST64_PRIVATE, 0) != 0)
            rc = 1;
        if (test_uncontended_list64(tid, "FUTEX_UNLOCK_BITSET_LIST64",
                                    FUTEX_UNLOCK_BITSET_LIST64, FUTEX_BITSET_MATCH_ANY) != 0)
            rc = 1;
        if (test_uncontended_list64(tid, "FUTEX_UNLOCK_BITSET_LIST64_PRIVATE",
                                    FUTEX_UNLOCK_BITSET_LIST64_PRIVATE, FUTEX_BITSET_MATCH_ANY) != 0)
            rc = 1;
        if (test_uncontended_list64(tid, "FUTEX_UNLOCK_PI_LIST64",
                                    FUTEX_UNLOCK_PI_LIST64, 0) != 0)
            rc = 1;
        if (test_uncontended_list64(tid, "FUTEX_UNLOCK_PI_LIST64_PRIVATE",
                                    FUTEX_UNLOCK_PI_LIST64_PRIVATE, 0) != 0)
            rc = 1;
    }

    if (test_uncontended_list32(tid, "FUTEX_UNLOCK_WAKE_LIST32_PRIVATE",
                                FUTEX_UNLOCK_WAKE_LIST32_PRIVATE, 0) != 0)
        rc = 1;
    if (test_uncontended_list32(tid, "FUTEX_UNLOCK_BITSET_LIST32_PRIVATE",
                                FUTEX_UNLOCK_BITSET_LIST32_PRIVATE, FUTEX_BITSET_MATCH_ANY) != 0)
        rc = 1;
    if (test_uncontended_list32(tid, "FUTEX_UNLOCK_PI_LIST32_PRIVATE",
                                FUTEX_UNLOCK_PI_LIST32_PRIVATE, 0) != 0)
        rc = 1;

    if (sizeof(void *) == 8) {
        if (test_contended_wake(tid, 0) != 0)
            rc = 1;
        if (test_contended_wake(tid, 1) != 0)
            rc = 1;
        if (test_contended_unlock_pi(tid) != 0)
            rc = 1;
    }

    if (test_error_cases(tid) != 0)
        rc = 1;

    g_head.list_op_pending = NULL;
    if (have_orig && orig_head != NULL && orig_len > 0)
        (void)syscall(SYS_set_robust_list, orig_head, orig_len);

    if (rc == 0)
        printf("PASS: all FUTEX_ROBUST_UNLOCK tests succeeded\n");
    return rc;
}
