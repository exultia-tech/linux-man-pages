// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdbool.h>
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

_Static_assert(FUTEX_UNLOCK_WAKE_LIST64 == (FUTEX_WAKE | FUTEX_ROBUST_UNLOCK),
               "FUTEX_UNLOCK_WAKE_LIST64 must equal FUTEX_WAKE | FUTEX_ROBUST_UNLOCK");

struct shared_mutex {
    struct robust_list list;
    uint32_t futex;
    uint32_t child_ready;
    uint32_t child_woken;
};

static long sys_futex(uint32_t *uaddr, int op, uint32_t val,
                      const struct timespec *timeout,
                      void *uaddr2, uint32_t val3)
{
    return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

static int wait_for_child_sleeping(pid_t pid)
{
    char path[64];
    char buf[512];
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };

    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    for (int i = 0; i < 2000; i++) {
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
        nanosleep(&ts, NULL);
    }
    return -1;
}

int main(void)
{
    struct shared_mutex *shm;
    struct robust_list_head head;
    pid_t tid;
    pid_t child;
    long ret;
    int status;

    shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED) {
        perror("FAIL: mmap shared_mutex");
        return 1;
    }
    memset(shm, 0, sizeof(*shm));

    tid = (pid_t)syscall(SYS_gettid);
    if (tid <= 0) {
        perror("FAIL: gettid");
        munmap(shm, sizeof(*shm));
        return 1;
    }

    memset(&head, 0, sizeof(head));
    head.list.next = &head.list;
    head.futex_offset = (long)offsetof(struct shared_mutex, futex) -
                        (long)offsetof(struct shared_mutex, list);
    head.list_op_pending = NULL;

    if (syscall(SYS_set_robust_list, &head, sizeof(head)) != 0) {
        perror("FAIL: set_robust_list");
        munmap(shm, sizeof(*shm));
        return 1;
    }

    /* Test 1: Positive path with a cross-process waiter blocked in FUTEX_WAIT */
    shm->list.next = &head.list;
    head.list.next = &shm->list;
    __atomic_store_n(&shm->futex, (uint32_t)tid, __ATOMIC_RELEASE);

    child = fork();
    if (child < 0) {
        perror("FAIL: fork");
        head.list.next = &head.list;
        munmap(shm, sizeof(*shm));
        return 1;
    }

    if (child == 0) {
        uint32_t expected = __atomic_fetch_or(&shm->futex, FUTEX_WAITERS,
                                              __ATOMIC_ACQ_REL) | FUTEX_WAITERS;
        struct timespec wait_ts = { .tv_sec = 5, .tv_nsec = 0 };
        long wret;

        __atomic_store_n(&shm->child_ready, 1, __ATOMIC_RELEASE);
        do {
            errno = 0;
            wret = sys_futex(&shm->futex, FUTEX_WAIT, expected, &wait_ts, NULL, 0);
        } while (wret == -1 && errno == EINTR);

        if (wret != 0)
            _exit(2);
        if (__atomic_load_n(&shm->futex, __ATOMIC_ACQUIRE) != 0)
            _exit(3);

        __atomic_store_n(&shm->child_woken, 1, __ATOMIC_RELEASE);
        _exit(0);
    }

    {
        struct timespec poll_ts = { .tv_sec = 0, .tv_nsec = 1000000 };
        int ready = 0;
        for (int i = 0; i < 2000; i++) {
            if (__atomic_load_n(&shm->child_ready, __ATOMIC_ACQUIRE) != 0) {
                ready = 1;
                break;
            }
            nanosleep(&poll_ts, NULL);
        }
        if (!ready || wait_for_child_sleeping(child) != 0) {
            fprintf(stderr, "FAIL: child did not enter FUTEX_WAIT in time\n");
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
            head.list.next = &head.list;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        struct timespec settle_ts = { .tv_sec = 0, .tv_nsec = 10000000 };
        nanosleep(&settle_ts, NULL);
    }

    head.list_op_pending = &shm->list;
    head.list.next = &head.list;
    {
        uint32_t expected = (uint32_t)tid;
        if (__atomic_compare_exchange_n(&shm->futex, &expected, 0, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            fprintf(stderr, "FAIL: expected FUTEX_WAITERS to be set\n");
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
    }

    errno = 0;
    ret = sys_futex(&shm->futex, FUTEX_UNLOCK_WAKE_LIST64, 1, NULL,
                    &head.list_op_pending, 0);
    if (ret != 1) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST64 with waiter expected 1, got %ld (errno=%d)\n",
                ret, errno);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        head.list_op_pending = NULL;
        munmap(shm, sizeof(*shm));
        return 1;
    }

    if (__atomic_load_n(&shm->futex, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr, "FAIL: futex word not unlocked to 0 (got 0x%x)\n",
                __atomic_load_n(&shm->futex, __ATOMIC_ACQUIRE));
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        head.list_op_pending = NULL;
        munmap(shm, sizeof(*shm));
        return 1;
    }

    if (head.list_op_pending != NULL) {
        fprintf(stderr, "FAIL: list_op_pending not cleared (got %p)\n",
                (void *)head.list_op_pending);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        head.list_op_pending = NULL;
        munmap(shm, sizeof(*shm));
        return 1;
    }

    if (waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        __atomic_load_n(&shm->child_woken, __ATOMIC_ACQUIRE) != 1) {
        fprintf(stderr, "FAIL: waiter child failed (status=0x%x woken=%u)\n",
                status, __atomic_load_n(&shm->child_woken, __ATOMIC_ACQUIRE));
        munmap(shm, sizeof(*shm));
        return 1;
    }
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST64 unlocked futex, cleared 64-bit list_op_pending, and woke 1 waiter\n");

    /* Test 2: Positive path with 0 waiters (FUTEX_WAITERS set, no sleeper) */
    __atomic_store_n(&shm->futex, (uint32_t)tid | FUTEX_WAITERS, __ATOMIC_RELEASE);
    head.list_op_pending = &shm->list;
    errno = 0;
    ret = sys_futex(&shm->futex, FUTEX_UNLOCK_WAKE_LIST64, 1, NULL,
                    &head.list_op_pending, 0);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST64 with 0 waiters expected 0, got %ld (errno=%d)\n",
                ret, errno);
        head.list_op_pending = NULL;
        munmap(shm, sizeof(*shm));
        return 1;
    }
    if (__atomic_load_n(&shm->futex, __ATOMIC_ACQUIRE) != 0 ||
        head.list_op_pending != NULL) {
        fprintf(stderr,
                "FAIL: FUTEX_UNLOCK_WAKE_LIST64 with 0 waiters did not clear futex/pending_op\n");
        head.list_op_pending = NULL;
        munmap(shm, sizeof(*shm));
        return 1;
    }
    printf("PASS: FUTEX_UNLOCK_WAKE_LIST64 with 0 waiters unlocked futex and cleared list_op_pending\n");

    /* Test 3: EINVAL on misaligned uaddr */
    {
        uint8_t unaligned_buf[16];
        memset(unaligned_buf, 0, sizeof(unaligned_buf));
        uint32_t *bad_uaddr = (uint32_t *)(void *)(unaligned_buf + 1);

        head.list_op_pending = &shm->list;
        errno = 0;
        ret = sys_futex(bad_uaddr, FUTEX_UNLOCK_WAKE_LIST64, 1, NULL,
                        &head.list_op_pending, 0);
        if (ret != -1 || errno != EINVAL) {
            fprintf(stderr,
                    "FAIL: misaligned uaddr expected -1/EINVAL, got ret=%ld errno=%d\n",
                    ret, errno);
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        if (head.list_op_pending != &shm->list) {
            fprintf(stderr, "FAIL: list_op_pending modified on EINVAL\n");
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        printf("PASS: EINVAL on misaligned uaddr with FUTEX_UNLOCK_WAKE_LIST64\n");
    }

    /* Test 4: EFAULT on unmapped uaddr */
    {
        void *unmapped = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (unmapped == MAP_FAILED) {
            perror("FAIL: mmap for unmapped address");
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        if (munmap(unmapped, 4096) != 0) {
            perror("FAIL: munmap for unmapped address");
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }

        head.list_op_pending = &shm->list;
        errno = 0;
        ret = sys_futex((uint32_t *)unmapped, FUTEX_UNLOCK_WAKE_LIST64, 1, NULL,
                        &head.list_op_pending, 0);
        if (ret != -1 || errno != EFAULT) {
            fprintf(stderr,
                    "FAIL: unmapped uaddr expected -1/EFAULT, got ret=%ld errno=%d\n",
                    ret, errno);
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        if (head.list_op_pending != &shm->list) {
            fprintf(stderr, "FAIL: list_op_pending modified on EFAULT\n");
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        printf("PASS: EFAULT on unmapped uaddr with FUTEX_UNLOCK_WAKE_LIST64\n");
    }

    /* Test 5: ENOSYS on FUTEX_UNLOCK_WAKE_LIST64 | FUTEX_CLOCK_REALTIME */
    {
        uint32_t locked = (uint32_t)tid | FUTEX_WAITERS;
        __atomic_store_n(&shm->futex, locked, __ATOMIC_RELEASE);
        head.list_op_pending = &shm->list;
        errno = 0;
        ret = sys_futex(&shm->futex,
                        FUTEX_UNLOCK_WAKE_LIST64 | FUTEX_CLOCK_REALTIME,
                        1, NULL, &head.list_op_pending, 0);
        if (ret != -1 || errno != ENOSYS) {
            fprintf(stderr,
                    "FAIL: FUTEX_UNLOCK_WAKE_LIST64 | FUTEX_CLOCK_REALTIME expected -1/ENOSYS, got ret=%ld errno=%d\n",
                    ret, errno);
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        if (__atomic_load_n(&shm->futex, __ATOMIC_ACQUIRE) != locked ||
            head.list_op_pending != &shm->list) {
            fprintf(stderr, "FAIL: futex or list_op_pending modified on ENOSYS\n");
            head.list_op_pending = NULL;
            munmap(shm, sizeof(*shm));
            return 1;
        }
        printf("PASS: ENOSYS on FUTEX_UNLOCK_WAKE_LIST64 | FUTEX_CLOCK_REALTIME\n");
    }

    head.list_op_pending = NULL;
    head.list.next = &head.list;
    munmap(shm, sizeof(*shm));
    return 0;
}
