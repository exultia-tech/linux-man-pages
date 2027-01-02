// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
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

_Static_assert(FUTEX_ROBUST_UNLOCK == 512, "FUTEX_ROBUST_UNLOCK value");
_Static_assert(FUTEX_ROBUST_LIST32 == 1024, "FUTEX_ROBUST_LIST32 value");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST32 ==
	       (FUTEX_WAKE | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32),
	       "FUTEX_UNLOCK_WAKE_LIST32 definition");
_Static_assert(FUTEX_UNLOCK_WAKE_LIST32_PRIVATE ==
	       (FUTEX_UNLOCK_WAKE_LIST32 | FUTEX_PRIVATE_FLAG),
	       "FUTEX_UNLOCK_WAKE_LIST32_PRIVATE definition");
_Static_assert((FUTEX_UNLOCK_WAKE_LIST32 & FUTEX_CMD_MASK) == FUTEX_WAKE,
	       "FUTEX_UNLOCK_WAKE_LIST32 command mask");

struct pending32_slot {
	uint32_t list_op_pending;
	uint32_t guard;
};

struct shared_ctx {
	uint32_t futex_word;
	uint32_t child_woke;
};

static int wait_for_child_sleep(pid_t child)
{
	char path[64];
	char buf[512];
	struct timespec step = { .tv_sec = 0, .tv_nsec = 5000000 };
	struct timespec settle = { .tv_sec = 0, .tv_nsec = 10000000 };

	snprintf(path, sizeof(path), "/proc/%ld/stat", (long)child);

	for (int i = 0; i < 400; i++) {
		int fd = open(path, O_RDONLY);
		if (fd >= 0) {
			ssize_t n = read(fd, buf, sizeof(buf) - 1);
			close(fd);
			if (n > 0) {
				buf[n] = '\0';
				char *rparen = strrchr(buf, ')');
				if (rparen != NULL && rparen[1] == ' ' &&
				    rparen[2] == 'S') {
					nanosleep(&settle, NULL);
					return 0;
				}
			}
		}
		nanosleep(&step, NULL);
	}
	return -1;
}

static int test_unlock_no_waiters(uint32_t tid)
{
	uint32_t futex_word = tid | FUTEX_WAITERS;
	struct pending32_slot slot = { 0x12345678U, 0xDEADBEEFU };
	long ret;

	errno = 0;
	ret = syscall(SYS_futex, &futex_word, FUTEX_UNLOCK_WAKE_LIST32,
		      1, NULL, &slot.list_op_pending, 0);
	if (ret != 0) {
		fprintf(stderr, "FAIL: FUTEX_UNLOCK_WAKE_LIST32 (0 waiters) returned %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		return 1;
	}
	if (futex_word != 0) {
		fprintf(stderr, "FAIL: futex_word not cleared to 0 (got 0x%x)\n", futex_word);
		return 1;
	}
	if (slot.list_op_pending != 0) {
		fprintf(stderr, "FAIL: list_op_pending not cleared to 0 (got 0x%x)\n",
			slot.list_op_pending);
		return 1;
	}
	if (slot.guard != 0xDEADBEEFU) {
		fprintf(stderr, "FAIL: adjacent upper 32 bits corrupted (got 0x%x)\n", slot.guard);
		return 1;
	}
	printf("PASS: FUTEX_UNLOCK_WAKE_LIST32 unlocked futex and cleared only 32-bit pending op (0 waiters)\n");

	futex_word = tid | FUTEX_WAITERS;
	slot.list_op_pending = 0x2468ACE0U;
	slot.guard = 0xCAFEBABEU;
	errno = 0;
	ret = syscall(SYS_futex, &futex_word, FUTEX_UNLOCK_WAKE_LIST32_PRIVATE,
		      1, NULL, &slot.list_op_pending, 0);
	if (ret != 0 || futex_word != 0 || slot.list_op_pending != 0 ||
	    slot.guard != 0xCAFEBABEU) {
		fprintf(stderr, "FAIL: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE failed (ret=%ld errno=%d futex=0x%x pend=0x%x guard=0x%x)\n",
			ret, errno, futex_word, slot.list_op_pending, slot.guard);
		return 1;
	}
	printf("PASS: FUTEX_UNLOCK_WAKE_LIST32_PRIVATE unlocked private futex and cleared only 32-bit pending op\n");
	return 0;
}

static int test_unlock_wake_waiter(uint32_t tid, size_t page_size)
{
	struct shared_ctx *shared;
	struct pending32_slot slot = { 0xCAFEBABEU, 0xA5A55A5AU };
	int sync_pipe[2];
	pid_t child;
	uint32_t expected = tid | FUTEX_WAITERS;

	shared = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap shared page failed: %s\n", strerror(errno));
		return 1;
	}
	shared->futex_word = expected;
	shared->child_woke = 0;

	if (pipe(sync_pipe) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		munmap(shared, page_size);
		return 1;
	}

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		close(sync_pipe[0]);
		close(sync_pipe[1]);
		munmap(shared, page_size);
		return 1;
	}

	if (child == 0) {
		char ready = 'R';
		long wret;

		close(sync_pipe[0]);
		if (write(sync_pipe[1], &ready, 1) != 1) {
			close(sync_pipe[1]);
			_exit(2);
		}
		close(sync_pipe[1]);

		do {
			wret = syscall(SYS_futex, &shared->futex_word, FUTEX_WAIT,
				       expected, NULL, NULL, 0);
		} while (wret == -1 && errno == EINTR);

		if (wret != 0)
			_exit(3);
		if (__atomic_load_n(&shared->futex_word, __ATOMIC_ACQUIRE) != 0)
			_exit(4);

		__atomic_store_n(&shared->child_woke, 1U, __ATOMIC_RELEASE);
		_exit(0);
	}

	close(sync_pipe[1]);
	{
		char ready = 0;
		ssize_t rn;

		do {
			rn = read(sync_pipe[0], &ready, 1);
		} while (rn == -1 && errno == EINTR);
		close(sync_pipe[0]);
		if (rn != 1 || ready != 'R') {
			fprintf(stderr, "FAIL: failed to read readiness byte from child\n");
			kill(child, SIGKILL);
			waitpid(child, NULL, 0);
			munmap(shared, page_size);
			return 1;
		}
	}

	if (wait_for_child_sleep(child) != 0) {
		fprintf(stderr, "FAIL: child did not enter FUTEX_WAIT sleep state\n");
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
		munmap(shared, page_size);
		return 1;
	}

	errno = 0;
	long ret = syscall(SYS_futex, &shared->futex_word, FUTEX_UNLOCK_WAKE_LIST32,
			   1, NULL, &slot.list_op_pending, 0);
	if (ret != 1) {
		fprintf(stderr, "FAIL: FUTEX_UNLOCK_WAKE_LIST32 (1 waiter) returned %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
		munmap(shared, page_size);
		return 1;
	}

	uint32_t post_val = __atomic_load_n(&shared->futex_word, __ATOMIC_ACQUIRE);
	if (post_val != 0 || slot.list_op_pending != 0 || slot.guard != 0xA5A55A5AU) {
		fprintf(stderr, "FAIL: post-wake state mismatch (futex=0x%x pend=0x%x guard=0x%x)\n",
			post_val, slot.list_op_pending, slot.guard);
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
		munmap(shared, page_size);
		return 1;
	}

	int wstatus = 0;
	if (waitpid(child, &wstatus, 0) != child || !WIFEXITED(wstatus) ||
	    WEXITSTATUS(wstatus) != 0 ||
	    __atomic_load_n(&shared->child_woke, __ATOMIC_ACQUIRE) != 1U) {
		fprintf(stderr, "FAIL: waiter child exit mismatch (wstatus=0x%x woke=%u)\n",
			wstatus, shared->child_woke);
		munmap(shared, page_size);
		return 1;
	}

	munmap(shared, page_size);
	printf("PASS: FUTEX_UNLOCK_WAKE_LIST32 unlocked futex, cleared 32-bit pending op, and woke 1 waiter\n");
	return 0;
}

static int test_error_cases(uint32_t tid, size_t page_size)
{
	uint32_t aligned_words[2] = { tid | FUTEX_WAITERS, 0 };
	struct pending32_slot slot;
	long ret;

	/* EINVAL: uaddr not 4-byte aligned */
	slot.list_op_pending = 0x11223344U;
	slot.guard = 0x55667788U;
	errno = 0;
	ret = syscall(SYS_futex, (void *)((char *)aligned_words + 1),
		      FUTEX_UNLOCK_WAKE_LIST32, 1, NULL, &slot.list_op_pending, 0);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: misaligned uaddr expected EINVAL, got ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		return 1;
	}
	if (slot.list_op_pending != 0x11223344U || slot.guard != 0x55667788U) {
		fprintf(stderr, "FAIL: pending op modified on EINVAL (pend=0x%x guard=0x%x)\n",
			slot.list_op_pending, slot.guard);
		return 1;
	}
	printf("PASS: FUTEX_UNLOCK_WAKE_LIST32 with misaligned uaddr failed with EINVAL and preserved pending op\n");

	/* EFAULT: unmapped uaddr */
	void *unmapped = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (unmapped == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap for unmapped test failed: %s\n", strerror(errno));
		return 1;
	}
	if (munmap(unmapped, page_size) != 0) {
		fprintf(stderr, "FAIL: munmap failed: %s\n", strerror(errno));
		return 1;
	}
	slot.list_op_pending = 0x22334455U;
	slot.guard = 0x66778899U;
	errno = 0;
	ret = syscall(SYS_futex, unmapped, FUTEX_UNLOCK_WAKE_LIST32,
		      1, NULL, &slot.list_op_pending, 0);
	if (ret != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: unmapped uaddr expected EFAULT, got ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		return 1;
	}
	if (slot.list_op_pending != 0x22334455U || slot.guard != 0x66778899U) {
		fprintf(stderr, "FAIL: pending op modified on unmapped EFAULT (pend=0x%x guard=0x%x)\n",
			slot.list_op_pending, slot.guard);
		return 1;
	}
	printf("PASS: FUTEX_UNLOCK_WAKE_LIST32 with unmapped uaddr failed with EFAULT and preserved pending op\n");

	/* EFAULT: read-only uaddr */
	void *ro_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ro_page == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap for read-only test failed: %s\n", strerror(errno));
		return 1;
	}
	*(uint32_t *)ro_page = tid | FUTEX_WAITERS;
	if (mprotect(ro_page, page_size, PROT_READ) != 0) {
		fprintf(stderr, "FAIL: mprotect PROT_READ failed: %s\n", strerror(errno));
		munmap(ro_page, page_size);
		return 1;
	}
	slot.list_op_pending = 0x33445566U;
	slot.guard = 0x778899AAU;
	errno = 0;
	ret = syscall(SYS_futex, ro_page, FUTEX_UNLOCK_WAKE_LIST32,
		      1, NULL, &slot.list_op_pending, 0);
	if (ret != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: read-only uaddr expected EFAULT, got ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		munmap(ro_page, page_size);
		return 1;
	}
	if (*(const uint32_t *)ro_page != (tid | FUTEX_WAITERS) ||
	    slot.list_op_pending != 0x33445566U || slot.guard != 0x778899AAU) {
		fprintf(stderr, "FAIL: state modified on read-only EFAULT\n");
		munmap(ro_page, page_size);
		return 1;
	}
	munmap(ro_page, page_size);
	printf("PASS: FUTEX_UNLOCK_WAKE_LIST32 with read-only uaddr failed with EFAULT and preserved state\n");

	return 0;
}

int main(void)
{
	long ps = sysconf(_SC_PAGESIZE);
	if (ps <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed\n");
		return 1;
	}
	size_t page_size = (size_t)ps;

	long tid_l = syscall(SYS_gettid);
	if (tid_l <= 0) {
		fprintf(stderr, "FAIL: gettid failed: %s\n", strerror(errno));
		return 1;
	}
	uint32_t tid = (uint32_t)tid_l;

	printf("PASS: FUTEX_UNLOCK_WAKE_LIST32 UAPI macro definitions verified\n");

	if (test_unlock_no_waiters(tid) != 0)
		return 1;
	if (test_unlock_wake_waiter(tid, page_size) != 0)
		return 1;
	if (test_error_cases(tid, page_size) != 0)
		return 1;

	return 0;
}
