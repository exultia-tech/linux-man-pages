// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/futex.h>
#include <sched.h>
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

struct shared_futex {
	struct robust_list entry;
	uint32_t word;
};

static int wait_child_ok(pid_t pid, const char *label)
{
	int status = 0;
	pid_t w;

	do {
		w = waitpid(pid, &status, 0);
	} while (w < 0 && errno == EINTR);

	if (w != pid) {
		fprintf(stderr, "FAIL: %s: waitpid failed: %s\n", label, strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: %s: child status=0x%x\n", label, status);
		return -1;
	}
	return 0;
}

static int test_list_op_pending_pi(struct shared_futex *st)
{
	pid_t pid;
	uint32_t val;

	__atomic_store_n(&st->word, 0, __ATOMIC_RELEASE);
	st->entry.next = NULL;

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork (pending): %s\n", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		struct robust_list_head head;
		pid_t tid = (pid_t)syscall(SYS_gettid);

		if (syscall(SYS_futex, &st->word, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0)
			_exit(10);
		if ((__atomic_load_n(&st->word, __ATOMIC_ACQUIRE) & FUTEX_TID_MASK) != (uint32_t)tid)
			_exit(11);

		memset(&head, 0, sizeof(head));
		head.list.next = &head.list;
		head.futex_offset = (long)((uintptr_t)&st->word - (uintptr_t)&st->entry);
		head.list_op_pending = (struct robust_list *)((uintptr_t)&st->entry | FUTEX_ROBUST_MOD_PI);

		if (syscall(SYS_set_robust_list, &head, sizeof(head)) != 0)
			_exit(12);

		_exit(0);
	}

	if (wait_child_ok(pid, "list_op_pending_pi") != 0)
		return -1;

	val = __atomic_load_n(&st->word, __ATOMIC_ACQUIRE);
	if ((val & FUTEX_OWNER_DIED) == 0 || (val & FUTEX_TID_MASK) != 0) {
		fprintf(stderr, "FAIL: list_op_pending_pi: unexpected futex word 0x%x\n", val);
		return -1;
	}

	printf("PASS: list_op_pending with FUTEX_ROBUST_MOD_PI set FUTEX_OWNER_DIED (0x%x)\n", val);
	return 0;
}

static int test_contended_list_pi(struct shared_futex *st)
{
	int ready_pipe[2];
	pid_t pid;
	pid_t parent_tid = (pid_t)syscall(SYS_gettid);
	char ch = 0;
	ssize_t n;
	struct timespec ts;
	long rc;
	uint32_t val;

	__atomic_store_n(&st->word, 0, __ATOMIC_RELEASE);
	st->entry.next = NULL;

	if (pipe(ready_pipe) != 0) {
		fprintf(stderr, "FAIL: pipe: %s\n", strerror(errno));
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork (contended): %s\n", strerror(errno));
		close(ready_pipe[0]);
		close(ready_pipe[1]);
		return -1;
	}
	if (pid == 0) {
		struct robust_list_head head;
		struct timespec start, now;

		close(ready_pipe[0]);

		if (syscall(SYS_futex, &st->word, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0) {
			close(ready_pipe[1]);
			_exit(20);
		}

		memset(&head, 0, sizeof(head));
		st->entry.next = &head.list;
		head.list.next = (struct robust_list *)((uintptr_t)&st->entry | FUTEX_ROBUST_MOD_PI);
		head.futex_offset = (long)((uintptr_t)&st->word - (uintptr_t)&st->entry);
		head.list_op_pending = NULL;

		if (syscall(SYS_set_robust_list, &head, sizeof(head)) != 0) {
			close(ready_pipe[1]);
			_exit(21);
		}

		if (write(ready_pipe[1], "R", 1) != 1) {
			close(ready_pipe[1]);
			_exit(22);
		}
		close(ready_pipe[1]);

		if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
			_exit(23);
		while ((__atomic_load_n(&st->word, __ATOMIC_ACQUIRE) & FUTEX_WAITERS) == 0) {
			if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
				_exit(24);
			if ((now.tv_sec - start.tv_sec) >= 5)
				_exit(25);
			sched_yield();
		}

		_exit(0);
	}

	close(ready_pipe[1]);
	n = read(ready_pipe[0], &ch, 1);
	close(ready_pipe[0]);
	if (n != 1 || ch != 'R') {
		fprintf(stderr, "FAIL: contended_list_pi: child did not signal readiness\n");
		(void)wait_child_ok(pid, "contended_list_pi_early");
		return -1;
	}

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
		fprintf(stderr, "FAIL: clock_gettime: %s\n", strerror(errno));
		(void)wait_child_ok(pid, "contended_list_pi_clock");
		return -1;
	}
	ts.tv_sec += 5;

	errno = 0;
	rc = syscall(SYS_futex, &st->word, FUTEX_LOCK_PI, 0, &ts, NULL, 0);
	if (rc != 0) {
		fprintf(stderr, "FAIL: contended_list_pi: FUTEX_LOCK_PI failed: %s\n", strerror(errno));
		(void)wait_child_ok(pid, "contended_list_pi_lock");
		return -1;
	}

	if (wait_child_ok(pid, "contended_list_pi") != 0)
		return -1;

	val = __atomic_load_n(&st->word, __ATOMIC_ACQUIRE);
	if ((val & FUTEX_OWNER_DIED) == 0 || (val & FUTEX_TID_MASK) != (uint32_t)parent_tid) {
		fprintf(stderr, "FAIL: contended_list_pi: unexpected word 0x%x (expected tid %u | OWNER_DIED)\n",
			val, (unsigned int)parent_tid);
		return -1;
	}

	if (syscall(SYS_futex, &st->word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0) != 0) {
		fprintf(stderr, "FAIL: contended_list_pi: FUTEX_UNLOCK_PI failed: %s\n", strerror(errno));
		return -1;
	}

	printf("PASS: robust list entry with FUTEX_ROBUST_MOD_PI transferred PI lock with FUTEX_OWNER_DIED (0x%x)\n", val);
	return 0;
}

static int test_non_owner_pending_pi(struct shared_futex *st)
{
	pid_t pid;
	pid_t parent_tid = (pid_t)syscall(SYS_gettid);
	uint32_t val;

	__atomic_store_n(&st->word, 0, __ATOMIC_RELEASE);
	st->entry.next = NULL;

	if (syscall(SYS_futex, &st->word, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0) {
		fprintf(stderr, "FAIL: non_owner_pending_pi: parent FUTEX_LOCK_PI failed: %s\n", strerror(errno));
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork (non_owner): %s\n", strerror(errno));
		(void)syscall(SYS_futex, &st->word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
		return -1;
	}
	if (pid == 0) {
		struct robust_list_head head;

		memset(&head, 0, sizeof(head));
		head.list.next = &head.list;
		head.futex_offset = (long)((uintptr_t)&st->word - (uintptr_t)&st->entry);
		head.list_op_pending = (struct robust_list *)((uintptr_t)&st->entry | FUTEX_ROBUST_MOD_PI);

		if (syscall(SYS_set_robust_list, &head, sizeof(head)) != 0)
			_exit(30);

		_exit(0);
	}

	if (wait_child_ok(pid, "non_owner_pending_pi") != 0) {
		(void)syscall(SYS_futex, &st->word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
		return -1;
	}

	val = __atomic_load_n(&st->word, __ATOMIC_ACQUIRE);
	if ((val & FUTEX_OWNER_DIED) != 0 || (val & FUTEX_TID_MASK) != (uint32_t)parent_tid) {
		fprintf(stderr, "FAIL: non_owner_pending_pi: unexpected word 0x%x\n", val);
		(void)syscall(SYS_futex, &st->word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
		return -1;
	}

	if (syscall(SYS_futex, &st->word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0) != 0) {
		fprintf(stderr, "FAIL: non_owner_pending_pi: FUTEX_UNLOCK_PI failed: %s\n", strerror(errno));
		return -1;
	}

	printf("PASS: list_op_pending with FUTEX_ROBUST_MOD_PI left futex owned by another thread untouched\n");
	return 0;
}

static int test_error_cases(void)
{
	uint32_t buf[2] = { 0, 0 };
	void *misaligned = (void *)((uintptr_t)&buf[0] + 1);
	struct robust_list_head head;
	long rc;

	errno = 0;
	rc = syscall(SYS_futex, misaligned, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
	if (rc != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: misaligned FUTEX_LOCK_PI expected EINVAL, got rc=%ld errno=%d\n", rc, errno);
		return -1;
	}

	memset(&head, 0, sizeof(head));
	errno = 0;
	rc = syscall(SYS_set_robust_list, &head, sizeof(head) + 1);
	if (rc != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: set_robust_list invalid len expected EINVAL, got rc=%ld errno=%d\n", rc, errno);
		return -1;
	}
	printf("PASS: EINVAL returned for misaligned futex address and invalid set_robust_list size\n");

	errno = 0;
	rc = syscall(SYS_futex, (void *)NULL, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
	if (rc != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: NULL FUTEX_LOCK_PI expected EFAULT, got rc=%ld errno=%d\n", rc, errno);
		return -1;
	}
	printf("PASS: EFAULT returned for NULL futex address in FUTEX_LOCK_PI\n");

	return 0;
}

int main(void)
{
	struct shared_futex *st;
	size_t map_len = 4096;
	int ret = EXIT_FAILURE;

	if (FUTEX_ROBUST_MOD_PI != 0x1UL) {
		fprintf(stderr, "FAIL: FUTEX_ROBUST_MOD_PI expected 0x1UL, got 0x%lx\n",
			(unsigned long)FUTEX_ROBUST_MOD_PI);
		return EXIT_FAILURE;
	}
	if ((FUTEX_ROBUST_MOD_MASK & FUTEX_ROBUST_MOD_PI) != FUTEX_ROBUST_MOD_PI) {
		fprintf(stderr, "FAIL: FUTEX_ROBUST_MOD_MASK (0x%lx) missing FUTEX_ROBUST_MOD_PI\n",
			(unsigned long)FUTEX_ROBUST_MOD_MASK);
		return EXIT_FAILURE;
	}
	printf("PASS: FUTEX_ROBUST_MOD_PI (0x%lx) and FUTEX_ROBUST_MOD_MASK (0x%lx) verified\n",
	       (unsigned long)FUTEX_ROBUST_MOD_PI, (unsigned long)FUTEX_ROBUST_MOD_MASK);

	st = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (st == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}

	if (test_list_op_pending_pi(st) != 0)
		goto out;
	if (test_contended_list_pi(st) != 0)
		goto out;
	if (test_non_owner_pending_pi(st) != 0)
		goto out;
	if (test_error_cases() != 0)
		goto out;

	ret = EXIT_SUCCESS;
out:
	munmap(st, map_len);
	return ret;
}
