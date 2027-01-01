// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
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

struct shared_state {
	uint32_t futex_word;
	uint32_t child_acquired;
	uint32_t child_tid;
};

struct pending_slot {
	uint64_t guard_before;
	uint64_t pending_op;
	uint64_t guard_after;
};

static long sys_futex(void *uaddr, int futex_op, uint32_t val,
		      const struct timespec *timeout, void *uaddr2,
		      uint32_t val3)
{
	return syscall(__NR_futex, uaddr, futex_op, val, timeout, uaddr2, val3);
}

static void test_clock_realtime_rejected(void)
{
	uint32_t tid = (uint32_t)syscall(__NR_gettid);
	uint32_t futex_word = tid;
	uint64_t pending_op = 0x1122334455667788ULL;
	long ret;

	errno = 0;
	ret = sys_futex(&futex_word,
			FUTEX_UNLOCK_PI_LIST64 | FUTEX_CLOCK_REALTIME,
			0, NULL, &pending_op, 0);
	if (ret != -1 || errno != ENOSYS) {
		fprintf(stderr,
			"FAIL: FUTEX_UNLOCK_PI_LIST64 | FUTEX_CLOCK_REALTIME returned %ld errno=%d (%s), expected -1/ENOSYS\n",
			ret, errno, strerror(errno));
		exit(EXIT_FAILURE);
	}
	if (pending_op != 0x1122334455667788ULL || futex_word != tid) {
		fprintf(stderr,
			"FAIL: state modified on rejected FUTEX_CLOCK_REALTIME (pending_op=0x%llx futex_word=0x%x)\n",
			(unsigned long long)pending_op, (unsigned int)futex_word);
		exit(EXIT_FAILURE);
	}
	printf("PASS: FUTEX_UNLOCK_PI_LIST64 | FUTEX_CLOCK_REALTIME failed with ENOSYS\n");
}

static void test_uapi_constants(void)
{
	if (FUTEX_ROBUST_UNLOCK != 512 || FUTEX_ROBUST_LIST32 != 1024) {
		fprintf(stderr, "FAIL: unexpected FUTEX_ROBUST_* bit values\n");
		exit(EXIT_FAILURE);
	}
	if (FUTEX_UNLOCK_PI_LIST64 != (FUTEX_UNLOCK_PI | FUTEX_ROBUST_UNLOCK)) {
		fprintf(stderr, "FAIL: unexpected FUTEX_UNLOCK_PI_LIST64 definition\n");
		exit(EXIT_FAILURE);
	}
	if (FUTEX_UNLOCK_PI_LIST64_PRIVATE != (FUTEX_UNLOCK_PI_LIST64 | FUTEX_PRIVATE_FLAG)) {
		fprintf(stderr, "FAIL: unexpected FUTEX_UNLOCK_PI_LIST64_PRIVATE definition\n");
		exit(EXIT_FAILURE);
	}
	if ((FUTEX_UNLOCK_PI_LIST64 & FUTEX_CMD_MASK) != FUTEX_UNLOCK_PI) {
		fprintf(stderr, "FAIL: FUTEX_UNLOCK_PI_LIST64 command mask mismatch\n");
		exit(EXIT_FAILURE);
	}
	if ((FUTEX_UNLOCK_PI_LIST64 & (FUTEX_ROBUST_LIST32 | FUTEX_PRIVATE_FLAG)) != 0) {
		fprintf(stderr, "FAIL: unexpected extra flags in FUTEX_UNLOCK_PI_LIST64\n");
		exit(EXIT_FAILURE);
	}
	printf("PASS: FUTEX_UNLOCK_PI_LIST64 UAPI definitions verified\n");
}

static void test_uncontended_unlock_list64(void)
{
	long page_size = sysconf(_SC_PAGESIZE);
	uint32_t *futex_word;
	uint32_t tid = (uint32_t)syscall(__NR_gettid);
	struct pending_slot slot = {
		.guard_before = 0xaaaaaaaaaaaaaaaaULL,
		.pending_op = 0x1122334455667788ULL,
		.guard_after = 0x5555555555555555ULL,
	};
	long ret;

	if (page_size <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", page_size);
		exit(EXIT_FAILURE);
	}
	futex_word = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
			  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (futex_word == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap shared futex failed: %s\n", strerror(errno));
		exit(EXIT_FAILURE);
	}
	*futex_word = 0;

	ret = sys_futex(futex_word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
	if (ret != 0 || (*futex_word & FUTEX_TID_MASK) != tid) {
		fprintf(stderr, "FAIL: FUTEX_LOCK_PI failed: ret=%ld errno=%d (%s) word=0x%x\n",
			ret, errno, strerror(errno), (unsigned int)*futex_word);
		munmap(futex_word, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	errno = 0;
	ret = sys_futex(futex_word, FUTEX_UNLOCK_PI_LIST64, 0, NULL, &slot.pending_op, 0);
	if (ret != 0) {
		fprintf(stderr, "FAIL: uncontended FUTEX_UNLOCK_PI_LIST64 failed: ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		munmap(futex_word, (size_t)page_size);
		exit(EXIT_FAILURE);
	}
	if (*futex_word != 0) {
		fprintf(stderr, "FAIL: futex_word not unlocked: 0x%x\n", (unsigned int)*futex_word);
		munmap(futex_word, (size_t)page_size);
		exit(EXIT_FAILURE);
	}
	if (slot.pending_op != 0ULL) {
		fprintf(stderr, "FAIL: 64-bit pending_op not cleared: 0x%llx\n",
			(unsigned long long)slot.pending_op);
		munmap(futex_word, (size_t)page_size);
		exit(EXIT_FAILURE);
	}
	if (slot.guard_before != 0xaaaaaaaaaaaaaaaaULL ||
	    slot.guard_after != 0x5555555555555555ULL) {
		fprintf(stderr, "FAIL: adjacent guard words corrupted (0x%llx / 0x%llx)\n",
			(unsigned long long)slot.guard_before,
			(unsigned long long)slot.guard_after);
		munmap(futex_word, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	munmap(futex_word, (size_t)page_size);
	printf("PASS: FUTEX_UNLOCK_PI_LIST64 unlocked uncontended PI futex and cleared 64-bit pending_op\n");
}

static void test_contended_unlock_list64(void)
{
	long page_size = sysconf(_SC_PAGESIZE);
	struct shared_state *shared;
	struct robust_list parent_entry;
	struct robust_list_head parent_head;
	uint32_t parent_tid = (uint32_t)syscall(__NR_gettid);
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000L };
	pid_t pid;
	int status = 0;
	int waited = 0;
	long ret;

	if (page_size <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", page_size);
		exit(EXIT_FAILURE);
	}
	if (sizeof(parent_head.list_op_pending) != sizeof(uint64_t)) {
		fprintf(stderr, "FAIL: expected 64-bit robust_list_head::list_op_pending\n");
		exit(EXIT_FAILURE);
	}

	shared = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap shared_state failed: %s\n", strerror(errno));
		exit(EXIT_FAILURE);
	}
	memset(shared, 0, sizeof(*shared));

	ret = sys_futex(&shared->futex_word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
	if (ret != 0 || (shared->futex_word & FUTEX_TID_MASK) != parent_tid) {
		fprintf(stderr, "FAIL: parent FUTEX_LOCK_PI failed: ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		munmap(shared, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		munmap(shared, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	if (pid == 0) {
		uint32_t my_tid = (uint32_t)syscall(__NR_gettid);
		struct robust_list child_entry;
		struct robust_list_head child_head;
		long cret;

		__atomic_store_n(&shared->child_tid, my_tid, __ATOMIC_RELEASE);

		cret = sys_futex(&shared->futex_word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
		if (cret != 0) {
			fprintf(stderr, "FAIL: child FUTEX_LOCK_PI failed: ret=%ld errno=%d (%s)\n",
				cret, errno, strerror(errno));
			_exit(1);
		}
		if ((__atomic_load_n(&shared->futex_word, __ATOMIC_ACQUIRE) & FUTEX_TID_MASK) != my_tid) {
			fprintf(stderr, "FAIL: child acquired futex without owning TID\n");
			_exit(1);
		}
		__atomic_store_n(&shared->child_acquired, 1, __ATOMIC_RELEASE);

		child_entry.next = &child_entry;
		child_head.list.next = &child_head.list;
		child_head.futex_offset = 0;
		child_head.list_op_pending = &child_entry;

		if (syscall(__NR_set_robust_list, &child_head, sizeof(child_head)) != 0) {
			fprintf(stderr, "FAIL: child set_robust_list failed: errno=%d (%s)\n",
				errno, strerror(errno));
			_exit(1);
		}

		cret = sys_futex(&shared->futex_word, FUTEX_UNLOCK_PI_LIST64, 0, NULL,
				 &child_head.list_op_pending, 0);
		if (cret != 0) {
			child_head.list_op_pending = NULL;
			fprintf(stderr, "FAIL: child FUTEX_UNLOCK_PI_LIST64 failed: ret=%ld errno=%d (%s)\n",
				cret, errno, strerror(errno));
			_exit(1);
		}
		if (child_head.list_op_pending != NULL ||
		    __atomic_load_n(&shared->futex_word, __ATOMIC_ACQUIRE) != 0) {
			child_head.list_op_pending = NULL;
			fprintf(stderr, "FAIL: child unlock did not clear pending_op or futex_word\n");
			_exit(1);
		}
		_exit(0);
	}

	for (int i = 0; i < 5000; i++) {
		if ((__atomic_load_n(&shared->futex_word, __ATOMIC_ACQUIRE) & FUTEX_WAITERS) != 0) {
			waited = 1;
			break;
		}
		nanosleep(&ts, NULL);
	}
	if (!waited) {
		fprintf(stderr, "FAIL: timed out waiting for child to set FUTEX_WAITERS\n");
		kill(pid, SIGKILL);
		while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
		}
		munmap(shared, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	parent_entry.next = &parent_entry;
	parent_head.list.next = &parent_head.list;
	parent_head.futex_offset = 0;
	parent_head.list_op_pending = &parent_entry;

	errno = 0;
	ret = sys_futex(&shared->futex_word, FUTEX_UNLOCK_PI_LIST64, 0, NULL,
			&parent_head.list_op_pending, 0);
	if (ret != 0) {
		fprintf(stderr, "FAIL: contended FUTEX_UNLOCK_PI_LIST64 failed: ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		kill(pid, SIGKILL);
		while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
		}
		munmap(shared, (size_t)page_size);
		exit(EXIT_FAILURE);
	}
	if (parent_head.list_op_pending != NULL) {
		fprintf(stderr, "FAIL: contended FUTEX_UNLOCK_PI_LIST64 did not clear list_op_pending\n");
		kill(pid, SIGKILL);
		while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
		}
		munmap(shared, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n", status);
		munmap(shared, (size_t)page_size);
		exit(EXIT_FAILURE);
	}
	if (__atomic_load_n(&shared->child_acquired, __ATOMIC_ACQUIRE) != 1 ||
	    __atomic_load_n(&shared->futex_word, __ATOMIC_ACQUIRE) != 0) {
		fprintf(stderr, "FAIL: unexpected post-wait shared state\n");
		munmap(shared, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	munmap(shared, (size_t)page_size);
	printf("PASS: FUTEX_UNLOCK_PI_LIST64 woke contended waiter and cleared list_op_pending\n");
}

static void test_private_unlock_list64(void)
{
	uint32_t futex_word = 0;
	uint64_t pending_op = 0xfedcba9876543210ULL;
	long ret;

	ret = sys_futex(&futex_word, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
	if (ret != 0) {
		fprintf(stderr, "FAIL: FUTEX_LOCK_PI_PRIVATE failed: ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		exit(EXIT_FAILURE);
	}
	errno = 0;
	ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST64_PRIVATE, 0, NULL, &pending_op, 0);
	if (ret != 0 || futex_word != 0 || pending_op != 0ULL) {
		fprintf(stderr,
			"FAIL: FUTEX_UNLOCK_PI_LIST64_PRIVATE failed: ret=%ld errno=%d (%s) word=0x%x pending=0x%llx\n",
			ret, errno, strerror(errno), (unsigned int)futex_word,
			(unsigned long long)pending_op);
		exit(EXIT_FAILURE);
	}
	printf("PASS: FUTEX_UNLOCK_PI_LIST64_PRIVATE unlocked PI futex and cleared 64-bit pending_op\n");
}

static void test_unaligned_einval(void)
{
	uint32_t buf[4] = { 0, 0, 0, 0 };
	char *unaligned_ptr = (char *)buf + 1;
	uint32_t tid = (uint32_t)syscall(__NR_gettid);
	uint64_t pending_op = 0x123456789abcdef0ULL;
	long ret;

	memcpy(unaligned_ptr, &tid, sizeof(tid));
	errno = 0;
	ret = sys_futex(unaligned_ptr, FUTEX_UNLOCK_PI_LIST64, 0, NULL, &pending_op, 0);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: FUTEX_UNLOCK_PI_LIST64 unaligned uaddr returned %ld errno=%d (%s), expected -1/EINVAL\n",
			ret, errno, strerror(errno));
		exit(EXIT_FAILURE);
	}
	if (pending_op != 0x123456789abcdef0ULL) {
		fprintf(stderr, "FAIL: pending_op cleared despite EINVAL (0x%llx)\n",
			(unsigned long long)pending_op);
		exit(EXIT_FAILURE);
	}
	printf("PASS: FUTEX_UNLOCK_PI_LIST64 with unaligned uaddr failed with EINVAL\n");
}

static void test_not_owner_eperm(void)
{
	uint32_t futex_word = 0;
	uint64_t pending_op = 0x0fedcba987654321ULL;
	long ret;

	errno = 0;
	ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST64, 0, NULL, &pending_op, 0);
	if (ret != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: FUTEX_UNLOCK_PI_LIST64 on unowned futex returned %ld errno=%d (%s), expected -1/EPERM\n",
			ret, errno, strerror(errno));
		exit(EXIT_FAILURE);
	}
	if (pending_op != 0x0fedcba987654321ULL) {
		fprintf(stderr, "FAIL: pending_op cleared despite EPERM (0x%llx)\n",
			(unsigned long long)pending_op);
		exit(EXIT_FAILURE);
	}
	printf("PASS: FUTEX_UNLOCK_PI_LIST64 on unowned futex failed with EPERM\n");
}

static void test_inaccessible_uaddr_efault(void)
{
	long page_size = sysconf(_SC_PAGESIZE);
	void *inaccessible;
	uint64_t pending_op = 0xdeadbeefcafebabeULL;
	long ret;

	if (page_size <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", page_size);
		exit(EXIT_FAILURE);
	}
	inaccessible = mmap(NULL, (size_t)page_size, PROT_NONE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (inaccessible == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap PROT_NONE failed: %s\n", strerror(errno));
		exit(EXIT_FAILURE);
	}

	errno = 0;
	ret = sys_futex(inaccessible, FUTEX_UNLOCK_PI_LIST64, 0, NULL, &pending_op, 0);
	if (ret != -1 || errno != EFAULT) {
		fprintf(stderr,
			"FAIL: FUTEX_UNLOCK_PI_LIST64 on PROT_NONE uaddr returned %ld errno=%d (%s), expected -1/EFAULT\n",
			ret, errno, strerror(errno));
		munmap(inaccessible, (size_t)page_size);
		exit(EXIT_FAILURE);
	}
	if (pending_op != 0xdeadbeefcafebabeULL) {
		fprintf(stderr, "FAIL: pending_op cleared despite EFAULT (0x%llx)\n",
			(unsigned long long)pending_op);
		munmap(inaccessible, (size_t)page_size);
		exit(EXIT_FAILURE);
	}

	munmap(inaccessible, (size_t)page_size);
	printf("PASS: FUTEX_UNLOCK_PI_LIST64 with PROT_NONE uaddr failed with EFAULT\n");
}

int main(void)
{
	test_uapi_constants();
	test_clock_realtime_rejected();
	test_uncontended_unlock_list64();
	test_contended_unlock_list64();
	test_private_unlock_list64();
	test_unaligned_einval();
	test_not_owner_eperm();
	test_inaccessible_uaddr_efault();
	printf("PASS: all FUTEX_UNLOCK_PI_LIST64 tests passed\n");
	return 0;
}
