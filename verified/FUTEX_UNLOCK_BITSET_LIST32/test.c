// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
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

_Static_assert(FUTEX_UNLOCK_BITSET_LIST32 ==
               (FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32),
               "FUTEX_UNLOCK_BITSET_LIST32 definition mismatch");

struct shared_state {
	uint32_t futex_word;
	int ready[2];
};

struct pending_pair {
	uint32_t lo;
	uint32_t hi;
} __attribute__((aligned(8)));

static int reap_child(pid_t pid, int *status)
{
	pid_t w;

	do {
		w = waitpid(pid, status, 0);
	} while (w == -1 && errno == EINTR);
	return (w == pid) ? 0 : -1;
}

static void kill_and_reap(pid_t pid)
{
	int status;

	if (pid > 0) {
		kill(pid, SIGKILL);
		reap_child(pid, &status);
	}
}

static int wait_child_sleeping(pid_t pid, const int *ready)
{
	char path[64];
	char buf[512];
	struct timespec nap = { .tv_sec = 0, .tv_nsec = 1000000L };
	int i;

	snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);

	for (i = 0; i < 2000; i++) {
		if (__atomic_load_n(ready, __ATOMIC_ACQUIRE) == 1) {
			int fd = open(path, O_RDONLY);

			if (fd >= 0) {
				ssize_t n = read(fd, buf, sizeof(buf) - 1);

				close(fd);
				if (n > 0) {
					char *rparen;

					buf[n] = '\0';
					rparen = strrchr(buf, ')');
					if (rparen != NULL && rparen[1] == ' ') {
						if (rparen[2] == 'S')
							return 0;
						if (rparen[2] == 'Z' || rparen[2] == 'X')
							return -1;
					}
				}
			}
		}
		nanosleep(&nap, NULL);
	}
	return -1;
}

static pid_t spawn_waiter(struct shared_state *shm, int idx,
			  uint32_t expected, uint32_t bitset)
{
	pid_t pid;

	__atomic_store_n(&shm->ready[idx], 0, __ATOMIC_RELEASE);
	fflush(stdout);
	fflush(stderr);

	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		struct timespec ts;
		long r;

		if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
			_exit(2);
		ts.tv_sec += 5;

		__atomic_store_n(&shm->ready[idx], 1, __ATOMIC_RELEASE);
		do {
			r = syscall(SYS_futex, &shm->futex_word,
				    FUTEX_WAIT_BITSET, expected, &ts,
				    NULL, bitset);
		} while (r == -1 && errno == EINTR);
		if (r != 0)
			_exit(3);
		_exit(0);
	}
	return pid;
}

int main(void)
{
	long pgsize;
	struct shared_state *shm;
	struct pending_pair pending;
	uint8_t misaligned_buf[16] __attribute__((aligned(8)));
	void *unmapped;
	uintptr_t unmapped_addr;
	pid_t raw_tid;
	uint32_t tid;
	uint32_t locked_val;
	pid_t c0 = -1;
	pid_t c1 = -1;
	int status;
	long ret;
	int rc = 1;

	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 macro matches "
	       "FUTEX_WAKE_BITSET | FUTEX_ROBUST_UNLOCK | FUTEX_ROBUST_LIST32\n");

	raw_tid = (pid_t)syscall(SYS_gettid);
	if (raw_tid <= 0) {
		fprintf(stderr, "FAIL: gettid returned %ld\n", (long)raw_tid);
		return 1;
	}
	tid = (uint32_t)raw_tid;
	locked_val = tid | FUTEX_WAITERS;

	pgsize = sysconf(_SC_PAGESIZE);
	if (pgsize <= 0)
		pgsize = 4096;

	shm = mmap(NULL, (size_t)pgsize, PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shm == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap shared state: %s\n", strerror(errno));
		return 1;
	}

	/* Test 1: Unlock, clear 32-bit pending op only, and wake matching waiter */
	__atomic_store_n(&shm->futex_word, locked_val, __ATOMIC_RELEASE);
	pending.lo = 0xdeadbeefU;
	pending.hi = 0xcafebabeU;

	c0 = spawn_waiter(shm, 0, locked_val, 0x00000001U);
	if (c0 < 0) {
		fprintf(stderr, "FAIL: fork waiter 0: %s\n", strerror(errno));
		goto out;
	}
	if (wait_child_sleeping(c0, &shm->ready[0]) != 0) {
		fprintf(stderr, "FAIL: waiter 0 did not enter FUTEX_WAIT_BITSET\n");
		goto out;
	}

	errno = 0;
	ret = syscall(SYS_futex, &shm->futex_word, FUTEX_UNLOCK_BITSET_LIST32,
		      1, NULL, &pending.lo, 0x00000001U);
	if (ret != 1) {
		fprintf(stderr, "FAIL: Test 1 expected ret=1, got %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		goto out;
	}
	if (__atomic_load_n(&shm->futex_word, __ATOMIC_ACQUIRE) != 0) {
		fprintf(stderr, "FAIL: Test 1 futex_word not unlocked: 0x%08x\n",
			(unsigned int)shm->futex_word);
		goto out;
	}
	if (pending.lo != 0 || pending.hi != 0xcafebabeU) {
		fprintf(stderr, "FAIL: Test 1 pending pair mismatch: lo=0x%08x hi=0x%08x\n",
			(unsigned int)pending.lo, (unsigned int)pending.hi);
		goto out;
	}
	if (reap_child(c0, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: Test 1 waiter 0 did not exit cleanly (status=%d)\n", status);
		c0 = -1;
		goto out;
	}
	c0 = -1;
	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 unlocked futex word, cleared 32-bit pending op without modifying upper 32 bits, and woke matching waiter\n");

	/* Test 2: Bitset selectivity with two waiters (0x1 vs 0x2) */
	__atomic_store_n(&shm->futex_word, locked_val, __ATOMIC_RELEASE);
	pending.lo = 0x11223344U;
	pending.hi = 0x55667788U;

	c0 = spawn_waiter(shm, 0, locked_val, 0x00000001U);
	if (c0 < 0) {
		fprintf(stderr, "FAIL: fork Test 2 waiter 0: %s\n", strerror(errno));
		goto out;
	}
	c1 = spawn_waiter(shm, 1, locked_val, 0x00000002U);
	if (c1 < 0) {
		fprintf(stderr, "FAIL: fork Test 2 waiter 1: %s\n", strerror(errno));
		goto out;
	}
	if (wait_child_sleeping(c0, &shm->ready[0]) != 0 ||
	    wait_child_sleeping(c1, &shm->ready[1]) != 0) {
		fprintf(stderr, "FAIL: Test 2 waiters did not enter FUTEX_WAIT_BITSET\n");
		goto out;
	}

	errno = 0;
	ret = syscall(SYS_futex, &shm->futex_word, FUTEX_UNLOCK_BITSET_LIST32,
		      1, NULL, &pending.lo, 0x00000002U);
	if (ret != 1) {
		fprintf(stderr, "FAIL: Test 2 expected ret=1, got %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		goto out;
	}
	if (__atomic_load_n(&shm->futex_word, __ATOMIC_ACQUIRE) != 0) {
		fprintf(stderr, "FAIL: Test 2 futex_word not unlocked: 0x%08x\n",
			(unsigned int)shm->futex_word);
		goto out;
	}
	if (pending.lo != 0 || pending.hi != 0x55667788U) {
		fprintf(stderr, "FAIL: Test 2 pending pair mismatch: lo=0x%08x hi=0x%08x\n",
			(unsigned int)pending.lo, (unsigned int)pending.hi);
		goto out;
	}
	if (reap_child(c1, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: Test 2 waiter 1 did not exit cleanly (status=%d)\n", status);
		c1 = -1;
		goto out;
	}
	c1 = -1;
	if (waitpid(c0, &status, WNOHANG) != 0) {
		fprintf(stderr, "FAIL: Test 2 waiter 0 with disjoint bitset 0x1 exited unexpectedly\n");
		c0 = -1;
		goto out;
	}
	ret = syscall(SYS_futex, &shm->futex_word, FUTEX_WAKE_BITSET,
		      1, NULL, NULL, 0x00000001U);
	if (ret != 1) {
		fprintf(stderr, "FAIL: Test 2 cleanup FUTEX_WAKE_BITSET expected 1, got %ld\n", ret);
		goto out;
	}
	if (reap_child(c0, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: Test 2 waiter 0 did not exit cleanly after wake (status=%d)\n", status);
		c0 = -1;
		goto out;
	}
	c0 = -1;
	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 selectively woke only the waiter matching bitset 0x2\n");

	/* Test 3: Unlock and 32-bit pending op clear when zero waiters are queued */
	__atomic_store_n(&shm->futex_word, locked_val, __ATOMIC_RELEASE);
	pending.lo = 0xabcdef01U;
	pending.hi = 0x13579bdfU;
	errno = 0;
	ret = syscall(SYS_futex, &shm->futex_word, FUTEX_UNLOCK_BITSET_LIST32,
		      1, NULL, &pending.lo, 0x00000001U);
	if (ret != 0) {
		fprintf(stderr, "FAIL: Test 3 expected ret=0, got %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		goto out;
	}
	if (__atomic_load_n(&shm->futex_word, __ATOMIC_ACQUIRE) != 0 ||
	    pending.lo != 0 || pending.hi != 0x13579bdfU) {
		fprintf(stderr, "FAIL: Test 3 state mismatch: futex=0x%08x lo=0x%08x hi=0x%08x\n",
			(unsigned int)shm->futex_word,
			(unsigned int)pending.lo, (unsigned int)pending.hi);
		goto out;
	}
	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 with no waiters unlocked futex word, cleared 32-bit pending op, and returned 0\n");

	/* Test 4: Negative - EINVAL on zero bitset (val3 == 0) */
	__atomic_store_n(&shm->futex_word, locked_val, __ATOMIC_RELEASE);
	pending.lo = 0xdeadbeefU;
	pending.hi = 0xcafebabeU;
	errno = 0;
	ret = syscall(SYS_futex, &shm->futex_word, FUTEX_UNLOCK_BITSET_LIST32,
		      1, NULL, &pending.lo, 0U);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: Test 4 expected -1/EINVAL, got %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		goto out;
	}
	if (__atomic_load_n(&shm->futex_word, __ATOMIC_ACQUIRE) != locked_val ||
	    pending.lo != 0xdeadbeefU || pending.hi != 0xcafebabeU) {
		fprintf(stderr, "FAIL: Test 4 modified futex word or pending op on EINVAL\n");
		goto out;
	}
	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 with zero bitset failed with EINVAL\n");

	/* Test 5: Negative - EINVAL on unaligned uaddr */
	memset(misaligned_buf, 0, sizeof(misaligned_buf));
	pending.lo = 0xdeadbeefU;
	pending.hi = 0xcafebabeU;
	errno = 0;
	ret = syscall(SYS_futex, (void *)(misaligned_buf + 1),
		      FUTEX_UNLOCK_BITSET_LIST32, 1, NULL, &pending.lo,
		      0x00000001U);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: Test 5 expected -1/EINVAL, got %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		goto out;
	}
	if (pending.lo != 0xdeadbeefU || pending.hi != 0xcafebabeU) {
		fprintf(stderr, "FAIL: Test 5 modified pending op on EINVAL\n");
		goto out;
	}
	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 with unaligned uaddr failed with EINVAL\n");

	/* Test 6: Negative - EFAULT on unmapped uaddr */
	unmapped = mmap(NULL, (size_t)pgsize, PROT_NONE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (unmapped == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap unmapped probe: %s\n", strerror(errno));
		goto out;
	}
	unmapped_addr = (uintptr_t)unmapped;
	if (munmap(unmapped, (size_t)pgsize) != 0) {
		fprintf(stderr, "FAIL: munmap probe: %s\n", strerror(errno));
		goto out;
	}
	pending.lo = 0xdeadbeefU;
	pending.hi = 0xcafebabeU;
	errno = 0;
	ret = syscall(SYS_futex, (void *)unmapped_addr,
		      FUTEX_UNLOCK_BITSET_LIST32, 1, NULL, &pending.lo,
		      0x00000001U);
	if (ret != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: Test 6 expected -1/EFAULT, got %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		goto out;
	}
	if (pending.lo != 0xdeadbeefU || pending.hi != 0xcafebabeU) {
		fprintf(stderr, "FAIL: Test 6 modified pending op on EFAULT\n");
		goto out;
	}
	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 with unmapped uaddr failed with EFAULT\n");

	/* Test 7: Negative - ENOSYS when combined with FUTEX_CLOCK_REALTIME */
	__atomic_store_n(&shm->futex_word, locked_val, __ATOMIC_RELEASE);
	pending.lo = 0xdeadbeefU;
	pending.hi = 0xcafebabeU;
	errno = 0;
	ret = syscall(SYS_futex, &shm->futex_word,
		      FUTEX_UNLOCK_BITSET_LIST32 | FUTEX_CLOCK_REALTIME,
		      1, NULL, &pending.lo, 0x00000001U);
	if (ret != -1 || errno != ENOSYS) {
		fprintf(stderr, "FAIL: Test 7 expected -1/ENOSYS, got %ld (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		goto out;
	}
	if (__atomic_load_n(&shm->futex_word, __ATOMIC_ACQUIRE) != locked_val ||
	    pending.lo != 0xdeadbeefU || pending.hi != 0xcafebabeU) {
		fprintf(stderr, "FAIL: Test 7 modified futex word or pending op on ENOSYS\n");
		goto out;
	}
	printf("PASS: FUTEX_UNLOCK_BITSET_LIST32 | FUTEX_CLOCK_REALTIME failed with ENOSYS\n");

	rc = 0;
out:
	kill_and_reap(c0);
	kill_and_reap(c1);
	munmap(shm, (size_t)pgsize);
	return rc;
}
