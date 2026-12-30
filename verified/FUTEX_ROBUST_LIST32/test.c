// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <inttypes.h>
#include <linux/futex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(SYS_futex) && defined(SYS_futex_time64)
#define SYS_futex SYS_futex_time64
#endif

_Static_assert(FUTEX_ROBUST_LIST32 == 1024, "FUTEX_ROBUST_LIST32 must be 1024");
_Static_assert((FUTEX_UNLOCK_WAKE_LIST32 & FUTEX_ROBUST_LIST32) == FUTEX_ROBUST_LIST32,
	       "FUTEX_UNLOCK_WAKE_LIST32 must include FUTEX_ROBUST_LIST32");
_Static_assert((FUTEX_UNLOCK_BITSET_LIST32 & FUTEX_ROBUST_LIST32) == FUTEX_ROBUST_LIST32,
	       "FUTEX_UNLOCK_BITSET_LIST32 must include FUTEX_ROBUST_LIST32");
_Static_assert((FUTEX_UNLOCK_PI_LIST32 & FUTEX_ROBUST_LIST32) == FUTEX_ROBUST_LIST32,
	       "FUTEX_UNLOCK_PI_LIST32 must include FUTEX_ROBUST_LIST32");

struct pending_pair {
	uint32_t first;
	uint32_t second;
} __attribute__((aligned(8)));

static long
sys_futex(void *uaddr, int op, uint32_t val, const void *timeout,
	  void *uaddr2, uint32_t val3)
{
	return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

static void
test_list32_unlock(const char *name, int op, uint32_t val3, pid_t tid)
{
	uint32_t futex_word = (uint32_t)tid | FUTEX_WAITERS;
	struct pending_pair pending = { 0xdeadbeefU, 0x11223344U };
	long ret;

	errno = 0;
	ret = sys_futex(&futex_word, op, (uint32_t)tid, NULL, &pending.first, val3);
	if (ret != 0) {
		fprintf(stderr, "FAIL: %s returned %ld (errno=%d: %s)\n",
			name, ret, errno, strerror(errno));
		exit(EXIT_FAILURE);
	}
	if (futex_word != 0) {
		fprintf(stderr, "FAIL: %s did not clear futex word (got 0x%" PRIx32 ")\n",
			name, futex_word);
		exit(EXIT_FAILURE);
	}
	if (pending.first != 0) {
		fprintf(stderr, "FAIL: %s did not clear 32-bit pending op (got 0x%" PRIx32 ")\n",
			name, pending.first);
		exit(EXIT_FAILURE);
	}
	if (pending.second != 0x11223344U) {
		fprintf(stderr, "FAIL: %s clobbered adjacent 32 bits (got 0x%" PRIx32 ")\n",
			name, pending.second);
		exit(EXIT_FAILURE);
	}
	printf("PASS: %s unlocked futex and cleared only 32-bit pending op\n", name);
}

int
main(void)
{
	struct robust_list_head head;
	pid_t tid = (pid_t)syscall(SYS_gettid);
	long ret;

	if (tid <= 0) {
		fprintf(stderr, "FAIL: gettid returned %ld\n", (long)tid);
		return EXIT_FAILURE;
	}

	memset(&head, 0, sizeof(head));
	head.list.next = &head.list;
	if (syscall(SYS_set_robust_list, &head, sizeof(head)) != 0) {
		fprintf(stderr, "FAIL: set_robust_list failed (errno=%d: %s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}

	/* Positive tests for all operations supporting FUTEX_ROBUST_LIST32 */
	test_list32_unlock("FUTEX_UNLOCK_WAKE_LIST32_PRIVATE",
			   FUTEX_UNLOCK_WAKE_LIST32_PRIVATE, 0, tid);
	test_list32_unlock("FUTEX_UNLOCK_WAKE_LIST32",
			   FUTEX_UNLOCK_WAKE_LIST32, 0, tid);
	test_list32_unlock("FUTEX_UNLOCK_BITSET_LIST32_PRIVATE",
			   FUTEX_UNLOCK_BITSET_LIST32_PRIVATE, FUTEX_BITSET_MATCH_ANY, tid);
	test_list32_unlock("FUTEX_UNLOCK_PI_LIST32_PRIVATE",
			   FUTEX_UNLOCK_PI_LIST32_PRIVATE, 0, tid);

#if __SIZEOF_POINTER__ == 8
	/* Contrast with 64-bit robust unlock (without FUTEX_ROBUST_LIST32) */
	{
		uint32_t futex_word = (uint32_t)tid | FUTEX_WAITERS;
		struct pending_pair pending = { 0xdeadbeefU, 0x11223344U };

		errno = 0;
		ret = sys_futex(&futex_word, FUTEX_UNLOCK_WAKE_LIST64_PRIVATE,
				(uint32_t)tid, NULL, &pending, 0);
		if (ret != 0 || futex_word != 0 || pending.first != 0 || pending.second != 0) {
			fprintf(stderr,
				"FAIL: FUTEX_UNLOCK_WAKE_LIST64_PRIVATE ret=%ld errno=%d futex=0x%" PRIx32 " first=0x%" PRIx32 " second=0x%" PRIx32 "\n",
				ret, errno, futex_word, pending.first, pending.second);
			return EXIT_FAILURE;
		}
		printf("PASS: FUTEX_UNLOCK_WAKE_LIST64_PRIVATE cleared full 64-bit pending op\n");
	}
#endif

	/* Error case: EINVAL on unaligned uaddr */
	{
		unsigned char unaligned_buf[8] __attribute__((aligned(8)));
		struct pending_pair pending = { 0xdeadbeefU, 0x11223344U };

		memset(unaligned_buf, 0, sizeof(unaligned_buf));
		errno = 0;
		ret = sys_futex(unaligned_buf + 1, FUTEX_UNLOCK_WAKE_LIST32_PRIVATE,
				(uint32_t)tid, NULL, &pending.first, 0);
		if (ret != -1 || errno != EINVAL || pending.first != 0xdeadbeefU ||
		    pending.second != 0x11223344U) {
			fprintf(stderr,
				"FAIL: unaligned uaddr expected EINVAL, got ret=%ld errno=%d first=0x%" PRIx32 "\n",
				ret, errno, pending.first);
			return EXIT_FAILURE;
		}
		printf("PASS: EINVAL returned for unaligned uaddr with FUTEX_ROBUST_LIST32\n");
	}

	/* Error case: EINVAL on empty bitset with FUTEX_UNLOCK_BITSET_LIST32_PRIVATE */
	{
		uint32_t futex_word = (uint32_t)tid | FUTEX_WAITERS;
		struct pending_pair pending = { 0xdeadbeefU, 0x11223344U };

		errno = 0;
		ret = sys_futex(&futex_word, FUTEX_UNLOCK_BITSET_LIST32_PRIVATE,
				(uint32_t)tid, NULL, &pending.first, 0);
		if (ret != -1 || errno != EINVAL ||
		    futex_word != ((uint32_t)tid | FUTEX_WAITERS) ||
		    pending.first != 0xdeadbeefU) {
			fprintf(stderr,
				"FAIL: empty bitset expected EINVAL, got ret=%ld errno=%d futex=0x%" PRIx32 " first=0x%" PRIx32 "\n",
				ret, errno, futex_word, pending.first);
			return EXIT_FAILURE;
		}
		printf("PASS: EINVAL returned for zero bitset with FUTEX_UNLOCK_BITSET_LIST32_PRIVATE\n");
	}

	/* Error case: EFAULT on invalid uaddr */
	{
		struct pending_pair pending = { 0xdeadbeefU, 0x11223344U };

		errno = 0;
		ret = sys_futex(NULL, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
				(uint32_t)tid, NULL, &pending.first, 0);
		if (ret != -1 || errno != EFAULT || pending.first != 0xdeadbeefU ||
		    pending.second != 0x11223344U) {
			fprintf(stderr,
				"FAIL: NULL uaddr expected EFAULT, got ret=%ld errno=%d first=0x%" PRIx32 "\n",
				ret, errno, pending.first);
			return EXIT_FAILURE;
		}
		printf("PASS: EFAULT returned for NULL uaddr with FUTEX_ROBUST_LIST32\n");
	}

	/* Error case: EPERM on unowned PI futex leaves pending op intact */
	{
		uint32_t futex_word = 0;
		struct pending_pair pending = { 0xdeadbeefU, 0x11223344U };

		errno = 0;
		ret = sys_futex(&futex_word, FUTEX_UNLOCK_PI_LIST32_PRIVATE,
				(uint32_t)tid, NULL, &pending.first, 0);
		if (ret != -1 || errno != EPERM || pending.first != 0xdeadbeefU ||
		    pending.second != 0x11223344U) {
			fprintf(stderr,
				"FAIL: unowned PI futex expected EPERM, got ret=%ld errno=%d first=0x%" PRIx32 "\n",
				ret, errno, pending.first);
			return EXIT_FAILURE;
		}
		printf("PASS: EPERM returned for unowned PI futex and pending op preserved\n");
	}

	return EXIT_SUCCESS;
}
