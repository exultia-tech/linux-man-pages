// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/prctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(PR_GET_SHADOW_STACK_STATUS == 74, "PR_GET_SHADOW_STACK_STATUS");
_Static_assert(PR_SET_SHADOW_STACK_STATUS == 75, "PR_SET_SHADOW_STACK_STATUS");
_Static_assert(PR_LOCK_SHADOW_STACK_STATUS == 76, "PR_LOCK_SHADOW_STACK_STATUS");
_Static_assert(PR_SHADOW_STACK_ENABLE == (1UL << 0), "PR_SHADOW_STACK_ENABLE");
_Static_assert(PR_SHADOW_STACK_WRITE == (1UL << 1), "PR_SHADOW_STACK_WRITE");
_Static_assert(PR_SHADOW_STACK_PUSH == (1UL << 2), "PR_SHADOW_STACK_PUSH");

static long prctl_raw(unsigned long op, unsigned long a2, unsigned long a3,
                      unsigned long a4, unsigned long a5)
{
	return syscall(__NR_prctl, op, a2, a3, a4, a5);
}

int main(void)
{
	const unsigned long known_mask =
		PR_SHADOW_STACK_ENABLE | PR_SHADOW_STACK_WRITE | PR_SHADOW_STACK_PUSH;
	const unsigned long sentinel = ~0UL;
	unsigned long status = sentinel;
	int supported = 0;
	long ret;
	long page_size;
	void *bad_ptr;

	printf("PASS: UAPI shadow stack prctl constants verified\n");

	/* Nonzero arg3 must fail with EINVAL on all architectures */
	errno = 0;
	ret = prctl_raw(PR_GET_SHADOW_STACK_STATUS,
	                (unsigned long)(uintptr_t)&status, 1UL, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL || status != sentinel) {
		fprintf(stderr, "FAIL: nonzero arg3 expected EINVAL, got ret=%ld errno=%d (%s)\n",
		        ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: PR_GET_SHADOW_STACK_STATUS nonzero arg3 failed with EINVAL\n");

	/* Nonzero arg4 must fail with EINVAL on all architectures */
	errno = 0;
	ret = prctl_raw(PR_GET_SHADOW_STACK_STATUS,
	                (unsigned long)(uintptr_t)&status, 0UL, 1UL, 0UL);
	if (ret != -1 || errno != EINVAL || status != sentinel) {
		fprintf(stderr, "FAIL: nonzero arg4 expected EINVAL, got ret=%ld errno=%d (%s)\n",
		        ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: PR_GET_SHADOW_STACK_STATUS nonzero arg4 failed with EINVAL\n");

	/* Nonzero arg5 must fail with EINVAL on all architectures */
	errno = 0;
	ret = prctl_raw(PR_GET_SHADOW_STACK_STATUS,
	                (unsigned long)(uintptr_t)&status, 0UL, 0UL, 1UL);
	if (ret != -1 || errno != EINVAL || status != sentinel) {
		fprintf(stderr, "FAIL: nonzero arg5 expected EINVAL, got ret=%ld errno=%d (%s)\n",
		        ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: PR_GET_SHADOW_STACK_STATUS nonzero arg5 failed with EINVAL\n");

	/* Valid call: succeeds on shadow-stack-capable arch/CPU, or returns EINVAL */
	errno = 0;
	ret = prctl_raw(PR_GET_SHADOW_STACK_STATUS,
	                (unsigned long)(uintptr_t)&status, 0UL, 0UL, 0UL);
	if (ret == 0) {
		if ((status & ~known_mask) != 0) {
			fprintf(stderr, "FAIL: unexpected bits in status: 0x%lx\n", status);
			return EXIT_FAILURE;
		}
		supported = 1;
		printf("PASS: PR_GET_SHADOW_STACK_STATUS succeeded with status=0x%lx\n",
		       status);
	} else if (ret == -1 && errno == EINVAL) {
		if (status != sentinel) {
			fprintf(stderr, "FAIL: status modified on EINVAL: 0x%lx\n", status);
			return EXIT_FAILURE;
		}
		supported = 0;
		printf("PASS: PR_GET_SHADOW_STACK_STATUS returned EINVAL on architecture/CPU without shadow stack prctl support\n");
	} else {
		fprintf(stderr, "FAIL: PR_GET_SHADOW_STACK_STATUS unexpected ret=%ld errno=%d (%s)\n",
		        ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}

	if (supported) {
		unsigned long status2 = sentinel;

		errno = 0;
		ret = prctl_raw(PR_GET_SHADOW_STACK_STATUS,
		                (unsigned long)(uintptr_t)&status2, 0UL, 0UL, 0UL);
		if (ret != 0 || status2 != status) {
			fprintf(stderr, "FAIL: repeated read ret=%ld status2=0x%lx expected 0x%lx\n",
			        ret, status2, status);
			return EXIT_FAILURE;
		}
		printf("PASS: PR_GET_SHADOW_STACK_STATUS repeated read consistent (status=0x%lx)\n",
		       status2);
	}

	/* Inaccessible status pointer: EFAULT when supported, EINVAL on arch stub */
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0)
		page_size = 4096;

	bad_ptr = mmap(NULL, (size_t)page_size, PROT_NONE,
	               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap PROT_NONE failed: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}

	errno = 0;
	ret = prctl_raw(PR_GET_SHADOW_STACK_STATUS,
	                (unsigned long)(uintptr_t)bad_ptr, 0UL, 0UL, 0UL);
	if (supported) {
		if (ret != -1 || errno != EFAULT) {
			fprintf(stderr, "FAIL: PROT_NONE status expected EFAULT, got ret=%ld errno=%d (%s)\n",
			        ret, errno, strerror(errno));
			munmap(bad_ptr, (size_t)page_size);
			return EXIT_FAILURE;
		}
		printf("PASS: PR_GET_SHADOW_STACK_STATUS with PROT_NONE status pointer failed with EFAULT\n");

		errno = 0;
		ret = prctl_raw(PR_GET_SHADOW_STACK_STATUS, 0UL, 0UL, 0UL, 0UL);
		if (ret != -1 || errno != EFAULT) {
			fprintf(stderr, "FAIL: NULL status expected EFAULT, got ret=%ld errno=%d (%s)\n",
			        ret, errno, strerror(errno));
			munmap(bad_ptr, (size_t)page_size);
			return EXIT_FAILURE;
		}
		printf("PASS: PR_GET_SHADOW_STACK_STATUS with NULL status pointer failed with EFAULT\n");
	} else {
		if (ret != -1 || (errno != EINVAL && errno != EFAULT)) {
			fprintf(stderr, "FAIL: PROT_NONE status expected EINVAL or EFAULT, got ret=%ld errno=%d (%s)\n",
			        ret, errno, strerror(errno));
			munmap(bad_ptr, (size_t)page_size);
			return EXIT_FAILURE;
		}
		if (errno == EFAULT) {
			printf("PASS: PR_GET_SHADOW_STACK_STATUS with PROT_NONE status pointer failed with EFAULT\n");
		} else {
			printf("PASS: PR_GET_SHADOW_STACK_STATUS with PROT_NONE status pointer returned EINVAL (arch stub precedes EFAULT copy_to_user)\n");
		}
	}

	if (munmap(bad_ptr, (size_t)page_size) != 0) {
		fprintf(stderr, "FAIL: munmap failed: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}
