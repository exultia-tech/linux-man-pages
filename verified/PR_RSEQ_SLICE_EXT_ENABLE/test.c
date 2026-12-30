// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/prctl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>

static unsigned char child_stack[65536] __attribute__((aligned(16)));
static int child_done;
static int child_get_rc;
static int child_get_err;
static int child_set_on_rc;
static int child_set_on_err;
static int child_set_off_rc;
static int child_set_off_err;

static int unregistered_rseq_thread(void *arg)
{
	(void)arg;

	errno = 0;
	child_get_rc = prctl(PR_RSEQ_SLICE_EXTENSION,
			     (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			     0UL, 0UL, 0UL);
	child_get_err = errno;

	errno = 0;
	child_set_on_rc = prctl(PR_RSEQ_SLICE_EXTENSION,
				(unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
				(unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
				0UL, 0UL);
	child_set_on_err = errno;

	errno = 0;
	child_set_off_rc = prctl(PR_RSEQ_SLICE_EXTENSION,
				 (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
				 0UL, 0UL, 0UL);
	child_set_off_err = errno;

	__atomic_store_n(&child_done, 1, __ATOMIC_RELEASE);
	return 0;
}

static int check_einval(const char *label, unsigned long arg2,
			unsigned long arg3, unsigned long arg4,
			unsigned long arg5)
{
	int rc;

	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION, arg2, arg3, arg4, arg5);
	if (rc != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: %s expected rc=-1 errno=EINVAL, got rc=%d errno=%d\n",
			label, rc, errno);
		return -1;
	}
	printf("PASS: %s returned EINVAL\n", label);
	return 0;
}

int main(void)
{
	int rc;
	int tid;

	/* Positive path: initial state should be disabled (0) */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: initial GET expected 0, got rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: initial GET returned 0\n");

	/* Enable PR_RSEQ_SLICE_EXT_ENABLE */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
		   0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: SET(PR_RSEQ_SLICE_EXT_ENABLE) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: SET(PR_RSEQ_SLICE_EXT_ENABLE) succeeded\n");

	/* Verify GET returns PR_RSEQ_SLICE_EXT_ENABLE */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		   0UL, 0UL, 0UL);
	if (rc != PR_RSEQ_SLICE_EXT_ENABLE) {
		fprintf(stderr, "FAIL: GET after enable expected %d, got rc=%d errno=%d\n",
			PR_RSEQ_SLICE_EXT_ENABLE, rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: GET returned PR_RSEQ_SLICE_EXT_ENABLE\n");

	/* Idempotent enable */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
		   0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: idempotent SET(enable) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: idempotent SET(PR_RSEQ_SLICE_EXT_ENABLE) succeeded\n");

	/* Disable slice extensions */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: SET(0) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: SET(0) disabled slice extensions\n");

	/* Verify GET returns 0 after disable */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: GET after disable expected 0, got rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: GET returned 0 after disable\n");

	/* Idempotent disable */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: idempotent SET(0) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: idempotent SET(0) succeeded\n");

	/* EINVAL error cases */
	if (check_einval("nonzero arg4",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			 0UL, 1UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("nonzero arg5",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			 0UL, 0UL, 1UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("invalid op 0", 0UL, 0UL, 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("invalid op 99", 99UL, 0UL, 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("GET with nonzero flags",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			 (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
			 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("SET with unknown flag 0x02",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
			 0x02UL, 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("SET with ENABLE | 0x02",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
			 (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE | 0x02UL,
			 0UL, 0UL) != 0)
		return EXIT_FAILURE;

	/* ENXIO error case in a raw cloned thread with no rseq registered */
	child_done = 0;
	tid = clone(unregistered_rseq_thread,
		    child_stack + sizeof(child_stack),
		    CLONE_VM | CLONE_FS | CLONE_FILES |
		    CLONE_SIGHAND | CLONE_THREAD,
		    NULL);
	if (tid < 0) {
		fprintf(stderr, "FAIL: clone() failed: errno=%d\n", errno);
		return EXIT_FAILURE;
	}
	while (!__atomic_load_n(&child_done, __ATOMIC_ACQUIRE))
		sched_yield();

	if (child_get_rc != 0) {
		fprintf(stderr, "FAIL: unregistered thread GET expected 0, got rc=%d errno=%d\n",
			child_get_rc, child_get_err);
		return EXIT_FAILURE;
	}
	if (child_set_on_rc != -1 || child_set_on_err != ENXIO) {
		fprintf(stderr, "FAIL: unregistered thread SET(enable) expected ENXIO, got rc=%d errno=%d\n",
			child_set_on_rc, child_set_on_err);
		return EXIT_FAILURE;
	}
	if (child_set_off_rc != -1 || child_set_off_err != ENXIO) {
		fprintf(stderr, "FAIL: unregistered thread SET(0) expected ENXIO, got rc=%d errno=%d\n",
			child_set_off_rc, child_set_off_err);
		return EXIT_FAILURE;
	}
	printf("PASS: unregistered rseq thread SET returned ENXIO\n");

	return EXIT_SUCCESS;
}
