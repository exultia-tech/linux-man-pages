// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int do_timer_create(int *id)
{
	return (int)syscall(__NR_timer_create, CLOCK_MONOTONIC, NULL, id);
}

static int do_timer_delete(int id)
{
	return (int)syscall(__NR_timer_delete, id);
}

int main(void)
{
	int ret;
	int id;

	/* 1. Verify default state is disabled (0) */
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
	            0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr, "FAIL: default GET returned %d (errno=%d)\n", ret, errno);
		return 1;
	}
	printf("PASS: default PR_TIMER_CREATE_RESTORE_IDS state is 0 (OFF)\n");

	/* 2. Calling PR_TIMER_CREATE_RESTORE_IDS_OFF when already off succeeds */
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_OFF,
	            0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr, "FAIL: initial PR_TIMER_CREATE_RESTORE_IDS_OFF returned %d (errno=%d)\n", ret, errno);
		return 1;
	}
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
	            0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr, "FAIL: GET after initial OFF returned %d (errno=%d)\n", ret, errno);
		return 1;
	}
	printf("PASS: idempotent PR_TIMER_CREATE_RESTORE_IDS_OFF succeeded\n");

	/* 3. Enable restore mode, create explicit timer ID 42, then disable with OFF */
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_ON,
	            0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr, "FAIL: PR_TIMER_CREATE_RESTORE_IDS_ON returned %d (errno=%d)\n", ret, errno);
		return 1;
	}
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
	            0UL, 0UL, 0UL);
	if (ret != 1) {
		fprintf(stderr, "FAIL: GET after ON returned %d (errno=%d)\n", ret, errno);
		return 1;
	}
	id = 42;
	if (do_timer_create(&id) != 0) {
		fprintf(stderr, "FAIL: explicit timer_create(42) failed (errno=%d)\n", errno);
		return 1;
	}
	if (id != 42) {
		fprintf(stderr, "FAIL: expected timer ID 42, got %d\n", id);
		(void)do_timer_delete(id);
		return 1;
	}
	if (do_timer_delete(id) != 0) {
		fprintf(stderr, "FAIL: timer_delete(42) failed (errno=%d)\n", errno);
		return 1;
	}
	printf("PASS: explicit timer ID 42 created while ON\n");

	/* 4. Disable restore mode via PR_TIMER_CREATE_RESTORE_IDS_OFF */
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_OFF,
	            0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr, "FAIL: PR_TIMER_CREATE_RESTORE_IDS_OFF returned %d (errno=%d)\n", ret, errno);
		return 1;
	}
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
	            0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr, "FAIL: GET after OFF returned %d (errno=%d)\n", ret, errno);
		return 1;
	}
	printf("PASS: PR_TIMER_CREATE_RESTORE_IDS_OFF disabled restore mode (GET == 0)\n");

	/*
	 * 5. Verify timer_create() ignores input value (-1 would fail with EINVAL
	 *    if restore mode were still enabled) and allocates sequential ID 43.
	 */
	id = -1;
	if (do_timer_create(&id) != 0) {
		fprintf(stderr, "FAIL: normal timer_create after OFF failed (errno=%d)\n", errno);
		return 1;
	}
	if (id != 43) {
		fprintf(stderr, "FAIL: expected sequential timer ID 43 after OFF, got %d\n", id);
		(void)do_timer_delete(id);
		return 1;
	}
	if (do_timer_delete(id) != 0) {
		fprintf(stderr, "FAIL: timer_delete(43) failed (errno=%d)\n", errno);
		return 1;
	}
	printf("PASS: timer_create ignored input -1 and allocated sequential ID 43 after OFF\n");

	/* 6. Verify another normal allocation ignores input 1000 and allocates 44 */
	id = 1000;
	if (do_timer_create(&id) != 0) {
		fprintf(stderr, "FAIL: second normal timer_create after OFF failed (errno=%d)\n", errno);
		return 1;
	}
	if (id != 44) {
		fprintf(stderr, "FAIL: expected sequential timer ID 44 after OFF, got %d\n", id);
		(void)do_timer_delete(id);
		return 1;
	}
	if (do_timer_delete(id) != 0) {
		fprintf(stderr, "FAIL: timer_delete(44) failed (errno=%d)\n", errno);
		return 1;
	}
	printf("PASS: timer_create ignored input 1000 and allocated sequential ID 44 after OFF\n");

	/* 7. Negative tests for EINVAL */
	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS, 3UL, 0UL, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: invalid ctrl=3 expected -1/EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: invalid ctrl=3 rejected with EINVAL\n");

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_OFF,
	            1UL, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: nonzero arg3 expected -1/EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: nonzero arg3 with PR_TIMER_CREATE_RESTORE_IDS_OFF rejected with EINVAL\n");

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_OFF,
	            0UL, 1UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: nonzero arg4 expected -1/EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: nonzero arg4 with PR_TIMER_CREATE_RESTORE_IDS_OFF rejected with EINVAL\n");

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
	            (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_OFF,
	            0UL, 0UL, 1UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: nonzero arg5 expected -1/EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: nonzero arg5 with PR_TIMER_CREATE_RESTORE_IDS_OFF rejected with EINVAL\n");

	return 0;
}
