// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int raw_timer_create(int *id)
{
	return (int)syscall(__NR_timer_create, CLOCK_MONOTONIC, NULL, id);
}

static int raw_timer_delete(int id)
{
	return (int)syscall(__NR_timer_delete, id);
}

int main(int argc, char **argv)
{
	int ret;
	int id;
	int dup_id;
	int neg_id;
	int next_id;
	pid_t pid;
	int status;

	if (argc > 1 && strcmp(argv[1], "--check-exec-reset") == 0) {
		errno = 0;
		ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
			    PR_TIMER_CREATE_RESTORE_IDS_GET, 0UL, 0UL, 0UL);
		if (ret != 0) {
			fprintf(stderr,
				"FAIL: post-exec GET returned %d (errno=%d)\n",
				ret, errno);
			return 1;
		}
		printf("PASS: execve reset PR_TIMER_CREATE_RESTORE_IDS_GET to 0\n");
		return 0;
	}

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_GET, 0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: initial PR_TIMER_CREATE_RESTORE_IDS_GET returned %d (errno=%d)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: initial PR_TIMER_CREATE_RESTORE_IDS_GET returned 0\n");

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_ON, 0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: PR_TIMER_CREATE_RESTORE_IDS_ON returned %d (errno=%d)\n",
			ret, errno);
		return 1;
	}

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_GET, 0UL, 0UL, 0UL);
	if (ret != 1) {
		fprintf(stderr,
			"FAIL: GET after ON returned %d (errno=%d)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: PR_TIMER_CREATE_RESTORE_IDS_ON enabled and GET returned 1\n");

	id = 0;
	errno = 0;
	if (raw_timer_create(&id) != 0 || id != 0) {
		fprintf(stderr,
			"FAIL: timer_create(id=0) failed (id=%d, errno=%d)\n",
			id, errno);
		return 1;
	}
	if (raw_timer_delete(id) != 0) {
		fprintf(stderr, "FAIL: timer_delete(0) failed (errno=%d)\n",
			errno);
		return 1;
	}
	printf("PASS: timer_create allocated explicit timer ID 0\n");

	id = 42;
	errno = 0;
	if (raw_timer_create(&id) != 0 || id != 42) {
		fprintf(stderr,
			"FAIL: timer_create(id=42) failed (id=%d, errno=%d)\n",
			id, errno);
		return 1;
	}
	printf("PASS: timer_create allocated explicit timer ID 42\n");

	dup_id = 42;
	errno = 0;
	ret = raw_timer_create(&dup_id);
	if (ret != -1 || errno != EBUSY) {
		fprintf(stderr,
			"FAIL: duplicate timer ID expected EBUSY, got ret=%d errno=%d\n",
			ret, errno);
		(void)raw_timer_delete(id);
		return 1;
	}
	printf("PASS: duplicate explicit timer ID failed with EBUSY\n");

	neg_id = -1;
	errno = 0;
	ret = raw_timer_create(&neg_id);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: negative timer ID expected EINVAL, got ret=%d errno=%d\n",
			ret, errno);
		(void)raw_timer_delete(id);
		return 1;
	}
	printf("PASS: negative requested timer ID failed with EINVAL\n");

	errno = 0;
	ret = raw_timer_create(NULL);
	if (ret != -1 || errno != EFAULT) {
		fprintf(stderr,
			"FAIL: NULL timerid pointer expected EFAULT, got ret=%d errno=%d\n",
			ret, errno);
		(void)raw_timer_delete(id);
		return 1;
	}
	printf("PASS: NULL timerid pointer failed with EFAULT\n");

	if (raw_timer_delete(id) != 0) {
		fprintf(stderr, "FAIL: timer_delete(42) failed (errno=%d)\n",
			errno);
		return 1;
	}

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_OFF, 0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: PR_TIMER_CREATE_RESTORE_IDS_OFF returned %d (errno=%d)\n",
			ret, errno);
		return 1;
	}

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_GET, 0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: GET after OFF returned %d (errno=%d)\n",
			ret, errno);
		return 1;
	}

	next_id = 0;
	errno = 0;
	if (raw_timer_create(&next_id) != 0 || next_id != 43) {
		fprintf(stderr,
			"FAIL: normal timer_create expected ID 43, got %d (errno=%d)\n",
			next_id, errno);
		return 1;
	}
	if (raw_timer_delete(next_id) != 0) {
		fprintf(stderr, "FAIL: timer_delete(43) failed (errno=%d)\n",
			errno);
		return 1;
	}
	printf("PASS: PR_TIMER_CREATE_RESTORE_IDS_OFF restored normal allocation (next ID 43)\n");

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS, 3UL, 0UL, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: invalid arg2 expected EINVAL, got ret=%d errno=%d\n",
			ret, errno);
		return 1;
	}

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_ON, 1UL, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: nonzero arg3 expected EINVAL, got ret=%d errno=%d\n",
			ret, errno);
		return 1;
	}

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_ON, 0UL, 1UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: nonzero arg4 expected EINVAL, got ret=%d errno=%d\n",
			ret, errno);
		return 1;
	}

	errno = 0;
	ret = prctl(PR_TIMER_CREATE_RESTORE_IDS,
		    PR_TIMER_CREATE_RESTORE_IDS_ON, 0UL, 0UL, 1UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: nonzero arg5 expected EINVAL, got ret=%d errno=%d\n",
			ret, errno);
		return 1;
	}
	printf("PASS: invalid prctl arguments failed with EINVAL\n");

	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed (errno=%d)\n", errno);
		return 1;
	}
	if (pid == 0) {
		char arg0[] = "/proc/self/exe";
		char arg1[] = "--check-exec-reset";
		char *child_argv[] = { arg0, arg1, NULL };
		char *child_envp[] = { NULL };

		if (prctl(PR_TIMER_CREATE_RESTORE_IDS,
			  PR_TIMER_CREATE_RESTORE_IDS_ON, 0UL, 0UL, 0UL) != 0)
			_exit(2);
		if (prctl(PR_TIMER_CREATE_RESTORE_IDS,
			  PR_TIMER_CREATE_RESTORE_IDS_GET, 0UL, 0UL, 0UL) != 1)
			_exit(3);
		execve("/proc/self/exe", child_argv, child_envp);
		_exit(4);
	}

	status = 0;
	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid failed (errno=%d)\n", errno);
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr,
			"FAIL: child execve check failed (status=0x%x)\n",
			status);
		return 1;
	}
	printf("PASS: child confirmed execve reset of PR_TIMER_CREATE_RESTORE_IDS_ON\n");

	return 0;
}
