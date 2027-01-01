// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <limits.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(PR_GET_SHADOW_STACK_STATUS == 74,
	       "PR_GET_SHADOW_STACK_STATUS value mismatch");
_Static_assert(PR_SET_SHADOW_STACK_STATUS == 75,
	       "PR_SET_SHADOW_STACK_STATUS value mismatch");
_Static_assert(PR_LOCK_SHADOW_STACK_STATUS == 76,
	       "PR_LOCK_SHADOW_STACK_STATUS value mismatch");
_Static_assert(PR_SHADOW_STACK_ENABLE == (1UL << 0),
	       "PR_SHADOW_STACK_ENABLE value mismatch");
_Static_assert(PR_SHADOW_STACK_WRITE == (1UL << 1),
	       "PR_SHADOW_STACK_WRITE value mismatch");
_Static_assert(PR_SHADOW_STACK_PUSH == (1UL << 2),
	       "PR_SHADOW_STACK_PUSH value mismatch");

static long raw_prctl(unsigned long op, unsigned long arg2,
		      unsigned long arg3, unsigned long arg4,
		      unsigned long arg5)
{
	errno = 0;
	return syscall(SYS_prctl, op, arg2, arg3, arg4, arg5);
}

static int expect_einval(const char *label, unsigned long op,
			 unsigned long arg2, unsigned long arg3,
			 unsigned long arg4, unsigned long arg5)
{
	long ret = raw_prctl(op, arg2, arg3, arg4, arg5);
	int err = errno;

	if (ret != -1 || err != EINVAL) {
		fprintf(stderr, "FAIL: %s: expected -1/EINVAL, got %ld/%d (%s)\n",
			label, ret, err, strerror(err));
		return 1;
	}
	printf("PASS: %s returned EINVAL\n", label);
	return 0;
}

int main(void)
{
	pid_t pid;
	int wstatus = 0;

	printf("PASS: UAPI constants verified (PR_LOCK_SHADOW_STACK_STATUS=%d)\n",
	       PR_LOCK_SHADOW_STACK_STATUS);

	if (expect_einval("PR_LOCK_SHADOW_STACK_STATUS nonzero arg3",
			  PR_LOCK_SHADOW_STACK_STATUS, 0UL, 1UL, 0UL, 0UL))
		return 1;
	if (expect_einval("PR_LOCK_SHADOW_STACK_STATUS nonzero arg4",
			  PR_LOCK_SHADOW_STACK_STATUS, 0UL, 0UL, 1UL, 0UL))
		return 1;
	if (expect_einval("PR_LOCK_SHADOW_STACK_STATUS nonzero arg5",
			  PR_LOCK_SHADOW_STACK_STATUS, 0UL, 0UL, 0UL, 1UL))
		return 1;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed: %d (%s)\n",
			errno, strerror(errno));
		return 1;
	}

	if (pid == 0) {
		long ret = raw_prctl(PR_LOCK_SHADOW_STACK_STATUS,
				     0UL, 0UL, 0UL, 0UL);
		int err = errno;

		if (ret == -1 && err == ENOSYS) {
			fprintf(stderr,
				"FAIL: PR_LOCK_SHADOW_STACK_STATUS returned ENOSYS\n");
			fflush(stderr);
			_exit(1);
		}

		if (ret == -1 && err == EINVAL) {
			unsigned long cur = 0;

			printf("PASS: PR_LOCK_SHADOW_STACK_STATUS(0) returned EINVAL (arch fallback)\n");
			if (expect_einval("PR_LOCK_SHADOW_STACK_STATUS(PR_SHADOW_STACK_ENABLE)",
					  PR_LOCK_SHADOW_STACK_STATUS,
					  PR_SHADOW_STACK_ENABLE, 0UL, 0UL, 0UL)) {
				fflush(stderr);
				_exit(1);
			}
			if (expect_einval("PR_LOCK_SHADOW_STACK_STATUS(ULONG_MAX)",
					  PR_LOCK_SHADOW_STACK_STATUS,
					  ULONG_MAX, 0UL, 0UL, 0UL)) {
				fflush(stderr);
				_exit(1);
			}
			if (expect_einval("PR_GET_SHADOW_STACK_STATUS",
					  PR_GET_SHADOW_STACK_STATUS,
					  (unsigned long)&cur, 0UL, 0UL, 0UL)) {
				fflush(stderr);
				_exit(1);
			}
			fflush(stdout);
			_exit(0);
		}

		if (ret == 0) {
			unsigned long cur = 0;

			ret = raw_prctl(PR_GET_SHADOW_STACK_STATUS,
					(unsigned long)&cur, 0UL, 0UL, 0UL);
			if (ret != 0) {
				fprintf(stderr,
					"FAIL: PR_GET_SHADOW_STACK_STATUS failed: %ld/%d\n",
					ret, errno);
				fflush(stderr);
				_exit(1);
			}

			ret = raw_prctl(PR_LOCK_SHADOW_STACK_STATUS,
					PR_SHADOW_STACK_WRITE, 0UL, 0UL, 0UL);
			if (ret != 0) {
				fprintf(stderr,
					"FAIL: lock PR_SHADOW_STACK_WRITE failed: %ld/%d\n",
					ret, errno);
				fflush(stderr);
				_exit(1);
			}

			ret = raw_prctl(PR_SET_SHADOW_STACK_STATUS,
					cur ^ PR_SHADOW_STACK_WRITE, 0UL, 0UL, 0UL);
			if (ret != -1 || errno != EPERM) {
				fprintf(stderr,
					"FAIL: toggle locked bit expected -1/EPERM, got %ld/%d\n",
					ret, errno);
				fflush(stderr);
				_exit(1);
			}
			printf("PASS: PR_LOCK_SHADOW_STACK_STATUS locked PR_SHADOW_STACK_WRITE (toggle rejected with EPERM)\n");

			ret = raw_prctl(PR_LOCK_SHADOW_STACK_STATUS,
					ULONG_MAX, 0UL, 0UL, 0UL);
			if (ret != 0) {
				fprintf(stderr,
					"FAIL: lock ULONG_MAX failed: %ld/%d\n",
					ret, errno);
				fflush(stderr);
				_exit(1);
			}
			printf("PASS: PR_LOCK_SHADOW_STACK_STATUS accepted ULONG_MAX including undefined bits\n");
			fflush(stdout);
			_exit(0);
		}

		fprintf(stderr,
			"FAIL: PR_LOCK_SHADOW_STACK_STATUS(0) unexpected %ld/%d (%s)\n",
			ret, err, strerror(err));
		fflush(stderr);
		_exit(1);
	}

	if (waitpid(pid, &wstatus, 0) != pid) {
		fprintf(stderr, "FAIL: waitpid failed: %d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n",
			wstatus);
		return 1;
	}

	return 0;
}
