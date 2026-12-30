// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <asm/unistd.h>
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_rseq_slice_yield
#error "__NR_rseq_slice_yield is not defined in UAPI headers"
#endif

static long do_rseq_slice_yield(void)
{
	return syscall(__NR_rseq_slice_yield);
}

int main(void)
{
	long ret;
	int i;
	pid_t pid;
	int status = 0;

	if (__NR_rseq_slice_yield <= 0) {
		fprintf(stderr, "FAIL: invalid __NR_rseq_slice_yield=%d\n",
			__NR_rseq_slice_yield);
		return EXIT_FAILURE;
	}
	printf("PASS: __NR_rseq_slice_yield is defined (%d)\n",
	       __NR_rseq_slice_yield);

	errno = EAGAIN;
	ret = do_rseq_slice_yield();
	if (ret == -1) {
		if (errno == ENOSYS) {
			printf("PASS: rseq_slice_yield returned -1 with ENOSYS (not configured in kernel)\n");
			return EXIT_SUCCESS;
		}
		fprintf(stderr,
			"FAIL: rseq_slice_yield returned -1 with unexpected errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}

	if (ret != 0) {
		fprintf(stderr,
			"FAIL: expected return 0 without granted slice extension, got %ld\n",
			ret);
		return EXIT_FAILURE;
	}
	if (errno != EAGAIN) {
		fprintf(stderr,
			"FAIL: expected errno to remain unchanged (%d), got %d\n",
			EAGAIN, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: rseq_slice_yield returned 0 without granted slice extension (errno preserved)\n");

	for (i = 0; i < 16; i++) {
		errno = 0;
		ret = do_rseq_slice_yield();
		if (ret != 0) {
			fprintf(stderr,
				"FAIL: iteration %d expected 0, got %ld (errno=%d)\n",
				i, ret, errno);
			return EXIT_FAILURE;
		}
	}
	printf("PASS: 16 repeated rseq_slice_yield calls consistently returned 0\n");

	if (sched_yield() != 0) {
		fprintf(stderr, "FAIL: sched_yield failed: %s\n",
			strerror(errno));
		return EXIT_FAILURE;
	}
	errno = 0;
	ret = do_rseq_slice_yield();
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: rseq_slice_yield after sched_yield expected 0, got %ld (errno=%d)\n",
			ret, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: rseq_slice_yield after sched_yield returned 0\n");

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (pid == 0) {
		ret = do_rseq_slice_yield();
		_exit(ret == 0 ? 0 : 2);
	}
	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr,
			"FAIL: child rseq_slice_yield check failed (status=%d)\n",
			status);
		return EXIT_FAILURE;
	}
	printf("PASS: rseq_slice_yield in child process returned 0\n");

	return EXIT_SUCCESS;
}
