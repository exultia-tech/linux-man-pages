// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_NNP
#error "CLONE_NNP is not defined in <linux/sched.h>"
#endif

static long do_clone3(struct clone_args *args)
{
	return syscall(__NR_clone3, args, sizeof(*args));
}

static int wait_child(pid_t pid, int *status)
{
	pid_t ret;

	do {
		ret = waitpid(pid, status, 0);
	} while (ret < 0 && errno == EINTR);

	return ret == pid ? 0 : -1;
}

static int test_clone_nnp_positive(void)
{
	struct clone_args args;
	long pid;
	int status = 0;
	int parent_nnp;

	parent_nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
	if (parent_nnp != 0) {
		fprintf(stderr, "FAIL: expected parent no_new_privs=0, got %d (errno=%d)\n",
			parent_nnp, errno);
		return 1;
	}

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_NNP;
	args.exit_signal = SIGCHLD;

	fflush(stdout);
	fflush(stderr);
	pid = do_clone3(&args);
	if (pid < 0) {
		fprintf(stderr, "FAIL: clone3(CLONE_NNP) failed: %s\n", strerror(errno));
		return 1;
	}

	if (pid == 0) {
		int child_nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);

		if (child_nnp != 1)
			_exit(2);
		_exit(0);
	}

	if (wait_child((pid_t)pid, &status) != 0) {
		fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: CLONE_NNP child exited abnormally (status=0x%x)\n",
			(unsigned int)status);
		return 1;
	}

	parent_nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
	if (parent_nnp != 0) {
		fprintf(stderr, "FAIL: parent no_new_privs unexpectedly changed to %d\n",
			parent_nnp);
		return 1;
	}

	printf("PASS: clone3(CLONE_NNP) set no_new_privs=1 on child and preserved parent no_new_privs=0\n");
	return 0;
}

static int test_clone_without_nnp(void)
{
	struct clone_args args;
	long pid;
	int status = 0;

	memset(&args, 0, sizeof(args));
	args.flags = 0;
	args.exit_signal = SIGCHLD;

	fflush(stdout);
	fflush(stderr);
	pid = do_clone3(&args);
	if (pid < 0) {
		fprintf(stderr, "FAIL: clone3(0) failed: %s\n", strerror(errno));
		return 1;
	}

	if (pid == 0) {
		int child_nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);

		if (child_nnp != 0)
			_exit(2);
		_exit(0);
	}

	if (wait_child((pid_t)pid, &status) != 0) {
		fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: non-CLONE_NNP child exited abnormally (status=0x%x)\n",
			(unsigned int)status);
		return 1;
	}

	printf("PASS: clone3(flags=0) child has no_new_privs=0\n");
	return 0;
}

static int test_clone_nnp_rejects_thread(void)
{
	struct clone_args args;
	long pid;

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_NNP | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM;
	args.exit_signal = 0;

	errno = 0;
	pid = do_clone3(&args);
	if (pid == 0)
		_exit(99);
	if (pid != -1) {
		fprintf(stderr, "FAIL: clone3(CLONE_NNP | CLONE_THREAD) unexpectedly succeeded (pid=%ld)\n",
			pid);
		return 1;
	}
	if (errno != EINVAL) {
		fprintf(stderr, "FAIL: clone3(CLONE_NNP | CLONE_THREAD) expected EINVAL, got %d (%s)\n",
			errno, strerror(errno));
		return 1;
	}

	printf("PASS: clone3(CLONE_NNP | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM) failed with EINVAL\n");
	return 0;
}

int main(void)
{
	if (test_clone_nnp_positive() != 0)
		return EXIT_FAILURE;
	if (test_clone_without_nnp() != 0)
		return EXIT_FAILURE;
	if (test_clone_nnp_rejects_thread() != 0)
		return EXIT_FAILURE;

	printf("PASS: all CLONE_NNP tests succeeded\n");
	return 0;
}
