// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/close_range.h>

static int
sys_close_range(unsigned int first, unsigned int last, unsigned int flags)
{
	return (int)syscall(__NR_close_range, first, last, flags);
}

static void
fail(const char *msg)
{
	fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);
	exit(EXIT_FAILURE);
}

static void
test_einval_cases(void)
{
	int ret;

	errno = 0;
	ret = sys_close_range(0, UINT_MAX,
			      CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_CLOEXEC_ONLY);
	if (ret != -1 || errno != EINVAL)
		fail("CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_CLOEXEC_ONLY did not fail with EINVAL");

	errno = 0;
	ret = sys_close_range(0, UINT_MAX,
			      CLOSE_RANGE_CLOEXEC |
			      CLOSE_RANGE_CLOEXEC_ONLY |
			      CLOSE_RANGE_EXCEPT);
	if (ret != -1 || errno != EINVAL)
		fail("CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_CLOEXEC_ONLY | CLOSE_RANGE_EXCEPT did not fail with EINVAL");

	errno = 0;
	ret = sys_close_range(10, 5, CLOSE_RANGE_CLOEXEC_ONLY);
	if (ret != -1 || errno != EINVAL)
		fail("first > last with CLOSE_RANGE_CLOEXEC_ONLY did not fail with EINVAL");

	errno = 0;
	ret = sys_close_range(10, 5,
			      CLOSE_RANGE_CLOEXEC_ONLY | CLOSE_RANGE_EXCEPT);
	if (ret != -1 || errno != EINVAL)
		fail("first > last with CLOSE_RANGE_CLOEXEC_ONLY | CLOSE_RANGE_EXCEPT did not fail with EINVAL");

	printf("PASS: EINVAL error cases for CLOSE_RANGE_CLOEXEC_ONLY\n");
}

#if defined(__GNUC__) && !defined(__clang__)
/* gcc -fanalyzer does not model SYS_close_range closing O_CLOEXEC fds; verified via F_GETFD == EBADF. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wanalyzer-fd-leak"
#endif
static void
test_cloexec_only_basic(void)
{
	int fds[10];
	int i;

	for (i = 0; i < 10; i++) {
		fds[i] = open("/dev/null", O_RDONLY | ((i % 2) ? O_CLOEXEC : 0));
		if (fds[i] < 0)
			fail("open(/dev/null) failed in basic test");
	}

	if (sys_close_range((unsigned int)fds[2], (unsigned int)fds[7],
			    CLOSE_RANGE_CLOEXEC_ONLY) != 0)
		fail("close_range(fds[2], fds[7], CLOSE_RANGE_CLOEXEC_ONLY) failed");

	for (i = 0; i < 10; i++) {
		int should_be_closed = (i % 2) && (i >= 2 && i <= 7);
		int flags = fcntl(fds[i], F_GETFD);

		if (should_be_closed) {
			if (flags != -1 || errno != EBADF)
				fail("expected cloexec fd inside range to be closed");
		} else {
			int expected = (i % 2) ? FD_CLOEXEC : 0;
			if (flags != expected)
				fail("unexpected fd state after CLOSE_RANGE_CLOEXEC_ONLY");
		}
	}

	if (sys_close_range(UINT_MAX, UINT_MAX, CLOSE_RANGE_CLOEXEC_ONLY) != 0)
		fail("close_range(UINT_MAX, UINT_MAX, CLOSE_RANGE_CLOEXEC_ONLY) failed");

	if (sys_close_range((unsigned int)fds[0], (unsigned int)fds[9],
			    CLOSE_RANGE_CLOEXEC_ONLY) != 0)
		fail("close_range(fds[0], fds[9], CLOSE_RANGE_CLOEXEC_ONLY) failed");

	for (i = 0; i < 10; i++) {
		int flags = fcntl(fds[i], F_GETFD);

		if (i % 2) {
			if (flags != -1 || errno != EBADF)
				fail("expected all cloexec fds to be closed");
		} else {
			if (flags != 0)
				fail("expected non-cloexec fd to remain open");
			close(fds[i]);
		}
	}

	printf("PASS: CLOSE_RANGE_CLOEXEC_ONLY closes only FD_CLOEXEC fds in range\n");
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

static void
test_cloexec_only_except(void)
{
	pid_t pid;
	int status = 0;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		fail("fork() failed in except test");

	if (pid == 0) {
		int fds[10];
		int i;

		for (i = 0; i < 10; i++) {
			fds[i] = open("/dev/null", O_RDONLY | ((i % 2) ? O_CLOEXEC : 0));
			if (fds[i] < 0)
				_exit(20);
		}

		if (sys_close_range((unsigned int)fds[3], (unsigned int)fds[6],
				    CLOSE_RANGE_CLOEXEC_ONLY | CLOSE_RANGE_EXCEPT) != 0)
			_exit(21);

		for (i = 0; i < 10; i++) {
			int kept = !(i % 2) || (i >= 3 && i <= 6);
			int expected = (i % 2) ? FD_CLOEXEC : 0;
			int flags = fcntl(fds[i], F_GETFD);

			if (kept) {
				if (flags != expected)
					_exit(22);
			} else {
				if (flags != -1 || errno != EBADF)
					_exit(23);
			}
		}

		/* Empty range keeps no cloexec fds while leaving non-cloexec fds open. */
		if (sys_close_range(UINT_MAX, UINT_MAX,
				    CLOSE_RANGE_CLOEXEC_ONLY | CLOSE_RANGE_EXCEPT) != 0)
			_exit(24);

		for (i = 0; i < 10; i++) {
			int flags = fcntl(fds[i], F_GETFD);

			if (i % 2) {
				if (flags != -1 || errno != EBADF)
					_exit(25);
			} else {
				if (flags != 0)
					_exit(26);
			}
		}

		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid)
		fail("waitpid() failed in except test");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: except child exited with status %d\n",
			WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		exit(EXIT_FAILURE);
	}

	printf("PASS: CLOSE_RANGE_CLOEXEC_ONLY | CLOSE_RANGE_EXCEPT semantics\n");
}

struct unshare_ctx {
	int fd_plain;
	int fd_keep;
	int fd_drop;
};

static unsigned char child_stack[65536] __attribute__((aligned(16)));

static int
unshare_child(void *arg)
{
	const struct unshare_ctx *ctx = (const struct unshare_ctx *)arg;
	int ret;

	ret = sys_close_range((unsigned int)ctx->fd_keep,
			      (unsigned int)ctx->fd_keep,
			      CLOSE_RANGE_UNSHARE |
			      CLOSE_RANGE_CLOEXEC_ONLY |
			      CLOSE_RANGE_EXCEPT);
	if (ret != 0)
		return 30;

	if (fcntl(ctx->fd_plain, F_GETFD) != 0)
		return 31;
	if (fcntl(ctx->fd_keep, F_GETFD) != FD_CLOEXEC)
		return 32;
	if (fcntl(ctx->fd_drop, F_GETFD) != -1 || errno != EBADF)
		return 33;

	return 0;
}

static void
test_cloexec_only_unshare_except(void)
{
	struct unshare_ctx ctx;
	pid_t pid;
	int status = 0;

	ctx.fd_plain = open("/dev/null", O_RDONLY);
	ctx.fd_keep = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ctx.fd_drop = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (ctx.fd_plain < 0 || ctx.fd_keep < 0 || ctx.fd_drop < 0)
		fail("open(/dev/null) failed in unshare test");

	fflush(stdout);
	pid = clone(unshare_child, child_stack + sizeof(child_stack),
		    CLONE_FILES | SIGCHLD, &ctx);
	if (pid < 0)
		fail("clone(CLONE_FILES) failed");

	if (waitpid(pid, &status, 0) != pid)
		fail("waitpid() failed in unshare test");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: unshare child exited with status %d\n",
			WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		exit(EXIT_FAILURE);
	}

	/* Parent fd table must remain completely untouched after child unshare. */
	if (fcntl(ctx.fd_plain, F_GETFD) != 0)
		fail("parent fd_plain altered after child CLOSE_RANGE_UNSHARE");
	if (fcntl(ctx.fd_keep, F_GETFD) != FD_CLOEXEC)
		fail("parent fd_keep altered after child CLOSE_RANGE_UNSHARE");
	if (fcntl(ctx.fd_drop, F_GETFD) != FD_CLOEXEC)
		fail("parent fd_drop closed despite child CLOSE_RANGE_UNSHARE");

	close(ctx.fd_plain);
	close(ctx.fd_keep);
	close(ctx.fd_drop);

	printf("PASS: CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC_ONLY | CLOSE_RANGE_EXCEPT\n");
}

int
main(void)
{
	test_einval_cases();
	test_cloexec_only_basic();
	test_cloexec_only_except();
	test_cloexec_only_unshare_except();
	printf("PASS: all CLOSE_RANGE_CLOEXEC_ONLY tests passed\n");
	return 0;
}
