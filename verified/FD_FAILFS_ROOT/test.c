// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(FD_FAILFS_ROOT == -10004, "FD_FAILFS_ROOT must be -10004");

static int fail_msg(const char *msg, long ret, int err)
{
	fprintf(stderr, "FAIL: %s (ret=%ld, errno=%d: %s)\n",
		msg, ret, err, strerror(err));
	return 1;
}

static int test_fcntl_ebadf(void)
{
	long ret;

	errno = 0;
	ret = syscall(SYS_fcntl, FD_FAILFS_ROOT, F_GETFD, 0);
	if (ret != -1 || errno != EBADF)
		return fail_msg("fcntl(FD_FAILFS_ROOT, F_GETFD) expected EBADF", ret, errno);
	printf("PASS: fcntl(FD_FAILFS_ROOT, F_GETFD) failed with EBADF\n");
	return 0;
}

static int test_fchdir_failfs(void)
{
	char buf[PATH_MAX];
	long ret;
	int tmp_dirfd;
	int check_fd;

	tmp_dirfd = (int)syscall(SYS_openat, AT_FDCWD, "/tmp", O_RDONLY | O_DIRECTORY, 0);
	if (tmp_dirfd < 0)
		return fail_msg("openat(/tmp) failed", tmp_dirfd, errno);

	ret = fchdir(FD_FAILFS_ROOT);
	if (ret != 0) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("fchdir(FD_FAILFS_ROOT) failed", ret, err);
	}
	printf("PASS: fchdir(FD_FAILFS_ROOT) succeeded\n");

	memset(buf, 0, sizeof(buf));
	ret = syscall(SYS_getcwd, buf, sizeof(buf));
	if (ret <= 0 || strncmp(buf, "(unreachable)", 13) != 0) {
		int err = errno;
		fprintf(stderr, "FAIL: getcwd expected (unreachable) prefix, got '%s' (ret=%ld, errno=%d)\n",
			buf, ret, err);
		close(tmp_dirfd);
		return 1;
	}
	printf("PASS: getcwd returned unreachable path: %s\n", buf);

	errno = 0;
	ret = syscall(SYS_openat, AT_FDCWD, "foo", O_RDONLY, 0);
	if (ret != -1 || errno != EOPNOTSUPP) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("openat(AT_FDCWD, foo, O_RDONLY) expected EOPNOTSUPP", ret, err);
	}

	errno = 0;
	ret = syscall(SYS_openat, AT_FDCWD, ".", O_RDONLY, 0);
	if (ret != -1 || errno != EOPNOTSUPP) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("openat(AT_FDCWD, ., O_RDONLY) expected EOPNOTSUPP", ret, err);
	}

	errno = 0;
	ret = syscall(SYS_openat, AT_FDCWD, "..", O_RDONLY, 0);
	if (ret != -1 || errno != EOPNOTSUPP) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("openat(AT_FDCWD, .., O_RDONLY) expected EOPNOTSUPP", ret, err);
	}

	errno = 0;
	ret = syscall(SYS_openat, AT_FDCWD, "foo", O_WRONLY | O_CREAT, 0600);
	if (ret != -1 || errno != EOPNOTSUPP) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("openat(AT_FDCWD, foo, O_CREAT) expected EOPNOTSUPP", ret, err);
	}
	printf("PASS: AT_FDCWD-relative lookups (foo, ., .., O_CREAT) failed with EOPNOTSUPP\n");

	errno = 0;
	ret = syscall(SYS_openat, AT_FDCWD, "/proc/self/cwd", O_PATH, 0);
	if (ret != -1 || errno != EOPNOTSUPP) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("openat(/proc/self/cwd, O_PATH) expected EOPNOTSUPP", ret, err);
	}
	printf("PASS: opening /proc/self/cwd with O_PATH failed with EOPNOTSUPP\n");

	check_fd = (int)syscall(SYS_openat, tmp_dirfd, ".", O_RDONLY | O_DIRECTORY, 0);
	if (check_fd < 0) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("explicit dirfd openat failed while cwd in failfs", check_fd, err);
	}
	close(check_fd);
	printf("PASS: lookup relative to explicit directory fd succeeded\n");

	ret = fchdir(tmp_dirfd);
	if (ret != 0) {
		int err = errno;
		close(tmp_dirfd);
		return fail_msg("fchdir(tmp_dirfd) recovery failed", ret, err);
	}
	close(tmp_dirfd);

	memset(buf, 0, sizeof(buf));
	ret = syscall(SYS_getcwd, buf, sizeof(buf));
	if (ret <= 0 || buf[0] != '/')
		return fail_msg("getcwd after leaving failfs failed", ret, errno);
	printf("PASS: recovered working directory via fchdir(tmp_dirfd): %s\n", buf);
	return 0;
}

static int test_unprivileged_fchdir(void)
{
	pid_t pid;
	int status = 0;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0)
		return fail_msg("fork failed", pid, errno);
	if (pid == 0) {
		long ret;

		if (setresuid(65534, 65534, 65534) != 0)
			_exit(10);
		if (fchdir(FD_FAILFS_ROOT) != 0)
			_exit(11);
		errno = 0;
		ret = syscall(SYS_openat, AT_FDCWD, ".", O_RDONLY, 0);
		if (ret != -1 || errno != EOPNOTSUPP)
			_exit(12);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid)
		return fail_msg("waitpid failed", -1, errno);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: unprivileged child failed (status=0x%x)\n", status);
		return 1;
	}
	printf("PASS: unprivileged process entered failfs via fchdir(FD_FAILFS_ROOT)\n");
	return 0;
}

int main(void)
{
	if (test_fcntl_ebadf() != 0)
		return 1;
	if (test_fchdir_failfs() != 0)
		return 1;
	if (test_unprivileged_fchdir() != 0)
		return 1;
	printf("PASS: all FD_FAILFS_ROOT checks passed\n");
	return 0;
}
