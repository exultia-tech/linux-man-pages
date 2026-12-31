// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(FD_PIDFS_ROOT == -10002, "FD_PIDFS_ROOT must be -10002");

#define TEST_MAX_HANDLE_SZ 128

struct test_file_handle {
	unsigned int handle_bytes;
	int handle_type;
	unsigned char f_handle[TEST_MAX_HANDLE_SZ];
};

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
	return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int sys_name_to_handle_at(int dirfd, const char *pathname,
				 struct test_file_handle *handle,
				 int *mount_id, int flags)
{
	return (int)syscall(__NR_name_to_handle_at, dirfd, pathname,
			    handle, mount_id, flags);
}

static int sys_open_by_handle_at(int mount_fd,
				 struct test_file_handle *handle, int flags)
{
	return (int)syscall(__NR_open_by_handle_at, mount_fd, handle, flags);
}

static int sys_fcntl(int fd, int op, long arg)
{
	return (int)syscall(__NR_fcntl, fd, op, arg);
}

static int verify_pidfd_decode(struct test_file_handle *fh,
			       const struct stat *expected, int flags,
			       int expect_cloexec, int expect_nonblock,
			       const char *label)
{
	struct stat st;
	int pidfd, fd_flags, fl_flags;

	pidfd = sys_open_by_handle_at(FD_PIDFS_ROOT, fh, flags);
	if (pidfd < 0) {
		fprintf(stderr, "FAIL: open_by_handle_at(FD_PIDFS_ROOT, %s) failed: %s\n",
			label, strerror(errno));
		return -1;
	}

	if (fstat(pidfd, &st) < 0) {
		fprintf(stderr, "FAIL: fstat on decoded pidfd (%s) failed: %s\n",
			label, strerror(errno));
		close(pidfd);
		return -1;
	}

	if (st.st_dev != expected->st_dev || st.st_ino != expected->st_ino) {
		fprintf(stderr, "FAIL: stat mismatch for %s: got (%lu,%lu) want (%lu,%lu)\n",
			label, (unsigned long)st.st_dev, (unsigned long)st.st_ino,
			(unsigned long)expected->st_dev, (unsigned long)expected->st_ino);
		close(pidfd);
		return -1;
	}

	fd_flags = sys_fcntl(pidfd, F_GETFD, 0);
	if (fd_flags < 0) {
		fprintf(stderr, "FAIL: fcntl(F_GETFD) on decoded pidfd (%s) failed: %s\n",
			label, strerror(errno));
		close(pidfd);
		return -1;
	}
	if (((fd_flags & FD_CLOEXEC) != 0) != (expect_cloexec != 0)) {
		fprintf(stderr, "FAIL: FD_CLOEXEC mismatch for %s: fd_flags=0x%x\n",
			label, fd_flags);
		close(pidfd);
		return -1;
	}

	fl_flags = sys_fcntl(pidfd, F_GETFL, 0);
	if (fl_flags < 0) {
		fprintf(stderr, "FAIL: fcntl(F_GETFL) on decoded pidfd (%s) failed: %s\n",
			label, strerror(errno));
		close(pidfd);
		return -1;
	}
	if (((fl_flags & O_NONBLOCK) != 0) != (expect_nonblock != 0)) {
		fprintf(stderr, "FAIL: O_NONBLOCK mismatch for %s: fl_flags=0x%x\n",
			label, fl_flags);
		close(pidfd);
		return -1;
	}

	close(pidfd);
	printf("PASS: open_by_handle_at(FD_PIDFS_ROOT, %s) decoded matching pidfd\n", label);
	return 0;
}

int main(void)
{
	int pfd[2] = { -1, -1 };
	pid_t child = -1;
	int child_pidfd = -1;
	int mnt_id = 0;
	int status = 0;
	int ret;
	int rc = 1;
	struct stat st1;
	struct test_file_handle fh;

	if (pipe(pfd) < 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		return 1;
	}

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		close(pfd[0]);
		close(pfd[1]);
		return 1;
	}

	if (child == 0) {
		char buf;
		ssize_t n;

		close(pfd[1]);
		n = read(pfd[0], &buf, 1);
		close(pfd[0]);
		_exit(n >= 0 ? 0 : 1);
	}

	close(pfd[0]);
	pfd[0] = -1;

	child_pidfd = sys_pidfd_open(child, 0);
	if (child_pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open failed: %s\n", strerror(errno));
		goto out;
	}

	if (fstat(child_pidfd, &st1) < 0) {
		fprintf(stderr, "FAIL: fstat(child_pidfd) failed: %s\n", strerror(errno));
		goto out;
	}

	memset(&fh, 0, sizeof(fh));
	fh.handle_bytes = TEST_MAX_HANDLE_SZ;
	if (sys_name_to_handle_at(child_pidfd, "", &fh, &mnt_id, AT_EMPTY_PATH) < 0) {
		fprintf(stderr, "FAIL: name_to_handle_at(child_pidfd) failed: %s\n", strerror(errno));
		goto out;
	}
	printf("PASS: obtained pidfs file handle (bytes=%u, type=%d)\n",
	       fh.handle_bytes, fh.handle_type);

	/* Decode using FD_PIDFS_ROOT with flags=0, O_CLOEXEC, and O_NONBLOCK. */
	if (verify_pidfd_decode(&fh, &st1, 0, 0, 0, "0") < 0)
		goto out;
	if (verify_pidfd_decode(&fh, &st1, O_CLOEXEC, 1, 0, "O_CLOEXEC") < 0)
		goto out;
	if (verify_pidfd_decode(&fh, &st1, O_NONBLOCK, 0, 1, "O_NONBLOCK") < 0)
		goto out;

	/* Close the original pidfd and confirm decoding still works without any open pidfd. */
	close(child_pidfd);
	child_pidfd = -1;
	if (verify_pidfd_decode(&fh, &st1, O_CLOEXEC, 1, 0, "O_CLOEXEC_no_open_pidfd") < 0)
		goto out;

	/* Negative test: invalid mount_fd values fail in open_by_handle_at. */
	errno = 0;
	ret = sys_open_by_handle_at(-EBADF, &fh, 0);
	if (ret != -1 || errno != EBADF) {
		fprintf(stderr, "FAIL: open_by_handle_at(-EBADF) returned %d errno=%d (expected -1 EBADF)\n",
			ret, errno);
		goto out;
	}
	printf("PASS: open_by_handle_at(-EBADF) failed with EBADF\n");

	errno = 0;
	ret = sys_open_by_handle_at(AT_FDCWD, &fh, 0);
	if (ret >= 0) {
		fprintf(stderr, "FAIL: open_by_handle_at(AT_FDCWD) unexpectedly succeeded (fd=%d)\n", ret);
		close(ret);
		goto out;
	}
	printf("PASS: open_by_handle_at(AT_FDCWD) rejected pidfs handle (errno=%d)\n", errno);

	/* Negative test: FD_PIDFS_ROOT passed to fcntl() fails with EBADF. */
	errno = 0;
	ret = sys_fcntl(FD_PIDFS_ROOT, F_GETFD, 0);
	if (ret != -1 || errno != EBADF) {
		fprintf(stderr, "FAIL: fcntl(FD_PIDFS_ROOT, F_GETFD) returned %d errno=%d (expected -1 EBADF)\n",
			ret, errno);
		goto out;
	}
	printf("PASS: fcntl(FD_PIDFS_ROOT, F_GETFD) failed with EBADF\n");

	errno = 0;
	ret = sys_fcntl(FD_PIDFS_ROOT, F_GETFL, 0);
	if (ret != -1 || errno != EBADF) {
		fprintf(stderr, "FAIL: fcntl(FD_PIDFS_ROOT, F_GETFL) returned %d errno=%d (expected -1 EBADF)\n",
			ret, errno);
		goto out;
	}
	printf("PASS: fcntl(FD_PIDFS_ROOT, F_GETFL) failed with EBADF\n");

	rc = 0;

out:
	if (child_pidfd >= 0)
		close(child_pidfd);
	if (pfd[1] >= 0)
		close(pfd[1]);
	if (child > 0) {
		if (waitpid(child, &status, 0) < 0) {
			fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
			rc = 1;
		}
	}
	return rc;
}
