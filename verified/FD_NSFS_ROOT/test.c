// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(FD_NSFS_ROOT == -10003, "FD_NSFS_ROOT must be -10003");

#define TEST_MAX_HANDLE_SZ 128

struct test_file_handle {
	unsigned int handle_bytes;
	int handle_type;
	unsigned char f_handle[];
};

static int test_ns_handle(const char *ns_path)
{
	struct test_file_handle *handle;
	struct stat st_orig;
	struct stat st_reopen;
	int mount_id = 0;
	int ns_fd;
	int reopen_fd;
	long ret;

	handle = calloc(1, sizeof(*handle) + TEST_MAX_HANDLE_SZ);
	if (!handle) {
		fprintf(stderr, "FAIL: calloc failed\n");
		return 1;
	}

	ns_fd = (int)syscall(__NR_openat, AT_FDCWD, ns_path, O_RDONLY, 0);
	if (ns_fd < 0) {
		fprintf(stderr, "FAIL: openat(%s) failed: %s\n",
			ns_path, strerror(errno));
		free(handle);
		return 1;
	}

	if (fstat(ns_fd, &st_orig) != 0) {
		fprintf(stderr, "FAIL: fstat(%s) failed: %s\n",
			ns_path, strerror(errno));
		close(ns_fd);
		free(handle);
		return 1;
	}

	handle->handle_bytes = TEST_MAX_HANDLE_SZ;
	ret = syscall(__NR_name_to_handle_at, ns_fd, "", handle, &mount_id,
		      AT_EMPTY_PATH);
	if (ret != 0) {
		fprintf(stderr, "FAIL: name_to_handle_at(%s) failed: %s\n",
			ns_path, strerror(errno));
		close(ns_fd);
		free(handle);
		return 1;
	}

	if (handle->handle_bytes == 0) {
		fprintf(stderr, "FAIL: name_to_handle_at(%s) returned 0 bytes\n",
			ns_path);
		close(ns_fd);
		free(handle);
		return 1;
	}

	close(ns_fd);

	reopen_fd = (int)syscall(__NR_open_by_handle_at, FD_NSFS_ROOT, handle,
				 O_RDONLY);
	if (reopen_fd < 0) {
		fprintf(stderr,
			"FAIL: open_by_handle_at(FD_NSFS_ROOT, %s) failed: %s\n",
			ns_path, strerror(errno));
		free(handle);
		return 1;
	}

	if (fstat(reopen_fd, &st_reopen) != 0) {
		fprintf(stderr, "FAIL: fstat(reopen_fd for %s) failed: %s\n",
			ns_path, strerror(errno));
		close(reopen_fd);
		free(handle);
		return 1;
	}

	if (st_orig.st_dev != st_reopen.st_dev ||
	    st_orig.st_ino != st_reopen.st_ino) {
		fprintf(stderr,
			"FAIL: stat mismatch for %s: orig=(%llu,%llu) reopen=(%llu,%llu)\n",
			ns_path,
			(unsigned long long)st_orig.st_dev,
			(unsigned long long)st_orig.st_ino,
			(unsigned long long)st_reopen.st_dev,
			(unsigned long long)st_reopen.st_ino);
		close(reopen_fd);
		free(handle);
		return 1;
	}

	close(reopen_fd);

	errno = 0;
	ret = syscall(__NR_open_by_handle_at, FD_INVALID, handle, O_RDONLY);
	if (ret != -1 || errno != EBADF) {
		fprintf(stderr,
			"FAIL: open_by_handle_at(FD_INVALID) returned %ld errno=%d (%s), expected -1 EBADF\n",
			ret, errno, strerror(errno));
		free(handle);
		return 1;
	}

	free(handle);
	printf("PASS: open_by_handle_at(FD_NSFS_ROOT) reopened %s (ino=%llu)\n",
	       ns_path, (unsigned long long)st_reopen.st_ino);
	return 0;
}

int main(void)
{
	long ret;

	if (test_ns_handle("/proc/self/ns/uts") != 0)
		return 1;

	if (test_ns_handle("/proc/self/ns/net") != 0)
		return 1;

	errno = 0;
	ret = syscall(__NR_fcntl, FD_NSFS_ROOT, F_GETFD, 0L);
	if (ret != -1 || errno != EBADF) {
		fprintf(stderr,
			"FAIL: fcntl(FD_NSFS_ROOT, F_GETFD) returned %ld errno=%d (%s), expected -1 EBADF\n",
			ret, errno, strerror(errno));
		return 1;
	}
	printf("PASS: fcntl(FD_NSFS_ROOT, F_GETFD) failed with EBADF\n");

	return 0;
}
