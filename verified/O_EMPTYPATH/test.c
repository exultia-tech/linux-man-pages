// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/fcntl.h>
#include <linux/openat2.h>

#ifndef O_EMPTYPATH
#error "O_EMPTYPATH is not defined by UAPI headers"
#endif

static int sys_openat(int dirfd, const char *path, int flags, unsigned int mode)
{
	return (int)syscall(__NR_openat, dirfd, path, flags, mode);
}

static int sys_openat2(int dirfd, const char *path,
		       const struct open_how *how, size_t size)
{
	return (int)syscall(__NR_openat2, dirfd, path, how, size);
}

int main(void)
{
	char path[128];
	const char payload[] = "hello_o_emptypath";
	const size_t payload_len = sizeof(payload) - 1;
	const char payload2[] = "rw_reopen_ok";
	const size_t payload2_len = sizeof(payload2) - 1;
	char buf[64];
	struct open_how how;
	int fd = -1;
	int opath_fd = -1;
	int rfd = -1;
	int rwfd = -1;
	int opath2_fd = -1;
	int ret = EXIT_FAILURE;
	int plen;
	ssize_t n;

	plen = snprintf(path, sizeof(path), "/tmp/o_emptypath_test_%ld",
			(long)getpid());
	if (plen < 0 || (size_t)plen >= sizeof(path)) {
		fprintf(stderr, "FAIL: failed to format temp file path\n");
		return EXIT_FAILURE;
	}

	fd = sys_openat(AT_FDCWD, path, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create %s failed: %s\n", path,
			strerror(errno));
		goto cleanup;
	}
	n = write(fd, payload, payload_len);
	if (n != (ssize_t)payload_len) {
		fprintf(stderr, "FAIL: write payload failed: %s\n",
			strerror(errno));
		goto cleanup;
	}
	close(fd);
	fd = -1;

	opath_fd = sys_openat(AT_FDCWD, path, O_PATH, 0);
	if (opath_fd < 0) {
		fprintf(stderr, "FAIL: open O_PATH failed: %s\n",
			strerror(errno));
		goto cleanup;
	}

	/* Verify O_PATH fd is not directly readable (EBADF). */
	n = read(opath_fd, buf, sizeof(buf));
	if (n >= 0 || errno != EBADF) {
		fprintf(stderr,
			"FAIL: expected EBADF reading O_PATH fd, got n=%zd errno=%d\n",
			n, errno);
		goto cleanup;
	}
	printf("PASS: O_PATH fd rejects read() with EBADF\n");

	/* Negative test: empty path without O_EMPTYPATH via openat() -> ENOENT. */
	fd = sys_openat(opath_fd, "", O_RDONLY, 0);
	if (fd >= 0 || errno != ENOENT) {
		fprintf(stderr,
			"FAIL: openat empty path without O_EMPTYPATH expected ENOENT, got fd=%d errno=%d\n",
			fd, errno);
		goto cleanup;
	}
	printf("PASS: openat(opath_fd, \"\", O_RDONLY) failed with ENOENT\n");

	/* Negative test: empty path without O_EMPTYPATH via openat2() -> ENOENT. */
	memset(&how, 0, sizeof(how));
	how.flags = O_RDONLY;
	fd = sys_openat2(opath_fd, "", &how, sizeof(how));
	if (fd >= 0 || errno != ENOENT) {
		fprintf(stderr,
			"FAIL: openat2 empty path without O_EMPTYPATH expected ENOENT, got fd=%d errno=%d\n",
			fd, errno);
		goto cleanup;
	}
	printf("PASS: openat2(opath_fd, \"\", O_RDONLY) failed with ENOENT\n");

	/* Positive test: reopen O_PATH fd read-only via openat() with O_EMPTYPATH. */
	rfd = sys_openat(opath_fd, "", O_RDONLY | O_EMPTYPATH, 0);
	if (rfd < 0) {
		fprintf(stderr,
			"FAIL: openat with O_EMPTYPATH failed: %s\n",
			strerror(errno));
		goto cleanup;
	}
	memset(buf, 0, sizeof(buf));
	n = read(rfd, buf, sizeof(buf));
	if (n != (ssize_t)payload_len || memcmp(buf, payload, payload_len) != 0) {
		fprintf(stderr,
			"FAIL: read from O_EMPTYPATH fd mismatch (n=%zd)\n", n);
		goto cleanup;
	}
	close(rfd);
	rfd = -1;
	printf("PASS: openat(opath_fd, \"\", O_RDONLY | O_EMPTYPATH) reopened fd and read payload\n");

	/* Positive test: reopen O_PATH fd read-write via openat2() with O_EMPTYPATH. */
	memset(&how, 0, sizeof(how));
	how.flags = (uint64_t)(O_RDWR | O_EMPTYPATH);
	rwfd = sys_openat2(opath_fd, "", &how, sizeof(how));
	if (rwfd < 0) {
		fprintf(stderr,
			"FAIL: openat2 O_RDWR | O_EMPTYPATH failed: %s\n",
			strerror(errno));
		goto cleanup;
	}
	n = write(rwfd, payload2, payload2_len);
	if (n != (ssize_t)payload2_len) {
		fprintf(stderr, "FAIL: write to reopened O_RDWR fd failed: %s\n",
			strerror(errno));
		goto cleanup;
	}
	if (lseek(rwfd, 0, SEEK_SET) != 0) {
		fprintf(stderr, "FAIL: lseek on reopened O_RDWR fd failed: %s\n",
			strerror(errno));
		goto cleanup;
	}
	memset(buf, 0, sizeof(buf));
	n = read(rwfd, buf, payload2_len);
	if (n != (ssize_t)payload2_len || memcmp(buf, payload2, payload2_len) != 0) {
		fprintf(stderr,
			"FAIL: readback from reopened O_RDWR fd mismatch (n=%zd)\n",
			n);
		goto cleanup;
	}
	close(rwfd);
	rwfd = -1;
	printf("PASS: openat2(opath_fd, \"\", O_RDWR | O_EMPTYPATH) reopened fd read-write\n");

	/* Positive test: O_PATH | O_EMPTYPATH | O_CLOEXEC succeeds and stays O_PATH. */
	memset(&how, 0, sizeof(how));
	how.flags = (uint64_t)(O_PATH | O_EMPTYPATH | O_CLOEXEC);
	opath2_fd = sys_openat2(opath_fd, "", &how, sizeof(how));
	if (opath2_fd < 0) {
		fprintf(stderr,
			"FAIL: openat2 O_PATH | O_EMPTYPATH | O_CLOEXEC failed: %s\n",
			strerror(errno));
		goto cleanup;
	}
	n = read(opath2_fd, buf, sizeof(buf));
	if (n >= 0 || errno != EBADF) {
		fprintf(stderr,
			"FAIL: expected EBADF reading reopened O_PATH fd, got n=%zd errno=%d\n",
			n, errno);
		goto cleanup;
	}
	close(opath2_fd);
	opath2_fd = -1;
	printf("PASS: openat2(opath_fd, \"\", O_PATH | O_EMPTYPATH | O_CLOEXEC) succeeded\n");

	/* Negative test: invalid dirfd with O_EMPTYPATH -> EBADF. */
	fd = sys_openat(-1, "", O_RDONLY | O_EMPTYPATH, 0);
	if (fd >= 0 || errno != EBADF) {
		fprintf(stderr,
			"FAIL: openat(-1, \"\", O_RDONLY | O_EMPTYPATH) expected EBADF, got fd=%d errno=%d\n",
			fd, errno);
		goto cleanup;
	}
	printf("PASS: openat(-1, \"\", O_RDONLY | O_EMPTYPATH) failed with EBADF\n");

	/* Negative test: O_DIRECTORY | O_EMPTYPATH on regular file -> ENOTDIR. */
	memset(&how, 0, sizeof(how));
	how.flags = (uint64_t)(O_RDONLY | O_EMPTYPATH | O_DIRECTORY);
	fd = sys_openat2(opath_fd, "", &how, sizeof(how));
	if (fd >= 0 || errno != ENOTDIR) {
		fprintf(stderr,
			"FAIL: openat2 O_DIRECTORY | O_EMPTYPATH on regular file expected ENOTDIR, got fd=%d errno=%d\n",
			fd, errno);
		goto cleanup;
	}
	printf("PASS: openat2(opath_fd, \"\", O_RDONLY | O_EMPTYPATH | O_DIRECTORY) failed with ENOTDIR\n");

	/* Negative test: non-zero mode with O_EMPTYPATH without O_CREAT -> EINVAL. */
	memset(&how, 0, sizeof(how));
	how.flags = (uint64_t)(O_RDONLY | O_EMPTYPATH);
	how.mode = 0600;
	fd = sys_openat2(opath_fd, "", &how, sizeof(how));
	if (fd >= 0 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: openat2 O_EMPTYPATH with nonzero mode expected EINVAL, got fd=%d errno=%d\n",
			fd, errno);
		goto cleanup;
	}
	printf("PASS: openat2(opath_fd, \"\", O_RDONLY | O_EMPTYPATH, mode=0600) failed with EINVAL\n");

	ret = EXIT_SUCCESS;

cleanup:
	if (opath2_fd >= 0)
		close(opath2_fd);
	if (rwfd >= 0)
		close(rwfd);
	if (rfd >= 0)
		close(rfd);
	if (fd >= 0)
		close(fd);
	if (opath_fd >= 0)
		close(opath_fd);
	unlink(path);
	return ret;
}
