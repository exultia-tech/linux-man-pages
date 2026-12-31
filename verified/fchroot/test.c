// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_fchroot
#define __NR_fchroot 472
#endif

static int sys_fchroot(int fd, unsigned int flags)
{
	return (int)syscall(__NR_fchroot, fd, flags);
}

int main(void)
{
	char tmpl[] = "/tmp/fchroot_test_XXXXXX";
	char marker_path[64];
	const char *msg = "fchroot-ok";
	const size_t msg_len = strlen(msg);
	int dirfd = -1;
	int marker_fd = -1;
	int tmpfd = -1;
	int filefd = -1;
	int ret = 0;
	int status = 0;
	pid_t pid;

	if (mkdtemp(tmpl) == NULL) {
		fprintf(stderr, "FAIL: mkdtemp failed: %s\n", strerror(errno));
		return 1;
	}

	if (chmod(tmpl, 0755) != 0) {
		fprintf(stderr, "FAIL: chmod(%s, 0755) failed: %s\n", tmpl, strerror(errno));
		rmdir(tmpl);
		return 1;
	}

	int n = snprintf(marker_path, sizeof(marker_path), "%s/marker", tmpl);
	if (n < 0 || (size_t)n >= sizeof(marker_path)) {
		fprintf(stderr, "FAIL: marker_path formatting failed\n");
		rmdir(tmpl);
		return 1;
	}

	marker_fd = open(marker_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (marker_fd < 0) {
		fprintf(stderr, "FAIL: open(%s) failed: %s\n", marker_path, strerror(errno));
		rmdir(tmpl);
		return 1;
	}

	ssize_t wr = write(marker_fd, msg, msg_len);
	close(marker_fd);
	if (wr != (ssize_t)msg_len) {
		fprintf(stderr, "FAIL: write(%s) returned %zd\n", marker_path, wr);
		unlink(marker_path);
		rmdir(tmpl);
		return 1;
	}

	dirfd = open(tmpl, O_RDONLY | O_DIRECTORY);
	if (dirfd < 0) {
		fprintf(stderr, "FAIL: open(%s, O_DIRECTORY) failed: %s\n", tmpl, strerror(errno));
		unlink(marker_path);
		rmdir(tmpl);
		return 1;
	}

	/* 1. Negative test: non-zero flags must fail with EINVAL */
	errno = 0;
	ret = sys_fchroot(dirfd, 1U);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: fchroot(dirfd, 1) returned %d errno=%d (%s), expected -1/EINVAL\n",
			ret, errno, strerror(errno));
		goto fail;
	}
	printf("PASS: fchroot(dirfd, 1) failed with EINVAL\n");

	/* 2. Negative test: closed fd must fail with EBADF */
	tmpfd = open("/dev/null", O_RDONLY);
	if (tmpfd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null) failed: %s\n", strerror(errno));
		goto fail;
	}
	close(tmpfd);
	errno = 0;
	ret = sys_fchroot(tmpfd, 0U);
	if (ret != -1 || errno != EBADF) {
		fprintf(stderr, "FAIL: fchroot(closed_fd, 0) returned %d errno=%d (%s), expected -1/EBADF\n",
			ret, errno, strerror(errno));
		goto fail;
	}
	printf("PASS: fchroot(closed_fd, 0) failed with EBADF\n");

	/* 3. Negative test: non-directory fd must fail with ENOTDIR */
	filefd = open(marker_path, O_RDONLY);
	if (filefd < 0) {
		fprintf(stderr, "FAIL: open(%s, O_RDONLY) failed: %s\n", marker_path, strerror(errno));
		goto fail;
	}
	errno = 0;
	ret = sys_fchroot(filefd, 0U);
	int saved_errno = errno;
	close(filefd);
	if (ret != -1 || saved_errno != ENOTDIR) {
		fprintf(stderr, "FAIL: fchroot(filefd, 0) returned %d errno=%d (%s), expected -1/ENOTDIR\n",
			ret, saved_errno, strerror(saved_errno));
		goto fail;
	}
	printf("PASS: fchroot(filefd, 0) failed with ENOTDIR\n");

	/* 4. Negative test: unprivileged caller must fail with EPERM */
	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for EPERM test failed: %s\n", strerror(errno));
		goto fail;
	}
	if (pid == 0) {
		if (setresuid(65534, 65534, 65534) != 0) {
			fprintf(stderr, "FAIL: setresuid(65534) failed: %s\n", strerror(errno));
			_exit(1);
		}
		errno = 0;
		int r = sys_fchroot(dirfd, 0U);
		if (r != -1 || errno != EPERM) {
			fprintf(stderr, "FAIL: unprivileged fchroot returned %d errno=%d (%s), expected -1/EPERM\n",
				r, errno, strerror(errno));
			_exit(1);
		}
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EPERM child exited abnormally (status=%d)\n", status);
		goto fail;
	}
	printf("PASS: unprivileged fchroot(dirfd, 0) failed with EPERM\n");

	/* 4b. Negative test: unprivileged caller without search permission gets EACCES */
	if (chmod(tmpl, 0700) != 0) {
		fprintf(stderr, "FAIL: chmod(0700) failed: %s\n", strerror(errno));
		goto fail;
	}
	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for EACCES test failed: %s\n", strerror(errno));
		goto fail;
	}
	if (pid == 0) {
		if (setresuid(65534, 65534, 65534) != 0) _exit(1);
		errno = 0;
		int r = sys_fchroot(dirfd, 0U);
		if (r != -1 || errno != EACCES) {
			fprintf(stderr, "FAIL: unpriv 0700 fchroot returned %d errno=%d (%s), expected EACCES\n", r, errno, strerror(errno));
			_exit(1);
		}
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EACCES child exited abnormally (status=%d)\n", status);
		goto fail;
	}
	printf("PASS: unprivileged fchroot(0700_dirfd, 0) failed with EACCES\n");
	if (chmod(tmpl, 0755) != 0) {
		fprintf(stderr, "FAIL: restore chmod(0755) failed: %s\n", strerror(errno));
		goto fail;
	}

	/* 5. Positive test: privileged fchroot(dirfd, 0) changes root directory */
	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for positive test failed: %s\n", strerror(errno));
		goto fail;
	}
	if (pid == 0) {
		char buf[32];
		struct stat st;

		errno = 0;
		if (sys_fchroot(dirfd, 0U) != 0) {
			fprintf(stderr, "FAIL: fchroot(dirfd, 0) failed: %s\n", strerror(errno));
			_exit(1);
		}
		if (chdir("/") != 0) {
			fprintf(stderr, "FAIL: chdir(\"/\") after fchroot failed: %s\n", strerror(errno));
			_exit(1);
		}
		int fd = open("/marker", O_RDONLY);
		if (fd < 0) {
			fprintf(stderr, "FAIL: open(\"/marker\") after fchroot failed: %s\n", strerror(errno));
			_exit(1);
		}
		ssize_t rd = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (rd != (ssize_t)msg_len || memcmp(buf, msg, msg_len) != 0) {
			fprintf(stderr, "FAIL: unexpected /marker content (rd=%zd)\n", rd);
			_exit(1);
		}
		if (stat("/proc/self/stat", &st) == 0 || errno != ENOENT) {
			fprintf(stderr, "FAIL: /proc/self/stat unexpectedly reachable after fchroot (errno=%d)\n", errno);
			_exit(1);
		}
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: positive child exited abnormally (status=%d)\n", status);
		goto fail;
	}
	printf("PASS: fchroot(dirfd, 0) changed root directory and isolated /marker\n");

	close(dirfd);
	unlink(marker_path);
	rmdir(tmpl);
	printf("PASS: all fchroot tests succeeded\n");
	return 0;

fail:
	if (dirfd >= 0)
		close(dirfd);
	unlink(marker_path);
	rmdir(tmpl);
	return 1;
}
