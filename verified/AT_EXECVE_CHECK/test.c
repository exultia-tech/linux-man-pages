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
#include <linux/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(AT_EXECVE_CHECK == 0x10000, "AT_EXECVE_CHECK value mismatch");

static int sys_openat(int dirfd, const char *path, int flags, mode_t mode)
{
	return (int)syscall(__NR_openat, dirfd, path, flags, mode);
}

static int sys_execveat(int dirfd, const char *path, char *const argv[],
			char *const envp[], int flags)
{
	return (int)syscall(__NR_execveat, dirfd, path, argv, envp, flags);
}

static int sys_mount(const char *src, const char *tgt, const char *fstype,
		     unsigned long flags, const void *data)
{
	return (int)syscall(__NR_mount, src, tgt, fstype, flags, data);
}

static int sys_umount(const char *tgt)
{
	return (int)syscall(__NR_umount2, tgt, 0);
}

static int create_file(const char *path, mode_t mode, const char *content)
{
	size_t len = strlen(content);
	size_t written = 0;
	int fd = sys_openat(AT_FDCWD, path,
			    O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, mode);
	if (fd < 0) {
		fprintf(stderr, "FAIL: openat(%s) failed: %s\n", path,
			strerror(errno));
		return -1;
	}

	while (written < len) {
		ssize_t n = write(fd, content + written, len - written);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "FAIL: write(%s) failed: %s\n", path,
				strerror(errno));
			close(fd);
			return -1;
		}
		written += (size_t)n;
	}

	if (fchmod(fd, mode) != 0) {
		fprintf(stderr, "FAIL: fchmod(%s, %04o) failed: %s\n", path,
			(unsigned int)mode, strerror(errno));
		close(fd);
		return -1;
	}

	if (close(fd) != 0) {
		fprintf(stderr, "FAIL: close(%s) failed: %s\n", path,
			strerror(errno));
		return -1;
	}

	return 0;
}

int main(void)
{
	char base_dir[64];
	char exec_path[128];
	char noexec_path[128];
	char mnt_dir[128];
	char mnt_prog[160];
	char *const argv[] = { "check", NULL };
	char *const envp[] = { NULL };
	int mounted = 0;
	int ret = 1;
	int fd = -1;
	int n;
	int rc;
	int err;

	n = snprintf(base_dir, sizeof(base_dir), "/tmp/at_execve_check_%ld",
		     (long)getpid());
	if (n < 0 || (size_t)n >= sizeof(base_dir)) {
		fprintf(stderr, "FAIL: base_dir path truncated\n");
		return 1;
	}

	n = snprintf(exec_path, sizeof(exec_path), "%s/script_exec", base_dir);
	if (n < 0 || (size_t)n >= sizeof(exec_path)) {
		fprintf(stderr, "FAIL: exec_path truncated\n");
		return 1;
	}

	n = snprintf(noexec_path, sizeof(noexec_path), "%s/noexec_file",
		     base_dir);
	if (n < 0 || (size_t)n >= sizeof(noexec_path)) {
		fprintf(stderr, "FAIL: noexec_path truncated\n");
		return 1;
	}

	n = snprintf(mnt_dir, sizeof(mnt_dir), "%s/noexec_mnt", base_dir);
	if (n < 0 || (size_t)n >= sizeof(mnt_dir)) {
		fprintf(stderr, "FAIL: mnt_dir truncated\n");
		return 1;
	}

	n = snprintf(mnt_prog, sizeof(mnt_prog), "%s/prog", mnt_dir);
	if (n < 0 || (size_t)n >= sizeof(mnt_prog)) {
		fprintf(stderr, "FAIL: mnt_prog truncated\n");
		return 1;
	}

	if (mkdir(base_dir, 0755) != 0) {
		fprintf(stderr, "FAIL: mkdir(%s) failed: %s\n", base_dir,
			strerror(errno));
		return 1;
	}

	/* 1. Positive test: executable regular file with non-ELF/non-shebang data */
	if (create_file(exec_path, 0755, "plain text not ELF or shebang\n") != 0)
		goto cleanup;

	errno = 0;
	rc = sys_execveat(AT_FDCWD, exec_path, argv, envp, AT_EXECVE_CHECK);
	if (rc != 0) {
		fprintf(stderr,
			"FAIL: execveat(AT_EXECVE_CHECK) on executable file returned %d (errno=%d: %s)\n",
			rc, errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: execveat(AT_EXECVE_CHECK) on executable regular file by path returned 0 (no process replacement, no ENOEXEC)\n");

	/* 2. Positive test: AT_EXECVE_CHECK | AT_EMPTY_PATH on open fd */
	fd = sys_openat(AT_FDCWD, exec_path, O_RDONLY | O_CLOEXEC, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: openat(%s) failed: %s\n", exec_path,
			strerror(errno));
		goto cleanup;
	}
	errno = 0;
	rc = sys_execveat(fd, "", argv, envp, AT_EXECVE_CHECK | AT_EMPTY_PATH);
	err = errno;
	close(fd);
	fd = -1;
	if (rc != 0) {
		fprintf(stderr,
			"FAIL: execveat(AT_EXECVE_CHECK | AT_EMPTY_PATH) returned %d (errno=%d: %s)\n",
			rc, err, strerror(err));
		goto cleanup;
	}
	printf("PASS: execveat(AT_EXECVE_CHECK | AT_EMPTY_PATH) on open fd returned 0\n");

	/* 3. Positive test: AT_EXECVE_CHECK | AT_SYMLINK_NOFOLLOW */
	errno = 0;
	rc = sys_execveat(AT_FDCWD, exec_path, argv, envp,
			  AT_EXECVE_CHECK | AT_SYMLINK_NOFOLLOW);
	if (rc != 0) {
		fprintf(stderr,
			"FAIL: execveat(AT_EXECVE_CHECK | AT_SYMLINK_NOFOLLOW) returned %d (errno=%d: %s)\n",
			rc, errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: execveat(AT_EXECVE_CHECK | AT_SYMLINK_NOFOLLOW) returned 0\n");

	/* 4. Negative test: regular file without execute bits -> EACCES */
	if (create_file(noexec_path, 0644, "not executable\n") != 0)
		goto cleanup;

	errno = 0;
	rc = sys_execveat(AT_FDCWD, noexec_path, argv, envp, AT_EXECVE_CHECK);
	if (rc != -1 || errno != EACCES) {
		fprintf(stderr,
			"FAIL: expected EACCES on non-executable file, got rc=%d errno=%d (%s)\n",
			rc, errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: execveat(AT_EXECVE_CHECK) on non-executable regular file failed with EACCES\n");

	/* 5. Negative test: directory (non-regular file) -> EACCES */
	fd = sys_openat(AT_FDCWD, base_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC,
			0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: openat(%s) failed: %s\n", base_dir,
			strerror(errno));
		goto cleanup;
	}
	errno = 0;
	rc = sys_execveat(fd, "", argv, envp, AT_EXECVE_CHECK | AT_EMPTY_PATH);
	err = errno;
	close(fd);
	fd = -1;
	if (rc != -1 || err != EACCES) {
		fprintf(stderr,
			"FAIL: expected EACCES on directory fd, got rc=%d errno=%d (%s)\n",
			rc, err, strerror(err));
		goto cleanup;
	}
	printf("PASS: execveat(AT_EXECVE_CHECK | AT_EMPTY_PATH) on directory failed with EACCES\n");

	/* 6. Negative test: executable file on MS_NOEXEC mount -> EACCES */
	if (mkdir(mnt_dir, 0755) != 0) {
		fprintf(stderr, "FAIL: mkdir(%s) failed: %s\n", mnt_dir,
			strerror(errno));
		goto cleanup;
	}
	if (sys_mount("tmpfs", mnt_dir, "tmpfs", MS_NOEXEC, NULL) != 0) {
		fprintf(stderr, "FAIL: mount(tmpfs, %s, MS_NOEXEC) failed: %s\n",
			mnt_dir, strerror(errno));
		goto cleanup;
	}
	mounted = 1;

	if (create_file(mnt_prog, 0755, "#!/bin/sh\n") != 0)
		goto cleanup;

	errno = 0;
	rc = sys_execveat(AT_FDCWD, mnt_prog, argv, envp, AT_EXECVE_CHECK);
	if (rc != -1 || errno != EACCES) {
		fprintf(stderr,
			"FAIL: expected EACCES on MS_NOEXEC mount, got rc=%d errno=%d (%s)\n",
			rc, errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: execveat(AT_EXECVE_CHECK) on MS_NOEXEC mount failed with EACCES\n");

	/* 7. Negative test: unrecognized flag bit -> EINVAL */
	errno = 0;
	rc = sys_execveat(AT_FDCWD, exec_path, argv, envp,
			  AT_EXECVE_CHECK | 0x20000);
	if (rc != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: expected EINVAL for unrecognized flag bit, got rc=%d errno=%d (%s)\n",
			rc, errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: execveat(AT_EXECVE_CHECK | 0x20000) failed with EINVAL\n");

	ret = 0;

cleanup:
	if (fd >= 0)
		close(fd);
	if (mounted) {
		unlink(mnt_prog);
		sys_umount(mnt_dir);
	}
	rmdir(mnt_dir);
	unlink(noexec_path);
	unlink(exec_path);
	rmdir(base_dir);
	return ret;
}
