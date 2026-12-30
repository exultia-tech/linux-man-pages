// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <asm/unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <linux/sched.h>
#include <linux/stat.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

struct child_report {
	ssize_t nr_mounts;
	uint64_t list_mnt_id;
	uint64_t root_mnt_id;
	uint64_t cwd_mnt_id;
	int err;
	char cwd[256];
};

static int write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_all(int fd, void *buf, size_t len)
{
	char *p = buf;

	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int wait_child(pid_t pid, int *status)
{
	pid_t ret;

	do {
		ret = waitpid(pid, status, 0);
	} while (ret < 0 && errno == EINTR);

	return ret == pid ? 0 : -1;
}

static ssize_t do_listmount(uint64_t *list, size_t nr)
{
	struct mnt_id_req req;

	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.mnt_id = LSMT_ROOT;
	return (ssize_t)syscall(__NR_listmount, &req, list, nr, 0U);
}

static int get_unique_mnt_id(const char *path, uint64_t *mnt_id)
{
	struct statx stx;

	memset(&stx, 0, sizeof(stx));
	if (syscall(__NR_statx, AT_FDCWD, path, 0U,
		    (unsigned int)STATX_MNT_ID_UNIQUE, &stx) != 0)
		return -1;
	if ((stx.stx_mask & STATX_MNT_ID_UNIQUE) == 0) {
		errno = ENOSYS;
		return -1;
	}
	*mnt_id = stx.stx_mnt_id;
	return 0;
}

static pid_t do_clone3(uint64_t flags)
{
	struct clone_args args;

	memset(&args, 0, sizeof(args));
	args.flags = flags;
	args.exit_signal = SIGCHLD;
	return (pid_t)syscall(__NR_clone3, &args, sizeof(args));
}

static int test_basic_empty_mntns(void)
{
	uint64_t parent_list[4096];
	ssize_t parent_mounts, after_mounts;
	uint64_t parent_root_id = 0;
	char parent_cwd[256];
	int pfd[2];
	pid_t pid;
	int status = 0;
	struct child_report rep;

	parent_mounts = do_listmount(parent_list, 4096);
	if (parent_mounts <= 1) {
		fprintf(stderr, "FAIL: expected >1 mounts in parent, got %zd (errno=%d)\n",
			parent_mounts, errno);
		return -1;
	}

	if (get_unique_mnt_id("/", &parent_root_id) != 0 || parent_root_id == 0) {
		fprintf(stderr, "FAIL: parent statx(/): %s\n", strerror(errno));
		return -1;
	}

	if (chdir("/tmp") != 0) {
		fprintf(stderr, "FAIL: chdir(/tmp): %s\n", strerror(errno));
		return -1;
	}
	if (getcwd(parent_cwd, sizeof(parent_cwd)) == NULL ||
	    strcmp(parent_cwd, "/tmp") != 0) {
		fprintf(stderr, "FAIL: parent getcwd expected /tmp\n");
		return -1;
	}

	if (pipe(pfd) != 0) {
		fprintf(stderr, "FAIL: pipe: %s\n", strerror(errno));
		return -1;
	}

	fflush(NULL);
	pid = do_clone3(CLONE_EMPTY_MNTNS);
	if (pid < 0) {
		fprintf(stderr, "FAIL: clone3(CLONE_EMPTY_MNTNS): %s (errno=%d)\n",
			strerror(errno), errno);
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}

	if (pid == 0) {
		uint64_t list[64];

		close(pfd[0]);
		memset(&rep, 0, sizeof(rep));
		rep.nr_mounts = do_listmount(list, 64);
		if (rep.nr_mounts < 0) {
			rep.err = errno;
		} else if (rep.nr_mounts >= 1) {
			rep.list_mnt_id = list[0];
		}
		if (rep.err == 0 && get_unique_mnt_id("/", &rep.root_mnt_id) != 0)
			rep.err = errno;
		if (rep.err == 0 && get_unique_mnt_id(".", &rep.cwd_mnt_id) != 0)
			rep.err = errno;
		if (rep.err == 0 && getcwd(rep.cwd, sizeof(rep.cwd)) == NULL)
			rep.err = errno;
		if (write_all(pfd[1], &rep, sizeof(rep)) != 0)
			_exit(2);
		close(pfd[1]);
		_exit(0);
	}

	close(pfd[1]);
	memset(&rep, 0, sizeof(rep));
	if (read_all(pfd[0], &rep, sizeof(rep)) != 0) {
		fprintf(stderr, "FAIL: failed to read report from child\n");
		close(pfd[0]);
		wait_child(pid, &status);
		return -1;
	}
	close(pfd[0]);

	if (wait_child(pid, &status) != 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n", status);
		return -1;
	}

	if (rep.err != 0) {
		fprintf(stderr, "FAIL: child syscall error: %s (errno=%d)\n",
			strerror(rep.err), rep.err);
		return -1;
	}
	if (rep.nr_mounts != 1) {
		fprintf(stderr, "FAIL: expected 1 mount in empty mntns, got %zd\n",
			rep.nr_mounts);
		return -1;
	}
	if (rep.root_mnt_id == 0 || rep.root_mnt_id != rep.cwd_mnt_id ||
	    rep.root_mnt_id != rep.list_mnt_id) {
		fprintf(stderr,
			"FAIL: mount id mismatch (root=%llu cwd=%llu list=%llu)\n",
			(unsigned long long)rep.root_mnt_id,
			(unsigned long long)rep.cwd_mnt_id,
			(unsigned long long)rep.list_mnt_id);
		return -1;
	}
	if (rep.root_mnt_id == parent_root_id) {
		fprintf(stderr, "FAIL: child root mount id equals parent (%llu)\n",
			(unsigned long long)parent_root_id);
		return -1;
	}
	if (strcmp(rep.cwd, "/") != 0) {
		fprintf(stderr, "FAIL: expected child cwd '/', got '%s'\n", rep.cwd);
		return -1;
	}

	after_mounts = do_listmount(parent_list, 4096);
	if (after_mounts != parent_mounts) {
		fprintf(stderr, "FAIL: parent mount count changed (%zd -> %zd)\n",
			parent_mounts, after_mounts);
		return -1;
	}
	if (getcwd(parent_cwd, sizeof(parent_cwd)) == NULL ||
	    strcmp(parent_cwd, "/tmp") != 0) {
		fprintf(stderr, "FAIL: parent cwd changed unexpectedly\n");
		return -1;
	}

	printf("PASS: CLONE_EMPTY_MNTNS created empty mount namespace (nr_mounts=1, cwd=/, mnt_id=%llu != parent %llu)\n",
	       (unsigned long long)rep.root_mnt_id,
	       (unsigned long long)parent_root_id);
	return 0;
}

static int test_with_clone_newns(void)
{
	int pfd[2];
	pid_t pid;
	int status = 0;
	ssize_t nr_mounts = -1;

	if (pipe(pfd) != 0) {
		fprintf(stderr, "FAIL: pipe: %s\n", strerror(errno));
		return -1;
	}

	fflush(NULL);
	pid = do_clone3(CLONE_EMPTY_MNTNS | CLONE_NEWNS);
	if (pid < 0) {
		fprintf(stderr, "FAIL: clone3(CLONE_EMPTY_MNTNS | CLONE_NEWNS): %s\n",
			strerror(errno));
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}

	if (pid == 0) {
		uint64_t list[64];
		ssize_t nr;

		close(pfd[0]);
		nr = do_listmount(list, 64);
		if (write_all(pfd[1], &nr, sizeof(nr)) != 0)
			_exit(2);
		close(pfd[1]);
		_exit(0);
	}

	close(pfd[1]);
	if (read_all(pfd[0], &nr_mounts, sizeof(nr_mounts)) != 0) {
		fprintf(stderr, "FAIL: failed to read mount count from child\n");
		close(pfd[0]);
		wait_child(pid, &status);
		return -1;
	}
	close(pfd[0]);

	if (wait_child(pid, &status) != 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n", status);
		return -1;
	}
	if (nr_mounts != 1) {
		fprintf(stderr, "FAIL: expected 1 mount with CLONE_EMPTY_MNTNS|CLONE_NEWNS, got %zd\n",
			nr_mounts);
		return -1;
	}

	printf("PASS: CLONE_EMPTY_MNTNS | CLONE_NEWNS created empty mount namespace (nr_mounts=1)\n");
	return 0;
}

static int test_einval_with_clone_fs(void)
{
	pid_t pid;
	int status = 0;

	fflush(NULL);
	errno = 0;
	pid = do_clone3(CLONE_EMPTY_MNTNS | CLONE_FS);
	if (pid == 0)
		_exit(99);
	if (pid > 0) {
		wait_child(pid, &status);
		fprintf(stderr, "FAIL: clone3(CLONE_EMPTY_MNTNS | CLONE_FS) unexpectedly succeeded\n");
		return -1;
	}
	if (errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for CLONE_EMPTY_MNTNS | CLONE_FS, got %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	printf("PASS: CLONE_EMPTY_MNTNS | CLONE_FS failed with EINVAL\n");
	return 0;
}

static int test_eperm_unprivileged(void)
{
	pid_t pid;
	int status = 0;

	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork: %s\n", strerror(errno));
		return -1;
	}

	if (pid == 0) {
		pid_t inner;
		int istatus = 0;

		if (setgid(65534) != 0)
			_exit(10);
		if (setuid(65534) != 0)
			_exit(11);

		errno = 0;
		inner = do_clone3(CLONE_EMPTY_MNTNS);
		if (inner == 0)
			_exit(12);
		if (inner > 0) {
			wait_child(inner, &istatus);
			_exit(13);
		}
		if (errno != EPERM)
			_exit(14);
		_exit(0);
	}

	if (wait_child(pid, &status) != 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr,
			"FAIL: unprivileged CLONE_EMPTY_MNTNS check failed (status=0x%x, exit=%d)\n",
			status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return -1;
	}

	printf("PASS: CLONE_EMPTY_MNTNS without CAP_SYS_ADMIN failed with EPERM\n");
	return 0;
}

int main(void)
{
	if (test_basic_empty_mntns() != 0)
		return EXIT_FAILURE;
	if (test_with_clone_newns() != 0)
		return EXIT_FAILURE;
	if (test_einval_with_clone_fs() != 0)
		return EXIT_FAILURE;
	if (test_eperm_unprivileged() != 0)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}
