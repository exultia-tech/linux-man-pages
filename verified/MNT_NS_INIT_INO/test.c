// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(MNT_NS_INIT_INO == 0xEFFFFFF8U,
	       "MNT_NS_INIT_INO must equal 0xEFFFFFF8U");

static int test_constant_uniqueness(void)
{
	const unsigned int others[] = {
		IPC_NS_INIT_INO,
		UTS_NS_INIT_INO,
		USER_NS_INIT_INO,
		PID_NS_INIT_INO,
		CGROUP_NS_INIT_INO,
		TIME_NS_INIT_INO,
		NET_NS_INIT_INO,
	};
	size_t i;

	for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
		if (others[i] == MNT_NS_INIT_INO) {
			fprintf(stderr, "FAIL: MNT_NS_INIT_INO collides with other init_ns_ino entry %zu\n", i);
			return 1;
		}
	}
	printf("PASS: MNT_NS_INIT_INO == 0x%x and is distinct from all other enum init_ns_ino values\n",
	       (unsigned int)MNT_NS_INIT_INO);
	return 0;
}

static int test_initial_mnt_ns(void)
{
	struct stat st_init, st_self, st_fd;
	int ns_fd, nstype;

	if (stat("/proc/1/ns/mnt", &st_init) != 0) {
		fprintf(stderr, "FAIL: stat(/proc/1/ns/mnt): %s\n", strerror(errno));
		return 1;
	}
	if ((uint64_t)st_init.st_ino != (uint64_t)MNT_NS_INIT_INO) {
		fprintf(stderr, "FAIL: /proc/1/ns/mnt st_ino=0x%" PRIx64 ", expected 0x%x\n",
			(uint64_t)st_init.st_ino, (unsigned int)MNT_NS_INIT_INO);
		return 1;
	}
	printf("PASS: stat(/proc/1/ns/mnt) st_ino == MNT_NS_INIT_INO (0x%" PRIx64 ")\n",
	       (uint64_t)st_init.st_ino);

	if (stat("/proc/self/ns/mnt", &st_self) != 0) {
		fprintf(stderr, "FAIL: stat(/proc/self/ns/mnt): %s\n", strerror(errno));
		return 1;
	}
	if ((uint64_t)st_self.st_ino != (uint64_t)MNT_NS_INIT_INO) {
		fprintf(stderr, "FAIL: /proc/self/ns/mnt st_ino=0x%" PRIx64 ", expected 0x%x\n",
			(uint64_t)st_self.st_ino, (unsigned int)MNT_NS_INIT_INO);
		return 1;
	}
	printf("PASS: stat(/proc/self/ns/mnt) st_ino == MNT_NS_INIT_INO (0x%" PRIx64 ")\n",
	       (uint64_t)st_self.st_ino);

	ns_fd = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
	if (ns_fd < 0) {
		fprintf(stderr, "FAIL: open(/proc/self/ns/mnt): %s\n", strerror(errno));
		return 1;
	}
	if (fstat(ns_fd, &st_fd) != 0) {
		fprintf(stderr, "FAIL: fstat(/proc/self/ns/mnt): %s\n", strerror(errno));
		close(ns_fd);
		return 1;
	}
	if ((uint64_t)st_fd.st_ino != (uint64_t)MNT_NS_INIT_INO) {
		fprintf(stderr, "FAIL: fstat(/proc/self/ns/mnt) st_ino=0x%" PRIx64 ", expected 0x%x\n",
			(uint64_t)st_fd.st_ino, (unsigned int)MNT_NS_INIT_INO);
		close(ns_fd);
		return 1;
	}
	nstype = ioctl(ns_fd, NS_GET_NSTYPE);
	close(ns_fd);
	if (nstype != CLONE_NEWNS) {
		fprintf(stderr, "FAIL: ioctl(NS_GET_NSTYPE) on /proc/self/ns/mnt returned %d (errno=%d), expected CLONE_NEWNS (%d)\n",
			nstype, errno, CLONE_NEWNS);
		return 1;
	}
	printf("PASS: fstat(/proc/self/ns/mnt) matches MNT_NS_INIT_INO and NS_GET_NSTYPE == CLONE_NEWNS\n");
	return 0;
}

static int test_non_initial_mnt_ns(void)
{
	int p_ready[2], p_done[2];
	pid_t pid;
	char ch;
	ssize_t n;
	char path[64];
	struct stat st_child, st_child_fd;
	int child_ns_fd = -1;
	int nstype, status;
	int rc = 1;

	if (pipe(p_ready) != 0) {
		fprintf(stderr, "FAIL: pipe(p_ready): %s\n", strerror(errno));
		return 1;
	}
	if (pipe(p_done) != 0) {
		fprintf(stderr, "FAIL: pipe(p_done): %s\n", strerror(errno));
		close(p_ready[0]);
		close(p_ready[1]);
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork(): %s\n", strerror(errno));
		close(p_ready[0]);
		close(p_ready[1]);
		close(p_done[0]);
		close(p_done[1]);
		return 1;
	}

	if (pid == 0) {
		char ready = 'R';
		char done_ch = 0;

		close(p_ready[0]);
		close(p_done[1]);

		if (unshare(CLONE_NEWNS) != 0) {
			fprintf(stderr, "FAIL: child unshare(CLONE_NEWNS): %s\n", strerror(errno));
			close(p_ready[1]);
			close(p_done[0]);
			_exit(1);
		}
		if (write(p_ready[1], &ready, 1) != 1) {
			close(p_ready[1]);
			close(p_done[0]);
			_exit(2);
		}
		close(p_ready[1]);
		if (read(p_done[0], &done_ch, 1) < 0) {
			close(p_done[0]);
			_exit(3);
		}
		close(p_done[0]);
		_exit(0);
	}

	close(p_ready[1]);
	close(p_done[0]);

	n = read(p_ready[0], &ch, 1);
	close(p_ready[0]);
	if (n != 1 || ch != 'R') {
		fprintf(stderr, "FAIL: child did not signal readiness after unshare(CLONE_NEWNS)\n");
		goto cleanup;
	}

	snprintf(path, sizeof(path), "/proc/%d/ns/mnt", (int)pid);
	if (stat(path, &st_child) != 0) {
		fprintf(stderr, "FAIL: stat(%s): %s\n", path, strerror(errno));
		goto cleanup;
	}
	if ((uint64_t)st_child.st_ino == (uint64_t)MNT_NS_INIT_INO) {
		fprintf(stderr, "FAIL: non-initial mount namespace %s unexpectedly has MNT_NS_INIT_INO (0x%" PRIx64 ")\n",
			path, (uint64_t)st_child.st_ino);
		goto cleanup;
	}

	child_ns_fd = open(path, O_RDONLY | O_CLOEXEC);
	if (child_ns_fd < 0) {
		fprintf(stderr, "FAIL: open(%s): %s\n", path, strerror(errno));
		goto cleanup;
	}
	if (fstat(child_ns_fd, &st_child_fd) != 0) {
		fprintf(stderr, "FAIL: fstat(%s): %s\n", path, strerror(errno));
		goto cleanup;
	}
	if (st_child_fd.st_ino != st_child.st_ino) {
		fprintf(stderr, "FAIL: fstat(%s) st_ino=0x%" PRIx64 " != stat st_ino=0x%" PRIx64 "\n",
			path, (uint64_t)st_child_fd.st_ino, (uint64_t)st_child.st_ino);
		goto cleanup;
	}
	nstype = ioctl(child_ns_fd, NS_GET_NSTYPE);
	if (nstype != CLONE_NEWNS) {
		fprintf(stderr, "FAIL: ioctl(NS_GET_NSTYPE) on %s returned %d (errno=%d), expected CLONE_NEWNS\n",
			path, nstype, errno);
		goto cleanup;
	}

	printf("PASS: non-initial mount namespace created via unshare(CLONE_NEWNS) has distinct st_ino 0x%" PRIx64 " != MNT_NS_INIT_INO\n",
	       (uint64_t)st_child.st_ino);
	rc = 0;

cleanup:
	if (child_ns_fd >= 0)
		close(child_ns_fd);
	ch = 'D';
	(void)!write(p_done[1], &ch, 1);
	close(p_done[1]);
	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid(): %s\n", strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n", status);
		return 1;
	}
	return rc;
}

static int test_enotty_error(void)
{
	int fd, ret;

	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null): %s\n", strerror(errno));
		return 1;
	}
	errno = 0;
	ret = ioctl(fd, NS_GET_NSTYPE);
	if (ret != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: ioctl(/dev/null, NS_GET_NSTYPE) returned %d with errno=%d (%s), expected -1 with ENOTTY\n",
			ret, errno, strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);
	printf("PASS: ioctl(NS_GET_NSTYPE) on non-nsfs fd (/dev/null) failed with ENOTTY\n");
	return 0;
}

int main(void)
{
	if (test_constant_uniqueness() != 0)
		return 1;
	if (test_initial_mnt_ns() != 0)
		return 1;
	if (test_non_initial_mnt_ns() != 0)
		return 1;
	if (test_enotty_error() != 0)
		return 1;
	printf("PASS: all MNT_NS_INIT_INO checks succeeded\n");
	return 0;
}
