// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/pidfd.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct pidfd_info_small {
	__u64 mask;
};

struct pidfd_info_ver0 {
	__u64 mask;
	unsigned char rest[PIDFD_INFO_SIZE_VER0 - sizeof(__u64)];
};

_Static_assert(sizeof(struct pidfd_info_ver0) == PIDFD_INFO_SIZE_VER0,
	       "pidfd_info_ver0 size mismatch");
_Static_assert(sizeof(struct pidfd_info_small) < PIDFD_INFO_SIZE_VER0,
	       "pidfd_info_small must be smaller than PIDFD_INFO_SIZE_VER0");

static int test_live_info(int pidfd)
{
	struct pidfd_info info;
	uid_t ruid = 0, euid = 0, suid = 0;
	gid_t rgid = 0, egid = 0, sgid = 0;
	pid_t my_pid = getpid();
	pid_t my_ppid = getppid();

	if (getresuid(&ruid, &euid, &suid) != 0) {
		fprintf(stderr, "FAIL: getresuid failed: %s\n", strerror(errno));
		return 1;
	}
	if (getresgid(&rgid, &egid, &sgid) != 0) {
		fprintf(stderr, "FAIL: getresgid failed: %s\n", strerror(errno));
		return 1;
	}

	/* Request mask=0: PID and CREDS must still be returned unconditionally. */
	memset(&info, 0, sizeof(info));
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(mask=0) failed: %s\n",
			strerror(errno));
		return 1;
	}

	if (!(info.mask & PIDFD_INFO_PID)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_PID not set in mask 0x%llx\n",
			(unsigned long long)info.mask);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_CREDS)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_CREDS not set in mask 0x%llx\n",
			(unsigned long long)info.mask);
		return 1;
	}

	if (info.pid != (uint32_t)my_pid ||
	    info.tgid != (uint32_t)my_pid ||
	    info.ppid != (uint32_t)my_ppid) {
		fprintf(stderr,
			"FAIL: PID mismatch: got pid=%u tgid=%u ppid=%u, expected pid=%u ppid=%u\n",
			(unsigned int)info.pid, (unsigned int)info.tgid,
			(unsigned int)info.ppid, (unsigned int)my_pid,
			(unsigned int)my_ppid);
		return 1;
	}

	if (info.ruid != (uint32_t)ruid || info.euid != (uint32_t)euid ||
	    info.suid != (uint32_t)suid || info.rgid != (uint32_t)rgid ||
	    info.egid != (uint32_t)egid || info.sgid != (uint32_t)sgid) {
		fprintf(stderr, "FAIL: credentials mismatch\n");
		return 1;
	}

	if ((info.mask & PIDFD_INFO_CGROUPID) && info.cgroupid == 0) {
		fprintf(stderr, "FAIL: PIDFD_INFO_CGROUPID set but cgroupid is 0\n");
		return 1;
	}

	printf("PASS: PIDFD_GET_INFO returned PID (%u/%u/%u), CREDS, mask=0x%llx\n",
	       (unsigned int)info.pid, (unsigned int)info.tgid,
	       (unsigned int)info.ppid, (unsigned long long)info.mask);

	/* Unknown mask bits must be ignored and cleared on return. */
	memset(&info, 0, sizeof(info));
	info.mask = (1ULL << 63);
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO with unknown mask bit failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (info.mask & (1ULL << 63)) {
		fprintf(stderr, "FAIL: unknown mask bit was not cleared\n");
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO ignored and cleared unknown mask bit\n");

	return 0;
}

static int test_ver0_compat(int pidfd)
{
	struct pidfd_info_ver0 ver0;
	unsigned long cmd = _IOWR(PIDFS_IOCTL_MAGIC, 11, struct pidfd_info_ver0);

	memset(&ver0, 0, sizeof(ver0));
	if (ioctl(pidfd, cmd, &ver0) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO with VER0 struct size failed: %s\n",
			strerror(errno));
		return 1;
	}
	if ((ver0.mask & (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) !=
	    (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) {
		fprintf(stderr, "FAIL: VER0 response missing PID/CREDS (mask=0x%llx)\n",
			(unsigned long long)ver0.mask);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO accepted PIDFD_INFO_SIZE_VER0 (%u bytes)\n",
	       (unsigned int)PIDFD_INFO_SIZE_VER0);
	return 0;
}

static int test_error_cases(int pidfd)
{
	struct pidfd_info info;
	struct pidfd_info_small small;
	unsigned long small_cmd = _IOWR(PIDFS_IOCTL_MAGIC, 11, struct pidfd_info_small);
	void *bad_ptr;
	int dummy_pipe[2];
	int ret;
	int saved_errno;

	/* EINVAL: NULL pointer argument */
	if (ioctl(pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with NULL pointer returned EINVAL\n");

	/* EFAULT: inaccessible pointer argument */
	bad_ptr = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
		return 1;
	}
	ret = ioctl(pidfd, PIDFD_GET_INFO, bad_ptr);
	saved_errno = errno;
	munmap(bad_ptr, 4096);
	if (ret != -1 || saved_errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE pointer, got ret=%d errno=%d (%s)\n",
			ret, saved_errno, strerror(saved_errno));
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with inaccessible pointer returned EFAULT\n");

	/* ENOTTY: undersized struct (< PIDFD_INFO_SIZE_VER0) */
	memset(&small, 0, sizeof(small));
	if (ioctl(pidfd, small_cmd, &small) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY for undersized struct, got errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with undersized struct returned ENOTTY\n");

	/* ENOTTY: non-pidfd file descriptor */
	if (pipe(dummy_pipe) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		return 1;
	}
	memset(&info, 0, sizeof(info));
	ret = ioctl(dummy_pipe[0], PIDFD_GET_INFO, &info);
	saved_errno = errno;
	close(dummy_pipe[0]);
	close(dummy_pipe[1]);
	if (ret != -1 || saved_errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY on pipe fd, got ret=%d errno=%d (%s)\n",
			ret, saved_errno, strerror(saved_errno));
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO on non-pidfd returned ENOTTY\n");

	return 0;
}

static int test_eremote(int parent_pidfd)
{
	pid_t helper;
	pid_t waited;
	int status = 0;

	fflush(stdout);
	fflush(stderr);
	helper = fork();
	if (helper < 0) {
		fprintf(stderr, "FAIL: fork for EREMOTE test failed: %s\n",
			strerror(errno));
		return 1;
	}

	if (helper == 0) {
		pid_t grandchild;
		int gc_status = 0;
		pid_t gc_w;

		if (unshare(CLONE_NEWPID) != 0)
			_exit(10);

		grandchild = fork();
		if (grandchild < 0)
			_exit(11);

		if (grandchild == 0) {
			struct pidfd_info info;
			int ret;
			int err;

			memset(&info, 0, sizeof(info));
			ret = ioctl(parent_pidfd, PIDFD_GET_INFO, &info);
			err = errno;
			if (ret == -1 && err == EREMOTE)
				_exit(0);
			_exit(err > 0 && err < 200 ? err : 12);
		}

		do {
			gc_w = waitpid(grandchild, &gc_status, 0);
		} while (gc_w == -1 && errno == EINTR);

		if (gc_w == grandchild && WIFEXITED(gc_status))
			_exit(WEXITSTATUS(gc_status));
		_exit(13);
	}

	do {
		waited = waitpid(helper, &status, 0);
	} while (waited == -1 && errno == EINTR);

	if (waited != helper || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EREMOTE child namespace check failed (status=%d)\n",
			WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return 1;
	}

	printf("PASS: PIDFD_GET_INFO from child PID namespace returned EREMOTE\n");
	return 0;
}

static int test_reaped_child(void)
{
	int pfd[2];
	pid_t child;
	pid_t waited;
	int child_pidfd;
	int status = 0;
	char ch = 'x';
	ssize_t wret;
	int saved_errno;
	struct pidfd_info info;

	if (pipe(pfd) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		return 1;
	}

	fflush(stdout);
	fflush(stderr);
	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		close(pfd[0]);
		close(pfd[1]);
		return 1;
	}

	if (child == 0) {
		char buf = 0;
		ssize_t r;

		close(pfd[1]);
		r = read(pfd[0], &buf, 1);
		close(pfd[0]);
		if (r < 0)
			_exit(1);
		_exit(42);
	}

	close(pfd[0]);

	child_pidfd = (int)syscall(SYS_pidfd_open, child, 0);
	if (child_pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(child) failed: %s\n",
			strerror(errno));
		close(pfd[1]);
		do {
			waited = waitpid(child, &status, 0);
		} while (waited == -1 && errno == EINTR);
		return 1;
	}

	wret = write(pfd[1], &ch, 1);
	saved_errno = errno;
	close(pfd[1]);
	if (wret != 1) {
		fprintf(stderr, "FAIL: write to sync pipe failed: %s\n",
			strerror(saved_errno));
		close(child_pidfd);
		do {
			waited = waitpid(child, &status, 0);
		} while (waited == -1 && errno == EINTR);
		return 1;
	}

	do {
		waited = waitpid(child, &status, 0);
	} while (waited == -1 && errno == EINTR);

	if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 42) {
		fprintf(stderr, "FAIL: unexpected child exit status\n");
		close(child_pidfd);
		return 1;
	}

	/* ESRCH: reaped task without PIDFD_INFO_EXIT */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_PID | PIDFD_INFO_CREDS;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != -1 || errno != ESRCH) {
		fprintf(stderr,
			"FAIL: expected ESRCH for reaped task without PIDFD_INFO_EXIT, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(child_pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO on reaped task without PIDFD_INFO_EXIT returned ESRCH\n");

	/* Positive check: reaped task with PIDFD_INFO_EXIT succeeds */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr,
			"FAIL: PIDFD_GET_INFO with PIDFD_INFO_EXIT failed: %s\n",
			strerror(errno));
		close(child_pidfd);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_EXIT) ||
	    (info.mask & PIDFD_INFO_PID) ||
	    (info.mask & PIDFD_INFO_CREDS)) {
		fprintf(stderr,
			"FAIL: unexpected mask for reaped task: 0x%llx\n",
			(unsigned long long)info.mask);
		close(child_pidfd);
		return 1;
	}
	if (!WIFEXITED(info.exit_code) || WEXITSTATUS(info.exit_code) != 42) {
		fprintf(stderr, "FAIL: unexpected exit_code=%d\n", info.exit_code);
		close(child_pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_EXIT returned exit status 42\n");

	close(child_pidfd);
	return 0;
}

int main(void)
{
	int pidfd;
	int rc = 0;

	pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
	if (pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(self) failed: %s\n",
			strerror(errno));
		return 1;
	}

	if (test_live_info(pidfd) != 0)
		rc = 1;
	else if (test_ver0_compat(pidfd) != 0)
		rc = 1;
	else if (test_error_cases(pidfd) != 0)
		rc = 1;
	else if (test_eremote(pidfd) != 0)
		rc = 1;

	close(pidfd);

	if (rc != 0)
		return 1;

	if (test_reaped_child() != 0)
		return 1;

	return 0;
}
