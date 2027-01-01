// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/pidfd.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(PIDFD_INFO_SIZE_VER0 == 64, "PIDFD_INFO_SIZE_VER0 must be 64");
_Static_assert(offsetof(struct pidfd_info, exit_code) +
               sizeof(((struct pidfd_info *)0)->exit_code) ==
               (size_t)PIDFD_INFO_SIZE_VER0,
               "struct pidfd_info VER0 layout mismatch");

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
	return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int test_ver0_basic_and_truncation(int self_pidfd, unsigned long cmd_ver0)
{
	struct pidfd_info info;
	struct pidfd_info full_info;

	memset(&info, 0, sizeof(info));
	if (ioctl(self_pidfd, cmd_ver0, &info) != 0) {
		fprintf(stderr, "FAIL: basic VER0 ioctl failed: %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	if (!(info.mask & PIDFD_INFO_PID) || !(info.mask & PIDFD_INFO_CREDS)) {
		fprintf(stderr, "FAIL: VER0 mask missing PID/CREDS: %#llx\n",
			(unsigned long long)info.mask);
		return -1;
	}

	if (info.pid != (uint32_t)getpid() ||
	    info.tgid != (uint32_t)getpid() ||
	    info.ppid != (uint32_t)getppid()) {
		fprintf(stderr, "FAIL: VER0 pid/tgid/ppid mismatch: %u/%u/%u\n",
			(unsigned int)info.pid, (unsigned int)info.tgid,
			(unsigned int)info.ppid);
		return -1;
	}

	if (info.ruid != (uint32_t)getuid() ||
	    info.euid != (uint32_t)geteuid() ||
	    info.rgid != (uint32_t)getgid() ||
	    info.egid != (uint32_t)getegid()) {
		fprintf(stderr, "FAIL: VER0 creds mismatch\n");
		return -1;
	}

	printf("PASS: PIDFD_INFO_SIZE_VER0 (%u bytes) basic PID/CREDS retrieval succeeded (mask=%#llx)\n",
	       (unsigned int)PIDFD_INFO_SIZE_VER0,
	       (unsigned long long)info.mask);

	/* Request fields that do not fit in PIDFD_INFO_SIZE_VER0 */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
	info.coredump_mask = 0xdeadbeefU;
	info.coredump_signal = 0xdeadbeefU;
	info.coredump_code = 0xdeadbeefU;
	info.supported_mask = 0xdeadbeefdeadbeefULL;

	if (ioctl(self_pidfd, cmd_ver0, &info) != 0) {
		fprintf(stderr, "FAIL: VER0 truncation ioctl failed: %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	if (!(info.mask & PIDFD_INFO_PID) || !(info.mask & PIDFD_INFO_CREDS)) {
		fprintf(stderr, "FAIL: VER0 truncation mask missing base fields: %#llx\n",
			(unsigned long long)info.mask);
		return -1;
	}

	if (info.mask & (PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL |
			 PIDFD_INFO_COREDUMP_CODE | PIDFD_INFO_SUPPORTED_MASK)) {
		fprintf(stderr, "FAIL: VER0 reported fields beyond 64 bytes: %#llx\n",
			(unsigned long long)info.mask);
		return -1;
	}

	if (info.coredump_mask != 0xdeadbeefU ||
	    info.coredump_signal != 0xdeadbeefU ||
	    info.coredump_code != 0xdeadbeefU ||
	    info.supported_mask != 0xdeadbeefdeadbeefULL) {
		fprintf(stderr, "FAIL: VER0 overwrote memory past PIDFD_INFO_SIZE_VER0\n");
		return -1;
	}

	/* Verify full PIDFD_GET_INFO returns supported_mask for contrast */
	memset(&full_info, 0, sizeof(full_info));
	full_info.mask = PIDFD_INFO_SUPPORTED_MASK;
	if (ioctl(self_pidfd, PIDFD_GET_INFO, &full_info) != 0) {
		fprintf(stderr, "FAIL: full PIDFD_GET_INFO failed: %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	if (!(full_info.mask & PIDFD_INFO_SUPPORTED_MASK) ||
	    full_info.supported_mask == 0) {
		fprintf(stderr, "FAIL: full PIDFD_GET_INFO did not return supported_mask\n");
		return -1;
	}

	printf("PASS: PIDFD_INFO_SIZE_VER0 clears non-fitting mask bits and leaves trailing bytes untouched\n");
	return 0;
}

static int test_ver0_reaped_esrch_and_exit(unsigned long cmd_ver0)
{
	int pfd[2];
	int child_pidfd;
	int pidfd_errno;
	int status = 0;
	int exit_code_val;
	int ret = -1;
	pid_t child;
	struct pidfd_info info;

	if (pipe(pfd) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	fflush(stdout);
	fflush(stderr);
	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork failed: %d (%s)\n",
			errno, strerror(errno));
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}

	if (child == 0) {
		char buf = 0;
		ssize_t n;

		close(pfd[1]);
		n = read(pfd[0], &buf, 1);
		(void)n;
		close(pfd[0]);
		_exit(42);
	}

	close(pfd[0]);
	child_pidfd = sys_pidfd_open(child, 0);
	pidfd_errno = errno;
	close(pfd[1]);

	if (waitpid(child, &status, 0) != child ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 42) {
		fprintf(stderr, "FAIL: waitpid on child failed\n");
		if (child_pidfd >= 0)
			close(child_pidfd);
		return -1;
	}

	if (child_pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open on child failed: %d (%s)\n",
			pidfd_errno, strerror(pidfd_errno));
		return -1;
	}

	/* Reaped task without PIDFD_INFO_EXIT -> ESRCH */
	memset(&info, 0, sizeof(info));
	if (ioctl(child_pidfd, cmd_ver0, &info) != -1 || errno != ESRCH) {
		fprintf(stderr, "FAIL: expected ESRCH on reaped task, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto out;
	}
	printf("PASS: ESRCH returned for PIDFD_INFO_SIZE_VER0 on reaped task without PIDFD_INFO_EXIT\n");

	/* Reaped task with PIDFD_INFO_EXIT fits within PIDFD_INFO_SIZE_VER0 */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT;
	if (ioctl(child_pidfd, cmd_ver0, &info) != 0) {
		fprintf(stderr, "FAIL: VER0 PIDFD_INFO_EXIT failed: %d (%s)\n",
			errno, strerror(errno));
		goto out;
	}

	exit_code_val = info.exit_code;
	if (!(info.mask & PIDFD_INFO_EXIT) || (info.mask & PIDFD_INFO_PID) ||
	    !WIFEXITED(exit_code_val) || WEXITSTATUS(exit_code_val) != 42) {
		fprintf(stderr, "FAIL: VER0 PIDFD_INFO_EXIT mismatch (mask=%#llx exit_code=%d)\n",
			(unsigned long long)info.mask, exit_code_val);
		goto out;
	}
	printf("PASS: PIDFD_INFO_SIZE_VER0 retrieved PIDFD_INFO_EXIT status (42) for reaped task\n");

	ret = 0;
out:
	close(child_pidfd);
	return ret;
}

static int test_ver0_enotty(int self_pidfd, unsigned long cmd_ver0)
{
	struct pidfd_info info;
	unsigned long cmd_under;
	unsigned long cmd_zero;
	int pfd[2];
	int rc;
	int saved_errno;

	cmd_under = _IOC(_IOC_DIR(PIDFD_GET_INFO),
			 _IOC_TYPE(PIDFD_GET_INFO),
			 _IOC_NR(PIDFD_GET_INFO),
			 PIDFD_INFO_SIZE_VER0 - 1);
	cmd_zero = _IOC(_IOC_DIR(PIDFD_GET_INFO),
			_IOC_TYPE(PIDFD_GET_INFO),
			_IOC_NR(PIDFD_GET_INFO),
			0);

	memset(&info, 0, sizeof(info));
	if (ioctl(self_pidfd, cmd_under, &info) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY for size VER0-1, got errno=%d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	memset(&info, 0, sizeof(info));
	if (ioctl(self_pidfd, cmd_zero, &info) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY for size 0, got errno=%d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	if (pipe(pfd) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	memset(&info, 0, sizeof(info));
	rc = ioctl(pfd[0], cmd_ver0, &info);
	saved_errno = errno;
	close(pfd[0]);
	close(pfd[1]);

	if (rc != -1 || saved_errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY on non-pidfd, got rc=%d errno=%d (%s)\n",
			rc, saved_errno, strerror(saved_errno));
		return -1;
	}

	printf("PASS: ENOTTY returned for undersized (< PIDFD_INFO_SIZE_VER0) ioctl and non-pidfd\n");
	return 0;
}

static int test_ver0_einval_and_efault(int self_pidfd, unsigned long cmd_ver0)
{
	void *bad;
	int rc;
	int saved_errno;

	if (ioctl(self_pidfd, cmd_ver0, NULL) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n",
			errno, strerror(errno));
		return -1;
	}
	printf("PASS: EINVAL returned for PIDFD_INFO_SIZE_VER0 with NULL argument\n");

	bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap PROT_NONE failed: %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	rc = ioctl(self_pidfd, cmd_ver0, bad);
	saved_errno = errno;
	munmap(bad, 4096);

	if (rc != -1 || saved_errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE arg, got rc=%d errno=%d (%s)\n",
			rc, saved_errno, strerror(saved_errno));
		return -1;
	}
	printf("PASS: EFAULT returned for PIDFD_INFO_SIZE_VER0 with inaccessible pointer\n");
	return 0;
}

static int test_ver0_eremote(int self_pidfd, unsigned long cmd_ver0)
{
	pid_t mid;
	int status = 0;

	fflush(stdout);
	fflush(stderr);
	mid = fork();
	if (mid < 0) {
		fprintf(stderr, "FAIL: fork for EREMOTE failed: %d (%s)\n",
			errno, strerror(errno));
		return -1;
	}

	if (mid == 0) {
		pid_t gc;
		int gc_status = 0;

		if (unshare(CLONE_NEWPID) != 0) {
			close(self_pidfd);
			_exit(2);
		}

		gc = fork();
		if (gc < 0) {
			close(self_pidfd);
			_exit(3);
		}

		if (gc == 0) {
			struct pidfd_info info;
			int rc;
			int err;

			memset(&info, 0, sizeof(info));
			rc = ioctl(self_pidfd, cmd_ver0, &info);
			err = errno;
			close(self_pidfd);
			if (rc == -1 && err == EREMOTE)
				_exit(0);
			_exit(4);
		}

		close(self_pidfd);
		if (waitpid(gc, &gc_status, 0) != gc || !WIFEXITED(gc_status))
			_exit(5);
		_exit(WEXITSTATUS(gc_status));
	}

	if (waitpid(mid, &status, 0) != mid ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EREMOTE child failed (status=%d)\n", status);
		return -1;
	}

	printf("PASS: EREMOTE returned for PIDFD_INFO_SIZE_VER0 outside caller PID namespace\n");
	return 0;
}

int main(void)
{
	unsigned long cmd_ver0;
	int self_pidfd;
	int ret = EXIT_FAILURE;

	cmd_ver0 = _IOC(_IOC_DIR(PIDFD_GET_INFO),
			_IOC_TYPE(PIDFD_GET_INFO),
			_IOC_NR(PIDFD_GET_INFO),
			PIDFD_INFO_SIZE_VER0);

	if (_IOC_SIZE(cmd_ver0) != (unsigned long)PIDFD_INFO_SIZE_VER0) {
		fprintf(stderr, "FAIL: _IOC_SIZE(cmd_ver0)=%u != %u\n",
			(unsigned int)_IOC_SIZE(cmd_ver0),
			(unsigned int)PIDFD_INFO_SIZE_VER0);
		return EXIT_FAILURE;
	}

	self_pidfd = sys_pidfd_open(getpid(), 0);
	if (self_pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(self) failed: %d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}

	if (test_ver0_basic_and_truncation(self_pidfd, cmd_ver0) != 0)
		goto out;
	if (test_ver0_reaped_esrch_and_exit(cmd_ver0) != 0)
		goto out;
	if (test_ver0_enotty(self_pidfd, cmd_ver0) != 0)
		goto out;
	if (test_ver0_einval_and_efault(self_pidfd, cmd_ver0) != 0)
		goto out;
	if (test_ver0_eremote(self_pidfd, cmd_ver0) != 0)
		goto out;

	printf("PASS: all PIDFD_INFO_SIZE_VER0 checks passed\n");
	ret = EXIT_SUCCESS;
out:
	close(self_pidfd);
	return ret;
}
