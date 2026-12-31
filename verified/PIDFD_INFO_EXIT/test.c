// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/pidfd.h>

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
	return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int test_exit_normal(void)
{
	int go_pipe[2];
	pid_t child;
	int pidfd;
	struct pidfd_info info;
	siginfo_t si;
	int wstatus = 0;
	uint64_t live_cgroupid = 0;
	int had_live_cgroupid = 0;
	char ch = 'x';
	ssize_t n;
	int exit_code;

	if (pipe(go_pipe) != 0) {
		fprintf(stderr, "FAIL: pipe() failed: %s\n", strerror(errno));
		return 1;
	}

	fflush(stdout);
	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork() failed: %s\n", strerror(errno));
		close(go_pipe[0]);
		close(go_pipe[1]);
		return 1;
	}

	if (child == 0) {
		char buf;

		close(go_pipe[1]);
		if (read(go_pipe[0], &buf, 1) < 0) {
			close(go_pipe[0]);
			_exit(99);
		}
		close(go_pipe[0]);
		_exit(42);
	}

	close(go_pipe[0]);

	pidfd = sys_pidfd_open(child, 0);
	if (pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(%d) failed: %s\n",
			(int)child, strerror(errno));
		close(go_pipe[1]);
		(void)waitpid(child, &wstatus, 0);
		return 1;
	}

	/* 1. While child is alive, PIDFD_INFO_EXIT must not be set in returned mask. */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO on live child failed: %s\n",
			strerror(errno));
		goto stop_child;
	}
	if ((info.mask & PIDFD_INFO_PID) == 0 ||
	    (info.mask & PIDFD_INFO_CREDS) == 0) {
		fprintf(stderr, "FAIL: live child missing PID/CREDS in mask 0x%llx\n",
			(unsigned long long)info.mask);
		goto stop_child;
	}
	if ((info.mask & PIDFD_INFO_EXIT) != 0) {
		fprintf(stderr, "FAIL: live child unexpectedly returned PIDFD_INFO_EXIT\n");
		goto stop_child;
	}
	if ((info.mask & PIDFD_INFO_CGROUPID) != 0) {
		live_cgroupid = info.cgroupid;
		had_live_cgroupid = 1;
	}
	printf("PASS: live child PIDFD_GET_INFO omits PIDFD_INFO_EXIT (pid=%u)\n",
	       (unsigned int)info.pid);

	/* Release child so it exits normally with status 42. */
	n = write(go_pipe[1], &ch, 1);
	close(go_pipe[1]);
	if (n != 1) {
		fprintf(stderr, "FAIL: write(go_pipe) failed\n");
		goto reap_and_close;
	}

	/* 2. Wait for child to become a zombie without reaping it. */
	memset(&si, 0, sizeof(si));
	if (waitid(P_PID, (id_t)child, &si, WEXITED | WNOWAIT) != 0) {
		fprintf(stderr, "FAIL: waitid(WNOWAIT) failed: %s\n", strerror(errno));
		goto reap_and_close;
	}

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO on zombie child failed: %s\n",
			strerror(errno));
		goto reap_and_close;
	}
	if ((info.mask & PIDFD_INFO_CREDS) == 0) {
		fprintf(stderr, "FAIL: zombie child missing PIDFD_INFO_CREDS\n");
		goto reap_and_close;
	}
	if ((info.mask & PIDFD_INFO_EXIT) != 0) {
		fprintf(stderr, "FAIL: unreaped zombie unexpectedly returned PIDFD_INFO_EXIT\n");
		goto reap_and_close;
	}
	printf("PASS: unreaped zombie PIDFD_GET_INFO omits PIDFD_INFO_EXIT\n");

	/* 3. Reap the child. */
	if (waitpid(child, &wstatus, 0) != child) {
		fprintf(stderr, "FAIL: waitpid() failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}

	/* 4. After reaping, PIDFD_GET_INFO without PIDFD_INFO_EXIT must fail with ESRCH. */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != -1 || errno != ESRCH) {
		fprintf(stderr,
			"FAIL: expected ESRCH on reaped child without PIDFD_INFO_EXIT, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pidfd);
		return 1;
	}
	printf("PASS: reaped child PIDFD_GET_INFO without PIDFD_INFO_EXIT returned ESRCH\n");

	/* 5. After reaping, PIDFD_GET_INFO with PIDFD_INFO_EXIT must succeed. */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO with PIDFD_INFO_EXIT failed: %s\n",
			strerror(errno));
		close(pidfd);
		return 1;
	}
	if ((info.mask & PIDFD_INFO_EXIT) == 0) {
		fprintf(stderr, "FAIL: reaped child did not set PIDFD_INFO_EXIT in mask 0x%llx\n",
			(unsigned long long)info.mask);
		close(pidfd);
		return 1;
	}
	if ((info.mask & (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) != 0) {
		fprintf(stderr, "FAIL: reaped child unexpectedly set PID/CREDS in mask 0x%llx\n",
			(unsigned long long)info.mask);
		close(pidfd);
		return 1;
	}
	exit_code = (int)info.exit_code;
	if (!WIFEXITED(exit_code) || WEXITSTATUS(exit_code) != 42) {
		fprintf(stderr, "FAIL: unexpected exit_code 0x%x (expected normal exit 42)\n",
			(unsigned int)info.exit_code);
		close(pidfd);
		return 1;
	}
	if (had_live_cgroupid) {
		if ((info.mask & PIDFD_INFO_CGROUPID) == 0 ||
		    info.cgroupid != live_cgroupid) {
			fprintf(stderr,
				"FAIL: reaped cgroupid mismatch (live=%llu, reaped=%llu, mask=0x%llx)\n",
				(unsigned long long)live_cgroupid,
				(unsigned long long)info.cgroupid,
				(unsigned long long)info.mask);
			close(pidfd);
			return 1;
		}
	}
	printf("PASS: reaped child PIDFD_INFO_EXIT returned WIFEXITED status 42 (cgroupid=%llu)\n",
	       (unsigned long long)info.cgroupid);

	close(pidfd);
	return 0;

stop_child:
	close(go_pipe[1]);
reap_and_close:
	close(pidfd);
	(void)waitpid(child, &wstatus, 0);
	return 1;
}

static int test_exit_signaled(void)
{
	pid_t child;
	int pidfd;
	int wstatus = 0;
	struct pollfd pfd;
	struct pidfd_info info;
	int ret;
	int exit_code;

	fflush(stdout);
	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork() failed: %s\n", strerror(errno));
		return 1;
	}

	if (child == 0) {
		for (;;)
			pause();
	}

	pidfd = sys_pidfd_open(child, 0);
	if (pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(%d) failed: %s\n",
			(int)child, strerror(errno));
		(void)kill(child, SIGKILL);
		(void)waitpid(child, &wstatus, 0);
		return 1;
	}

	if (kill(child, SIGKILL) != 0) {
		fprintf(stderr, "FAIL: kill(SIGKILL) failed: %s\n", strerror(errno));
		close(pidfd);
		(void)waitpid(child, &wstatus, 0);
		return 1;
	}

	if (waitpid(child, &wstatus, 0) != child) {
		fprintf(stderr, "FAIL: waitpid() failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}

	memset(&pfd, 0, sizeof(pfd));
	pfd.fd = pidfd;
	pfd.events = POLLIN;
	ret = poll(&pfd, 1, 5000);
	if (ret != 1 || (pfd.revents & POLLIN) == 0 || (pfd.revents & POLLHUP) == 0) {
		fprintf(stderr, "FAIL: poll on reaped pidfd returned ret=%d revents=0x%x\n",
			ret, (int)pfd.revents);
		close(pidfd);
		return 1;
	}

	memset(&info, 0, sizeof(info));
	info.mask = 0;
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != -1 || errno != ESRCH) {
		fprintf(stderr,
			"FAIL: expected ESRCH on SIGKILL reaped child without PIDFD_INFO_EXIT, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pidfd);
		return 1;
	}
	printf("PASS: SIGKILL reaped child without PIDFD_INFO_EXIT returned ESRCH\n");

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO with PIDFD_INFO_EXIT on SIGKILL child failed: %s\n",
			strerror(errno));
		close(pidfd);
		return 1;
	}
	if ((info.mask & PIDFD_INFO_EXIT) == 0) {
		fprintf(stderr, "FAIL: SIGKILL reaped child did not set PIDFD_INFO_EXIT\n");
		close(pidfd);
		return 1;
	}
	if ((info.mask & (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) != 0) {
		fprintf(stderr, "FAIL: SIGKILL reaped child unexpectedly set PID/CREDS\n");
		close(pidfd);
		return 1;
	}
	exit_code = (int)info.exit_code;
	if (!WIFSIGNALED(exit_code) || WTERMSIG(exit_code) != SIGKILL) {
		fprintf(stderr, "FAIL: unexpected exit_code 0x%x (expected SIGKILL)\n",
			(unsigned int)info.exit_code);
		close(pidfd);
		return 1;
	}
	printf("PASS: reaped SIGKILL child PIDFD_INFO_EXIT returned WIFSIGNALED SIGKILL\n");

	close(pidfd);
	return 0;
}

static int test_error_cases(void)
{
	int pidfd;
	long page_size;
	void *bad_ptr;
	struct {
		__u64 mask;
	} small_info = { .mask = PIDFD_INFO_EXIT };
	unsigned long small_cmd;
	pid_t mid;
	int wstatus = 0;

	pidfd = sys_pidfd_open(getpid(), 0);
	if (pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(self) failed: %s\n", strerror(errno));
		return 1;
	}

	/* EINVAL: NULL argument */
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with NULL arg returned EINVAL\n");

	/* EFAULT: unreadable user pointer */
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0)
		page_size = 4096;
	bad_ptr = mmap(NULL, (size_t)page_size, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, bad_ptr) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE arg, got errno=%d (%s)\n",
			errno, strerror(errno));
		munmap(bad_ptr, (size_t)page_size);
		close(pidfd);
		return 1;
	}
	munmap(bad_ptr, (size_t)page_size);
	printf("PASS: PIDFD_GET_INFO with PROT_NONE arg returned EFAULT\n");

	/* ENOTTY: undersized ioctl command (< PIDFD_INFO_SIZE_VER0) */
	small_cmd = _IOC(_IOC_DIR(PIDFD_GET_INFO),
			 _IOC_TYPE(PIDFD_GET_INFO),
			 _IOC_NR(PIDFD_GET_INFO),
			 sizeof(small_info));
	errno = 0;
	if (ioctl(pidfd, small_cmd, &small_info) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY for undersized cmd, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pidfd);
		return 1;
	}
	printf("PASS: undersized PIDFD_GET_INFO command returned ENOTTY\n");

	/* EREMOTE: target task outside caller's PID namespace hierarchy */
	fflush(stdout);
	mid = fork();
	if (mid < 0) {
		fprintf(stderr, "FAIL: fork(mid) failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	if (mid == 0) {
		pid_t inner;
		int inner_status = 0;

		if (unshare(CLONE_NEWPID) != 0) {
			fprintf(stderr, "FAIL: unshare(CLONE_NEWPID) failed: %s\n",
				strerror(errno));
			close(pidfd);
			_exit(1);
		}
		fflush(stdout);
		inner = fork();
		if (inner < 0) {
			fprintf(stderr, "FAIL: fork(inner) failed: %s\n", strerror(errno));
			close(pidfd);
			_exit(1);
		}
		if (inner == 0) {
			struct pidfd_info info;

			memset(&info, 0, sizeof(info));
			info.mask = PIDFD_INFO_EXIT;
			errno = 0;
			if (ioctl(pidfd, PIDFD_GET_INFO, &info) != -1 || errno != EREMOTE) {
				fprintf(stderr,
					"FAIL: expected EREMOTE across PID ns, got errno=%d (%s)\n",
					errno, strerror(errno));
				close(pidfd);
				_exit(1);
			}
			close(pidfd);
			_exit(0);
		}
		close(pidfd);
		if (waitpid(inner, &inner_status, 0) != inner ||
		    !WIFEXITED(inner_status) || WEXITSTATUS(inner_status) != 0)
			_exit(1);
		_exit(0);
	}

	close(pidfd);
	if (waitpid(mid, &wstatus, 0) != mid ||
	    !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
		fprintf(stderr, "FAIL: cross-PID-namespace EREMOTE test failed\n");
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO across PID namespace returned EREMOTE\n");

	return 0;
}

int main(void)
{
	if (test_exit_normal() != 0)
		return EXIT_FAILURE;
	if (test_exit_signaled() != 0)
		return EXIT_FAILURE;
	if (test_error_cases() != 0)
		return EXIT_FAILURE;

	printf("PASS: all PIDFD_INFO_EXIT tests passed\n");
	return EXIT_SUCCESS;
}
