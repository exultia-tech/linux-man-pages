// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/pidfd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PIDFD_SELF_PROCESS
#error "PIDFD_SELF_PROCESS is not defined"
#endif
#ifndef PIDFD_SELF_THREAD_GROUP
#error "PIDFD_SELF_THREAD_GROUP is not defined"
#endif
#ifndef PIDFD_SELF
#error "PIDFD_SELF is not defined"
#endif
#ifndef PIDFD_SELF_THREAD
#error "PIDFD_SELF_THREAD is not defined"
#endif

static volatile sig_atomic_t g_sig_count;
static volatile sig_atomic_t g_sig_num;
static volatile sig_atomic_t g_sig_code;
static volatile sig_atomic_t g_sig_val;
static volatile pid_t g_sig_pid;

static void sigusr1_handler(int sig, siginfo_t *info, void *ucontext)
{
	(void)ucontext;
	g_sig_num = sig;
	if (info != NULL) {
		g_sig_code = info->si_code;
		g_sig_val = info->si_value.sival_int;
		g_sig_pid = info->si_pid;
	}
	g_sig_count++;
}

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
	return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int sys_pidfd_send_signal(int pidfd, int sig, siginfo_t *info,
				 unsigned int flags)
{
	return (int)syscall(__NR_pidfd_send_signal, pidfd, sig, info, flags);
}

static ssize_t sys_process_madvise(int pidfd, const struct iovec *iovec,
				   size_t vlen, int advice, unsigned int flags)
{
	return (ssize_t)syscall(__NR_process_madvise, pidfd, iovec, vlen,
				advice, flags);
}

int main(void)
{
	if (PIDFD_SELF_PROCESS != PIDFD_SELF_THREAD_GROUP) {
		fprintf(stderr, "FAIL: PIDFD_SELF_PROCESS (%d) != PIDFD_SELF_THREAD_GROUP (%d)\n",
			PIDFD_SELF_PROCESS, PIDFD_SELF_THREAD_GROUP);
		return EXIT_FAILURE;
	}
	if (PIDFD_SELF_PROCESS >= 0) {
		fprintf(stderr, "FAIL: PIDFD_SELF_PROCESS (%d) is not negative\n",
			PIDFD_SELF_PROCESS);
		return EXIT_FAILURE;
	}
	if (PIDFD_SELF_PROCESS == PIDFD_SELF) {
		fprintf(stderr, "FAIL: PIDFD_SELF_PROCESS equals PIDFD_SELF\n");
		return EXIT_FAILURE;
	}
	printf("PASS: PIDFD_SELF_PROCESS (%d) is a negative alias for PIDFD_SELF_THREAD_GROUP distinct from PIDFD_SELF (%d)\n",
	       PIDFD_SELF_PROCESS, PIDFD_SELF);

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sigusr1_handler;
	sa.sa_flags = SA_SIGINFO;
	if (sigemptyset(&sa.sa_mask) != 0 || sigaction(SIGUSR1, &sa, NULL) != 0) {
		perror("FAIL: sigaction(SIGUSR1)");
		return EXIT_FAILURE;
	}

	/* Positive path: null signal to PIDFD_SELF_PROCESS */
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, 0) != 0) {
		fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, 0): errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, 0) succeeded\n");

	/* Positive path: real signal delivery with default scope */
	g_sig_count = 0;
	g_sig_num = 0;
	g_sig_pid = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, NULL, 0) != 0) {
		fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, NULL, 0): errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	if (g_sig_count != 1 || g_sig_num != SIGUSR1 || g_sig_pid != getpid()) {
		fprintf(stderr, "FAIL: SIGUSR1 delivery mismatch: count=%d sig=%d pid=%d expected=%d\n",
			(int)g_sig_count, (int)g_sig_num, (int)g_sig_pid, (int)getpid());
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, NULL, 0) delivered SIGUSR1 to self\n");

	/* Positive path: custom siginfo with SI_QUEUE */
	siginfo_t info;
	memset(&info, 0, sizeof(info));
	info.si_signo = SIGUSR1;
	info.si_code = SI_QUEUE;
	info.si_value.sival_int = 0x5a5a;
	g_sig_count = 0;
	g_sig_code = 0;
	g_sig_val = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, &info, 0) != 0) {
		fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, SI_QUEUE, 0): errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	if (g_sig_count != 1 || g_sig_code != SI_QUEUE || g_sig_val != 0x5a5a) {
		fprintf(stderr, "FAIL: SI_QUEUE delivery mismatch: count=%d code=%d val=%#x\n",
			(int)g_sig_count, (int)g_sig_code, (unsigned int)g_sig_val);
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, SI_QUEUE, 0) delivered custom siginfo\n");

	/* Positive path: thread-group leader signaling self with SI_USER */
	memset(&info, 0, sizeof(info));
	info.si_signo = SIGUSR1;
	info.si_code = SI_USER;
	g_sig_count = 0;
	g_sig_code = -1;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, &info, 0) != 0) {
		fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, SI_USER, 0): errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	if (g_sig_count != 1 || g_sig_code != SI_USER) {
		fprintf(stderr, "FAIL: SI_USER delivery mismatch: count=%d code=%d\n",
			(int)g_sig_count, (int)g_sig_code);
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, SI_USER, 0) succeeded for thread-group leader\n");

	/* Positive path: scope override flags */
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, PIDFD_SIGNAL_THREAD) != 0) {
		fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, PIDFD_SIGNAL_THREAD): errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, PIDFD_SIGNAL_THREAD_GROUP) != 0) {
		fprintf(stderr, "FAIL: pidfd_send_signal(PIDFD_SELF_PROCESS, PIDFD_SIGNAL_THREAD_GROUP): errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS) succeeded with PIDFD_SIGNAL_THREAD and PIDFD_SIGNAL_THREAD_GROUP\n");

	/* Negative: EINVAL for unknown flags, multiple scope flags, mismatched si_signo */
	errno = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL, ~0U) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: unknown flags expected EINVAL, got errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, unknown flags) failed with EINVAL\n");

	errno = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL,
				  PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_THREAD_GROUP) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: multiple scope flags expected EINVAL, got errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, multiple scope flags) failed with EINVAL\n");

	memset(&info, 0, sizeof(info));
	info.si_signo = SIGUSR2;
	info.si_code = SI_QUEUE;
	errno = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, &info, 0) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: mismatched si_signo expected EINVAL, got errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, mismatched si_signo) failed with EINVAL\n");

	/* Negative: EFAULT for invalid non-NULL info pointer */
	long page_size_l = sysconf(_SC_PAGESIZE);
	if (page_size_l <= 0) {
		perror("FAIL: sysconf(_SC_PAGESIZE)");
		return EXIT_FAILURE;
	}
	size_t page_size = (size_t)page_size_l;
	void *unreadable = mmap(NULL, page_size, PROT_NONE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (unreadable == MAP_FAILED) {
		perror("FAIL: mmap(PROT_NONE)");
		return EXIT_FAILURE;
	}
	errno = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1,
				  (siginfo_t *)unreadable, 0) != -1 ||
	    errno != EFAULT) {
		int saved = errno;
		munmap(unreadable, page_size);
		fprintf(stderr, "FAIL: invalid info pointer expected EFAULT, got errno=%d (%s)\n",
			saved, strerror(saved));
		return EXIT_FAILURE;
	}
	munmap(unreadable, page_size);
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, invalid info pointer) failed with EFAULT\n");

	/* Negative: EPERM for PIDFD_SIGNAL_PROCESS_GROUP with SI_USER or SI_TKILL */
	memset(&info, 0, sizeof(info));
	info.si_signo = SIGUSR1;
	info.si_code = SI_USER;
	errno = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, &info,
				  PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
	    errno != EPERM) {
		fprintf(stderr, "FAIL: PIDFD_SIGNAL_PROCESS_GROUP with SI_USER expected EPERM, got errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	info.si_code = SI_TKILL;
	errno = 0;
	if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, SIGUSR1, &info,
				  PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
	    errno != EPERM) {
		fprintf(stderr, "FAIL: PIDFD_SIGNAL_PROCESS_GROUP with SI_TKILL expected EPERM, got errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, PIDFD_SIGNAL_PROCESS_GROUP, SI_USER/SI_TKILL) failed with EPERM\n");

	/* Negative: EBADF for unrecognized negative sentinel */
	errno = 0;
	if (sys_pidfd_send_signal(-12345, 0, NULL, 0) != -1 || errno != EBADF) {
		fprintf(stderr, "FAIL: pidfd_send_signal(-12345) expected EBADF, got errno=%d (%s)\n",
			errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(-12345) failed with EBADF\n");

	/* Negative + positive: ESRCH for PIDFD_SIGNAL_PROCESS_GROUP when not pgrp leader, then success */
	fflush(stdout);
	fflush(stderr);
	pid_t child = fork();
	if (child < 0) {
		perror("FAIL: fork(pgrp test)");
		return EXIT_FAILURE;
	}
	if (child == 0) {
		if (getpid() == getpgrp())
			_exit(20);
		errno = 0;
		if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL,
					  PIDFD_SIGNAL_PROCESS_GROUP) != -1 ||
		    errno != ESRCH)
			_exit(21);
		if (setpgid(0, 0) != 0)
			_exit(22);
		if (sys_pidfd_send_signal(PIDFD_SELF_PROCESS, 0, NULL,
					  PIDFD_SIGNAL_PROCESS_GROUP) != 0)
			_exit(23);
		_exit(0);
	}
	int status = 0;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: pgrp child failed (status=%#x, exit=%d)\n",
			(unsigned int)status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_send_signal(PIDFD_SELF_PROCESS, PIDFD_SIGNAL_PROCESS_GROUP) failed with ESRCH when not pgrp leader and succeeded after setpgid(0, 0)\n");

	/* Negative: ESRCH for pidfd_open() on reaped child PID */
	errno = 0;
	int bad_fd = sys_pidfd_open(child, 0);
	if (bad_fd != -1 || errno != ESRCH) {
		int saved = errno;
		if (bad_fd >= 0)
			close(bad_fd);
		fprintf(stderr, "FAIL: pidfd_open(reaped pid) expected ESRCH, got fd=%d errno=%d (%s)\n",
			bad_fd, saved, strerror(saved));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_open(reaped pid) failed with ESRCH\n");

	/* Positive + negative: process_madvise(PIDFD_SELF_PROCESS, ...) */
	void *buf = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED) {
		perror("FAIL: mmap(RW)");
		return EXIT_FAILURE;
	}
	memset(buf, 0x42, page_size);
	struct iovec iov = {
		.iov_base = buf,
		.iov_len = page_size,
	};
	ssize_t advised = sys_process_madvise(PIDFD_SELF_PROCESS, &iov, 1,
					      MADV_WILLNEED, 0);
	if (advised != (ssize_t)page_size) {
		int saved = errno;
		munmap(buf, page_size);
		fprintf(stderr, "FAIL: process_madvise(PIDFD_SELF_PROCESS, MADV_WILLNEED) returned %zd, expected %zu (errno=%d: %s)\n",
			advised, page_size, saved, strerror(saved));
		return EXIT_FAILURE;
	}
	printf("PASS: process_madvise(PIDFD_SELF_PROCESS, MADV_WILLNEED) advised %zd bytes\n",
	       advised);

	errno = 0;
	if (sys_process_madvise(PIDFD_SELF_PROCESS, &iov, 1, -1, 0) != -1 ||
	    errno != EINVAL) {
		int saved = errno;
		munmap(buf, page_size);
		fprintf(stderr, "FAIL: process_madvise(PIDFD_SELF_PROCESS, invalid advice) expected EINVAL, got errno=%d (%s)\n",
			saved, strerror(saved));
		return EXIT_FAILURE;
	}
	printf("PASS: process_madvise(PIDFD_SELF_PROCESS, invalid advice) failed with EINVAL\n");

	errno = 0;
	if (sys_process_madvise(-12345, &iov, 1, MADV_WILLNEED, 0) != -1 ||
	    errno != EBADF) {
		int saved = errno;
		munmap(buf, page_size);
		fprintf(stderr, "FAIL: process_madvise(-12345) expected EBADF, got errno=%d (%s)\n",
			saved, strerror(saved));
		return EXIT_FAILURE;
	}
	printf("PASS: process_madvise(-12345) failed with EBADF\n");
	munmap(buf, page_size);

	/* Negative: pidfd_open() rejects PIDFD_SELF_PROCESS and invalid flags with EINVAL */
	errno = 0;
	bad_fd = sys_pidfd_open(PIDFD_SELF_PROCESS, 0);
	if (bad_fd != -1 || errno != EINVAL) {
		int saved = errno;
		if (bad_fd >= 0)
			close(bad_fd);
		fprintf(stderr, "FAIL: pidfd_open(PIDFD_SELF_PROCESS, 0) expected EINVAL, got fd=%d errno=%d (%s)\n",
			bad_fd, saved, strerror(saved));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_open(PIDFD_SELF_PROCESS, 0) failed with EINVAL\n");

	errno = 0;
	bad_fd = sys_pidfd_open(getpid(), ~0U);
	if (bad_fd != -1 || errno != EINVAL) {
		int saved = errno;
		if (bad_fd >= 0)
			close(bad_fd);
		fprintf(stderr, "FAIL: pidfd_open(getpid(), ~0U) expected EINVAL, got fd=%d errno=%d (%s)\n",
			bad_fd, saved, strerror(saved));
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_open(getpid(), invalid flags) failed with EINVAL\n");

	/* Negative: pidfd_open() fails with EMFILE when RLIMIT_NOFILE is reached */
	fflush(stdout);
	fflush(stderr);
	child = fork();
	if (child < 0) {
		perror("FAIL: fork(EMFILE test)");
		return EXIT_FAILURE;
	}
	if (child == 0) {
		struct rlimit rl;
		if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
			_exit(30);
		if (rl.rlim_max >= 4)
			rl.rlim_cur = 4;
		else
			rl.rlim_cur = rl.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
			_exit(31);

		int opened[8];
		int n_opened = 0;
		int got_emfile = 0;
		for (int i = 0; i < 8; i++) {
			errno = 0;
			int fd = sys_pidfd_open(getpid(), 0);
			if (fd >= 0) {
				opened[n_opened++] = fd;
			} else if (errno == EMFILE) {
				got_emfile = 1;
				break;
			} else {
				break;
			}
		}
		for (int i = 0; i < n_opened; i++)
			close(opened[i]);
		_exit(got_emfile ? 0 : 32);
	}
	status = 0;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EMFILE child failed (status=%#x, exit=%d)\n",
			(unsigned int)status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return EXIT_FAILURE;
	}
	printf("PASS: pidfd_open() failed with EMFILE when RLIMIT_NOFILE reached\n");

	return EXIT_SUCCESS;
}
