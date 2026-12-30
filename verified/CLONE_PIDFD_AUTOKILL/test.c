// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct cap_header {
	uint32_t version;
	int pid;
};

struct cap_data {
	uint32_t effective;
	uint32_t permitted;
	uint32_t inheritable;
};

static pid_t sys_clone3(struct clone_args *args, size_t size)
{
	return (pid_t)syscall(SYS_clone3, args, size);
}

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
	return (int)syscall(SYS_pidfd_open, pid, flags);
}

static void sleep_ms(long ms)
{
	struct timespec ts;

	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	nanosleep(&ts, NULL);
}

static int drop_all_caps(void)
{
	struct cap_header hdr = { .version = 0x20080522U, .pid = 0 };
	struct cap_data data[2];

	memset(data, 0, sizeof(data));
	return (int)syscall(SYS_capset, &hdr, data);
}

static int assert_alive(int watch_fd, pid_t pid)
{
	struct pollfd pfd = {
		.fd = watch_fd,
		.events = POLLIN,
	};
	int ret;

	do {
		ret = poll(&pfd, 1, 100);
	} while (ret < 0 && errno == EINTR);
	if (ret != 0) {
		fprintf(stderr, "FAIL: child pid=%ld exited unexpectedly (ret=%d revents=0x%x errno=%d)\n",
			(long)pid, ret, pfd.revents, errno);
		return -1;
	}
	if (kill(pid, 0) != 0) {
		fprintf(stderr, "FAIL: kill(pid=%ld, 0) failed: %s\n",
			(long)pid, strerror(errno));
		return -1;
	}
	return 0;
}

static int wait_for_exit_and_reap(int watch_fd, pid_t pid)
{
	struct pollfd pfd = {
		.fd = watch_fd,
		.events = POLLIN,
	};
	int ret;
	int i;

	do {
		ret = poll(&pfd, 1, 5000);
	} while (ret < 0 && errno == EINTR);
	if (ret != 1 || !(pfd.revents & POLLIN)) {
		fprintf(stderr, "FAIL: expected POLLIN on watch_fd for pid=%ld (ret=%d revents=0x%x errno=%d)\n",
			(long)pid, ret, pfd.revents, errno);
		return -1;
	}

	for (i = 0; i < 50; i++) {
		pid_t wret = waitpid(pid, NULL, WNOHANG);
		int werr = errno;
		int kret = kill(pid, 0);
		int kerr = errno;

		if (wret == -1 && werr == ECHILD && kret == -1 && kerr == ESRCH)
			return 0;
		sleep_ms(10);
	}

	fprintf(stderr, "FAIL: child pid=%ld still present or not autoreaped\n", (long)pid);
	return -1;
}

static int test_einval_flags(void)
{
	int pidfd = -1;
	struct clone_args args;
	pid_t pid;

	/* Missing CLONE_PIDFD */
	memset(&args, 0, sizeof(args));
	args.flags = CLONE_AUTOREAP | CLONE_PIDFD_AUTOKILL;
	pid = sys_clone3(&args, sizeof(args));
	if (pid != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: missing CLONE_PIDFD expected EINVAL, got pid=%ld errno=%d\n",
			(long)pid, errno);
		return -1;
	}

	/* Missing CLONE_AUTOREAP */
	memset(&args, 0, sizeof(args));
	args.flags = CLONE_PIDFD | CLONE_PIDFD_AUTOKILL;
	args.pidfd = (uint64_t)(uintptr_t)&pidfd;
	pid = sys_clone3(&args, sizeof(args));
	if (pid != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: missing CLONE_AUTOREAP expected EINVAL, got pid=%ld errno=%d\n",
			(long)pid, errno);
		return -1;
	}

	/* Rejected with CLONE_THREAD */
	memset(&args, 0, sizeof(args));
	args.flags = CLONE_PIDFD | CLONE_AUTOREAP | CLONE_PIDFD_AUTOKILL |
		     CLONE_THREAD | CLONE_SIGHAND | CLONE_VM;
	args.pidfd = (uint64_t)(uintptr_t)&pidfd;
	pid = sys_clone3(&args, sizeof(args));
	if (pid != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: CLONE_THREAD expected EINVAL, got pid=%ld errno=%d\n",
			(long)pid, errno);
		return -1;
	}

	printf("PASS: CLONE_PIDFD_AUTOKILL EINVAL flag validation\n");
	return 0;
}

static int test_basic_autokill_and_pidfd_open(void)
{
	int pidfd = -1;
	int watch_fd = -1;
	int extra_fd = -1;
	struct clone_args args;
	pid_t pid;

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_PIDFD | CLONE_AUTOREAP | CLONE_PIDFD_AUTOKILL;
	args.pidfd = (uint64_t)(uintptr_t)&pidfd;

	pid = sys_clone3(&args, sizeof(args));
	if (pid < 0) {
		fprintf(stderr, "FAIL: privileged clone3(CLONE_PIDFD_AUTOKILL) failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (pid == 0) {
		for (;;)
			pause();
	}

	watch_fd = sys_pidfd_open(pid, 0);
	if (watch_fd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(watch_fd) failed: %s\n", strerror(errno));
		close(pidfd);
		return -1;
	}
	extra_fd = sys_pidfd_open(pid, 0);
	if (extra_fd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(extra_fd) failed: %s\n", strerror(errno));
		close(watch_fd);
		close(pidfd);
		return -1;
	}

	/* Closing a pidfd_open() fd must not trigger autokill. */
	close(extra_fd);
	if (assert_alive(watch_fd, pid) != 0) {
		close(watch_fd);
		close(pidfd);
		return -1;
	}

	/* Closing the clone3() pidfd must kill the child even with watch_fd open. */
	close(pidfd);
	if (wait_for_exit_and_reap(watch_fd, pid) != 0) {
		close(watch_fd);
		return -1;
	}
	close(watch_fd);

	printf("PASS: CLONE_PIDFD_AUTOKILL kills child on clone3 pidfd close and ignores pidfd_open fds\n");
	return 0;
}

static int test_dup_extends_lifetime(void)
{
	int pidfd = -1;
	int dup_fd = -1;
	int watch_fd = -1;
	struct clone_args args;
	pid_t pid;

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_PIDFD | CLONE_AUTOREAP | CLONE_PIDFD_AUTOKILL | CLONE_NNP;
	args.pidfd = (uint64_t)(uintptr_t)&pidfd;

	pid = sys_clone3(&args, sizeof(args));
	if (pid < 0) {
		fprintf(stderr, "FAIL: clone3(CLONE_PIDFD_AUTOKILL | CLONE_NNP) failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (pid == 0) {
		for (;;)
			pause();
	}

	dup_fd = dup(pidfd);
	if (dup_fd < 0) {
		fprintf(stderr, "FAIL: dup(pidfd) failed: %s\n", strerror(errno));
		close(pidfd);
		return -1;
	}
	watch_fd = sys_pidfd_open(pid, 0);
	if (watch_fd < 0) {
		fprintf(stderr, "FAIL: pidfd_open failed: %s\n", strerror(errno));
		close(dup_fd);
		close(pidfd);
		return -1;
	}

	/* Closing original fd while dup_fd stays open must keep child alive. */
	close(pidfd);
	if (assert_alive(watch_fd, pid) != 0) {
		close(watch_fd);
		close(dup_fd);
		return -1;
	}

	/* Closing last reference must kill and autoreap the child. */
	close(dup_fd);
	if (wait_for_exit_and_reap(watch_fd, pid) != 0) {
		close(watch_fd);
		return -1;
	}
	close(watch_fd);

	printf("PASS: CLONE_PIDFD_AUTOKILL dup() extends child lifetime until last close\n");
	return 0;
}

static int test_privilege_model(void)
{
	pid_t helper;
	int status = 0;

	helper = fork();
	if (helper < 0) {
		fprintf(stderr, "FAIL: fork() failed: %s\n", strerror(errno));
		return -1;
	}
	if (helper == 0) {
		int pidfd = -1;
		int watch_fd = -1;
		struct clone_args args;
		pid_t gc;

		if (drop_all_caps() != 0) {
			fprintf(stderr, "FAIL: capset drop_all_caps failed: %s\n", strerror(errno));
			_exit(1);
		}

		/* Without CAP_SYS_ADMIN and without CLONE_NNP -> EPERM */
		memset(&args, 0, sizeof(args));
		args.flags = CLONE_PIDFD | CLONE_AUTOREAP | CLONE_PIDFD_AUTOKILL;
		args.pidfd = (uint64_t)(uintptr_t)&pidfd;
		gc = sys_clone3(&args, sizeof(args));
		if (gc != -1 || errno != EPERM) {
			fprintf(stderr, "FAIL: unprivileged without CLONE_NNP expected EPERM, got pid=%ld errno=%d\n",
				(long)gc, errno);
			_exit(2);
		}

		/* Without CAP_SYS_ADMIN but with CLONE_NNP -> succeeds */
		memset(&args, 0, sizeof(args));
		args.flags = CLONE_PIDFD | CLONE_AUTOREAP | CLONE_PIDFD_AUTOKILL | CLONE_NNP;
		args.pidfd = (uint64_t)(uintptr_t)&pidfd;
		gc = sys_clone3(&args, sizeof(args));
		if (gc < 0) {
			fprintf(stderr, "FAIL: unprivileged with CLONE_NNP failed: %s\n", strerror(errno));
			_exit(3);
		}
		if (gc == 0) {
			for (;;)
				pause();
		}

		watch_fd = sys_pidfd_open(gc, 0);
		if (watch_fd < 0) {
			fprintf(stderr, "FAIL: helper pidfd_open failed: %s\n", strerror(errno));
			close(pidfd);
			_exit(4);
		}
		close(pidfd);
		if (wait_for_exit_and_reap(watch_fd, gc) != 0) {
			close(watch_fd);
			_exit(5);
		}
		close(watch_fd);
		_exit(0);
	}

	if (waitpid(helper, &status, 0) != helper) {
		fprintf(stderr, "FAIL: waitpid(helper) failed: %s\n", strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: privilege model helper exited abnormally (status=0x%x)\n", status);
		return -1;
	}

	printf("PASS: CLONE_PIDFD_AUTOKILL requires CAP_SYS_ADMIN without CLONE_NNP (EPERM) and succeeds with CLONE_NNP\n");
	return 0;
}

int main(void)
{
	if (test_einval_flags() != 0)
		return 1;
	if (test_basic_autokill_and_pidfd_open() != 0)
		return 1;
	if (test_dup_extends_lifetime() != 0)
		return 1;
	if (test_privilege_model() != 0)
		return 1;

	printf("PASS: all CLONE_PIDFD_AUTOKILL tests passed\n");
	return 0;
}
