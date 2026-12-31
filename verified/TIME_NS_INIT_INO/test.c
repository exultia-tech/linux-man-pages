// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif

static int test_child_time_ns(void)
{
	struct stat st_before;
	struct stat st_for_children;
	pid_t pid;
	int status;

	if (unshare(CLONE_NEWTIME) < 0) {
		fprintf(stderr, "FAIL: unshare(CLONE_NEWTIME) failed: %s\n",
			strerror(errno));
		return 1;
	}

	if (stat("/proc/self/ns/time", &st_before) < 0) {
		fprintf(stderr, "FAIL: stat(/proc/self/ns/time) after unshare failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (st_before.st_ino != (ino_t)TIME_NS_INIT_INO) {
		fprintf(stderr,
			"FAIL: parent /proc/self/ns/time changed unexpectedly: got 0x%llx, expected 0x%x\n",
			(unsigned long long)st_before.st_ino,
			(unsigned int)TIME_NS_INIT_INO);
		return 1;
	}

	if (stat("/proc/self/ns/time_for_children", &st_for_children) < 0) {
		fprintf(stderr, "FAIL: stat(/proc/self/ns/time_for_children) failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (st_for_children.st_ino == (ino_t)TIME_NS_INIT_INO) {
		fprintf(stderr,
			"FAIL: /proc/self/ns/time_for_children still equals TIME_NS_INIT_INO (0x%x)\n",
			(unsigned int)TIME_NS_INIT_INO);
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: inner fork failed: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		struct stat st_child;
		int fd;
		int nstype;

		fd = open("/proc/self/ns/time", O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr, "FAIL: child open(/proc/self/ns/time) failed: %s\n",
				strerror(errno));
			_exit(1);
		}
		if (fstat(fd, &st_child) < 0) {
			fprintf(stderr, "FAIL: child fstat(/proc/self/ns/time) failed: %s\n",
				strerror(errno));
			close(fd);
			_exit(1);
		}
		if (st_child.st_ino == (ino_t)TIME_NS_INIT_INO) {
			fprintf(stderr,
				"FAIL: child in new time ns has inode == TIME_NS_INIT_INO (0x%x)\n",
				(unsigned int)TIME_NS_INIT_INO);
			close(fd);
			_exit(1);
		}
		if (st_child.st_ino != st_for_children.st_ino) {
			fprintf(stderr,
				"FAIL: child /proc/self/ns/time (0x%llx) != time_for_children (0x%llx)\n",
				(unsigned long long)st_child.st_ino,
				(unsigned long long)st_for_children.st_ino);
			close(fd);
			_exit(1);
		}
		nstype = ioctl(fd, NS_GET_NSTYPE);
		close(fd);
		if (nstype != CLONE_NEWTIME) {
			fprintf(stderr,
				"FAIL: child NS_GET_NSTYPE returned %d (errno=%d), expected %d\n",
				nstype, errno, CLONE_NEWTIME);
			_exit(1);
		}
		_exit(0);
	}

	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: inner waitpid failed: %s\n", strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child time ns check exited abnormally (status=%d)\n",
			status);
		return 1;
	}
	return 0;
}

int main(void)
{
	enum init_ns_ino expected = TIME_NS_INIT_INO;
	struct stat st_init;
	struct stat st_self;
	int fd;
	int null_fd;
	int nstype;
	int ret;
	pid_t pid;
	int status;

	if ((unsigned int)expected != 0xEFFFFFFAU) {
		fprintf(stderr, "FAIL: TIME_NS_INIT_INO is 0x%x, expected 0xEFFFFFFA\n",
			(unsigned int)expected);
		return EXIT_FAILURE;
	}
	printf("PASS: TIME_NS_INIT_INO constant equals 0x%x\n",
	       (unsigned int)expected);

	if (stat("/proc/1/ns/time", &st_init) < 0) {
		fprintf(stderr, "FAIL: stat(/proc/1/ns/time) failed: %s\n",
			strerror(errno));
		return EXIT_FAILURE;
	}
	if (st_init.st_ino != (ino_t)TIME_NS_INIT_INO) {
		fprintf(stderr,
			"FAIL: /proc/1/ns/time inode 0x%llx != TIME_NS_INIT_INO (0x%x)\n",
			(unsigned long long)st_init.st_ino,
			(unsigned int)TIME_NS_INIT_INO);
		return EXIT_FAILURE;
	}
	printf("PASS: /proc/1/ns/time st_ino (0x%llx) matches TIME_NS_INIT_INO\n",
	       (unsigned long long)st_init.st_ino);

	fd = open("/proc/self/ns/time", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/proc/self/ns/time) failed: %s\n",
			strerror(errno));
		return EXIT_FAILURE;
	}
	if (fstat(fd, &st_self) < 0) {
		fprintf(stderr, "FAIL: fstat(/proc/self/ns/time) failed: %s\n",
			strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	if (st_self.st_ino != (ino_t)TIME_NS_INIT_INO) {
		fprintf(stderr,
			"FAIL: /proc/self/ns/time inode 0x%llx != TIME_NS_INIT_INO (0x%x)\n",
			(unsigned long long)st_self.st_ino,
			(unsigned int)TIME_NS_INIT_INO);
		close(fd);
		return EXIT_FAILURE;
	}
	nstype = ioctl(fd, NS_GET_NSTYPE);
	close(fd);
	if (nstype != CLONE_NEWTIME) {
		fprintf(stderr,
			"FAIL: NS_GET_NSTYPE on /proc/self/ns/time returned %d (errno=%d), expected %d\n",
			nstype, errno, CLONE_NEWTIME);
		return EXIT_FAILURE;
	}
	printf("PASS: /proc/self/ns/time fstat matches TIME_NS_INIT_INO and NS_GET_NSTYPE is CLONE_NEWTIME\n");

	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (pid == 0)
		_exit(test_child_time_ns());

	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: new time namespace verification failed\n");
		return EXIT_FAILURE;
	}
	printf("PASS: child process in new time namespace has st_ino != TIME_NS_INIT_INO\n");

	null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (null_fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null) failed: %s\n",
			strerror(errno));
		return EXIT_FAILURE;
	}
	errno = 0;
	ret = ioctl(null_fd, NS_GET_NSTYPE);
	if (ret != -1 || errno != ENOTTY) {
		fprintf(stderr,
			"FAIL: ioctl(/dev/null, NS_GET_NSTYPE) returned %d with errno=%d (%s), expected -1/ENOTTY\n",
			ret, errno, strerror(errno));
		close(null_fd);
		return EXIT_FAILURE;
	}
	close(null_fd);
	printf("PASS: ioctl(NS_GET_NSTYPE) on non-nsfs fd fails with ENOTTY\n");

	return EXIT_SUCCESS;
}
