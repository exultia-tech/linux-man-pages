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

_Static_assert(PID_NS_INIT_INO == 0xEFFFFFFCU,
               "PID_NS_INIT_INO must equal 0xEFFFFFFCU");

static void signal_done(int fd)
{
	char byte = 'D';
	ssize_t n = write(fd, &byte, 1);

	(void)n;
	close(fd);
}

static int test_non_init_pidns(void)
{
	int ready_pipe[2];
	int done_pipe[2];
	pid_t helper;
	int status;

	if (pipe(ready_pipe) < 0) {
		fprintf(stderr, "FAIL: pipe(ready_pipe): %s\n", strerror(errno));
		return -1;
	}
	if (pipe(done_pipe) < 0) {
		fprintf(stderr, "FAIL: pipe(done_pipe): %s\n", strerror(errno));
		close(ready_pipe[0]);
		close(ready_pipe[1]);
		return -1;
	}

	fflush(stdout);
	helper = fork();
	if (helper < 0) {
		fprintf(stderr, "FAIL: fork(helper): %s\n", strerror(errno));
		close(ready_pipe[0]);
		close(ready_pipe[1]);
		close(done_pipe[0]);
		close(done_pipe[1]);
		return -1;
	}

	if (helper == 0) {
		pid_t child;
		char byte = 0;
		char path[64];
		struct stat st_child;
		struct stat st_parent;
		int cfd;
		int pfd;
		int nstype;
		int cstatus;

		if (unshare(CLONE_NEWPID) < 0) {
			fprintf(stderr, "FAIL: unshare(CLONE_NEWPID): %s\n",
				strerror(errno));
			_exit(1);
		}

		child = fork();
		if (child < 0) {
			fprintf(stderr, "FAIL: fork(child in new pidns): %s\n",
				strerror(errno));
			_exit(1);
		}

		if (child == 0) {
			close(ready_pipe[0]);
			close(done_pipe[1]);

			if (getpid() != 1) {
				fprintf(stderr,
					"FAIL: expected PID 1 in new pidns, got %d\n",
					(int)getpid());
				_exit(1);
			}

			byte = 'R';
			if (write(ready_pipe[1], &byte, 1) != 1) {
				fprintf(stderr, "FAIL: write(ready_pipe): %s\n",
					strerror(errno));
				_exit(1);
			}
			close(ready_pipe[1]);

			if (read(done_pipe[0], &byte, 1) != 1) {
				fprintf(stderr, "FAIL: read(done_pipe): %s\n",
					strerror(errno));
				_exit(1);
			}
			close(done_pipe[0]);
			_exit(0);
		}

		close(ready_pipe[1]);
		close(done_pipe[0]);

		if (read(ready_pipe[0], &byte, 1) != 1) {
			fprintf(stderr, "FAIL: read(ready_pipe): %s\n",
				strerror(errno));
			close(ready_pipe[0]);
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}
		close(ready_pipe[0]);

		snprintf(path, sizeof(path), "/proc/%d/ns/pid", (int)child);
		cfd = open(path, O_RDONLY | O_CLOEXEC);
		if (cfd < 0) {
			fprintf(stderr, "FAIL: open(%s): %s\n", path,
				strerror(errno));
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}

		if (fstat(cfd, &st_child) < 0) {
			fprintf(stderr, "FAIL: fstat(%s): %s\n", path,
				strerror(errno));
			close(cfd);
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}

		if (st_child.st_ino == (ino_t)PID_NS_INIT_INO) {
			fprintf(stderr,
				"FAIL: non-initial PID namespace inode 0x%llx unexpectedly matches PID_NS_INIT_INO\n",
				(unsigned long long)st_child.st_ino);
			close(cfd);
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}

		nstype = ioctl(cfd, NS_GET_NSTYPE);
		if (nstype != CLONE_NEWPID) {
			fprintf(stderr,
				"FAIL: NS_GET_NSTYPE on %s returned %d (errno=%d), expected CLONE_NEWPID\n",
				path, nstype, errno);
			close(cfd);
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}

		pfd = ioctl(cfd, NS_GET_PARENT);
		close(cfd);
		if (pfd < 0) {
			fprintf(stderr, "FAIL: NS_GET_PARENT on %s: %s\n", path,
				strerror(errno));
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}

		if (fstat(pfd, &st_parent) < 0) {
			fprintf(stderr, "FAIL: fstat(parent_fd): %s\n",
				strerror(errno));
			close(pfd);
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}
		close(pfd);

		if (st_parent.st_ino != (ino_t)PID_NS_INIT_INO) {
			fprintf(stderr,
				"FAIL: parent PID namespace inode 0x%llx != PID_NS_INIT_INO (0x%x)\n",
				(unsigned long long)st_parent.st_ino,
				(unsigned int)PID_NS_INIT_INO);
			signal_done(done_pipe[1]);
			waitpid(child, NULL, 0);
			_exit(1);
		}

		printf("PASS: non-initial PID namespace inode 0x%llx != PID_NS_INIT_INO; NS_GET_PARENT inode matches 0x%x\n",
		       (unsigned long long)st_child.st_ino,
		       (unsigned int)PID_NS_INIT_INO);
		fflush(stdout);

		signal_done(done_pipe[1]);

		if (waitpid(child, &cstatus, 0) < 0 ||
		    !WIFEXITED(cstatus) || WEXITSTATUS(cstatus) != 0) {
			fprintf(stderr, "FAIL: child in new pidns exited abnormally\n");
			_exit(1);
		}
		_exit(0);
	}

	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(done_pipe[0]);
	close(done_pipe[1]);

	if (waitpid(helper, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid(helper): %s\n", strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: helper process failed (status=0x%x)\n",
			status);
		return -1;
	}
	return 0;
}

int main(void)
{
	enum init_ns_ino expected = PID_NS_INIT_INO;
	struct stat st_init;
	struct stat st_self;
	struct stat st_fd;
	int fd;
	int null_fd;
	int ret;

	if (stat("/proc/1/ns/pid", &st_init) < 0) {
		fprintf(stderr, "FAIL: stat(/proc/1/ns/pid): %s\n",
			strerror(errno));
		return 1;
	}
	if (st_init.st_ino != (ino_t)expected) {
		fprintf(stderr,
			"FAIL: /proc/1/ns/pid inode 0x%llx != PID_NS_INIT_INO (0x%x)\n",
			(unsigned long long)st_init.st_ino,
			(unsigned int)expected);
		return 1;
	}
	printf("PASS: /proc/1/ns/pid inode 0x%llx matches PID_NS_INIT_INO (0x%x)\n",
	       (unsigned long long)st_init.st_ino, (unsigned int)expected);

	if (stat("/proc/self/ns/pid", &st_self) < 0) {
		fprintf(stderr, "FAIL: stat(/proc/self/ns/pid): %s\n",
			strerror(errno));
		return 1;
	}
	if (st_self.st_ino != (ino_t)expected) {
		fprintf(stderr,
			"FAIL: /proc/self/ns/pid inode 0x%llx != PID_NS_INIT_INO (0x%x)\n",
			(unsigned long long)st_self.st_ino,
			(unsigned int)expected);
		return 1;
	}
	printf("PASS: /proc/self/ns/pid inode 0x%llx matches PID_NS_INIT_INO (0x%x)\n",
	       (unsigned long long)st_self.st_ino, (unsigned int)expected);

	fd = open("/proc/self/ns/pid", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/proc/self/ns/pid): %s\n",
			strerror(errno));
		return 1;
	}
	if (fstat(fd, &st_fd) < 0) {
		fprintf(stderr, "FAIL: fstat(/proc/self/ns/pid): %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	if (st_fd.st_ino != (ino_t)expected) {
		fprintf(stderr,
			"FAIL: fstat(/proc/self/ns/pid) inode 0x%llx != PID_NS_INIT_INO (0x%x)\n",
			(unsigned long long)st_fd.st_ino,
			(unsigned int)expected);
		close(fd);
		return 1;
	}
	ret = ioctl(fd, NS_GET_NSTYPE);
	close(fd);
	if (ret != CLONE_NEWPID) {
		fprintf(stderr,
			"FAIL: NS_GET_NSTYPE on /proc/self/ns/pid returned %d (errno=%d)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: fstat(/proc/self/ns/pid) matches PID_NS_INIT_INO and NS_GET_NSTYPE == CLONE_NEWPID\n");

	if (test_non_init_pidns() < 0)
		return 1;

	null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (null_fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null): %s\n", strerror(errno));
		return 1;
	}
	errno = 0;
	ret = ioctl(null_fd, NS_GET_NSTYPE);
	close(null_fd);
	if (ret != -1 || errno != ENOTTY) {
		fprintf(stderr,
			"FAIL: ioctl(/dev/null, NS_GET_NSTYPE) returned %d, errno=%d (expected -1, ENOTTY)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: ioctl(/dev/null, NS_GET_NSTYPE) failed with ENOTTY\n");

	return 0;
}
