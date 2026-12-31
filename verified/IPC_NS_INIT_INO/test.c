// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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

_Static_assert(IPC_NS_INIT_INO == 0xEFFFFFFFU, "IPC_NS_INIT_INO value");
_Static_assert(UTS_NS_INIT_INO == 0xEFFFFFFEU, "UTS_NS_INIT_INO value");
_Static_assert(USER_NS_INIT_INO == 0xEFFFFFFDU, "USER_NS_INIT_INO value");
_Static_assert(PID_NS_INIT_INO == 0xEFFFFFFCU, "PID_NS_INIT_INO value");
_Static_assert(CGROUP_NS_INIT_INO == 0xEFFFFFFBU, "CGROUP_NS_INIT_INO value");
_Static_assert(TIME_NS_INIT_INO == 0xEFFFFFFAU, "TIME_NS_INIT_INO value");

static int test_init_ipc_ino(void)
{
	enum init_ns_ino expected = IPC_NS_INIT_INO;
	struct stat st;
	struct stat fst;
	int fd;
	int nstype;

	if (stat("/proc/1/ns/ipc", &st) != 0) {
		fprintf(stderr, "FAIL: stat(/proc/1/ns/ipc) failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (st.st_ino != (ino_t)expected) {
		fprintf(stderr,
			"FAIL: /proc/1/ns/ipc st_ino=0x%jx, expected IPC_NS_INIT_INO=0x%x\n",
			(uintmax_t)st.st_ino, (unsigned int)expected);
		return 1;
	}

	fd = open("/proc/1/ns/ipc", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/proc/1/ns/ipc) failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (fstat(fd, &fst) != 0) {
		fprintf(stderr, "FAIL: fstat(/proc/1/ns/ipc) failed: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	if (fst.st_ino != (ino_t)expected) {
		fprintf(stderr,
			"FAIL: fstat(/proc/1/ns/ipc) st_ino=0x%jx, expected 0x%x\n",
			(uintmax_t)fst.st_ino, (unsigned int)expected);
		close(fd);
		return 1;
	}

	nstype = ioctl(fd, NS_GET_NSTYPE);
	if (nstype != CLONE_NEWIPC) {
		fprintf(stderr,
			"FAIL: ioctl(NS_GET_NSTYPE) returned %d (errno=%d), expected CLONE_NEWIPC (%d)\n",
			nstype, errno, CLONE_NEWIPC);
		close(fd);
		return 1;
	}
	close(fd);

	printf("PASS: /proc/1/ns/ipc inode matches IPC_NS_INIT_INO (0x%jx) and NS_GET_NSTYPE == CLONE_NEWIPC\n",
	       (uintmax_t)st.st_ino);
	return 0;
}

static int test_unshared_ipc_ino(void)
{
	pid_t pid;
	int status = 0;

	fflush(stdout);
	fflush(stderr);

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork() failed: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		struct stat st;
		int fd;
		int nstype;

		if (unshare(CLONE_NEWIPC) != 0) {
			fprintf(stderr, "FAIL: unshare(CLONE_NEWIPC) failed: %s\n",
				strerror(errno));
			_exit(1);
		}
		if (stat("/proc/self/ns/ipc", &st) != 0) {
			fprintf(stderr,
				"FAIL: child stat(/proc/self/ns/ipc) failed: %s\n",
				strerror(errno));
			_exit(1);
		}
		if (st.st_ino == (ino_t)IPC_NS_INIT_INO) {
			fprintf(stderr,
				"FAIL: unshared IPC namespace still has IPC_NS_INIT_INO (0x%jx)\n",
				(uintmax_t)st.st_ino);
			_exit(1);
		}
		fd = open("/proc/self/ns/ipc", O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr,
				"FAIL: child open(/proc/self/ns/ipc) failed: %s\n",
				strerror(errno));
			_exit(1);
		}
		nstype = ioctl(fd, NS_GET_NSTYPE);
		close(fd);
		if (nstype != CLONE_NEWIPC) {
			fprintf(stderr,
				"FAIL: child NS_GET_NSTYPE returned %d, expected CLONE_NEWIPC (%d)\n",
				nstype, CLONE_NEWIPC);
			_exit(1);
		}
		printf("PASS: unshare(CLONE_NEWIPC) produced non-initial inode 0x%jx != IPC_NS_INIT_INO\n",
		       (uintmax_t)st.st_ino);
		fflush(stdout);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid() failed: %s\n", strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child process failed (status=0x%x)\n",
			(unsigned int)status);
		return 1;
	}
	return 0;
}

static int test_enotty(void)
{
	int fd;
	int ret;

	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null) failed: %s\n",
			strerror(errno));
		return 1;
	}

	errno = 0;
	ret = ioctl(fd, NS_GET_NSTYPE);
	if (ret != -1 || errno != ENOTTY) {
		fprintf(stderr,
			"FAIL: ioctl(/dev/null, NS_GET_NSTYPE) returned %d with errno=%d (%s), expected -1/ENOTTY\n",
			ret, errno, strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);

	printf("PASS: ioctl(NS_GET_NSTYPE) on non-nsfs fd failed with ENOTTY\n");
	return 0;
}

int main(void)
{
	if (test_init_ipc_ino() != 0)
		return 1;
	if (test_unshared_ipc_ino() != 0)
		return 1;
	if (test_enotty() != 0)
		return 1;

	printf("PASS: all IPC_NS_INIT_INO and ioctl_nsfs checks succeeded\n");
	return 0;
}
