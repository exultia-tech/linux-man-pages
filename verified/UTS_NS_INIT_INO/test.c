// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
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

_Static_assert(UTS_NS_INIT_INO == 0xEFFFFFFEU,
	       "UTS_NS_INIT_INO must equal 0xEFFFFFFEU");

int main(void)
{
	enum init_ns_ino expected = UTS_NS_INIT_INO;
	struct stat st;
	struct stat fst;
	int fd;
	int nstype;
	pid_t pid;
	int status;

	/* 1. Verify stat() on /proc/1/ns/uts matches UTS_NS_INIT_INO. */
	if (stat("/proc/1/ns/uts", &st) != 0) {
		fprintf(stderr, "FAIL: stat(/proc/1/ns/uts) failed: %s\n",
			strerror(errno));
		return 1;
	}
	if ((unsigned long long)st.st_ino != (unsigned long long)expected) {
		fprintf(stderr,
			"FAIL: /proc/1/ns/uts st_ino=%#llx, expected %#llx\n",
			(unsigned long long)st.st_ino,
			(unsigned long long)expected);
		return 1;
	}
	printf("PASS: stat(/proc/1/ns/uts) st_ino=%#llx matches UTS_NS_INIT_INO\n",
	       (unsigned long long)st.st_ino);

	/* 2. Verify fstat() and NS_GET_NSTYPE on /proc/1/ns/uts fd. */
	fd = open("/proc/1/ns/uts", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/proc/1/ns/uts) failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (fstat(fd, &fst) != 0) {
		fprintf(stderr, "FAIL: fstat(/proc/1/ns/uts) failed: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	if ((unsigned long long)fst.st_ino != (unsigned long long)expected) {
		fprintf(stderr,
			"FAIL: fstat(/proc/1/ns/uts) st_ino=%#llx, expected %#llx\n",
			(unsigned long long)fst.st_ino,
			(unsigned long long)expected);
		close(fd);
		return 1;
	}
	nstype = ioctl(fd, NS_GET_NSTYPE);
	if (nstype < 0) {
		fprintf(stderr, "FAIL: ioctl(NS_GET_NSTYPE) failed: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	if (nstype != CLONE_NEWUTS) {
		fprintf(stderr,
			"FAIL: NS_GET_NSTYPE returned %#x, expected CLONE_NEWUTS (%#x)\n",
			(unsigned int)nstype, (unsigned int)CLONE_NEWUTS);
		close(fd);
		return 1;
	}
	close(fd);
	printf("PASS: fstat() matches UTS_NS_INIT_INO and NS_GET_NSTYPE == CLONE_NEWUTS\n");

	/* 3. Verify a newly unshared UTS namespace does not have UTS_NS_INIT_INO. */
	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork() failed: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		struct stat child_st;
		struct stat child_fst;
		int cfd;
		int ctype;
		int saved_errno;

		if (unshare(CLONE_NEWUTS) != 0) {
			fprintf(stderr, "FAIL: unshare(CLONE_NEWUTS) failed: %s\n",
				strerror(errno));
			fflush(NULL);
			_exit(1);
		}
		if (stat("/proc/self/ns/uts", &child_st) != 0) {
			fprintf(stderr,
				"FAIL: child stat(/proc/self/ns/uts) failed: %s\n",
				strerror(errno));
			fflush(NULL);
			_exit(1);
		}
		if ((unsigned long long)child_st.st_ino ==
		    (unsigned long long)expected) {
			fprintf(stderr,
				"FAIL: non-initial UTS namespace unexpectedly has UTS_NS_INIT_INO (%#llx)\n",
				(unsigned long long)child_st.st_ino);
			fflush(NULL);
			_exit(1);
		}
		cfd = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);
		if (cfd < 0) {
			fprintf(stderr,
				"FAIL: child open(/proc/self/ns/uts) failed: %s\n",
				strerror(errno));
			fflush(NULL);
			_exit(1);
		}
		if (fstat(cfd, &child_fst) != 0) {
			fprintf(stderr,
				"FAIL: child fstat(/proc/self/ns/uts) failed: %s\n",
				strerror(errno));
			close(cfd);
			fflush(NULL);
			_exit(1);
		}
		if (child_fst.st_ino != child_st.st_ino) {
			fprintf(stderr,
				"FAIL: child fstat st_ino=%#llx != stat st_ino=%#llx\n",
				(unsigned long long)child_fst.st_ino,
				(unsigned long long)child_st.st_ino);
			close(cfd);
			fflush(NULL);
			_exit(1);
		}
		errno = 0;
		ctype = ioctl(cfd, NS_GET_NSTYPE);
		saved_errno = errno;
		if (ctype != CLONE_NEWUTS) {
			fprintf(stderr,
				"FAIL: child NS_GET_NSTYPE=%d (errno=%d), expected CLONE_NEWUTS\n",
				ctype, saved_errno);
			close(cfd);
			fflush(NULL);
			_exit(1);
		}
		close(cfd);
		printf("PASS: unshare(CLONE_NEWUTS) produced distinct st_ino=%#llx != UTS_NS_INIT_INO\n",
		       (unsigned long long)child_st.st_ino);
		fflush(NULL);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid() failed: %s\n", strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=%d)\n",
			status);
		return 1;
	}

	/* 4. Verify ENOTTY when fd does not refer to a namespace file. */
	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null) failed: %s\n",
			strerror(errno));
		return 1;
	}
	errno = 0;
	nstype = ioctl(fd, NS_GET_NSTYPE);
	if (nstype != -1 || errno != ENOTTY) {
		int saved_errno = errno;

		fprintf(stderr,
			"FAIL: ioctl(/dev/null, NS_GET_NSTYPE) returned %d, errno=%d (%s), expected -1 with ENOTTY\n",
			nstype, saved_errno, strerror(saved_errno));
		close(fd);
		return 1;
	}
	close(fd);
	printf("PASS: ioctl(/dev/null, NS_GET_NSTYPE) failed with ENOTTY as expected\n");

	return 0;
}
