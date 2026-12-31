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

static int read_full(int fd, void *buf, size_t len)
{
	unsigned char *p = buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = read(fd, p + done, len - done);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = write(fd, p + done, len - done);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		done += (size_t)n;
	}
	return 0;
}

int main(void)
{
	struct stat st;
	struct stat fst;
	int fd;
	int nstype;
	int null_fd;
	int c2p[2];
	int p2c[2];
	pid_t pid;
	int child_err = -1;
	char path[64];
	struct stat child_st;
	struct stat child_fst;
	struct stat parent_st;
	int child_fd;
	int owner_fd;
	int parent_fd;
	int status = 0;

	/* 1. Verify UAPI constant value. */
	if ((unsigned int)USER_NS_INIT_INO != 0xEFFFFFFDU) {
		fprintf(stderr, "FAIL: USER_NS_INIT_INO=%#x expected 0xeffffffd\n",
			(unsigned int)USER_NS_INIT_INO);
		return EXIT_FAILURE;
	}
	printf("PASS: USER_NS_INIT_INO == %#x\n", (unsigned int)USER_NS_INIT_INO);

	/* 2. Verify /proc/1/ns/user matches USER_NS_INIT_INO. */
	if (stat("/proc/1/ns/user", &st) < 0) {
		fprintf(stderr, "FAIL: stat(/proc/1/ns/user): %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (st.st_ino != (ino_t)USER_NS_INIT_INO) {
		fprintf(stderr, "FAIL: /proc/1/ns/user st_ino=%#llx expected %#x\n",
			(unsigned long long)st.st_ino, (unsigned int)USER_NS_INIT_INO);
		return EXIT_FAILURE;
	}
	printf("PASS: stat(/proc/1/ns/user) st_ino=%#llx matches USER_NS_INIT_INO\n",
	       (unsigned long long)st.st_ino);

	/* 3. Verify /proc/self/ns/user matches USER_NS_INIT_INO. */
	if (stat("/proc/self/ns/user", &st) < 0) {
		fprintf(stderr, "FAIL: stat(/proc/self/ns/user): %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (st.st_ino != (ino_t)USER_NS_INIT_INO) {
		fprintf(stderr, "FAIL: /proc/self/ns/user st_ino=%#llx expected %#x\n",
			(unsigned long long)st.st_ino, (unsigned int)USER_NS_INIT_INO);
		return EXIT_FAILURE;
	}
	printf("PASS: stat(/proc/self/ns/user) st_ino=%#llx matches USER_NS_INIT_INO\n",
	       (unsigned long long)st.st_ino);

	/* 4. Verify fstat() and NS_GET_NSTYPE on /proc/self/ns/user. */
	fd = open("/proc/self/ns/user", O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/proc/self/ns/user): %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (fstat(fd, &fst) < 0) {
		fprintf(stderr, "FAIL: fstat(/proc/self/ns/user): %s\n", strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	if (fst.st_ino != (ino_t)USER_NS_INIT_INO) {
		fprintf(stderr, "FAIL: fstat(/proc/self/ns/user) st_ino=%#llx expected %#x\n",
			(unsigned long long)fst.st_ino, (unsigned int)USER_NS_INIT_INO);
		close(fd);
		return EXIT_FAILURE;
	}
	nstype = ioctl(fd, NS_GET_NSTYPE);
	if (nstype < 0) {
		fprintf(stderr, "FAIL: ioctl(NS_GET_NSTYPE): %s\n", strerror(errno));
		close(fd);
		return EXIT_FAILURE;
	}
	if (nstype != CLONE_NEWUSER) {
		fprintf(stderr, "FAIL: NS_GET_NSTYPE=%#x expected CLONE_NEWUSER (%#x)\n",
			(unsigned int)nstype, (unsigned int)CLONE_NEWUSER);
		close(fd);
		return EXIT_FAILURE;
	}
	close(fd);
	printf("PASS: fstat(/proc/self/ns/user) matches USER_NS_INIT_INO and NS_GET_NSTYPE == CLONE_NEWUSER\n");

	/* 5. Verify a newly created child user namespace has st_ino != USER_NS_INIT_INO,
	 *    while its owning and parent user namespace has st_ino == USER_NS_INIT_INO.
	 */
	if (pipe(c2p) < 0) {
		fprintf(stderr, "FAIL: pipe(c2p): %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	if (pipe(p2c) < 0) {
		fprintf(stderr, "FAIL: pipe(p2c): %s\n", strerror(errno));
		close(c2p[0]);
		close(c2p[1]);
		return EXIT_FAILURE;
	}
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork(): %s\n", strerror(errno));
		close(c2p[0]);
		close(c2p[1]);
		close(p2c[0]);
		close(p2c[1]);
		return EXIT_FAILURE;
	}
	if (pid == 0) {
		int err = 0;
		char dummy;
		ssize_t r;

		close(c2p[0]);
		close(p2c[1]);
		if (unshare(CLONE_NEWUSER) < 0)
			err = errno;
		if (write_full(c2p[1], &err, sizeof(err)) < 0)
			_exit(2);
		close(c2p[1]);
		if (err != 0) {
			close(p2c[0]);
			_exit(1);
		}
		do {
			r = read(p2c[0], &dummy, 1);
		} while (r < 0 && errno == EINTR);
		close(p2c[0]);
		_exit(0);
	}

	close(c2p[1]);
	close(p2c[0]);

	if (read_full(c2p[0], &child_err, sizeof(child_err)) < 0) {
		fprintf(stderr, "FAIL: reading child status failed\n");
		close(c2p[0]);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	close(c2p[0]);

	if (child_err != 0) {
		fprintf(stderr, "FAIL: child unshare(CLONE_NEWUSER) failed: %s (errno=%d)\n",
			strerror(child_err), child_err);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}

	snprintf(path, sizeof(path), "/proc/%d/ns/user", (int)pid);
	if (stat(path, &child_st) < 0) {
		fprintf(stderr, "FAIL: stat(%s): %s\n", path, strerror(errno));
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	if (child_st.st_ino == (ino_t)USER_NS_INIT_INO) {
		fprintf(stderr, "FAIL: child user namespace unexpectedly has USER_NS_INIT_INO (%#llx)\n",
			(unsigned long long)child_st.st_ino);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	printf("PASS: child user namespace %s st_ino=%#llx != USER_NS_INIT_INO\n",
	       path, (unsigned long long)child_st.st_ino);

	child_fd = open(path, O_RDONLY);
	if (child_fd < 0) {
		fprintf(stderr, "FAIL: open(%s): %s\n", path, strerror(errno));
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	if (fstat(child_fd, &child_fst) < 0) {
		fprintf(stderr, "FAIL: fstat(%s): %s\n", path, strerror(errno));
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	if (child_fst.st_ino != child_st.st_ino) {
		fprintf(stderr, "FAIL: fstat(%s) st_ino=%#llx != stat st_ino=%#llx\n",
			path, (unsigned long long)child_fst.st_ino,
			(unsigned long long)child_st.st_ino);
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	nstype = ioctl(child_fd, NS_GET_NSTYPE);
	if (nstype != CLONE_NEWUSER) {
		fprintf(stderr, "FAIL: child NS_GET_NSTYPE=%d (errno=%d)\n", nstype, errno);
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}

	owner_fd = ioctl(child_fd, NS_GET_USERNS);
	if (owner_fd < 0) {
		fprintf(stderr, "FAIL: ioctl(child_fd, NS_GET_USERNS): %s\n", strerror(errno));
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	if (fstat(owner_fd, &parent_st) < 0) {
		fprintf(stderr, "FAIL: fstat(owner_fd): %s\n", strerror(errno));
		close(owner_fd);
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	if (parent_st.st_ino != (ino_t)USER_NS_INIT_INO) {
		fprintf(stderr, "FAIL: NS_GET_USERNS st_ino=%#llx expected USER_NS_INIT_INO\n",
			(unsigned long long)parent_st.st_ino);
		close(owner_fd);
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	close(owner_fd);
	printf("PASS: ioctl(child_fd, NS_GET_USERNS) returns initial user namespace (USER_NS_INIT_INO)\n");

	parent_fd = ioctl(child_fd, NS_GET_PARENT);
	if (parent_fd < 0) {
		fprintf(stderr, "FAIL: ioctl(child_fd, NS_GET_PARENT): %s\n", strerror(errno));
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	if (fstat(parent_fd, &parent_st) < 0) {
		fprintf(stderr, "FAIL: fstat(parent_fd): %s\n", strerror(errno));
		close(parent_fd);
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	if (parent_st.st_ino != (ino_t)USER_NS_INIT_INO) {
		fprintf(stderr, "FAIL: NS_GET_PARENT st_ino=%#llx expected USER_NS_INIT_INO\n",
			(unsigned long long)parent_st.st_ino);
		close(parent_fd);
		close(child_fd);
		close(p2c[1]);
		waitpid(pid, &status, 0);
		return EXIT_FAILURE;
	}
	close(parent_fd);
	close(child_fd);
	printf("PASS: ioctl(child_fd, NS_GET_PARENT) returns initial user namespace (USER_NS_INIT_INO)\n");

	close(p2c[1]);
	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exit status unexpected (status=%d)\n", status);
		return EXIT_FAILURE;
	}

	/* 6. Verify ENOTTY error case on a non-nsfs file descriptor. */
	null_fd = open("/dev/null", O_RDONLY);
	if (null_fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null): %s\n", strerror(errno));
		return EXIT_FAILURE;
	}
	errno = 0;
	if (ioctl(null_fd, NS_GET_NSTYPE) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: ioctl(/dev/null, NS_GET_NSTYPE) expected ENOTTY, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(null_fd);
		return EXIT_FAILURE;
	}
	close(null_fd);
	printf("PASS: ioctl(/dev/null, NS_GET_NSTYPE) failed with ENOTTY as expected\n");

	return EXIT_SUCCESS;
}
