// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/pidfd.h>

#define CORE_PATTERN_PATH "/proc/sys/kernel/core_pattern"
#define SOCK_PATH "/tmp/coredump_code_test.sock"

static int read_text_file(const char *path, char *buf, size_t size)
{
	int fd;
	ssize_t n;

	fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY, 0);
	if (fd < 0)
		return -1;

	n = read(fd, buf, size - 1);
	if (n < 0) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	buf[n] = '\0';
	close(fd);
	return 0;
}

static int write_text_file(const char *path, const char *data)
{
	int fd;
	size_t len = strlen(data);
	size_t off = 0;

	fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_WRONLY | O_TRUNC, 0);
	if (fd < 0)
		return -1;

	while (off < len) {
		ssize_t n = write(fd, data + off, len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			int saved = errno;
			close(fd);
			errno = saved;
			return -1;
		}
		off += (size_t)n;
	}

	close(fd);
	return 0;
}

int main(void)
{
	int ret = 1;
	int srv_fd = -1;
	int child_pidfd = -1;
	int sync_pipe[2] = { -1, -1 };
	pid_t child = -1;
	char orig_pattern[256];
	int have_orig_pattern = 0;
	int child_reaped = 0;
	struct rlimit rl;
	struct sockaddr_un addr;
	struct pidfd_info info;
	struct pollfd pfd;
	int pr;
	int conn_fd;
	long pagesz;
	void *bad_ptr;
	unsigned long cmd_ver0;
	unsigned long cmd_small;
	char go = 1;

	if (read_text_file(CORE_PATTERN_PATH, orig_pattern, sizeof(orig_pattern)) == 0)
		have_orig_pattern = 1;

	rl.rlim_cur = RLIM_INFINITY;
	rl.rlim_max = RLIM_INFINITY;
	if (setrlimit(RLIMIT_CORE, &rl) != 0) {
		fprintf(stderr, "FAIL: setrlimit(RLIMIT_CORE) failed: %s\n", strerror(errno));
		goto cleanup;
	}

	unlink(SOCK_PATH);
	srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (srv_fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX) failed: %s\n", strerror(errno));
		goto cleanup;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", SOCK_PATH);
	if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "FAIL: bind(%s) failed: %s\n", SOCK_PATH, strerror(errno));
		goto cleanup;
	}
	if (listen(srv_fd, 4) != 0) {
		fprintf(stderr, "FAIL: listen failed: %s\n", strerror(errno));
		goto cleanup;
	}

	if (write_text_file(CORE_PATTERN_PATH, "@" SOCK_PATH "\n") != 0) {
		fprintf(stderr, "FAIL: writing %s failed: %s\n", CORE_PATTERN_PATH, strerror(errno));
		goto cleanup;
	}

	if (pipe(sync_pipe) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		goto cleanup;
	}

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		goto cleanup;
	}

	if (child == 0) {
		char token = 0;
		void *ro;
		volatile char *p;

		close(srv_fd);
		close(sync_pipe[1]);
		if (read(sync_pipe[0], &token, 1) != 1)
			_exit(91);
		close(sync_pipe[0]);

		if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0)
			_exit(92);
		signal(SIGSEGV, SIG_DFL);

		pagesz = sysconf(_SC_PAGESIZE);
		if (pagesz <= 0)
			pagesz = 4096;

		ro = mmap(NULL, (size_t)pagesz, PROT_READ,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (ro == MAP_FAILED)
			_exit(93);

		p = (volatile char *)ro;
		(void)*p;
		*p = 0x5a;
		_exit(94);
	}

	close(sync_pipe[0]);
	sync_pipe[0] = -1;

	child_pidfd = (int)syscall(__NR_pidfd_open, child, 0U);
	if (child_pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(%d) failed: %s\n", (int)child, strerror(errno));
		goto cleanup;
	}

	if (sizeof(struct pidfd_info) < PIDFD_INFO_SIZE_VER3) {
		fprintf(stderr, "FAIL: sizeof(struct pidfd_info)=%zu < PIDFD_INFO_SIZE_VER3 (%u)\n",
			sizeof(struct pidfd_info), (unsigned int)PIDFD_INFO_SIZE_VER3);
		goto cleanup;
	}

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_SUPPORTED_MASK;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(SUPPORTED_MASK) failed: %s\n", strerror(errno));
		goto cleanup;
	}
	if (!(info.mask & PIDFD_INFO_SUPPORTED_MASK)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_SUPPORTED_MASK not set in reply mask (%#llx)\n",
			(unsigned long long)info.mask);
		goto cleanup;
	}
	if (!(info.supported_mask & PIDFD_INFO_COREDUMP_CODE)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP_CODE missing from supported_mask (%#llx)\n",
			(unsigned long long)info.supported_mask);
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_SUPPORTED_MASK reports PIDFD_INFO_COREDUMP_CODE (supported_mask=%#llx)\n",
	       (unsigned long long)info.supported_mask);

	if (write(sync_pipe[1], &go, 1) != 1) {
		fprintf(stderr, "FAIL: write to sync_pipe failed: %s\n", strerror(errno));
		goto cleanup;
	}
	close(sync_pipe[1]);
	sync_pipe[1] = -1;

	pfd.fd = srv_fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	pr = poll(&pfd, 1, 5000);
	if (pr <= 0) {
		fprintf(stderr, "FAIL: timed out waiting for coredump socket (pr=%d, errno=%d)\n",
			pr, errno);
		goto cleanup;
	}
	conn_fd = accept(srv_fd, NULL, NULL);
	if (conn_fd < 0) {
		fprintf(stderr, "FAIL: accept on coredump socket failed: %s\n", strerror(errno));
		goto cleanup;
	}
	close(conn_fd);

	pfd.fd = child_pidfd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	pr = poll(&pfd, 1, 5000);
	if (pr <= 0 || !(pfd.revents & POLLIN)) {
		fprintf(stderr, "FAIL: child_pidfd did not become readable (pr=%d, revents=%#x)\n",
			pr, (unsigned int)pfd.revents);
		goto cleanup;
	}

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(COREDUMP) failed: %s\n", strerror(errno));
		goto cleanup;
	}
	if (!(info.mask & PIDFD_INFO_COREDUMP)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not set in reply mask (%#llx)\n",
			(unsigned long long)info.mask);
		goto cleanup;
	}
	if (!(info.mask & PIDFD_INFO_COREDUMP_SIGNAL)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP_SIGNAL not set in reply mask (%#llx)\n",
			(unsigned long long)info.mask);
		goto cleanup;
	}
	if (!(info.mask & PIDFD_INFO_COREDUMP_CODE)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP_CODE not set in reply mask (%#llx)\n",
			(unsigned long long)info.mask);
		goto cleanup;
	}
	if (!(info.coredump_mask & PIDFD_COREDUMPED)) {
		fprintf(stderr, "FAIL: PIDFD_COREDUMPED not set in coredump_mask (%#x)\n",
			(unsigned int)info.coredump_mask);
		goto cleanup;
	}
	if (info.coredump_signal != (unsigned int)SIGSEGV) {
		fprintf(stderr, "FAIL: coredump_signal=%u, expected SIGSEGV (%d)\n",
			(unsigned int)info.coredump_signal, SIGSEGV);
		goto cleanup;
	}
	if (info.coredump_code != (unsigned int)SEGV_ACCERR) {
		fprintf(stderr, "FAIL: coredump_code=%u, expected SEGV_ACCERR (%d)\n",
			(unsigned int)info.coredump_code, SEGV_ACCERR);
		goto cleanup;
	}
	if (info.pid != (unsigned int)child) {
		fprintf(stderr, "FAIL: info.pid=%u, expected %d\n",
			(unsigned int)info.pid, (int)child);
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_COREDUMP_CODE returned coredump_signal=%u (SIGSEGV) coredump_code=%u (SEGV_ACCERR)\n",
	       (unsigned int)info.coredump_signal, (unsigned int)info.coredump_code);

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_COREDUMP | PIDFD_INFO_SUPPORTED_MASK;
	info.coredump_mask = 0xdeadbeefU;
	info.coredump_signal = 0xdeadbeefU;
	info.coredump_code = 0xdeadbeefU;
	info.supported_mask = 0xdeadbeefdeadbeefULL;
	cmd_ver0 = _IOC(_IOC_READ | _IOC_WRITE,
			_IOC_TYPE(PIDFD_GET_INFO),
			_IOC_NR(PIDFD_GET_INFO),
			PIDFD_INFO_SIZE_VER0);
	if (ioctl(child_pidfd, cmd_ver0, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(VER0) failed: %s\n", strerror(errno));
		goto cleanup;
	}
	if (info.mask & PIDFD_INFO_COREDUMP_CODE) {
		fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP_CODE unexpectedly set for VER0 struct\n");
		goto cleanup;
	}
	if (info.coredump_code != 0xdeadbeefU) {
		fprintf(stderr, "FAIL: coredump_code modified for VER0 struct (%#x)\n",
			(unsigned int)info.coredump_code);
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_SIZE_VER0 leaves PIDFD_INFO_COREDUMP_CODE unset and untouched\n");

	errno = 0;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: NULL arg expected EINVAL, got errno=%d\n", errno);
		goto cleanup;
	}
	printf("PASS: PIDFD_GET_INFO with NULL arg returns EINVAL\n");

	pagesz = sysconf(_SC_PAGESIZE);
	if (pagesz <= 0)
		pagesz = 4096;
	bad_ptr = mmap(NULL, (size_t)pagesz, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap for bad_ptr failed: %s\n", strerror(errno));
		goto cleanup;
	}
	if (munmap(bad_ptr, (size_t)pagesz) != 0) {
		fprintf(stderr, "FAIL: munmap for bad_ptr failed: %s\n", strerror(errno));
		goto cleanup;
	}
	errno = 0;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, bad_ptr) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: invalid pointer expected EFAULT, got errno=%d\n", errno);
		goto cleanup;
	}
	printf("PASS: PIDFD_GET_INFO with invalid pointer returns EFAULT\n");

	cmd_small = _IOC(_IOC_READ | _IOC_WRITE,
			 _IOC_TYPE(PIDFD_GET_INFO),
			 _IOC_NR(PIDFD_GET_INFO),
			 PIDFD_INFO_SIZE_VER0 - 8);
	memset(&info, 0, sizeof(info));
	errno = 0;
	if (ioctl(child_pidfd, cmd_small, &info) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: undersized ioctl expected ENOTTY, got errno=%d\n", errno);
		goto cleanup;
	}
	printf("PASS: PIDFD_GET_INFO with undersized struct returns ENOTTY\n");

	{
		int status = 0;
		if (waitpid(child, &status, 0) != child) {
			fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
			goto cleanup;
		}
		child_reaped = 1;
	}

	ret = 0;

cleanup:
	if (sync_pipe[0] >= 0)
		close(sync_pipe[0]);
	if (sync_pipe[1] >= 0)
		close(sync_pipe[1]);
	if (child > 0 && !child_reaped) {
		if (ret != 0)
			kill(child, SIGKILL);
		int status = 0;
		(void)waitpid(child, &status, 0);
	}
	if (child_pidfd >= 0)
		close(child_pidfd);
	if (srv_fd >= 0)
		close(srv_fd);
	unlink(SOCK_PATH);
	if (have_orig_pattern)
		(void)write_text_file(CORE_PATTERN_PATH, orig_pattern);
	return ret;
}
