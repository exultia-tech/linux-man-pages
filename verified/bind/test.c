// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int fill_unix_addr(struct sockaddr_un *addr, const char *dir, const char *suffix)
{
	int n;

	memset(addr, 0, sizeof(*addr));
	addr->sun_family = AF_UNIX;
	n = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s/%s", dir, suffix);
	if (n < 0 || (size_t)n >= sizeof(addr->sun_path)) {
		fprintf(stderr, "FAIL: unix path too long for sockaddr_un: %s/%s\n", dir, suffix);
		return -1;
	}
	return 0;
}

static int test_positive_inet(void)
{
	struct sockaddr_in addr, bound;
	socklen_t bound_len = sizeof(bound);
	int sfd, cfd, afd;

	sfd = socket(AF_INET, SOCK_STREAM, 0);
	if (sfd < 0) {
		fprintf(stderr, "FAIL: socket(AF_INET): %s\n", strerror(errno));
		return -1;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(0);

	if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "FAIL: bind(AF_INET loopback ephemeral): %s\n", strerror(errno));
		close(sfd);
		return -1;
	}

	memset(&bound, 0, sizeof(bound));
	if (getsockname(sfd, (struct sockaddr *)&bound, &bound_len) != 0) {
		fprintf(stderr, "FAIL: getsockname(AF_INET): %s\n", strerror(errno));
		close(sfd);
		return -1;
	}
	if (bound.sin_family != AF_INET ||
	    bound.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
	    ntohs(bound.sin_port) == 0) {
		fprintf(stderr, "FAIL: unexpected AF_INET bound address/port\n");
		close(sfd);
		return -1;
	}

	if (listen(sfd, 1) != 0) {
		fprintf(stderr, "FAIL: listen(AF_INET): %s\n", strerror(errno));
		close(sfd);
		return -1;
	}

	cfd = socket(AF_INET, SOCK_STREAM, 0);
	if (cfd < 0) {
		fprintf(stderr, "FAIL: client socket(AF_INET): %s\n", strerror(errno));
		close(sfd);
		return -1;
	}
	if (connect(cfd, (struct sockaddr *)&bound, sizeof(bound)) != 0) {
		fprintf(stderr, "FAIL: connect(AF_INET): %s\n", strerror(errno));
		close(cfd);
		close(sfd);
		return -1;
	}
	afd = accept(sfd, NULL, NULL);
	if (afd < 0) {
		fprintf(stderr, "FAIL: accept(AF_INET): %s\n", strerror(errno));
		close(cfd);
		close(sfd);
		return -1;
	}

	close(afd);
	close(cfd);
	close(sfd);
	printf("PASS: bind AF_INET loopback ephemeral port (%u) and accept succeeded\n",
	       (unsigned int)ntohs(bound.sin_port));
	return 0;
}

static int test_positive_unix(const char *tmpdir)
{
	struct sockaddr_un addr, got;
	socklen_t got_len = sizeof(got);
	int sfd, cfd, afd;

	if (fill_unix_addr(&addr, tmpdir, "ok.sock") != 0)
		return -1;

	sfd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sfd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX): %s\n", strerror(errno));
		return -1;
	}

	if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "FAIL: bind(AF_UNIX): %s\n", strerror(errno));
		close(sfd);
		return -1;
	}

	memset(&got, 0, sizeof(got));
	if (getsockname(sfd, (struct sockaddr *)&got, &got_len) != 0 ||
	    got.sun_family != AF_UNIX ||
	    strcmp(got.sun_path, addr.sun_path) != 0) {
		fprintf(stderr, "FAIL: getsockname(AF_UNIX) mismatch\n");
		close(sfd);
		unlink(addr.sun_path);
		return -1;
	}

	if (listen(sfd, 1) != 0) {
		fprintf(stderr, "FAIL: listen(AF_UNIX): %s\n", strerror(errno));
		close(sfd);
		unlink(addr.sun_path);
		return -1;
	}

	cfd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (cfd < 0) {
		fprintf(stderr, "FAIL: client socket(AF_UNIX): %s\n", strerror(errno));
		close(sfd);
		unlink(addr.sun_path);
		return -1;
	}
	if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "FAIL: connect(AF_UNIX): %s\n", strerror(errno));
		close(cfd);
		close(sfd);
		unlink(addr.sun_path);
		return -1;
	}
	afd = accept(sfd, NULL, NULL);
	if (afd < 0) {
		fprintf(stderr, "FAIL: accept(AF_UNIX): %s\n", strerror(errno));
		close(cfd);
		close(sfd);
		unlink(addr.sun_path);
		return -1;
	}

	close(afd);
	close(cfd);
	close(sfd);
	unlink(addr.sun_path);
	printf("PASS: bind AF_UNIX pathname socket and accept succeeded\n");
	return 0;
}

static int test_positive_unix_abstract(void)
{
	static const char name[] = "bind_baseline_abstract_sock";
	struct sockaddr_un addr;
	socklen_t addrlen;
	int sfd;

	sfd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sfd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX abstract): %s\n", strerror(errno));
		return -1;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	addr.sun_path[0] = '\0';
	memcpy(addr.sun_path + 1, name, sizeof(name) - 1);
	addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (sizeof(name) - 1));

	if (bind(sfd, (struct sockaddr *)&addr, addrlen) != 0) {
		fprintf(stderr, "FAIL: bind(AF_UNIX abstract): %s\n", strerror(errno));
		close(sfd);
		return -1;
	}

	close(sfd);
	printf("PASS: bind AF_UNIX abstract namespace socket succeeded\n");
	return 0;
}

static int test_eacces(const char *tmpdir)
{
	char noaccess_dir[96];
	struct sockaddr_un un_addr;
	int n, status;
	pid_t pid, w;

	n = snprintf(noaccess_dir, sizeof(noaccess_dir), "%s/noaccess", tmpdir);
	if (n < 0 || (size_t)n >= sizeof(noaccess_dir)) {
		fprintf(stderr, "FAIL: EACCES path overflow\n");
		return -1;
	}
	if (mkdir(noaccess_dir, 0700) != 0) {
		fprintf(stderr, "FAIL: mkdir(%s): %s\n", noaccess_dir, strerror(errno));
		return -1;
	}
	if (fill_unix_addr(&un_addr, tmpdir, "noaccess/s") != 0) {
		rmdir(noaccess_dir);
		return -1;
	}

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for EACCES: %s\n", strerror(errno));
		rmdir(noaccess_dir);
		return -1;
	}
	if (pid == 0) {
		struct sockaddr_in sin;
		int fd, ret, err;

		if (setgid(65534) != 0)
			_exit(10);
		if (setuid(65534) != 0)
			_exit(11);

		/* Unprivileged bind to privileged AF_INET port 80 -> EACCES */
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0)
			_exit(12);
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sin.sin_port = htons(80);
		errno = 0;
		ret = bind(fd, (struct sockaddr *)&sin, sizeof(sin));
		err = errno;
		close(fd);
		if (ret != -1 || err != EACCES)
			_exit(13);

		/* Unprivileged bind to AF_UNIX socket in 0700 root directory -> EACCES */
		fd = socket(AF_UNIX, SOCK_STREAM, 0);
		if (fd < 0)
			_exit(14);
		errno = 0;
		ret = bind(fd, (struct sockaddr *)&un_addr, sizeof(un_addr));
		err = errno;
		close(fd);
		if (ret != -1 || err != EACCES)
			_exit(15);

		_exit(0);
	}

	do {
		w = waitpid(pid, &status, 0);
	} while (w < 0 && errno == EINTR);
	rmdir(noaccess_dir);

	if (w < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EACCES child failed (w=%d status=0x%x)\n",
			(int)w, status);
		return -1;
	}
	printf("PASS: EACCES returned for unprivileged AF_INET privileged port and restricted AF_UNIX directory\n");
	return 0;
}

static int test_eaddrinuse(const char *tmpdir)
{
	struct sockaddr_in sin, bound;
	struct sockaddr_un sun;
	socklen_t bound_len = sizeof(bound);
	int fd1, fd2, ret, err;

	/* AF_INET duplicate address/port -> EADDRINUSE */
	fd1 = socket(AF_INET, SOCK_STREAM, 0);
	if (fd1 < 0) {
		fprintf(stderr, "FAIL: socket1(AF_INET) EADDRINUSE: %s\n", strerror(errno));
		return -1;
	}
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(0);
	if (bind(fd1, (struct sockaddr *)&sin, sizeof(sin)) != 0 ||
	    getsockname(fd1, (struct sockaddr *)&bound, &bound_len) != 0) {
		fprintf(stderr, "FAIL: setup AF_INET EADDRINUSE: %s\n", strerror(errno));
		close(fd1);
		return -1;
	}
	fd2 = socket(AF_INET, SOCK_STREAM, 0);
	if (fd2 < 0) {
		fprintf(stderr, "FAIL: socket2(AF_INET) EADDRINUSE: %s\n", strerror(errno));
		close(fd1);
		return -1;
	}
	errno = 0;
	ret = bind(fd2, (struct sockaddr *)&bound, sizeof(bound));
	err = errno;
	close(fd2);
	close(fd1);
	if (ret != -1 || err != EADDRINUSE) {
		fprintf(stderr, "FAIL: AF_INET duplicate bind returned %d errno=%d (expected EADDRINUSE)\n",
			ret, err);
		return -1;
	}

	/* AF_UNIX duplicate pathname -> EADDRINUSE */
	if (fill_unix_addr(&sun, tmpdir, "inuse.sock") != 0)
		return -1;
	fd1 = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd1 < 0) {
		fprintf(stderr, "FAIL: socket1(AF_UNIX) EADDRINUSE: %s\n", strerror(errno));
		return -1;
	}
	if (bind(fd1, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
		fprintf(stderr, "FAIL: setup AF_UNIX EADDRINUSE: %s\n", strerror(errno));
		close(fd1);
		return -1;
	}
	fd2 = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd2 < 0) {
		fprintf(stderr, "FAIL: socket2(AF_UNIX) EADDRINUSE: %s\n", strerror(errno));
		close(fd1);
		unlink(sun.sun_path);
		return -1;
	}
	errno = 0;
	ret = bind(fd2, (struct sockaddr *)&sun, sizeof(sun));
	err = errno;
	close(fd2);
	close(fd1);
	unlink(sun.sun_path);
	if (ret != -1 || err != EADDRINUSE) {
		fprintf(stderr, "FAIL: AF_UNIX duplicate bind returned %d errno=%d (expected EADDRINUSE)\n",
			ret, err);
		return -1;
	}

	printf("PASS: EADDRINUSE returned for duplicate AF_INET and AF_UNIX addresses\n");
	return 0;
}

static int test_ebadf(void)
{
	struct sockaddr_in sin;
	int ret, err;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(0);

	errno = 0;
	ret = bind(-1, (struct sockaddr *)&sin, sizeof(sin));
	err = errno;
	if (ret != -1 || err != EBADF) {
		fprintf(stderr, "FAIL: bind(-1) returned %d errno=%d (expected EBADF)\n", ret, err);
		return -1;
	}
	printf("PASS: EBADF returned for invalid file descriptor\n");
	return 0;
}

static int test_einval(void)
{
	struct sockaddr_in sin;
	int fd, ret, err;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(0);

	/* Already-bound socket -> EINVAL */
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_INET) EINVAL rebind: %s\n", strerror(errno));
		return -1;
	}
	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
		fprintf(stderr, "FAIL: initial bind EINVAL rebind: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sin, sizeof(sin));
	err = errno;
	close(fd);
	if (ret != -1 || err != EINVAL) {
		fprintf(stderr, "FAIL: second bind returned %d errno=%d (expected EINVAL)\n", ret, err);
		return -1;
	}

	/* Invalid addrlen -> EINVAL */
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_INET) EINVAL addrlen: %s\n", strerror(errno));
		return -1;
	}
	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sin, 2);
	err = errno;
	close(fd);
	if (ret != -1 || err != EINVAL) {
		fprintf(stderr, "FAIL: short addrlen bind returned %d errno=%d (expected EINVAL)\n",
			ret, err);
		return -1;
	}

	printf("PASS: EINVAL returned for already-bound socket and wrong addrlen\n");
	return 0;
}

static int test_enotsock(void)
{
	struct sockaddr_in sin;
	int fd, ret, err;

	fd = open("/dev/null", O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null): %s\n", strerror(errno));
		return -1;
	}
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(0);

	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sin, sizeof(sin));
	err = errno;
	close(fd);
	if (ret != -1 || err != ENOTSOCK) {
		fprintf(stderr, "FAIL: bind(/dev/null) returned %d errno=%d (expected ENOTSOCK)\n",
			ret, err);
		return -1;
	}
	printf("PASS: ENOTSOCK returned for non-socket file descriptor\n");
	return 0;
}

static int test_eaddrnotavail(void)
{
	struct sockaddr_in sin;
	int fd, ret, err;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_INET) EADDRNOTAVAIL: %s\n", strerror(errno));
		return -1;
	}
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(0);
	if (inet_pton(AF_INET, "198.51.100.1", &sin.sin_addr) != 1) {
		fprintf(stderr, "FAIL: inet_pton failed\n");
		close(fd);
		return -1;
	}

	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sin, sizeof(sin));
	err = errno;
	close(fd);
	if (ret != -1 || err != EADDRNOTAVAIL) {
		fprintf(stderr, "FAIL: non-local bind returned %d errno=%d (expected EADDRNOTAVAIL)\n",
			ret, err);
		return -1;
	}
	printf("PASS: EADDRNOTAVAIL returned for non-local IPv4 address\n");
	return 0;
}

static int test_efault(void)
{
	void *bad;
	int fd, ret, err;

	bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_NONE): %s\n", strerror(errno));
		return -1;
	}
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX) EFAULT: %s\n", strerror(errno));
		munmap(bad, 4096);
		return -1;
	}

	errno = 0;
	ret = bind(fd, (const struct sockaddr *)bad, sizeof(struct sockaddr_un));
	err = errno;
	close(fd);
	munmap(bad, 4096);
	if (ret != -1 || err != EFAULT) {
		fprintf(stderr, "FAIL: bind(PROT_NONE) returned %d errno=%d (expected EFAULT)\n",
			ret, err);
		return -1;
	}
	printf("PASS: EFAULT returned for inaccessible addr pointer\n");
	return 0;
}

static int test_eloop(const char *tmpdir)
{
	char path_a[96], path_b[96];
	struct sockaddr_un sun;
	int n1, n2, fd, ret, err;

	n1 = snprintf(path_a, sizeof(path_a), "%s/loop_a", tmpdir);
	n2 = snprintf(path_b, sizeof(path_b), "%s/loop_b", tmpdir);
	if (n1 < 0 || (size_t)n1 >= sizeof(path_a) || n2 < 0 || (size_t)n2 >= sizeof(path_b)) {
		fprintf(stderr, "FAIL: ELOOP path overflow\n");
		return -1;
	}
	if (symlink("loop_b", path_a) != 0) {
		fprintf(stderr, "FAIL: symlink(loop_a): %s\n", strerror(errno));
		return -1;
	}
	if (symlink("loop_a", path_b) != 0) {
		fprintf(stderr, "FAIL: symlink(loop_b): %s\n", strerror(errno));
		unlink(path_a);
		return -1;
	}
	if (fill_unix_addr(&sun, tmpdir, "loop_a/s") != 0) {
		unlink(path_a);
		unlink(path_b);
		return -1;
	}

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX) ELOOP: %s\n", strerror(errno));
		unlink(path_a);
		unlink(path_b);
		return -1;
	}

	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sun, sizeof(sun));
	err = errno;
	close(fd);
	unlink(path_a);
	unlink(path_b);
	if (ret != -1 || err != ELOOP) {
		fprintf(stderr, "FAIL: symlink loop bind returned %d errno=%d (expected ELOOP)\n",
			ret, err);
		return -1;
	}
	printf("PASS: ELOOP returned for symbolic link loop in AF_UNIX path\n");
	return 0;
}

static int test_enametoolong(const char *tmpdir)
{
	char target[301];
	char linkpath[96];
	struct sockaddr_un sun;
	int n, fd, ret, err;

	memset(target, 'a', sizeof(target) - 1);
	target[sizeof(target) - 1] = '\0';

	n = snprintf(linkpath, sizeof(linkpath), "%s/longsym", tmpdir);
	if (n < 0 || (size_t)n >= sizeof(linkpath)) {
		fprintf(stderr, "FAIL: ENAMETOOLONG path overflow\n");
		return -1;
	}
	if (symlink(target, linkpath) != 0) {
		fprintf(stderr, "FAIL: symlink(longsym): %s\n", strerror(errno));
		return -1;
	}
	if (fill_unix_addr(&sun, tmpdir, "longsym/s") != 0) {
		unlink(linkpath);
		return -1;
	}

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX) ENAMETOOLONG: %s\n", strerror(errno));
		unlink(linkpath);
		return -1;
	}

	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sun, sizeof(sun));
	err = errno;
	close(fd);
	unlink(linkpath);
	if (ret != -1 || err != ENAMETOOLONG) {
		fprintf(stderr, "FAIL: long component bind returned %d errno=%d (expected ENAMETOOLONG)\n",
			ret, err);
		return -1;
	}
	printf("PASS: ENAMETOOLONG returned for oversized path component in AF_UNIX path\n");
	return 0;
}

static int test_enoent(const char *tmpdir)
{
	struct sockaddr_un sun;
	int fd, ret, err;

	if (fill_unix_addr(&sun, tmpdir, "nonexistent_dir/s") != 0)
		return -1;
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX) ENOENT: %s\n", strerror(errno));
		return -1;
	}

	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sun, sizeof(sun));
	err = errno;
	close(fd);
	if (ret != -1 || err != ENOENT) {
		fprintf(stderr, "FAIL: missing dir bind returned %d errno=%d (expected ENOENT)\n",
			ret, err);
		return -1;
	}
	printf("PASS: ENOENT returned for nonexistent directory prefix in AF_UNIX path\n");
	return 0;
}

static int test_enotdir(const char *tmpdir)
{
	char regfile[96];
	struct sockaddr_un sun;
	int n, rfd, fd, ret, err;

	n = snprintf(regfile, sizeof(regfile), "%s/regfile", tmpdir);
	if (n < 0 || (size_t)n >= sizeof(regfile)) {
		fprintf(stderr, "FAIL: ENOTDIR path overflow\n");
		return -1;
	}
	rfd = open(regfile, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (rfd < 0) {
		fprintf(stderr, "FAIL: open(regfile): %s\n", strerror(errno));
		return -1;
	}
	close(rfd);

	if (fill_unix_addr(&sun, tmpdir, "regfile/s") != 0) {
		unlink(regfile);
		return -1;
	}
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX) ENOTDIR: %s\n", strerror(errno));
		unlink(regfile);
		return -1;
	}

	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sun, sizeof(sun));
	err = errno;
	close(fd);
	unlink(regfile);
	if (ret != -1 || err != ENOTDIR) {
		fprintf(stderr, "FAIL: non-dir prefix bind returned %d errno=%d (expected ENOTDIR)\n",
			ret, err);
		return -1;
	}
	printf("PASS: ENOTDIR returned for non-directory path component in AF_UNIX path\n");
	return 0;
}

static int test_erofs(const char *tmpdir)
{
	char ro_dir[96];
	struct sockaddr_un sun;
	int n, fd, ret, err;

	n = snprintf(ro_dir, sizeof(ro_dir), "%s/ro", tmpdir);
	if (n < 0 || (size_t)n >= sizeof(ro_dir)) {
		fprintf(stderr, "FAIL: EROFS path overflow\n");
		return -1;
	}
	if (mkdir(ro_dir, 0755) != 0) {
		fprintf(stderr, "FAIL: mkdir(%s): %s\n", ro_dir, strerror(errno));
		return -1;
	}
	if (syscall(__NR_mount, "none", ro_dir, "tmpfs", (unsigned long)MS_RDONLY, "size=1M") != 0) {
		fprintf(stderr, "FAIL: mount read-only tmpfs on %s: %s\n", ro_dir, strerror(errno));
		rmdir(ro_dir);
		return -1;
	}

	if (fill_unix_addr(&sun, tmpdir, "ro/s") != 0) {
		syscall(__NR_umount2, ro_dir, 0);
		rmdir(ro_dir);
		return -1;
	}
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: socket(AF_UNIX) EROFS: %s\n", strerror(errno));
		syscall(__NR_umount2, ro_dir, 0);
		rmdir(ro_dir);
		return -1;
	}

	errno = 0;
	ret = bind(fd, (struct sockaddr *)&sun, sizeof(sun));
	err = errno;
	close(fd);
	syscall(__NR_umount2, ro_dir, 0);
	rmdir(ro_dir);
	if (ret != -1 || err != EROFS) {
		fprintf(stderr, "FAIL: read-only fs bind returned %d errno=%d (expected EROFS)\n",
			ret, err);
		return -1;
	}
	printf("PASS: EROFS returned for AF_UNIX socket on read-only filesystem\n");
	return 0;
}

int main(void)
{
	char tmpdir[] = "/tmp/bind_test_XXXXXX";
	int failures = 0;

	if (!mkdtemp(tmpdir)) {
		fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
		return 1;
	}
	if (chmod(tmpdir, 0755) != 0) {
		fprintf(stderr, "FAIL: chmod(%s): %s\n", tmpdir, strerror(errno));
		rmdir(tmpdir);
		return 1;
	}

	if (test_positive_inet() != 0)
		failures++;
	if (test_positive_unix(tmpdir) != 0)
		failures++;
	if (test_positive_unix_abstract() != 0)
		failures++;
	if (test_eacces(tmpdir) != 0)
		failures++;
	if (test_eaddrinuse(tmpdir) != 0)
		failures++;
	if (test_ebadf() != 0)
		failures++;
	if (test_einval() != 0)
		failures++;
	if (test_enotsock() != 0)
		failures++;
	if (test_eaddrnotavail() != 0)
		failures++;
	if (test_efault() != 0)
		failures++;
	if (test_eloop(tmpdir) != 0)
		failures++;
	if (test_enametoolong(tmpdir) != 0)
		failures++;
	if (test_enoent(tmpdir) != 0)
		failures++;
	if (test_enotdir(tmpdir) != 0)
		failures++;
	if (test_erofs(tmpdir) != 0)
		failures++;

	rmdir(tmpdir);
	if (failures != 0) {
		fprintf(stderr, "FAIL: %d bind(2) verification test(s) failed\n", failures);
		return 1;
	}
	printf("PASS: all bind(2) positive and errno tests passed\n");
	return 0;
}
