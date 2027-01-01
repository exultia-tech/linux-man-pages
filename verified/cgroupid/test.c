// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/pidfd.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

struct pidfd_info_v0 {
	__u64 mask;
	__u64 cgroupid;
	__u32 pid;
	__u32 tgid;
	__u32 ppid;
	__u32 ruid;
	__u32 rgid;
	__u32 euid;
	__u32 egid;
	__u32 suid;
	__u32 sgid;
	__u32 fsuid;
	__u32 fsgid;
	__s32 exit_code;
};

struct pidfd_info_small {
	__u64 mask;
	__u64 cgroupid;
};

_Static_assert(sizeof(struct pidfd_info_v0) == PIDFD_INFO_SIZE_VER0,
	       "pidfd_info_v0 size mismatch");
_Static_assert(sizeof(struct pidfd_info_small) < PIDFD_INFO_SIZE_VER0,
	       "pidfd_info_small must be smaller than VER0");

static int sys_pidfd_open(pid_t pid, unsigned int flags)
{
	return (int)syscall(__NR_pidfd_open, pid, flags);
}

static int sys_openat(const char *path, int flags, mode_t mode)
{
	return (int)syscall(__NR_openat, AT_FDCWD, path, flags, mode);
}

static int get_dir_inode(const char *path, uint64_t *ino_out)
{
	struct stat st;
	int fd;

	fd = sys_openat(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: openat(%s) failed: %s\n",
			path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0) {
		fprintf(stderr, "FAIL: fstat(%s) failed: %s\n",
			path, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	*ino_out = (uint64_t)st.st_ino;
	return 0;
}

static int write_pid_to_file(const char *path, pid_t pid)
{
	char buf[32];
	int len, fd;
	ssize_t n;

	len = snprintf(buf, sizeof(buf), "%d\n", (int)pid);
	if (len <= 0 || (size_t)len >= sizeof(buf)) {
		fprintf(stderr, "FAIL: snprintf pid failed\n");
		return -1;
	}
	fd = sys_openat(path, O_WRONLY | O_CLOEXEC, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: openat(%s) failed: %s\n",
			path, strerror(errno));
		return -1;
	}
	n = write(fd, buf, (size_t)len);
	if (n != (ssize_t)len) {
		fprintf(stderr, "FAIL: write(%s) failed: %s\n",
			path, n < 0 ? strerror(errno) : "short write");
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int get_self_cgroup_inode(uint64_t *ino_out)
{
	char buf[4096];
	char cgpath[4096];
	ssize_t n;
	int fd;
	char *line, *saveptr = NULL;
	const char *rel = NULL;

	fd = sys_openat("/proc/self/cgroup", O_RDONLY | O_CLOEXEC, 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: openat(/proc/self/cgroup) failed: %s\n",
			strerror(errno));
		return -1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) {
		fprintf(stderr, "FAIL: read(/proc/self/cgroup) failed\n");
		return -1;
	}
	buf[n] = '\0';

	for (line = strtok_r(buf, "\n", &saveptr); line != NULL;
	     line = strtok_r(NULL, "\n", &saveptr)) {
		if (strncmp(line, "0::", 3) == 0) {
			rel = line + 3;
			break;
		}
	}
	if (!rel || rel[0] != '/') {
		fprintf(stderr, "FAIL: missing cgroup2 entry in /proc/self/cgroup\n");
		return -1;
	}
	if (strcmp(rel, "/") == 0) {
		int m = snprintf(cgpath, sizeof(cgpath), "/sys/fs/cgroup");

		if (m < 0 || (size_t)m >= sizeof(cgpath))
			return -1;
	} else {
		int m = snprintf(cgpath, sizeof(cgpath), "/sys/fs/cgroup%s", rel);

		if (m < 0 || (size_t)m >= sizeof(cgpath))
			return -1;
	}
	return get_dir_inode(cgpath, ino_out);
}

static int test_self_cgroupid(int self_pidfd, uint64_t *self_cg_ino_out)
{
	uint64_t self_cg_ino = 0;
	struct pidfd_info info;
	struct pidfd_info_v0 v0;
	unsigned long v0_cmd;

	if (get_self_cgroup_inode(&self_cg_ino) < 0)
		return -1;
	if (self_cg_ino == 0) {
		fprintf(stderr, "FAIL: self cgroup inode is 0\n");
		return -1;
	}

	/* mask=0 must still populate PIDFD_INFO_CGROUPID and cgroupid */
	memset(&info, 0, sizeof(info));
	if (ioctl(self_pidfd, PIDFD_GET_INFO, &info) < 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(self, mask=0) failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (!(info.mask & PIDFD_INFO_CGROUPID)) {
		fprintf(stderr, "FAIL: PIDFD_INFO_CGROUPID not set for self (mask=0)\n");
		return -1;
	}
	if ((uint64_t)info.cgroupid != self_cg_ino) {
		fprintf(stderr, "FAIL: self cgroupid=%llu != cgroupfs ino=%llu\n",
			(unsigned long long)info.cgroupid,
			(unsigned long long)self_cg_ino);
		return -1;
	}
	if (!(info.mask & PIDFD_INFO_PID) || info.pid != (uint32_t)getpid() ||
	    info.tgid != (uint32_t)getpid() || info.ppid != (uint32_t)getppid()) {
		fprintf(stderr, "FAIL: self pid/tgid/ppid mismatch\n");
		return -1;
	}
	if (!(info.mask & PIDFD_INFO_CREDS) ||
	    info.ruid != (uint32_t)getuid() ||
	    info.euid != (uint32_t)geteuid() ||
	    info.rgid != (uint32_t)getgid() ||
	    info.egid != (uint32_t)getegid()) {
		fprintf(stderr, "FAIL: self credentials mismatch\n");
		return -1;
	}
	printf("PASS: self PIDFD_GET_INFO(mask=0) populated cgroupid=%llu matching cgroupfs inode\n",
	       (unsigned long long)info.cgroupid);

	/* Explicit PIDFD_INFO_CGROUPID request */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	if (ioctl(self_pidfd, PIDFD_GET_INFO, &info) < 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(self, PIDFD_INFO_CGROUPID) failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (!(info.mask & PIDFD_INFO_CGROUPID) ||
	    (uint64_t)info.cgroupid != self_cg_ino) {
		fprintf(stderr, "FAIL: explicit PIDFD_INFO_CGROUPID mismatch\n");
		return -1;
	}
	printf("PASS: self PIDFD_GET_INFO(mask=PIDFD_INFO_CGROUPID) returned cgroupid=%llu\n",
	       (unsigned long long)info.cgroupid);

	/* Minimum VER0 (64-byte) extensible ioctl struct */
	memset(&v0, 0, sizeof(v0));
	v0_cmd = _IOWR(PIDFS_IOCTL_MAGIC, 11, struct pidfd_info_v0);
	if (ioctl(self_pidfd, v0_cmd, &v0) < 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(VER0) failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (!(v0.mask & PIDFD_INFO_CGROUPID) ||
	    (uint64_t)v0.cgroupid != self_cg_ino) {
		fprintf(stderr, "FAIL: VER0 cgroupid mismatch\n");
		return -1;
	}
	printf("PASS: self PIDFD_GET_INFO(PIDFD_INFO_SIZE_VER0) returned cgroupid=%llu\n",
	       (unsigned long long)v0.cgroupid);

	*self_cg_ino_out = self_cg_ino;
	return 0;
}

static int test_child_with_pipes(const char *procs_path, uint64_t subcg_ino)
{
	int ready_pipe[2];
	int go_pipe[2];
	pid_t child;
	int status = 0;
	int child_pidfd;
	char ch = 0;
	ssize_t n;
	struct pidfd_info info;

	if (pipe(ready_pipe) < 0) {
		fprintf(stderr, "FAIL: pipe(ready) failed: %s\n", strerror(errno));
		return -1;
	}
	if (pipe(go_pipe) < 0) {
		fprintf(stderr, "FAIL: pipe(go) failed: %s\n", strerror(errno));
		close(ready_pipe[0]);
		close(ready_pipe[1]);
		return -1;
	}

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork() failed: %s\n", strerror(errno));
		close(ready_pipe[0]);
		close(ready_pipe[1]);
		close(go_pipe[0]);
		close(go_pipe[1]);
		return -1;
	}

	if (child == 0) {
		char wake = 'R';
		char go = 0;

		close(ready_pipe[0]);
		close(go_pipe[1]);
		if (write(ready_pipe[1], &wake, 1) != 1) {
			close(ready_pipe[1]);
			close(go_pipe[0]);
			_exit(10);
		}
		close(ready_pipe[1]);
		if (read(go_pipe[0], &go, 1) != 1) {
			close(go_pipe[0]);
			_exit(11);
		}
		close(go_pipe[0]);
		_exit(42);
	}

	close(ready_pipe[1]);
	close(go_pipe[0]);

	do {
		n = read(ready_pipe[0], &ch, 1);
	} while (n < 0 && errno == EINTR);
	close(ready_pipe[0]);

	if (n != 1 || ch != 'R') {
		fprintf(stderr, "FAIL: child ready handshake failed\n");
		close(go_pipe[1]);
		(void)waitpid(child, &status, 0);
		return -1;
	}

	child_pidfd = sys_pidfd_open(child, 0);
	if (child_pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(child) failed: %s\n",
			strerror(errno));
		close(go_pipe[1]);
		(void)waitpid(child, &status, 0);
		return -1;
	}

	if (write_pid_to_file(procs_path, child) < 0) {
		close(child_pidfd);
		close(go_pipe[1]);
		(void)waitpid(child, &status, 0);
		return -1;
	}

	/* Live child moved into sub-cgroup: cgroupid must match subcg_ino */
	memset(&info, 0, sizeof(info));
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) < 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(live child) failed: %s\n",
			strerror(errno));
		close(child_pidfd);
		close(go_pipe[1]);
		(void)waitpid(child, &status, 0);
		return -1;
	}
	if (!(info.mask & PIDFD_INFO_CGROUPID) ||
	    (uint64_t)info.cgroupid != subcg_ino) {
		fprintf(stderr, "FAIL: live child cgroupid=%llu != subcg_ino=%llu\n",
			(unsigned long long)info.cgroupid,
			(unsigned long long)subcg_ino);
		close(child_pidfd);
		close(go_pipe[1]);
		(void)waitpid(child, &status, 0);
		return -1;
	}
	if (!(info.mask & PIDFD_INFO_PID) || info.pid != (uint32_t)child) {
		fprintf(stderr, "FAIL: live child pid mismatch (%u != %d)\n",
			(unsigned int)info.pid, (int)child);
		close(child_pidfd);
		close(go_pipe[1]);
		(void)waitpid(child, &status, 0);
		return -1;
	}
	printf("PASS: live child in sub-cgroup returned cgroupid=%llu\n",
	       (unsigned long long)info.cgroupid);

	ch = 'G';
	do {
		n = write(go_pipe[1], &ch, 1);
	} while (n < 0 && errno == EINTR);
	close(go_pipe[1]);

	if (n != 1) {
		fprintf(stderr, "FAIL: failed to wake child\n");
		close(child_pidfd);
		(void)waitpid(child, &status, 0);
		return -1;
	}

	while (waitpid(child, &status, 0) < 0) {
		if (errno != EINTR) {
			fprintf(stderr, "FAIL: waitpid(child) failed: %s\n",
				strerror(errno));
			close(child_pidfd);
			return -1;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 42) {
		fprintf(stderr, "FAIL: child exited with status 0x%x\n", status);
		close(child_pidfd);
		return -1;
	}

	/* Reaped child without PIDFD_INFO_EXIT must return ESRCH */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != -1 || errno != ESRCH) {
		fprintf(stderr, "FAIL: reaped child without PIDFD_INFO_EXIT expected ESRCH, got errno=%d\n",
			errno);
		close(child_pidfd);
		return -1;
	}
	printf("PASS: PIDFD_GET_INFO on reaped task without PIDFD_INFO_EXIT returned ESRCH\n");

	/* Reaped child with PIDFD_INFO_EXIT preserves cgroupid recorded at exit */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_EXIT;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) < 0) {
		fprintf(stderr, "FAIL: reaped child PIDFD_INFO_EXIT failed: %s\n",
			strerror(errno));
		close(child_pidfd);
		return -1;
	}
	if (!(info.mask & PIDFD_INFO_EXIT) ||
	    !(info.mask & PIDFD_INFO_CGROUPID) ||
	    (uint64_t)info.cgroupid != subcg_ino) {
		fprintf(stderr, "FAIL: reaped child mask=0x%llx cgroupid=%llu != %llu\n",
			(unsigned long long)info.mask,
			(unsigned long long)info.cgroupid,
			(unsigned long long)subcg_ino);
		close(child_pidfd);
		return -1;
	}
	if (!WIFEXITED(info.exit_code) || WEXITSTATUS(info.exit_code) != 42) {
		fprintf(stderr, "FAIL: reaped child exit_code=0x%x unexpected\n",
			(unsigned int)info.exit_code);
		close(child_pidfd);
		return -1;
	}
	if (info.mask & PIDFD_INFO_PID) {
		fprintf(stderr, "FAIL: PIDFD_INFO_PID set for reaped child\n");
		close(child_pidfd);
		return -1;
	}
	printf("PASS: reaped child PIDFD_INFO_EXIT preserved cgroupid=%llu and exit_code=42\n",
	       (unsigned long long)info.cgroupid);

	close(child_pidfd);
	return 0;
}

static int test_child_cgroup_and_exit(uint64_t self_cg_ino)
{
	char subcg[256];
	char procs_path[300];
	uint64_t subcg_ino = 0;
	int n, ret;

	n = snprintf(subcg, sizeof(subcg),
		     "/sys/fs/cgroup/pidfd_cgtest_%d", (int)getpid());
	if (n < 0 || (size_t)n >= sizeof(subcg))
		return -1;

	n = snprintf(procs_path, sizeof(procs_path), "%s/cgroup.procs", subcg);
	if (n < 0 || (size_t)n >= sizeof(procs_path))
		return -1;

	if (mkdir(subcg, 0755) < 0) {
		fprintf(stderr, "FAIL: mkdir(%s) failed: %s\n",
			subcg, strerror(errno));
		return -1;
	}

	if (get_dir_inode(subcg, &subcg_ino) < 0) {
		(void)rmdir(subcg);
		return -1;
	}
	if (subcg_ino == 0 || subcg_ino == self_cg_ino) {
		fprintf(stderr, "FAIL: unexpected subcg_ino=%llu (self=%llu)\n",
			(unsigned long long)subcg_ino,
			(unsigned long long)self_cg_ino);
		(void)rmdir(subcg);
		return -1;
	}

	ret = test_child_with_pipes(procs_path, subcg_ino);
	(void)rmdir(subcg);
	return ret;
}

static int test_negative_cases(int self_pidfd)
{
	struct pidfd_info info;
	struct pidfd_info_small small;
	unsigned long small_cmd;
	void *bad_ptr;
	int nullfd;

	/* EINVAL: NULL arg to PIDFD_GET_INFO and invalid pidfd_open args */
	if (ioctl(self_pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(NULL) expected EINVAL, got errno=%d\n",
			errno);
		return -1;
	}
	if (sys_pidfd_open(-1, 0) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: pidfd_open(-1, 0) expected EINVAL, got errno=%d\n",
			errno);
		return -1;
	}
	if (sys_pidfd_open(getpid(), ~0U) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: pidfd_open(pid, ~0U) expected EINVAL, got errno=%d\n",
			errno);
		return -1;
	}
	printf("PASS: PIDFD_GET_INFO NULL arg and invalid pidfd_open args returned EINVAL\n");

	/* EFAULT: inaccessible PROT_NONE pointer */
	bad_ptr = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
		return -1;
	}
	if (ioctl(self_pidfd, PIDFD_GET_INFO, bad_ptr) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(PROT_NONE) expected EFAULT, got errno=%d\n",
			errno);
		munmap(bad_ptr, 4096);
		return -1;
	}
	munmap(bad_ptr, 4096);
	printf("PASS: PIDFD_GET_INFO with PROT_NONE pointer returned EFAULT\n");

	/* ENOTTY: undersized struct and non-pidfd file descriptor */
	memset(&small, 0, sizeof(small));
	small_cmd = _IOWR(PIDFS_IOCTL_MAGIC, 11, struct pidfd_info_small);
	if (ioctl(self_pidfd, small_cmd, &small) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(undersized) expected ENOTTY, got errno=%d\n",
			errno);
		return -1;
	}
	nullfd = sys_openat("/dev/null", O_RDONLY | O_CLOEXEC, 0);
	if (nullfd < 0) {
		fprintf(stderr, "FAIL: openat(/dev/null) failed: %s\n", strerror(errno));
		return -1;
	}
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	if (ioctl(nullfd, PIDFD_GET_INFO, &info) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(/dev/null) expected ENOTTY, got errno=%d\n",
			errno);
		close(nullfd);
		return -1;
	}
	close(nullfd);
	printf("PASS: PIDFD_GET_INFO undersized struct and non-pidfd returned ENOTTY\n");

	/* ESRCH: nonexistent PID in pidfd_open */
	if (sys_pidfd_open(INT_MAX, 0) != -1 || errno != ESRCH) {
		fprintf(stderr, "FAIL: pidfd_open(INT_MAX, 0) expected ESRCH, got errno=%d\n",
			errno);
		return -1;
	}
	printf("PASS: pidfd_open on nonexistent PID returned ESRCH\n");

	return 0;
}

static int test_eremote(int self_pidfd)
{
	pid_t child;
	int status = 0;

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork(eremote) failed: %s\n", strerror(errno));
		return -1;
	}
	if (child == 0) {
		pid_t grand;
		int gstatus = 0;

		if (unshare(CLONE_NEWPID) < 0)
			_exit(20);
		grand = fork();
		if (grand < 0)
			_exit(21);
		if (grand == 0) {
			struct pidfd_info info;

			memset(&info, 0, sizeof(info));
			info.mask = PIDFD_INFO_CGROUPID;
			if (ioctl(self_pidfd, PIDFD_GET_INFO, &info) == -1 &&
			    errno == EREMOTE)
				_exit(0);
			_exit(22);
		}
		while (waitpid(grand, &gstatus, 0) < 0) {
			if (errno != EINTR)
				_exit(23);
		}
		if (WIFEXITED(gstatus) && WEXITSTATUS(gstatus) == 0)
			_exit(0);
		_exit(24);
	}

	while (waitpid(child, &status, 0) < 0) {
		if (errno != EINTR) {
			fprintf(stderr, "FAIL: waitpid(eremote) failed: %s\n",
				strerror(errno));
			return -1;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EREMOTE child failed (status=0x%x)\n", status);
		return -1;
	}
	printf("PASS: PIDFD_GET_INFO from child PID namespace returned EREMOTE\n");
	return 0;
}

static int test_emfile(void)
{
	pid_t child;
	int status = 0;

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork(emfile) failed: %s\n", strerror(errno));
		return -1;
	}
	if (child == 0) {
		struct rlimit rl = { .rlim_cur = 0, .rlim_max = 0 };
		int fd;

		if (setrlimit(RLIMIT_NOFILE, &rl) < 0)
			_exit(30);
		fd = sys_pidfd_open(getpid(), 0);
		if (fd == -1 && errno == EMFILE)
			_exit(0);
		if (fd >= 0)
			close(fd);
		_exit(31);
	}

	while (waitpid(child, &status, 0) < 0) {
		if (errno != EINTR) {
			fprintf(stderr, "FAIL: waitpid(emfile) failed: %s\n",
				strerror(errno));
			return -1;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EMFILE child failed (status=0x%x)\n", status);
		return -1;
	}
	printf("PASS: pidfd_open with RLIMIT_NOFILE=0 returned EMFILE\n");
	return 0;
}

int main(void)
{
	uint64_t self_cg_ino = 0;
	int self_pidfd;

	self_pidfd = sys_pidfd_open(getpid(), 0);
	if (self_pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(self) failed: %s\n",
			strerror(errno));
		return EXIT_FAILURE;
	}

	if (test_self_cgroupid(self_pidfd, &self_cg_ino) < 0) {
		close(self_pidfd);
		return EXIT_FAILURE;
	}
	if (test_child_cgroup_and_exit(self_cg_ino) < 0) {
		close(self_pidfd);
		return EXIT_FAILURE;
	}
	if (test_negative_cases(self_pidfd) < 0) {
		close(self_pidfd);
		return EXIT_FAILURE;
	}
	if (test_eremote(self_pidfd) < 0) {
		close(self_pidfd);
		return EXIT_FAILURE;
	}
	if (test_emfile() < 0) {
		close(self_pidfd);
		return EXIT_FAILURE;
	}

	close(self_pidfd);
	printf("PASS: all cgroupid tests succeeded\n");
	return EXIT_SUCCESS;
}
