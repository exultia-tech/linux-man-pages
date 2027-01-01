// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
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
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CGROUP2_MAGIC_VAL 0x63677270UL

struct tiny_pidfd_info {
	uint64_t mask;
};

static int get_self_cgroup2_inode(uint64_t *ino_out)
{
	char buf[4096];
	char cg_path[4200];
	ssize_t n;
	int fd, cgfd;
	char *line, *nl, *rel;
	struct stat st;
	struct statfs sfs;

	fd = (int)syscall(__NR_openat, AT_FDCWD, "/proc/self/cgroup", O_RDONLY, 0);
	if (fd < 0)
		return -1;

	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';

	rel = NULL;
	line = buf;
	while (*line != '\0') {
		nl = strchr(line, '\n');
		if (nl != NULL)
			*nl = '\0';
		if (strncmp(line, "0::", 3) == 0) {
			rel = line + 3;
			break;
		}
		if (nl == NULL)
			break;
		line = nl + 1;
	}
	if (rel == NULL)
		return -1;

	if (strcmp(rel, "/") == 0 || rel[0] == '\0') {
		snprintf(cg_path, sizeof(cg_path), "/sys/fs/cgroup");
	} else {
		int written = snprintf(cg_path, sizeof(cg_path), "/sys/fs/cgroup%s", rel);
		if (written < 0 || (size_t)written >= sizeof(cg_path))
			return -1;
	}

	cgfd = (int)syscall(__NR_openat, AT_FDCWD, cg_path, O_RDONLY | O_DIRECTORY, 0);
	if (cgfd < 0)
		return -1;

	if (fstatfs(cgfd, &sfs) != 0 || (unsigned long)sfs.f_type != CGROUP2_MAGIC_VAL) {
		close(cgfd);
		return -1;
	}
	if (fstat(cgfd, &st) != 0) {
		close(cgfd);
		return -1;
	}
	close(cgfd);

	*ino_out = (uint64_t)st.st_ino;
	return 0;
}

static int test_emfile(void)
{
	pid_t child;
	int status = 0;

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork for EMFILE test failed: %s\n", strerror(errno));
		return 1;
	}
	if (child == 0) {
		struct rlimit rl;
		long fd;

		if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
			_exit(2);
		rl.rlim_cur = 0;
		if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
			_exit(3);
		errno = 0;
		fd = syscall(__NR_pidfd_open, getpid(), 0);
		if (fd >= 0) {
			close((int)fd);
			_exit(4);
		}
		if (errno == EMFILE)
			_exit(0);
		_exit(5);
	}

	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EMFILE child test failed (status=%d)\n", status);
		return 1;
	}
	printf("PASS: pidfd_open with RLIMIT_NOFILE=0 failed with EMFILE\n");
	return 0;
}

static int test_eremote(int parent_pidfd)
{
	pid_t child;
	int status = 0;

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork for EREMOTE test failed: %s\n", strerror(errno));
		return 1;
	}
	if (child == 0) {
		pid_t grandchild;
		int gstatus = 0;

		if (unshare(CLONE_NEWPID) != 0) {
			close(parent_pidfd);
			_exit(2);
		}
		grandchild = fork();
		if (grandchild < 0) {
			close(parent_pidfd);
			_exit(3);
		}
		if (grandchild == 0) {
			struct pidfd_info info;
			int ret;

			memset(&info, 0, sizeof(info));
			info.mask = PIDFD_INFO_CGROUPID;
			errno = 0;
			ret = ioctl(parent_pidfd, PIDFD_GET_INFO, &info);
			close(parent_pidfd);
			if (ret == -1 && errno == EREMOTE)
				_exit(0);
			_exit(4);
		}
		close(parent_pidfd);
		if (waitpid(grandchild, &gstatus, 0) != grandchild ||
		    !WIFEXITED(gstatus) || WEXITSTATUS(gstatus) != 0)
			_exit(5);
		_exit(0);
	}

	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EREMOTE child test failed (status=%d)\n", status);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO for task outside caller PID namespace failed with EREMOTE\n");
	return 0;
}

static int test_reaped_child(void)
{
	int sync_pfd[2];
	pid_t child;
	int child_pidfd = -1;
	int status = 0;
	char ch = 'x';
	ssize_t n;
	struct pidfd_info info;
	uint64_t live_cgroupid = 0;

	if (pipe(sync_pfd) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		return 1;
	}

	child = fork();
	if (child < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		close(sync_pfd[0]);
		close(sync_pfd[1]);
		return 1;
	}

	if (child == 0) {
		char dummy = 0;
		ssize_t r;

		close(sync_pfd[1]);
		r = read(sync_pfd[0], &dummy, 1);
		(void)r;
		close(sync_pfd[0]);
		_exit(42);
	}

	close(sync_pfd[0]);

	child_pidfd = (int)syscall(__NR_pidfd_open, child, 0);
	if (child_pidfd < 0) {
		ssize_t w;
		fprintf(stderr, "FAIL: pidfd_open(child) failed: %s\n", strerror(errno));
		w = write(sync_pfd[1], &ch, 1);
		(void)w;
		close(sync_pfd[1]);
		(void)waitpid(child, &status, 0);
		return 1;
	}

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		ssize_t w;
		fprintf(stderr, "FAIL: PIDFD_GET_INFO on live child failed: %s\n", strerror(errno));
		close(child_pidfd);
		w = write(sync_pfd[1], &ch, 1);
		(void)w;
		close(sync_pfd[1]);
		(void)waitpid(child, &status, 0);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_CGROUPID) || info.cgroupid == 0) {
		ssize_t w;
		fprintf(stderr, "FAIL: live child missing PIDFD_INFO_CGROUPID (mask=0x%llx cgroupid=%llu)\n",
			(unsigned long long)info.mask, (unsigned long long)info.cgroupid);
		close(child_pidfd);
		w = write(sync_pfd[1], &ch, 1);
		(void)w;
		close(sync_pfd[1]);
		(void)waitpid(child, &status, 0);
		return 1;
	}
	live_cgroupid = (uint64_t)info.cgroupid;

	n = write(sync_pfd[1], &ch, 1);
	close(sync_pfd[1]);
	if (n != 1) {
		fprintf(stderr, "FAIL: sync pipe write failed\n");
		close(child_pidfd);
		(void)waitpid(child, &status, 0);
		return 1;
	}

	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 42) {
		fprintf(stderr, "FAIL: waitpid(child) unexpected status=%d\n", status);
		close(child_pidfd);
		return 1;
	}

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	errno = 0;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != -1 || errno != ESRCH) {
		fprintf(stderr, "FAIL: expected ESRCH for reaped child without PIDFD_INFO_EXIT, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(child_pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO on reaped task without PIDFD_INFO_EXIT failed with ESRCH\n");

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID | PIDFD_INFO_EXIT;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO on reaped child with PIDFD_INFO_EXIT failed: %s\n",
			strerror(errno));
		close(child_pidfd);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_EXIT) || !(info.mask & PIDFD_INFO_CGROUPID)) {
		fprintf(stderr, "FAIL: reaped child missing EXIT or CGROUPID flag (mask=0x%llx)\n",
			(unsigned long long)info.mask);
		close(child_pidfd);
		return 1;
	}
	if ((info.mask & (PIDFD_INFO_PID | PIDFD_INFO_CREDS)) != 0) {
		fprintf(stderr, "FAIL: reaped child unexpectedly set PID or CREDS (mask=0x%llx)\n",
			(unsigned long long)info.mask);
		close(child_pidfd);
		return 1;
	}
	if ((uint64_t)info.cgroupid != live_cgroupid) {
		fprintf(stderr, "FAIL: reaped child cgroupid %llu != live cgroupid %llu\n",
			(unsigned long long)info.cgroupid, (unsigned long long)live_cgroupid);
		close(child_pidfd);
		return 1;
	}
	if (!WIFEXITED(info.exit_code) || WEXITSTATUS(info.exit_code) != 42) {
		fprintf(stderr, "FAIL: reaped child exit_code unexpected (%d)\n", info.exit_code);
		close(child_pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO on reaped task with PIDFD_INFO_EXIT preserved PIDFD_INFO_CGROUPID=%llu\n",
	       (unsigned long long)info.cgroupid);

	close(child_pidfd);
	return 0;
}

int main(void)
{
	int pidfd = -1;
	int pfd[2];
	struct pidfd_info info;
	struct tiny_pidfd_info tiny;
	uint64_t cgroupid_unrequested = 0;
	uint64_t cg2_ino = 0;
	unsigned long undersized_cmd;
	unsigned long ver0_cmd;
	void *bad_ptr;
	long ret;

	if (test_emfile() != 0)
		return 1;

	errno = 0;
	ret = syscall(__NR_pidfd_open, -1, 0);
	if (ret != -1 || errno != EINVAL) {
		if (ret >= 0)
			close((int)ret);
		fprintf(stderr, "FAIL: pidfd_open(-1, 0) expected EINVAL, got ret=%ld errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: pidfd_open with invalid pid failed with EINVAL\n");

	errno = 0;
	ret = syscall(__NR_pidfd_open, getpid(), ~0U);
	if (ret != -1 || errno != EINVAL) {
		if (ret >= 0)
			close((int)ret);
		fprintf(stderr, "FAIL: pidfd_open(self, ~0U) expected EINVAL, got ret=%ld errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: pidfd_open with invalid flags failed with EINVAL\n");

	pidfd = (int)syscall(__NR_pidfd_open, getpid(), 0);
	if (pidfd < 0) {
		fprintf(stderr, "FAIL: pidfd_open(self) failed: %s\n", strerror(errno));
		return 1;
	}

	/* Positive test 1: mask=0 still returns PIDFD_INFO_CGROUPID unconditionally when available. */
	memset(&info, 0, sizeof(info));
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(mask=0) failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_PID) || !(info.mask & PIDFD_INFO_CREDS) ||
	    !(info.mask & PIDFD_INFO_CGROUPID)) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(mask=0) missing expected base flags (mask=0x%llx)\n",
			(unsigned long long)info.mask);
		close(pidfd);
		return 1;
	}
	if (info.pid != (uint32_t)getpid() || info.tgid != (uint32_t)getpid() ||
	    info.ppid != (uint32_t)getppid() || info.ruid != (uint32_t)getuid() ||
	    info.euid != (uint32_t)geteuid() || info.rgid != (uint32_t)getgid() ||
	    info.egid != (uint32_t)getegid()) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(mask=0) pid/cred mismatch\n");
		close(pidfd);
		return 1;
	}
	if (info.cgroupid == 0) {
		fprintf(stderr, "FAIL: PIDFD_INFO_CGROUPID set but cgroupid == 0\n");
		close(pidfd);
		return 1;
	}
	cgroupid_unrequested = (uint64_t)info.cgroupid;
	printf("PASS: PIDFD_INFO_CGROUPID returned unconditionally with mask=0 (cgroupid=%llu)\n",
	       (unsigned long long)cgroupid_unrequested);

	/* Positive test 2: explicitly requesting PIDFD_INFO_CGROUPID and cross-checking cgroup2 inode. */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(PIDFD_INFO_CGROUPID) failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_CGROUPID) || (uint64_t)info.cgroupid != cgroupid_unrequested) {
		fprintf(stderr, "FAIL: explicit PIDFD_INFO_CGROUPID mismatch (mask=0x%llx cgroupid=%llu)\n",
			(unsigned long long)info.mask, (unsigned long long)info.cgroupid);
		close(pidfd);
		return 1;
	}
	if (get_self_cgroup2_inode(&cg2_ino) == 0) {
		if ((uint64_t)info.cgroupid != cg2_ino) {
			fprintf(stderr, "FAIL: cgroupid %llu != cgroup2 inode %llu\n",
				(unsigned long long)info.cgroupid, (unsigned long long)cg2_ino);
			close(pidfd);
			return 1;
		}
		printf("PASS: PIDFD_INFO_CGROUPID (%llu) matches cgroup v2 directory inode\n",
		       (unsigned long long)info.cgroupid);
	} else {
		printf("PASS: PIDFD_INFO_CGROUPID explicitly requested returned consistent cgroupid=%llu\n",
		       (unsigned long long)info.cgroupid);
	}

	/* Positive test 3: VER0-sized ioctl still returns PIDFD_INFO_CGROUPID. */
	ver0_cmd = _IOC(_IOC_DIR(PIDFD_GET_INFO), _IOC_TYPE(PIDFD_GET_INFO),
			_IOC_NR(PIDFD_GET_INFO), PIDFD_INFO_SIZE_VER0);
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	if (ioctl(pidfd, ver0_cmd, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO with VER0 size failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_CGROUPID) || (uint64_t)info.cgroupid != cgroupid_unrequested) {
		fprintf(stderr, "FAIL: VER0 PIDFD_GET_INFO did not return matching PIDFD_INFO_CGROUPID\n");
		close(pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with PIDFD_INFO_SIZE_VER0 returned PIDFD_INFO_CGROUPID=%llu\n",
	       (unsigned long long)info.cgroupid);

	/* Positive test 4: PIDFD_INFO_SUPPORTED_MASK advertises PIDFD_INFO_CGROUPID. */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_SUPPORTED_MASK;
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(PIDFD_INFO_SUPPORTED_MASK) failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	if (!(info.mask & PIDFD_INFO_SUPPORTED_MASK) || !(info.supported_mask & PIDFD_INFO_CGROUPID)) {
		fprintf(stderr, "FAIL: supported_mask (0x%llx) does not include PIDFD_INFO_CGROUPID\n",
			(unsigned long long)info.supported_mask);
		close(pidfd);
		return 1;
	}
	printf("PASS: PIDFD_INFO_SUPPORTED_MASK includes PIDFD_INFO_CGROUPID\n");

	/* Negative test: NULL pointer -> EINVAL. */
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(NULL) expected EINVAL, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with NULL pointer failed with EINVAL\n");

	/* Negative test: inaccessible pointer -> EFAULT. */
	bad_ptr = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, bad_ptr) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO(PROT_NONE) expected EFAULT, got errno=%d (%s)\n",
			errno, strerror(errno));
		munmap(bad_ptr, 4096);
		close(pidfd);
		return 1;
	}
	munmap(bad_ptr, 4096);
	printf("PASS: PIDFD_GET_INFO with inaccessible pointer failed with EFAULT\n");

	/* Negative test: undersized ioctl command -> ENOTTY. */
	undersized_cmd = _IOC(_IOC_DIR(PIDFD_GET_INFO), _IOC_TYPE(PIDFD_GET_INFO),
			      _IOC_NR(PIDFD_GET_INFO), sizeof(struct tiny_pidfd_info));
	tiny.mask = PIDFD_INFO_CGROUPID;
	errno = 0;
	if (ioctl(pidfd, undersized_cmd, &tiny) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: undersized PIDFD_GET_INFO expected ENOTTY, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pidfd);
		return 1;
	}
	printf("PASS: PIDFD_GET_INFO with undersized struct failed with ENOTTY\n");

	/* Negative test: non-pidfd file descriptor -> ENOTTY. */
	if (pipe(pfd) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		close(pidfd);
		return 1;
	}
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_CGROUPID;
	errno = 0;
	if (ioctl(pfd[0], PIDFD_GET_INFO, &info) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: PIDFD_GET_INFO on pipe expected ENOTTY, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pfd[0]);
		close(pfd[1]);
		close(pidfd);
		return 1;
	}
	close(pfd[0]);
	close(pfd[1]);
	printf("PASS: PIDFD_GET_INFO on non-pidfd descriptor failed with ENOTTY\n");

	/* Negative test: PID namespace outside caller hierarchy -> EREMOTE. */
	if (test_eremote(pidfd) != 0) {
		close(pidfd);
		return 1;
	}

	close(pidfd);

	/* Reaped child test: ESRCH without PIDFD_INFO_EXIT, preserved cgroupid with PIDFD_INFO_EXIT. */
	if (test_reaped_child() != 0)
		return 1;

	return 0;
}
