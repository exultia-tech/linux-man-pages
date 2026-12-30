// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <linux/stat.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(UNSHARE_EMPTY_MNTNS == 0x00100000,
               "UNSHARE_EMPTY_MNTNS value mismatch");
_Static_assert(UNSHARE_EMPTY_MNTNS == CLONE_PARENT_SETTID,
               "UNSHARE_EMPTY_MNTNS should alias CLONE_PARENT_SETTID");

static int sys_unshare(unsigned long flags)
{
	return (int)syscall(__NR_unshare, flags);
}

static int get_mnt_id(const char *path, uint64_t *out_id)
{
	struct statx stx;

	memset(&stx, 0, sizeof(stx));
	if (syscall(__NR_statx, AT_FDCWD, path, 0, STATX_MNT_ID_UNIQUE, &stx) < 0)
		return -1;
	if (!(stx.stx_mask & STATX_MNT_ID_UNIQUE)) {
		errno = ENOTSUP;
		return -1;
	}
	*out_id = stx.stx_mnt_id;
	return 0;
}

static int read_ns_link(const char *path, char *buf, size_t len)
{
	ssize_t n;

	if (len < 2)
		return -1;
	n = readlink(path, buf, len - 1);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	return 0;
}

static int count_mountinfo_lines(const char *path)
{
	int fd;
	char buf[4096];
	ssize_t n;
	int lines = 0;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;

	for (;;) {
		n = read(fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		for (ssize_t i = 0; i < n; i++) {
			if (buf[i] == '\n')
				lines++;
		}
	}

	close(fd);
	return lines;
}

static int write_byte(int fd, char b)
{
	ssize_t n;

	do {
		n = write(fd, &b, 1);
	} while (n < 0 && errno == EINTR);
	return n == 1 ? 0 : -1;
}

static int read_byte(int fd, char *b)
{
	ssize_t n;

	do {
		n = read(fd, b, 1);
	} while (n < 0 && errno == EINTR);
	return n == 1 ? 0 : -1;
}

static int run_empty_mntns_test(int drop_privs, unsigned long flags,
                                const char *name)
{
	char parent_mntns[128] = {0};
	char parent_userns[128] = {0};
	char child_mntns[128] = {0};
	char child_userns[128] = {0};
	char proc_path[128] = {0};
	uint64_t parent_root_mnt_id = 0;
	int parent_mounts;
	int child_mounts = -1;
	int p2c[2] = {-1, -1};
	int c2p[2] = {-1, -1};
	pid_t pid;
	int status = 0;
	int ret = -1;
	char token = 0;

	if (read_ns_link("/proc/self/ns/mnt", parent_mntns, sizeof(parent_mntns)) < 0) {
		fprintf(stderr, "FAIL: %s: readlink /proc/self/ns/mnt: %s\n",
		        name, strerror(errno));
		return -1;
	}
	if (read_ns_link("/proc/self/ns/user", parent_userns, sizeof(parent_userns)) < 0) {
		fprintf(stderr, "FAIL: %s: readlink /proc/self/ns/user: %s\n",
		        name, strerror(errno));
		return -1;
	}
	if (get_mnt_id("/", &parent_root_mnt_id) < 0) {
		fprintf(stderr, "FAIL: %s: get_mnt_id(/): %s\n",
		        name, strerror(errno));
		return -1;
	}
	parent_mounts = count_mountinfo_lines("/proc/self/mountinfo");
	if (parent_mounts <= 1) {
		fprintf(stderr, "FAIL: %s: expected >1 mounts in parent, got %d\n",
		        name, parent_mounts);
		return -1;
	}

	if (pipe(p2c) < 0) {
		fprintf(stderr, "FAIL: %s: pipe(p2c): %s\n", name, strerror(errno));
		return -1;
	}
	if (pipe(c2p) < 0) {
		fprintf(stderr, "FAIL: %s: pipe(c2p): %s\n", name, strerror(errno));
		close(p2c[0]);
		close(p2c[1]);
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: %s: fork: %s\n", name, strerror(errno));
		close(p2c[0]);
		close(p2c[1]);
		close(c2p[0]);
		close(c2p[1]);
		return -1;
	}

	if (pid == 0) {
		char cwd[256] = {0};
		uint64_t root_id = 0;
		uint64_t cwd_id = 0;
		int child_rc = 0;

		close(p2c[1]);
		close(c2p[0]);

		if (chdir("/tmp") < 0) {
			fprintf(stderr, "FAIL: %s: child chdir(/tmp): %s\n",
			        name, strerror(errno));
			child_rc = 10;
			goto child_done;
		}
		if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp") != 0) {
			fprintf(stderr, "FAIL: %s: child pre-unshare cwd='%s' != '/tmp'\n",
			        name, cwd);
			child_rc = 11;
			goto child_done;
		}

		if (drop_privs) {
			if (setresgid(65534, 65534, 65534) < 0 ||
			    setresuid(65534, 65534, 65534) < 0) {
				fprintf(stderr, "FAIL: %s: child drop_privs: %s\n",
				        name, strerror(errno));
				child_rc = 12;
				goto child_done;
			}
		}

		if (sys_unshare(flags) < 0) {
			fprintf(stderr, "FAIL: %s: unshare(0x%lx) failed: %s (errno=%d)\n",
			        name, flags, strerror(errno), errno);
			child_rc = 13;
			goto child_done;
		}

		memset(cwd, 0, sizeof(cwd));
		if (!getcwd(cwd, sizeof(cwd))) {
			fprintf(stderr, "FAIL: %s: child post-unshare getcwd: %s\n",
			        name, strerror(errno));
			child_rc = 14;
			goto child_done;
		}
		if (strcmp(cwd, "/") != 0) {
			fprintf(stderr, "FAIL: %s: child post-unshare cwd='%s' != '/'\n",
			        name, cwd);
			child_rc = 15;
			goto child_done;
		}

		if (get_mnt_id("/", &root_id) < 0 || get_mnt_id(".", &cwd_id) < 0) {
			fprintf(stderr, "FAIL: %s: child get_mnt_id: %s\n",
			        name, strerror(errno));
			child_rc = 16;
			goto child_done;
		}
		if (root_id != cwd_id) {
			fprintf(stderr, "FAIL: %s: child root mnt_id %llu != cwd mnt_id %llu\n",
			        name, (unsigned long long)root_id,
			        (unsigned long long)cwd_id);
			child_rc = 17;
			goto child_done;
		}
		if (root_id == parent_root_mnt_id) {
			fprintf(stderr, "FAIL: %s: child root mnt_id %llu == parent mnt_id\n",
			        name, (unsigned long long)root_id);
			child_rc = 18;
			goto child_done;
		}

		errno = 0;
		if (access("/proc/self/mountinfo", F_OK) == 0 || errno != ENOENT) {
			fprintf(stderr, "FAIL: %s: /proc/self/mountinfo accessible (errno=%d)\n",
			        name, errno);
			child_rc = 19;
			goto child_done;
		}

		if (write_byte(c2p[1], 'R') < 0) {
			child_rc = 20;
			goto child_done;
		}
		if (read_byte(p2c[0], &token) < 0) {
			child_rc = 21;
			goto child_done;
		}

child_done:
		close(p2c[0]);
		close(c2p[1]);
		_exit(child_rc);
	}

	close(p2c[0]);
	close(c2p[1]);

	if (read_byte(c2p[0], &token) < 0 || token != 'R') {
		fprintf(stderr, "FAIL: %s: child did not reach ready state\n", name);
		goto cleanup;
	}

	snprintf(proc_path, sizeof(proc_path), "/proc/%d/ns/mnt", (int)pid);
	if (read_ns_link(proc_path, child_mntns, sizeof(child_mntns)) < 0) {
		fprintf(stderr, "FAIL: %s: readlink %s: %s\n",
		        name, proc_path, strerror(errno));
		goto cleanup;
	}
	if (strcmp(parent_mntns, child_mntns) == 0) {
		fprintf(stderr, "FAIL: %s: child mntns %s equals parent mntns\n",
		        name, child_mntns);
		goto cleanup;
	}

	if (flags & CLONE_NEWUSER) {
		snprintf(proc_path, sizeof(proc_path), "/proc/%d/ns/user", (int)pid);
		if (read_ns_link(proc_path, child_userns, sizeof(child_userns)) < 0) {
			fprintf(stderr, "FAIL: %s: readlink %s: %s\n",
			        name, proc_path, strerror(errno));
			goto cleanup;
		}
		if (strcmp(parent_userns, child_userns) == 0) {
			fprintf(stderr, "FAIL: %s: child userns %s equals parent userns\n",
			        name, child_userns);
			goto cleanup;
		}
	}

	snprintf(proc_path, sizeof(proc_path), "/proc/%d/mountinfo", (int)pid);
	child_mounts = count_mountinfo_lines(proc_path);
	if (child_mounts != 1) {
		fprintf(stderr, "FAIL: %s: expected 1 mount in empty mntns, got %d\n",
		        name, child_mounts);
		goto cleanup;
	}

	if (write_byte(p2c[1], 'G') < 0) {
		fprintf(stderr, "FAIL: %s: failed to release child\n", name);
		goto cleanup;
	}

	ret = 0;

cleanup:
	close(p2c[1]);
	close(c2p[0]);

	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "FAIL: %s: waitpid failed: %s\n", name, strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: %s: child failed (status=0x%x)\n", name, status);
		return -1;
	}

	if (ret == 0)
		printf("PASS: %s: empty mntns created (parent_mounts=%d, child_mounts=%d, mntns=%s)\n",
		       name, parent_mounts, child_mounts, child_mntns);
	return ret;
}

static int test_eperm_unprivileged(void)
{
	pid_t pid;
	int status = 0;

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: eperm: fork: %s\n", strerror(errno));
		return -1;
	}

	if (pid == 0) {
		if (setresgid(65534, 65534, 65534) < 0 ||
		    setresuid(65534, 65534, 65534) < 0) {
			fprintf(stderr, "FAIL: eperm: drop privs: %s\n", strerror(errno));
			_exit(2);
		}

		errno = 0;
		if (sys_unshare(UNSHARE_EMPTY_MNTNS) != -1) {
			fprintf(stderr, "FAIL: eperm: unshare(UNSHARE_EMPTY_MNTNS) unexpectedly succeeded\n");
			_exit(3);
		}
		if (errno != EPERM) {
			fprintf(stderr, "FAIL: eperm: expected EPERM (%d), got %s (%d)\n",
			        EPERM, strerror(errno), errno);
			_exit(4);
		}
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "FAIL: eperm: waitpid: %s\n", strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: eperm: child failed (status=0x%x)\n", status);
		return -1;
	}

	printf("PASS: eperm: unprivileged unshare(UNSHARE_EMPTY_MNTNS) returned EPERM\n");
	return 0;
}

static int test_einval_invalid_flag(void)
{
	errno = 0;
	if (sys_unshare(UNSHARE_EMPTY_MNTNS | CLONE_DETACHED) != -1) {
		fprintf(stderr, "FAIL: einval: unshare(UNSHARE_EMPTY_MNTNS | CLONE_DETACHED) unexpectedly succeeded\n");
		return -1;
	}
	if (errno != EINVAL) {
		fprintf(stderr, "FAIL: einval: expected EINVAL (%d), got %s (%d)\n",
		        EINVAL, strerror(errno), errno);
		return -1;
	}

	printf("PASS: einval: unshare(UNSHARE_EMPTY_MNTNS | CLONE_DETACHED) returned EINVAL\n");
	return 0;
}

int main(void)
{
	if (run_empty_mntns_test(0, UNSHARE_EMPTY_MNTNS, "basic_empty_mntns") < 0)
		return 1;
	if (run_empty_mntns_test(0, UNSHARE_EMPTY_MNTNS | CLONE_FS, "empty_mntns_with_clone_fs") < 0)
		return 1;
	if (run_empty_mntns_test(0, UNSHARE_EMPTY_MNTNS | CLONE_NEWNS, "empty_mntns_with_clone_newns") < 0)
		return 1;
	if (run_empty_mntns_test(1, CLONE_NEWUSER | UNSHARE_EMPTY_MNTNS, "unprivileged_empty_mntns_userns") < 0)
		return 1;
	if (test_eperm_unprivileged() < 0)
		return 1;
	if (test_einval_invalid_flag() < 0)
		return 1;

	printf("PASS: all UNSHARE_EMPTY_MNTNS tests passed\n");
	return 0;
}
