// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <linux/nsfs.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

static int sys_open_tree(int dfd, const char *filename, unsigned int flags)
{
	return (int)syscall(__NR_open_tree, dfd, filename, flags);
}

static int sys_move_mount(int from_dfd, const char *from_pathname,
			  int to_dfd, const char *to_pathname,
			  unsigned int flags)
{
	return (int)syscall(__NR_move_mount, from_dfd, from_pathname,
			    to_dfd, to_pathname, flags);
}

static int sys_mount(const char *source, const char *target,
		     const char *fstype, unsigned long flags,
		     const void *data)
{
	return (int)syscall(__NR_mount, source, target, fstype, flags, data);
}

static void join_path(char *buf, size_t sz, const char *a, const char *b)
{
	int n = snprintf(buf, sz, "%s/%s", a, b);

	if (n < 0 || (size_t)n >= sz) {
		fprintf(stderr, "FAIL: path too long: %s/%s\n", a, b);
		exit(1);
	}
}

static int check_fd_fstype(int dirfd, const char *relpath,
			   unsigned long expected_magic, const char *desc)
{
	struct statfs sfs;
	int fd;

	fd = openat(dirfd, relpath, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAIL: %s: openat(%s) failed: %s\n",
			desc, relpath, strerror(errno));
		return -1;
	}
	if (fstatfs(fd, &sfs) < 0) {
		fprintf(stderr, "FAIL: %s: fstatfs(%s) failed: %s\n",
			desc, relpath, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);

	if ((unsigned long)sfs.f_type != expected_magic) {
		fprintf(stderr, "FAIL: %s: expected f_type=0x%lx, got 0x%lx\n",
			desc, expected_magic, (unsigned long)sfs.f_type);
		return -1;
	}
	return 0;
}

static int pin_younger_mntns(const char *target_file)
{
	int p_ready[2], p_done[2];
	pid_t pid;
	char c = 0;
	char ns_path[64];
	int status = 0;
	int ret, saved_errno;

	if (pipe(p_ready) < 0)
		return -1;
	if (pipe(p_done) < 0) {
		close(p_ready[0]);
		close(p_ready[1]);
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		close(p_ready[0]);
		close(p_ready[1]);
		close(p_done[0]);
		close(p_done[1]);
		return -1;
	}

	if (pid == 0) {
		close(p_ready[0]);
		close(p_done[1]);
		if (unshare(CLONE_NEWNS) < 0)
			_exit(1);
		if (write(p_ready[1], "R", 1) != 1)
			_exit(2);
		if (read(p_done[0], &c, 1) < 0)
			_exit(3);
		_exit(0);
	}

	close(p_ready[1]);
	close(p_done[0]);

	if (read(p_ready[0], &c, 1) != 1) {
		close(p_ready[0]);
		close(p_done[1]);
		waitpid(pid, &status, 0);
		errno = EIO;
		return -1;
	}
	close(p_ready[0]);

	snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/mnt", (int)pid);
	ret = sys_mount(ns_path, target_file, NULL, MS_BIND, NULL);
	saved_errno = errno;

	close(p_done[1]);
	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		errno = saved_errno ? saved_errno : EIO;
		return -1;
	}

	if (ret < 0) {
		errno = saved_errno;
		return -1;
	}
	return 0;
}

static int expect_einval(const char *path, unsigned int flags, const char *desc)
{
	int fd;

	fd = sys_open_tree(AT_FDCWD, path, flags);
	if (fd >= 0) {
		fprintf(stderr, "FAIL: %s: unexpectedly succeeded (fd=%d)\n", desc, fd);
		close(fd);
		return -1;
	}
	if (errno != EINVAL) {
		fprintf(stderr, "FAIL: %s: expected EINVAL, got %d (%s)\n",
			desc, errno, strerror(errno));
		return -1;
	}
	printf("PASS: %s returned EINVAL\n", desc);
	return 0;
}

int main(void)
{
	char workdir[] = "/tmp/ot_drop_XXXXXX";
	char tree_path[PATH_MAX];
	char sub_path[PATH_MAX];
	char marker_path[PATH_MAX];
	char pinned_path[PATH_MAX];
	char dst_without[PATH_MAX];
	char dst_with[PATH_MAX];
	char verify_path[PATH_MAX];
	int fd, fd_keep = -1, fd_drop = -1, fd_ns = -1;
	uint64_t ns_id = 0;
	int rc = 1;

	/* Isolate in a private mount namespace so all mounts clean up cleanly. */
	if (unshare(CLONE_NEWNS) < 0) {
		fprintf(stderr, "FAIL: initial unshare(CLONE_NEWNS): %s\n", strerror(errno));
		return 1;
	}
	if (sys_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) {
		fprintf(stderr, "FAIL: make root private: %s\n", strerror(errno));
		return 1;
	}

	if (!mkdtemp(workdir)) {
		fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
		return 1;
	}

	if (sys_mount("tmpfs", workdir, "tmpfs", 0, NULL) < 0) {
		fprintf(stderr, "FAIL: mount tmpfs on workdir: %s\n", strerror(errno));
		goto out_rmdir;
	}

	join_path(tree_path, sizeof(tree_path), workdir, "tree");
	join_path(sub_path, sizeof(sub_path), tree_path, "sub");
	join_path(marker_path, sizeof(marker_path), sub_path, "marker");
	join_path(pinned_path, sizeof(pinned_path), tree_path, "pinned_ns");
	join_path(dst_without, sizeof(dst_without), workdir, "dst_without");
	join_path(dst_with, sizeof(dst_with), workdir, "dst_with");

	if (mkdir(tree_path, 0755) < 0 ||
	    mkdir(dst_without, 0755) < 0 ||
	    mkdir(dst_with, 0755) < 0) {
		fprintf(stderr, "FAIL: mkdir setup: %s\n", strerror(errno));
		goto out;
	}

	if (sys_mount("tmpfs", tree_path, "tmpfs", 0, NULL) < 0) {
		fprintf(stderr, "FAIL: mount tmpfs on tree: %s\n", strerror(errno));
		goto out;
	}

	if (mkdir(sub_path, 0755) < 0) {
		fprintf(stderr, "FAIL: mkdir sub: %s\n", strerror(errno));
		goto out;
	}
	if (sys_mount("tmpfs", sub_path, "tmpfs", 0, NULL) < 0) {
		fprintf(stderr, "FAIL: mount tmpfs on sub: %s\n", strerror(errno));
		goto out;
	}

	fd = open(marker_path, O_CREAT | O_RDWR, 0644);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create marker file: %s\n", strerror(errno));
		goto out;
	}
	close(fd);

	fd = open(pinned_path, O_CREAT | O_RDWR, 0644);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create pinned_ns file: %s\n", strerror(errno));
		goto out;
	}
	close(fd);

	/* Pin a strictly younger mount namespace beneath tree_path. */
	if (pin_younger_mntns(pinned_path) < 0) {
		fprintf(stderr, "FAIL: pin_younger_mntns: %s\n", strerror(errno));
		goto out;
	}
	if (check_fd_fstype(AT_FDCWD, pinned_path, NSFS_MAGIC, "source pinned_ns") < 0)
		goto out;
	printf("PASS: pinned younger mount namespace under source tree (NSFS_MAGIC)\n");

	/* 1. EINVAL cases for OPEN_TREE_DROP_MNTNS_MOUNTS. */
	if (expect_einval(tree_path, OPEN_TREE_DROP_MNTNS_MOUNTS,
			  "DROP_MNTNS_MOUNTS alone") < 0)
		goto out;
	if (expect_einval(tree_path, OPEN_TREE_CLONE | OPEN_TREE_DROP_MNTNS_MOUNTS,
			  "CLONE | DROP_MNTNS_MOUNTS without AT_RECURSIVE") < 0)
		goto out;
	if (expect_einval(tree_path, OPEN_TREE_NAMESPACE | OPEN_TREE_DROP_MNTNS_MOUNTS,
			  "NAMESPACE | DROP_MNTNS_MOUNTS without AT_RECURSIVE") < 0)
		goto out;
	if (expect_einval(tree_path, AT_RECURSIVE | OPEN_TREE_DROP_MNTNS_MOUNTS,
			  "AT_RECURSIVE | DROP_MNTNS_MOUNTS without CLONE/NAMESPACE") < 0)
		goto out;
	if (expect_einval(tree_path,
			  OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE | AT_RECURSIVE |
			  OPEN_TREE_DROP_MNTNS_MOUNTS,
			  "CLONE | NAMESPACE | AT_RECURSIVE | DROP_MNTNS_MOUNTS") < 0)
		goto out;

	/* 2. OPEN_TREE_NAMESPACE | AT_RECURSIVE | OPEN_TREE_DROP_MNTNS_MOUNTS is a valid no-op. */
	fd_ns = sys_open_tree(AT_FDCWD, tree_path,
			      OPEN_TREE_NAMESPACE | AT_RECURSIVE |
			      OPEN_TREE_DROP_MNTNS_MOUNTS | OPEN_TREE_CLOEXEC);
	if (fd_ns < 0) {
		fprintf(stderr, "FAIL: OPEN_TREE_NAMESPACE | AT_RECURSIVE | OPEN_TREE_DROP_MNTNS_MOUNTS: %s\n",
			strerror(errno));
		goto out;
	}
	if (ioctl(fd_ns, NS_GET_MNTNS_ID, &ns_id) < 0 || ns_id == 0) {
		fprintf(stderr, "FAIL: NS_GET_MNTNS_ID on OPEN_TREE_NAMESPACE fd: %s\n",
			strerror(errno));
		goto out;
	}
	close(fd_ns);
	fd_ns = -1;
	printf("PASS: OPEN_TREE_NAMESPACE | AT_RECURSIVE | OPEN_TREE_DROP_MNTNS_MOUNTS succeeded (mnt_ns_id=%llu)\n",
	       (unsigned long long)ns_id);

	/* 3. Recursive clone WITHOUT vs WITH OPEN_TREE_DROP_MNTNS_MOUNTS. */
	fd_keep = sys_open_tree(AT_FDCWD, tree_path,
				OPEN_TREE_CLONE | AT_RECURSIVE | OPEN_TREE_CLOEXEC);
	if (fd_keep < 0) {
		fprintf(stderr, "FAIL: open_tree(CLONE|RECURSIVE): %s\n", strerror(errno));
		goto out;
	}
	fd_drop = sys_open_tree(AT_FDCWD, tree_path,
				OPEN_TREE_CLONE | AT_RECURSIVE |
				OPEN_TREE_DROP_MNTNS_MOUNTS | OPEN_TREE_CLOEXEC);
	if (fd_drop < 0) {
		fprintf(stderr, "FAIL: open_tree(CLONE|RECURSIVE|DROP_MNTNS_MOUNTS): %s\n",
			strerror(errno));
		goto out;
	}

	if (check_fd_fstype(fd_keep, "pinned_ns", NSFS_MAGIC,
			    "clone without DROP_MNTNS_MOUNTS retains nsfs mount") < 0)
		goto out;
	if (check_fd_fstype(fd_drop, "pinned_ns", TMPFS_MAGIC,
			    "clone with DROP_MNTNS_MOUNTS drops nsfs mount") < 0)
		goto out;

	fd = openat(fd_drop, "sub/marker", O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAIL: regular submount missing from dropped clone: %s\n",
			strerror(errno));
		goto out;
	}
	close(fd);
	printf("PASS: OPEN_TREE_DROP_MNTNS_MOUNTS dropped nsfs mount while preserving regular submounts\n");

	/* 4. Enter a mount namespace younger than the pinned one and test move_mount(). */
	if (unshare(CLONE_NEWNS) < 0) {
		fprintf(stderr, "FAIL: second unshare(CLONE_NEWNS): %s\n", strerror(errno));
		goto out;
	}

	if (sys_move_mount(fd_keep, "", AT_FDCWD, dst_without, MOVE_MOUNT_F_EMPTY_PATH) == 0) {
		fprintf(stderr, "FAIL: move_mount without DROP_MNTNS_MOUNTS unexpectedly succeeded in younger mntns\n");
		goto out;
	}
	if (errno != ELOOP) {
		fprintf(stderr, "FAIL: move_mount without DROP_MNTNS_MOUNTS expected ELOOP, got %d (%s)\n",
			errno, strerror(errno));
		goto out;
	}
	printf("PASS: move_mount of clone without DROP_MNTNS_MOUNTS failed with ELOOP in younger mntns\n");

	if (sys_move_mount(fd_drop, "", AT_FDCWD, dst_with, MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		fprintf(stderr, "FAIL: move_mount with DROP_MNTNS_MOUNTS failed in younger mntns: %s\n",
			strerror(errno));
		goto out;
	}

	join_path(verify_path, sizeof(verify_path), dst_with, "sub/marker");
	fd = open(verify_path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAIL: attached dropped clone missing sub/marker: %s\n",
			strerror(errno));
		goto out;
	}
	close(fd);

	join_path(verify_path, sizeof(verify_path), dst_with, "pinned_ns");
	if (check_fd_fstype(AT_FDCWD, verify_path, TMPFS_MAGIC,
			    "attached dropped clone has no nsfs mount") < 0)
		goto out;
	printf("PASS: move_mount of clone with OPEN_TREE_DROP_MNTNS_MOUNTS succeeded in younger mntns\n");

	rc = 0;
out:
	if (fd_ns >= 0)
		close(fd_ns);
	if (fd_keep >= 0)
		close(fd_keep);
	if (fd_drop >= 0)
		close(fd_drop);
	syscall(__NR_umount2, workdir, 2);
out_rmdir:
	rmdir(workdir);
	return rc;
}
