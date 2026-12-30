// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

static int sys_open_tree(int dfd, const char *filename, unsigned int flags)
{
	return (int)syscall(__NR_open_tree, dfd, filename, flags);
}

static int sys_mount(const char *source, const char *target,
		     const char *filesystemtype, unsigned long mountflags,
		     const void *data)
{
	return (int)syscall(__NR_mount, source, target, filesystemtype,
			    mountflags, data);
}

static int sys_umount2(const char *target, int flags)
{
	return (int)syscall(__NR_umount2, target, flags);
}

static ssize_t sys_listmount(const struct mnt_id_req *req, uint64_t *mnt_ids,
			     size_t nr_mnt_ids, unsigned int flags)
{
	return (ssize_t)syscall(__NR_listmount, req, mnt_ids, nr_mnt_ids, flags);
}

static int sys_statmount(const struct mnt_id_req *req, struct statmount *smbuf,
			 size_t bufsize, unsigned int flags)
{
	return (int)syscall(__NR_statmount, req, smbuf, bufsize, flags);
}

static int create_file(const char *path, const char *content)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return -1;
	ssize_t len = (ssize_t)strlen(content);
	ssize_t n = write(fd, content, (size_t)len);
	close(fd);
	return n == len ? 0 : -1;
}

static int get_mnt_ns_id(int fd, uint64_t *ns_id)
{
	if (ioctl(fd, NS_GET_MNTNS_ID, ns_id) < 0)
		return -1;
	return 0;
}

int main(void)
{
	char tmpdir[64] = "/tmp/open_tree_ns_test.XXXXXX";
	char root_dir[128];
	char unbind_dir[128];
	char sub_dir[256];
	char marker[256];
	char sub_marker[512];
	int ret = 1;
	int ns_fd = -1;
	int ns_fd_nonrec = -1;
	int cur_ns_fd = -1;
	uint64_t cur_ns_id = 0;
	uint64_t new_ns_id = 0;
	pid_t pid;
	int status = 0;

	if (mkdtemp(tmpdir) == NULL) {
		fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
		return 1;
	}

	if (unshare(CLONE_NEWNS) != 0) {
		fprintf(stderr, "FAIL: unshare(CLONE_NEWNS): %s\n", strerror(errno));
		rmdir(tmpdir);
		return 1;
	}

	if (sys_mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
		fprintf(stderr, "FAIL: mount MS_PRIVATE /: %s\n", strerror(errno));
		rmdir(tmpdir);
		return 1;
	}

	if (sys_mount("tmpfs", tmpdir, "tmpfs", 0, NULL) != 0) {
		fprintf(stderr, "FAIL: mount tmpfs on %s: %s\n", tmpdir, strerror(errno));
		rmdir(tmpdir);
		return 1;
	}

	snprintf(root_dir, sizeof(root_dir), "%s/root", tmpdir);
	snprintf(unbind_dir, sizeof(unbind_dir), "%s/unbind", tmpdir);
	snprintf(sub_dir, sizeof(sub_dir), "%s/sub", root_dir);
	snprintf(marker, sizeof(marker), "%s/marker.txt", root_dir);
	snprintf(sub_marker, sizeof(sub_marker), "%s/sub_marker.txt", sub_dir);

	if (mkdir(root_dir, 0755) != 0 || mkdir(unbind_dir, 0755) != 0) {
		fprintf(stderr, "FAIL: mkdir setup: %s\n", strerror(errno));
		goto cleanup;
	}

	if (sys_mount("tmpfs", root_dir, "tmpfs", 0, NULL) != 0) {
		fprintf(stderr, "FAIL: mount root tmpfs: %s\n", strerror(errno));
		goto cleanup;
	}

	if (mkdir(sub_dir, 0755) != 0) {
		fprintf(stderr, "FAIL: mkdir sub_dir: %s\n", strerror(errno));
		goto cleanup;
	}

	if (create_file(marker, "hello-open-tree-ns") != 0) {
		fprintf(stderr, "FAIL: create marker: %s\n", strerror(errno));
		goto cleanup;
	}

	if (sys_mount("tmpfs", sub_dir, "tmpfs", 0, NULL) != 0) {
		fprintf(stderr, "FAIL: mount sub tmpfs: %s\n", strerror(errno));
		goto cleanup;
	}

	if (create_file(sub_marker, "sub-content") != 0) {
		fprintf(stderr, "FAIL: create sub_marker: %s\n", strerror(errno));
		goto cleanup;
	}

	if (sys_mount("tmpfs", unbind_dir, "tmpfs", 0, NULL) != 0 ||
	    sys_mount(NULL, unbind_dir, NULL, MS_UNBINDABLE, NULL) != 0) {
		fprintf(stderr, "FAIL: setup unbindable mount: %s\n", strerror(errno));
		goto cleanup;
	}

	/* 1. Negative: OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE -> EINVAL */
	errno = 0;
	int bad_fd = sys_open_tree(AT_FDCWD, root_dir,
				   OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE | OPEN_TREE_CLOEXEC);
	if (bad_fd >= 0 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for CLONE|NAMESPACE, got fd=%d errno=%d\n",
			bad_fd, errno);
		if (bad_fd >= 0)
			close(bad_fd);
		goto cleanup;
	}
	printf("PASS: OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE rejected with EINVAL\n");

	/* 2. Negative: AT_RECURSIVE without CLONE or NAMESPACE -> EINVAL */
	errno = 0;
	bad_fd = sys_open_tree(AT_FDCWD, root_dir, AT_RECURSIVE | OPEN_TREE_CLOEXEC);
	if (bad_fd >= 0 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for AT_RECURSIVE alone, got fd=%d errno=%d\n",
			bad_fd, errno);
		if (bad_fd >= 0)
			close(bad_fd);
		goto cleanup;
	}
	printf("PASS: AT_RECURSIVE alone rejected with EINVAL\n");

	/* 3. Negative: MS_UNBINDABLE mount -> EINVAL */
	errno = 0;
	bad_fd = sys_open_tree(AT_FDCWD, unbind_dir,
			       OPEN_TREE_NAMESPACE | OPEN_TREE_CLOEXEC);
	if (bad_fd >= 0 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for MS_UNBINDABLE, got fd=%d errno=%d\n",
			bad_fd, errno);
		if (bad_fd >= 0)
			close(bad_fd);
		goto cleanup;
	}
	printf("PASS: OPEN_TREE_NAMESPACE on MS_UNBINDABLE mount rejected with EINVAL\n");

	/* 4. Negative: unprivileged caller without CAP_SYS_ADMIN -> EPERM */
	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for EPERM test: %s\n", strerror(errno));
		goto cleanup;
	}
	if (pid == 0) {
		if (setgid(65534) != 0 || setuid(65534) != 0)
			_exit(20);
		errno = 0;
		int r = sys_open_tree(AT_FDCWD, "/",
				      OPEN_TREE_NAMESPACE | OPEN_TREE_CLOEXEC);
		if (r >= 0) {
			close(r);
			_exit(21);
		}
		if (errno != EPERM)
			_exit(22);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EPERM child exited with status=%d\n", status);
		goto cleanup;
	}
	printf("PASS: OPEN_TREE_NAMESPACE without CAP_SYS_ADMIN rejected with EPERM\n");

	/* 5. Positive: recursive OPEN_TREE_NAMESPACE + NS_GET_MNTNS_ID + statmount(mnt_ns_fd) + setns() */
	cur_ns_fd = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
	if (cur_ns_fd < 0 || get_mnt_ns_id(cur_ns_fd, &cur_ns_id) != 0) {
		fprintf(stderr, "FAIL: get current mnt_ns_id: %s\n", strerror(errno));
		goto cleanup;
	}
	close(cur_ns_fd);
	cur_ns_fd = -1;

	ns_fd = sys_open_tree(-EBADF, root_dir,
			      OPEN_TREE_NAMESPACE | AT_RECURSIVE | OPEN_TREE_CLOEXEC);
	if (ns_fd < 0) {
		fprintf(stderr, "FAIL: open_tree(OPEN_TREE_NAMESPACE|AT_RECURSIVE): %s\n",
			strerror(errno));
		goto cleanup;
	}

	if (get_mnt_ns_id(ns_fd, &new_ns_id) != 0 || new_ns_id == 0 || new_ns_id == cur_ns_id) {
		fprintf(stderr, "FAIL: NS_GET_MNTNS_ID invalid (cur=%llu, new=%llu, errno=%d)\n",
			(unsigned long long)cur_ns_id, (unsigned long long)new_ns_id, errno);
		goto cleanup;
	}
	printf("PASS: OPEN_TREE_NAMESPACE created distinct mount namespace (id=%llu)\n",
	       (unsigned long long)new_ns_id);

	/* Inspect mounts in the new mount namespace via listmount() + statmount(req.mnt_ns_fd) */
	uint64_t mnt_ids[64];
	struct mnt_id_req lreq;
	memset(&lreq, 0, sizeof(lreq));
	lreq.size = sizeof(lreq);
	lreq.mnt_id = LSMT_ROOT;
	lreq.mnt_ns_id = new_ns_id;

	ssize_t nr_mounts = sys_listmount(&lreq, mnt_ids, 64, 0);
	if (nr_mounts < 2) {
		fprintf(stderr, "FAIL: listmount returned %zd (errno=%d)\n", nr_mounts, errno);
		goto cleanup;
	}

	int found_root = 0;
	int found_sub = 0;
	for (ssize_t i = 0; i < nr_mounts; i++) {
		struct mnt_id_req sreq;
		union {
			struct statmount sm;
			char buf[4096];
		} sm_u;

		memset(&sreq, 0, sizeof(sreq));
		sreq.size = sizeof(sreq);
		sreq.mnt_ns_fd = (uint32_t)ns_fd;
		sreq.mnt_id = mnt_ids[i];
		sreq.param = STATMOUNT_MNT_BASIC | STATMOUNT_FS_TYPE |
			     STATMOUNT_MNT_POINT | STATMOUNT_MNT_NS_ID;

		if (sys_statmount(&sreq, &sm_u.sm, sizeof(sm_u), 0) != 0) {
			fprintf(stderr, "FAIL: statmount(mnt_ns_fd) id=%llu: %s\n",
				(unsigned long long)mnt_ids[i], strerror(errno));
			goto cleanup;
		}

		if (!(sm_u.sm.mask & STATMOUNT_MNT_NS_ID) || sm_u.sm.mnt_ns_id != new_ns_id) {
			fprintf(stderr, "FAIL: statmount mnt_ns_id mismatch\n");
			goto cleanup;
		}

		if ((sm_u.sm.mask & STATMOUNT_FS_TYPE) && (sm_u.sm.mask & STATMOUNT_MNT_POINT)) {
			const char *fstype = sm_u.sm.str + sm_u.sm.fs_type;
			const char *mpoint = sm_u.sm.str + sm_u.sm.mnt_point;
			if (strcmp(fstype, "tmpfs") == 0 && strcmp(mpoint, "/") == 0)
				found_root = 1;
			if (strcmp(fstype, "tmpfs") == 0 && strcmp(mpoint, "/sub") == 0)
				found_sub = 1;
		}
	}
	if (!found_root || !found_sub) {
		fprintf(stderr, "FAIL: expected tmpfs at / and /sub (found_root=%d, found_sub=%d)\n",
			found_root, found_sub);
		goto cleanup;
	}
	printf("PASS: statmount(req.mnt_ns_fd) verified tmpfs mounts at / and /sub in new namespace\n");

	/* Verify setns() into recursive mount namespace */
	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for setns recursive test: %s\n", strerror(errno));
		goto cleanup;
	}
	if (pid == 0) {
		char rbuf[64];
		if (setns(ns_fd, CLONE_NEWNS) != 0)
			_exit(10);
		int mfd = open("/marker.txt", O_RDONLY | O_CLOEXEC);
		if (mfd < 0)
			_exit(11);
		ssize_t nr = read(mfd, rbuf, sizeof(rbuf) - 1);
		close(mfd);
		if (nr <= 0)
			_exit(12);
		rbuf[nr] = '\0';
		if (strcmp(rbuf, "hello-open-tree-ns") != 0)
			_exit(13);
		if (access("/sub/sub_marker.txt", F_OK) != 0)
			_exit(14);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: recursive setns child failed (status=%d)\n", status);
		goto cleanup;
	}
	printf("PASS: setns() into recursive OPEN_TREE_NAMESPACE sees /marker.txt and /sub/sub_marker.txt\n");

	/* 6. Positive: non-recursive OPEN_TREE_NAMESPACE omits child mount */
	ns_fd_nonrec = sys_open_tree(-EBADF, root_dir,
				     OPEN_TREE_NAMESPACE | OPEN_TREE_CLOEXEC);
	if (ns_fd_nonrec < 0) {
		fprintf(stderr, "FAIL: open_tree(OPEN_TREE_NAMESPACE non-recursive): %s\n",
			strerror(errno));
		goto cleanup;
	}

	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for non-recursive setns test: %s\n", strerror(errno));
		goto cleanup;
	}
	if (pid == 0) {
		if (setns(ns_fd_nonrec, CLONE_NEWNS) != 0)
			_exit(30);
		if (access("/marker.txt", F_OK) != 0)
			_exit(31);
		if (access("/sub/sub_marker.txt", F_OK) == 0)
			_exit(32);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: non-recursive setns child failed (status=%d)\n", status);
		goto cleanup;
	}
	printf("PASS: non-recursive OPEN_TREE_NAMESPACE sees /marker.txt and omits child mount\n");

	ret = 0;

cleanup:
	if (cur_ns_fd >= 0)
		close(cur_ns_fd);
	if (ns_fd >= 0)
		close(ns_fd);
	if (ns_fd_nonrec >= 0)
		close(ns_fd_nonrec);
	sys_umount2(unbind_dir, 0);
	sys_umount2(sub_dir, 0);
	sys_umount2(root_dir, 0);
	sys_umount2(tmpdir, 0);
	rmdir(tmpdir);
	return ret;
}
