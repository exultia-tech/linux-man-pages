// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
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
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int sys_fsopen(const char *fsname, unsigned int flags)
{
	return (int)syscall(__NR_fsopen, fsname, flags);
}

static int sys_fsconfig(int fd, unsigned int cmd, const char *key,
			const void *value, int aux)
{
	return (int)syscall(__NR_fsconfig, fd, cmd, key, value, aux);
}

static int sys_fsmount(int fsfd, unsigned int flags, unsigned int attr_flags)
{
	return (int)syscall(__NR_fsmount, fsfd, flags, attr_flags);
}

static ssize_t sys_listmount(const struct mnt_id_req *req, uint64_t *mnt_ids,
			     size_t nr_mnt_ids, unsigned int flags)
{
	return (ssize_t)syscall(__NR_listmount, req, mnt_ids, nr_mnt_ids, flags);
}

static int sys_statmount(const struct mnt_id_req *req, struct statmount *buf,
			 size_t bufsize, unsigned int flags)
{
	return (int)syscall(__NR_statmount, req, buf, bufsize, flags);
}

static int create_tmpfs_context(void)
{
	int fsfd = sys_fsopen("tmpfs", FSOPEN_CLOEXEC);
	if (fsfd < 0)
		return -1;
	if (sys_fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0) {
		int saved = errno;
		close(fsfd);
		errno = saved;
		return -1;
	}
	return fsfd;
}

static int get_mnt_ns_id(int fd, uint64_t *ns_id)
{
	if (ioctl(fd, NS_GET_MNTNS_ID, ns_id) < 0)
		return -1;
	return 0;
}

static int verify_ns_has_tmpfs_root(uint64_t query_ns_id, uint64_t expect_ns_id,
				    uint64_t expect_attrs)
{
	struct mnt_id_req req;
	uint64_t ids[32];
	ssize_t nr;
	int found_tmpfs = 0;

	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.mnt_id = LSMT_ROOT;
	req.mnt_ns_id = query_ns_id;

	nr = sys_listmount(&req, ids, sizeof(ids) / sizeof(ids[0]), 0);
	if (nr < 1 || nr > 2) {
		fprintf(stderr, "FAIL: listmount(ns=%llu) returned %zd (errno=%d)\n",
			(unsigned long long)query_ns_id, nr, errno);
		return -1;
	}

	for (ssize_t i = 0; i < nr; i++) {
		union {
			struct statmount sm;
			char raw[4096];
		} buf;
		struct mnt_id_req sreq;

		memset(&sreq, 0, sizeof(sreq));
		sreq.size = sizeof(sreq);
		sreq.mnt_id = ids[i];
		sreq.mnt_ns_id = query_ns_id;
		sreq.param = STATMOUNT_MNT_BASIC | STATMOUNT_FS_TYPE |
			     STATMOUNT_MNT_POINT | STATMOUNT_MNT_NS_ID;

		if (sys_statmount(&sreq, &buf.sm, sizeof(buf), 0) < 0) {
			fprintf(stderr, "FAIL: statmount(id=%llu) failed: %s\n",
				(unsigned long long)ids[i], strerror(errno));
			return -1;
		}
		if ((buf.sm.mask & STATMOUNT_MNT_NS_ID) == 0 ||
		    buf.sm.mnt_ns_id != expect_ns_id) {
			fprintf(stderr, "FAIL: statmount mnt_ns_id=%llu, expected %llu\n",
				(unsigned long long)buf.sm.mnt_ns_id,
				(unsigned long long)expect_ns_id);
			return -1;
		}
		if ((buf.sm.mask & STATMOUNT_FS_TYPE) &&
		    (buf.sm.mask & STATMOUNT_MNT_POINT) &&
		    strcmp(buf.sm.str + buf.sm.fs_type, "tmpfs") == 0 &&
		    strcmp(buf.sm.str + buf.sm.mnt_point, "/") == 0) {
			if ((buf.sm.mnt_attr & expect_attrs) != expect_attrs) {
				fprintf(stderr, "FAIL: tmpfs mnt_attr=0x%llx, expected 0x%llx\n",
					(unsigned long long)buf.sm.mnt_attr,
					(unsigned long long)expect_attrs);
				return -1;
			}
			found_tmpfs = 1;
		}
	}

	if (!found_tmpfs) {
		fprintf(stderr, "FAIL: tmpfs mount at '/' not found in ns %llu\n",
			(unsigned long long)expect_ns_id);
		return -1;
	}
	return 0;
}

int main(void)
{
	uint64_t orig_ns_id = 0, new_ns_id = 0, ns_id2 = 0;
	int proc_ns_fd, fsfd, nsfd, fd_flags, ret, status;
	pid_t pid;

	proc_ns_fd = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
	if (proc_ns_fd < 0 || get_mnt_ns_id(proc_ns_fd, &orig_ns_id) < 0) {
		fprintf(stderr, "FAIL: cannot get original mnt ns id: %s\n",
			strerror(errno));
		return 1;
	}
	close(proc_ns_fd);

	/* 1. Positive path: FSMOUNT_NAMESPACE | FSMOUNT_CLOEXEC + attr_flags + setns() */
	fsfd = create_tmpfs_context();
	if (fsfd < 0) {
		fprintf(stderr, "FAIL: create_tmpfs_context failed: %s\n", strerror(errno));
		return 1;
	}

	nsfd = sys_fsmount(fsfd, FSMOUNT_NAMESPACE | FSMOUNT_CLOEXEC,
			   MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC);
	if (nsfd < 0) {
		fprintf(stderr, "FAIL: fsmount(FSMOUNT_NAMESPACE|FSMOUNT_CLOEXEC) failed: %s\n",
			strerror(errno));
		return 1;
	}

	fd_flags = fcntl(nsfd, F_GETFD);
	if (fd_flags < 0 || (fd_flags & FD_CLOEXEC) == 0) {
		fprintf(stderr, "FAIL: expected FD_CLOEXEC set, got flags=0x%x\n", fd_flags);
		return 1;
	}

	if (get_mnt_ns_id(nsfd, &new_ns_id) < 0 || new_ns_id == 0 ||
	    new_ns_id == orig_ns_id) {
		fprintf(stderr, "FAIL: invalid new_ns_id=%llu (orig=%llu, errno=%d)\n",
			(unsigned long long)new_ns_id,
			(unsigned long long)orig_ns_id, errno);
		return 1;
	}

	if (verify_ns_has_tmpfs_root(new_ns_id, new_ns_id,
				     MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC) < 0)
		return 1;

	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		int tfd;

		if (setns(nsfd, CLONE_NEWNS) < 0) {
			fprintf(stderr, "FAIL: child setns failed: %s\n", strerror(errno));
			_exit(1);
		}
		if (verify_ns_has_tmpfs_root(0, new_ns_id,
					     MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC) < 0)
			_exit(1);
		tfd = open("/fsmount_ns_probe", O_CREAT | O_EXCL | O_RDWR, 0600);
		if (tfd < 0) {
			fprintf(stderr, "FAIL: open in new tmpfs root failed: %s\n",
				strerror(errno));
			_exit(1);
		}
		close(tfd);
		if (unlink("/fsmount_ns_probe") < 0) {
			fprintf(stderr, "FAIL: unlink in new tmpfs root failed: %s\n",
				strerror(errno));
			_exit(1);
		}
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: setns child failed (status=0x%x)\n", status);
		return 1;
	}
	printf("PASS: FSMOUNT_NAMESPACE creates isolated mount namespace (id=%llu) with FD_CLOEXEC, attr_flags, and setns()\n",
	       (unsigned long long)new_ns_id);

	/* 2. EBUSY: second fsmount() on already-mounted (reset) fsfd fails with EBUSY */
	errno = 0;
	ret = sys_fsmount(fsfd, FSMOUNT_NAMESPACE, 0);
	if (ret != -1 || errno != EBUSY) {
		fprintf(stderr, "FAIL: second fsmount returned %d errno=%d, expected -1 EBUSY\n",
			ret, errno);
		return 1;
	}
	close(nsfd);
	close(fsfd);

	/* 3. Without FSMOUNT_CLOEXEC and with MOUNT_ATTR_RDONLY */
	fsfd = create_tmpfs_context();
	if (fsfd < 0) {
		fprintf(stderr, "FAIL: create_tmpfs_context(2) failed: %s\n", strerror(errno));
		return 1;
	}
	nsfd = sys_fsmount(fsfd, FSMOUNT_NAMESPACE, MOUNT_ATTR_RDONLY);
	if (nsfd < 0) {
		fprintf(stderr, "FAIL: fsmount(FSMOUNT_NAMESPACE, RDONLY) failed: %s\n",
			strerror(errno));
		return 1;
	}
	fd_flags = fcntl(nsfd, F_GETFD);
	if (fd_flags < 0 || (fd_flags & FD_CLOEXEC) != 0) {
		fprintf(stderr, "FAIL: expected FD_CLOEXEC unset, got flags=0x%x\n", fd_flags);
		return 1;
	}
	if (get_mnt_ns_id(nsfd, &ns_id2) < 0 || ns_id2 == orig_ns_id ||
	    ns_id2 == new_ns_id) {
		fprintf(stderr, "FAIL: unexpected ns_id2=%llu\n", (unsigned long long)ns_id2);
		return 1;
	}
	if (verify_ns_has_tmpfs_root(ns_id2, ns_id2, MOUNT_ATTR_RDONLY) < 0)
		return 1;
	close(nsfd);
	close(fsfd);
	printf("PASS: FSMOUNT_NAMESPACE applies MOUNT_ATTR_RDONLY, respects no-CLOEXEC, and resets fsfd (second call EBUSY)\n");

	/* 4. EINVAL cases: invalid flags, invalid attr_flags, and uncreated fsfd */
	fsfd = create_tmpfs_context();
	if (fsfd < 0) {
		fprintf(stderr, "FAIL: create_tmpfs_context(3) failed: %s\n", strerror(errno));
		return 1;
	}
	errno = 0;
	ret = sys_fsmount(fsfd, FSMOUNT_NAMESPACE | 0x80000000U, 0);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: invalid flags returned %d errno=%d, expected -1 EINVAL\n",
			ret, errno);
		return 1;
	}
	errno = 0;
	ret = sys_fsmount(fsfd, FSMOUNT_NAMESPACE, MOUNT_ATTR_IDMAP);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: MOUNT_ATTR_IDMAP returned %d errno=%d, expected -1 EINVAL\n",
			ret, errno);
		return 1;
	}
	errno = 0;
	ret = sys_fsmount(fsfd, FSMOUNT_NAMESPACE, 0x80000000U);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: invalid attr_flags returned %d errno=%d, expected -1 EINVAL\n",
			ret, errno);
		return 1;
	}
	close(fsfd);

	fsfd = sys_fsopen("tmpfs", FSOPEN_CLOEXEC);
	if (fsfd < 0) {
		fprintf(stderr, "FAIL: fsopen for uncreated test failed: %s\n", strerror(errno));
		return 1;
	}
	errno = 0;
	ret = sys_fsmount(fsfd, FSMOUNT_NAMESPACE, 0);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: uncreated fsfd returned %d errno=%d, expected -1 EINVAL\n",
			ret, errno);
		return 1;
	}
	close(fsfd);
	printf("PASS: FSMOUNT_NAMESPACE rejects invalid flags, invalid attr_flags, and uncreated fsfd with EINVAL\n");

	/* 5. EPERM: missing CAP_SYS_ADMIN in current user namespace */
	fsfd = create_tmpfs_context();
	if (fsfd < 0) {
		fprintf(stderr, "FAIL: create_tmpfs_context(4) failed: %s\n", strerror(errno));
		return 1;
	}
	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork for EPERM test failed: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		if (setresgid(65534, 65534, 65534) < 0 ||
		    setresuid(65534, 65534, 65534) < 0) {
			fprintf(stderr, "FAIL: drop privileges failed: %s\n", strerror(errno));
			_exit(1);
		}
		errno = 0;
		ret = sys_fsmount(fsfd, FSMOUNT_NAMESPACE, 0);
		if (ret != -1 || errno != EPERM) {
			fprintf(stderr, "FAIL: unprivileged fsmount returned %d errno=%d, expected -1 EPERM\n",
				ret, errno);
			_exit(1);
		}
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: EPERM child failed (status=0x%x)\n", status);
		return 1;
	}
	close(fsfd);
	printf("PASS: FSMOUNT_NAMESPACE requires CAP_SYS_ADMIN in current user namespace (EPERM)\n");

	return 0;
}
