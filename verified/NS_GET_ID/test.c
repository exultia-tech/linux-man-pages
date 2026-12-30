// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/nsfs.h>

static int get_ns_id(const char *path, __u64 *id_out)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -errno;

	int ret = ioctl(fd, NS_GET_ID, id_out);
	int saved = errno;
	close(fd);
	if (ret < 0)
		return -saved;
	return 0;
}

int main(void)
{
	static const char *const ns_names[] = {
		"mnt", "uts", "ipc", "user", "pid", "net", "cgroup", "time"
	};
	const size_t n_ns = sizeof(ns_names) / sizeof(ns_names[0]);
	__u64 ids[sizeof(ns_names) / sizeof(ns_names[0])];
	size_t found = 0;

	/* 1. Positive: retrieve NS_GET_ID across all available namespace types */
	for (size_t i = 0; i < n_ns; i++) {
		char path[64];
		__u64 id = 0;
		int fd;

		snprintf(path, sizeof(path), "/proc/self/ns/%s", ns_names[i]);
		fd = open(path, O_RDONLY);
		if (fd < 0) {
			if (errno == ENOENT)
				continue;
			fprintf(stderr, "FAIL: open(%s): %s\n", path, strerror(errno));
			return 1;
		}

		if (ioctl(fd, NS_GET_ID, &id) != 0) {
			fprintf(stderr, "FAIL: ioctl(%s, NS_GET_ID): %s\n",
				path, strerror(errno));
			close(fd);
			return 1;
		}
		if (id == 0) {
			fprintf(stderr, "FAIL: %s returned ns_id == 0\n", path);
			close(fd);
			return 1;
		}

		/* Cross-check NS_GET_MNTNS_ID vs NS_GET_ID */
		if (strcmp(ns_names[i], "mnt") == 0) {
			__u64 mnt_id = 0;
			if (ioctl(fd, NS_GET_MNTNS_ID, &mnt_id) != 0) {
				fprintf(stderr, "FAIL: ioctl(%s, NS_GET_MNTNS_ID): %s\n",
					path, strerror(errno));
				close(fd);
				return 1;
			}
			if (mnt_id != id) {
				fprintf(stderr,
					"FAIL: mnt NS_GET_ID (%llu) != NS_GET_MNTNS_ID (%llu)\n",
					(unsigned long long)id, (unsigned long long)mnt_id);
				close(fd);
				return 1;
			}
			printf("PASS: mnt NS_GET_ID matches NS_GET_MNTNS_ID (%llu)\n",
			       (unsigned long long)id);
		} else {
			__u64 dummy = 0;
			errno = 0;
			if (ioctl(fd, NS_GET_MNTNS_ID, &dummy) != -1 || errno != EINVAL) {
				fprintf(stderr,
					"FAIL: expected EINVAL for NS_GET_MNTNS_ID on %s, got errno=%d\n",
					path, errno);
				close(fd);
				return 1;
			}
		}

		close(fd);

		/* Verify IDs across different namespace types are unique */
		for (size_t j = 0; j < found; j++) {
			if (ids[j] == id) {
				fprintf(stderr, "FAIL: duplicate ns_id %llu for %s\n",
					(unsigned long long)id, path);
				return 1;
			}
		}
		ids[found++] = id;
		printf("PASS: %s NS_GET_ID=%llu\n", ns_names[i],
		       (unsigned long long)id);
	}

	if (found < 2) {
		fprintf(stderr, "FAIL: expected at least 2 namespaces, tested %zu\n",
			found);
		return 1;
	}

	/* 2. Positive: unshare(CLONE_NEWUTS) allocates a distinct NS_GET_ID */
	{
		__u64 parent_uts_id = 0;
		int r = get_ns_id("/proc/self/ns/uts", &parent_uts_id);
		if (r == 0) {
			fflush(stdout);
			pid_t pid = fork();
			if (pid < 0) {
				fprintf(stderr, "FAIL: fork(): %s\n", strerror(errno));
				return 1;
			}
			if (pid == 0) {
				__u64 child_uts_id = 0;
				if (unshare(CLONE_NEWUTS) != 0) {
					fprintf(stderr, "FAIL: unshare(CLONE_NEWUTS): %s\n",
						strerror(errno));
					_exit(1);
				}
				if (get_ns_id("/proc/self/ns/uts", &child_uts_id) != 0) {
					fprintf(stderr, "FAIL: child NS_GET_ID failed\n");
					_exit(1);
				}
				if (child_uts_id == 0 || child_uts_id == parent_uts_id) {
					fprintf(stderr,
						"FAIL: child uts id (%llu) not distinct from parent (%llu)\n",
						(unsigned long long)child_uts_id,
						(unsigned long long)parent_uts_id);
					_exit(1);
				}
				printf("PASS: new UTS namespace NS_GET_ID=%llu (parent=%llu)\n",
				       (unsigned long long)child_uts_id,
				       (unsigned long long)parent_uts_id);
				fflush(stdout);
				_exit(0);
			}
			int status = 0;
			if (waitpid(pid, &status, 0) != pid ||
			    !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
				fprintf(stderr, "FAIL: child UTS namespace test failed\n");
				return 1;
			}
		}
	}

	/* 3. Negative: EFAULT on NULL output pointer */
	{
		int fd = open("/proc/self/ns/mnt", O_RDONLY);
		if (fd < 0) {
			fprintf(stderr, "FAIL: open(/proc/self/ns/mnt): %s\n",
				strerror(errno));
			return 1;
		}
		errno = 0;
		if (ioctl(fd, NS_GET_ID, (__u64 *)NULL) != -1 || errno != EFAULT) {
			fprintf(stderr,
				"FAIL: expected EFAULT for NULL arg, got errno=%d (%s)\n",
				errno, strerror(errno));
			close(fd);
			return 1;
		}
		close(fd);
		printf("PASS: NS_GET_ID with NULL pointer returned EFAULT\n");
	}

	/* 4. Negative: ENOTTY on non-namespace fd (/dev/null) */
	{
		int fd = open("/dev/null", O_RDONLY);
		__u64 id = 0;
		if (fd < 0) {
			fprintf(stderr, "FAIL: open(/dev/null): %s\n", strerror(errno));
			return 1;
		}
		errno = 0;
		if (ioctl(fd, NS_GET_ID, &id) != -1 || errno != ENOTTY) {
			fprintf(stderr,
				"FAIL: expected ENOTTY on /dev/null, got errno=%d (%s)\n",
				errno, strerror(errno));
			close(fd);
			return 1;
		}
		close(fd);
		printf("PASS: NS_GET_ID on /dev/null returned ENOTTY\n");
	}

	/* 5. Negative: EBADF on invalid fd */
	{
		__u64 id = 0;
		errno = 0;
		if (ioctl(-1, NS_GET_ID, &id) != -1 || errno != EBADF) {
			fprintf(stderr,
				"FAIL: expected EBADF on fd=-1, got errno=%d (%s)\n",
				errno, strerror(errno));
			return 1;
		}
		printf("PASS: NS_GET_ID on invalid fd returned EBADF\n");
	}

	return 0;
}
