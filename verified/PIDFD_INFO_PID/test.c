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
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
	int rc = 1;
	int pidfd = -1;
	int tpidfd = -1;
	int child_pidfd = -1;
	int sync_pipe[2] = { -1, -1 };
	void *bad_page = MAP_FAILED;
	pid_t child = -1;
	pid_t self_pid = getpid();
	pid_t self_ppid = getppid();
	pid_t self_tid = (pid_t)syscall(__NR_gettid);
	uid_t ruid = 0, euid = 0, suid = 0;
	gid_t rgid = 0, egid = 0, sgid = 0;
	struct pidfd_info info;
	unsigned int cmd_ver0;
	unsigned int small_cmd;
	int status = 0;

	if (self_pid <= 0 || self_ppid < 0 || self_tid <= 0) {
		fprintf(stderr, "FAIL: invalid self identifiers\n");
		goto cleanup;
	}
	if (getresuid(&ruid, &euid, &suid) != 0 || getresgid(&rgid, &egid, &sgid) != 0) {
		perror("FAIL: getresuid/getresgid");
		goto cleanup;
	}

	pidfd = (int)syscall(__NR_pidfd_open, self_pid, 0U);
	if (pidfd < 0) {
		perror("FAIL: pidfd_open(self)");
		goto cleanup;
	}

	/* 1. Positive path: PIDFD_INFO_PID returned automatically even with mask == 0 */
	memset(&info, 0, sizeof(info));
	if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
		perror("FAIL: ioctl(PIDFD_GET_INFO, mask=0)");
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_PID) == 0) {
		fprintf(stderr, "FAIL: PIDFD_INFO_PID not set in mask (0x%llx)\n",
			(unsigned long long)info.mask);
		goto cleanup;
	}
	if (info.pid != (uint32_t)self_pid || info.tgid != (uint32_t)self_pid ||
	    info.ppid != (uint32_t)self_ppid) {
		fprintf(stderr,
			"FAIL: self pid/tgid/ppid mismatch: got (%u,%u,%u), expected (%u,%u,%u)\n",
			(unsigned int)info.pid, (unsigned int)info.tgid,
			(unsigned int)info.ppid, (unsigned int)self_pid,
			(unsigned int)self_pid, (unsigned int)self_ppid);
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_CREDS) == 0 ||
	    info.ruid != (uint32_t)ruid || info.euid != (uint32_t)euid ||
	    info.suid != (uint32_t)suid || info.rgid != (uint32_t)rgid ||
	    info.egid != (uint32_t)egid || info.sgid != (uint32_t)sgid) {
		fprintf(stderr, "FAIL: PIDFD_INFO_CREDS missing or mismatched\n");
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_CGROUPID) != 0 && info.cgroupid == 0) {
		fprintf(stderr, "FAIL: PIDFD_INFO_CGROUPID set with cgroupid == 0\n");
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_PID returned automatically with mask=0 (pid=%u, tgid=%u, ppid=%u)\n",
	       (unsigned int)info.pid, (unsigned int)info.tgid, (unsigned int)info.ppid);

	/* 2. Positive path: PIDFD_THREAD pidfd with explicit PIDFD_INFO_PID */
	tpidfd = (int)syscall(__NR_pidfd_open, self_tid, (unsigned int)PIDFD_THREAD);
	if (tpidfd < 0) {
		perror("FAIL: pidfd_open(self_tid, PIDFD_THREAD)");
		goto cleanup;
	}
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_PID;
	if (ioctl(tpidfd, PIDFD_GET_INFO, &info) != 0) {
		perror("FAIL: ioctl(PIDFD_GET_INFO) on PIDFD_THREAD");
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_PID) == 0 ||
	    info.pid != (uint32_t)self_tid || info.tgid != (uint32_t)self_pid) {
		fprintf(stderr, "FAIL: PIDFD_THREAD PIDFD_INFO_PID mismatch\n");
		goto cleanup;
	}
	close(tpidfd);
	tpidfd = -1;
	printf("PASS: PIDFD_INFO_PID succeeded on PIDFD_THREAD pidfd\n");

	/* 3. Positive path on forked child, VER0 size check, supported_mask, and ESRCH after reap */
	if (pipe(sync_pipe) != 0) {
		perror("FAIL: pipe");
		goto cleanup;
	}
	fflush(stdout);
	fflush(stderr);
	child = fork();
	if (child < 0) {
		perror("FAIL: fork(child)");
		goto cleanup;
	}
	if (child == 0) {
		char ch = 0;
		ssize_t n;

		close(pidfd);
		close(sync_pipe[1]);
		n = read(sync_pipe[0], &ch, 1);
		(void)n;
		close(sync_pipe[0]);
		_exit(0);
	}
	close(sync_pipe[0]);
	sync_pipe[0] = -1;

	child_pidfd = (int)syscall(__NR_pidfd_open, child, 0U);
	if (child_pidfd < 0) {
		perror("FAIL: pidfd_open(child)");
		goto cleanup;
	}

	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_PID;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		perror("FAIL: ioctl(PIDFD_GET_INFO) on child");
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_PID) == 0 ||
	    info.pid != (uint32_t)child || info.tgid != (uint32_t)child ||
	    info.ppid != (uint32_t)self_pid) {
		fprintf(stderr, "FAIL: child PIDFD_INFO_PID values mismatch\n");
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_PID returned matching pid/tgid/ppid for live child\n");

	/* VER0 struct size populates PIDFD_INFO_PID and clears out-of-range extension bits */
	cmd_ver0 = _IOC(_IOC_DIR(PIDFD_GET_INFO), _IOC_TYPE(PIDFD_GET_INFO),
			_IOC_NR(PIDFD_GET_INFO), PIDFD_INFO_SIZE_VER0);
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_PID | PIDFD_INFO_SUPPORTED_MASK;
	if (ioctl(child_pidfd, cmd_ver0, &info) != 0) {
		perror("FAIL: ioctl(PIDFD_GET_INFO VER0)");
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_PID) == 0 || info.pid != (uint32_t)child ||
	    (info.mask & PIDFD_INFO_SUPPORTED_MASK) != 0) {
		fprintf(stderr, "FAIL: VER0 mask handling failed (mask=0x%llx)\n",
			(unsigned long long)info.mask);
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_SIZE_VER0 populated PIDFD_INFO_PID and cleared oversized bits\n");

	/* PIDFD_INFO_SUPPORTED_MASK reports PIDFD_INFO_PID */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_SUPPORTED_MASK;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		perror("FAIL: ioctl(PIDFD_GET_INFO, PIDFD_INFO_SUPPORTED_MASK)");
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_SUPPORTED_MASK) == 0 ||
	    (info.supported_mask & PIDFD_INFO_PID) == 0) {
		fprintf(stderr, "FAIL: supported_mask does not advertise PIDFD_INFO_PID\n");
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_SUPPORTED_MASK advertises PIDFD_INFO_PID\n");

	/* Let child exit and reap it */
	close(sync_pipe[1]);
	sync_pipe[1] = -1;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: waitpid(child) failed\n");
		child = -1;
		goto cleanup;
	}
	child = -1;

	/* Negative path: ESRCH for reaped task without PIDFD_INFO_EXIT */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_PID;
	errno = 0;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != -1 || errno != ESRCH) {
		fprintf(stderr, "FAIL: expected ESRCH on reaped task, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: PIDFD_GET_INFO returned ESRCH for reaped task without PIDFD_INFO_EXIT\n");

	/* Verify PIDFD_INFO_PID is not set when querying reaped task with PIDFD_INFO_EXIT */
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_PID | PIDFD_INFO_EXIT;
	if (ioctl(child_pidfd, PIDFD_GET_INFO, &info) != 0) {
		perror("FAIL: ioctl(PIDFD_GET_INFO, PIDFD_INFO_EXIT) on reaped child");
		goto cleanup;
	}
	if ((info.mask & PIDFD_INFO_EXIT) == 0 || (info.mask & PIDFD_INFO_PID) != 0) {
		fprintf(stderr, "FAIL: unexpected mask 0x%llx on reaped task with PIDFD_INFO_EXIT\n",
			(unsigned long long)info.mask);
		goto cleanup;
	}
	printf("PASS: PIDFD_INFO_PID cleared on reaped task when PIDFD_INFO_EXIT is returned\n");

	close(child_pidfd);
	child_pidfd = -1;

	/* 4. Negative path: EINVAL for NULL struct pidfd_info pointer */
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: PIDFD_GET_INFO returned EINVAL for NULL argument\n");

	/* 5. Negative path: EFAULT for inaccessible struct pidfd_info pointer */
	bad_page = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_page == MAP_FAILED) {
		perror("FAIL: mmap(PROT_NONE)");
		goto cleanup;
	}
	errno = 0;
	if (ioctl(pidfd, PIDFD_GET_INFO, bad_page) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE arg, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto cleanup;
	}
	munmap(bad_page, 4096);
	bad_page = MAP_FAILED;
	printf("PASS: PIDFD_GET_INFO returned EFAULT for inaccessible argument\n");

	/* 6. Negative path: ENOTTY for undersized ioctl command (< PIDFD_INFO_SIZE_VER0) */
	small_cmd = _IOC(_IOC_DIR(PIDFD_GET_INFO), _IOC_TYPE(PIDFD_GET_INFO),
			 _IOC_NR(PIDFD_GET_INFO), PIDFD_INFO_SIZE_VER0 - 8);
	memset(&info, 0, sizeof(info));
	info.mask = PIDFD_INFO_PID;
	errno = 0;
	if (ioctl(pidfd, small_cmd, &info) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY for undersized cmd, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: PIDFD_GET_INFO returned ENOTTY for undersized command (< PIDFD_INFO_SIZE_VER0)\n");

	/* 7. Negative path: EREMOTE when target task is outside caller PID namespace */
	fflush(stdout);
	fflush(stderr);
	{
		pid_t ns_helper = fork();

		if (ns_helper < 0) {
			perror("FAIL: fork(ns_helper)");
			goto cleanup;
		}
		if (ns_helper == 0) {
			pid_t grandchild;
			int gst = 0;

			if (unshare(CLONE_NEWPID) != 0) {
				perror("FAIL: unshare(CLONE_NEWPID)");
				close(pidfd);
				_exit(1);
			}
			grandchild = fork();
			if (grandchild < 0) {
				perror("FAIL: fork(grandchild)");
				close(pidfd);
				_exit(1);
			}
			if (grandchild == 0) {
				struct pidfd_info ns_info;
				int ret;
				int err;

				memset(&ns_info, 0, sizeof(ns_info));
				ns_info.mask = PIDFD_INFO_PID;
				errno = 0;
				ret = ioctl(pidfd, PIDFD_GET_INFO, &ns_info);
				err = errno;
				close(pidfd);
				if (ret != -1 || err != EREMOTE) {
					fprintf(stderr,
						"FAIL: expected EREMOTE across pidns, got ret=%d errno=%d (%s)\n",
						ret, err, strerror(err));
					_exit(2);
				}
				_exit(0);
			}
			close(pidfd);
			if (waitpid(grandchild, &gst, 0) != grandchild ||
			    !WIFEXITED(gst) || WEXITSTATUS(gst) != 0) {
				_exit(3);
			}
			_exit(0);
		}
		if (waitpid(ns_helper, &status, 0) != ns_helper ||
		    !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "FAIL: EREMOTE namespace child test failed\n");
			goto cleanup;
		}
	}
	printf("PASS: PIDFD_GET_INFO returned EREMOTE for task outside caller PID namespace\n");

	rc = 0;

cleanup:
	if (bad_page != MAP_FAILED)
		munmap(bad_page, 4096);
	if (sync_pipe[1] >= 0)
		close(sync_pipe[1]);
	if (sync_pipe[0] >= 0)
		close(sync_pipe[0]);
	if (child > 0)
		waitpid(child, NULL, 0);
	if (child_pidfd >= 0)
		close(child_pidfd);
	if (tpidfd >= 0)
		close(tpidfd);
	if (pidfd >= 0)
		close(pidfd);
	return rc;
}
