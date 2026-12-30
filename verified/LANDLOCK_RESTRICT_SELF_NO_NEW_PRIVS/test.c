// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const test_file_path = "/tmp/landlock_nnp_test_file";

static int sys_landlock_create_ruleset(
	const struct landlock_ruleset_attr *attr, size_t size, __u32 flags)
{
	return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int sys_landlock_restrict_self(int ruleset_fd, __u32 flags)
{
	return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

static int drop_all_caps(void)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
		.pid = 0,
	};
	struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];

	memset(data, 0, sizeof(data));
	if (syscall(SYS_capset, &hdr, data) != 0) {
		fprintf(stderr, "FAIL: capset failed: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

static int run_in_child(const char *name, int (*fn)(void))
{
	pid_t pid;
	int status = 0;

	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork(%s) failed: %s\n", name,
			strerror(errno));
		return 1;
	}
	if (pid == 0)
		_exit(fn());

	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid(%s) failed: %s\n", name,
			strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: %s (status=0x%x)\n", name,
			(unsigned int)status);
		return 1;
	}
	printf("PASS: %s\n", name);
	return 0;
}

static int test_unprivileged_enforce_sets_nnp(void)
{
	const struct landlock_ruleset_attr attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE,
	};
	int ruleset_fd;
	int fd;

	if (drop_all_caps() != 0)
		return 1;

	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: no_new_privs unexpectedly set initially\n");
		return 1;
	}

	ruleset_fd = sys_landlock_create_ruleset(&attr, sizeof(attr), 0);
	if (ruleset_fd < 0) {
		fprintf(stderr, "FAIL: create_ruleset failed: %s\n",
			strerror(errno));
		return 1;
	}

	/* Without the flag or CAP_SYS_ADMIN/no_new_privs, expect EPERM. */
	errno = 0;
	if (sys_landlock_restrict_self(ruleset_fd, 0) != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: expected EPERM without flag, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(ruleset_fd);
		return 1;
	}

	/* Confirm the test file is readable before enforcement. */
	fd = open(test_file_path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(%s) before enforce: %s\n",
			test_file_path, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	close(fd);

	/* Enforce with LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS without prior prctl. */
	if (sys_landlock_restrict_self(ruleset_fd,
				       LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS) != 0) {
		fprintf(stderr,
			"FAIL: restrict_self(NO_NEW_PRIVS) failed: %s\n",
			strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	close(ruleset_fd);

	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
		fprintf(stderr, "FAIL: no_new_privs not set after success\n");
		return 1;
	}

	/* Confirm the ruleset is actually enforced (READ_FILE denied). */
	errno = 0;
	fd = open(test_file_path, O_RDONLY);
	if (fd >= 0 || errno != EACCES) {
		fprintf(stderr,
			"FAIL: expected EACCES after enforce, fd=%d errno=%d (%s)\n",
			fd, errno, strerror(errno));
		if (fd >= 0)
			close(fd);
		return 1;
	}
	return 0;
}

static int test_ebadf_leaves_nnp_unset(void)
{
	if (drop_all_caps() != 0)
		return 1;

	errno = 0;
	if (sys_landlock_restrict_self(-1,
				       LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS) != -1 ||
	    errno != EBADF) {
		fprintf(stderr,
			"FAIL: expected EBADF for fd=-1, got errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: no_new_privs set after EBADF\n");
		return 1;
	}

	errno = 0;
	if (sys_landlock_restrict_self(-1,
				       LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS |
				       LANDLOCK_RESTRICT_SELF_TSYNC) != -1 ||
	    errno != EBADF) {
		fprintf(stderr,
			"FAIL: expected EBADF for fd=-1 with TSYNC, got errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: no_new_privs set after EBADF+TSYNC\n");
		return 1;
	}
	return 0;
}

static int test_ebadfd_leaves_nnp_unset(void)
{
	int pfd[2];

	if (drop_all_caps() != 0)
		return 1;

	if (pipe(pfd) != 0) {
		fprintf(stderr, "FAIL: pipe failed: %s\n", strerror(errno));
		return 1;
	}

	errno = 0;
	if (sys_landlock_restrict_self(pfd[0],
				       LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS) != -1 ||
	    errno != EBADFD) {
		fprintf(stderr,
			"FAIL: expected EBADFD for pipe fd, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(pfd[0]);
		close(pfd[1]);
		return 1;
	}
	close(pfd[0]);
	close(pfd[1]);

	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: no_new_privs set after EBADFD\n");
		return 1;
	}
	return 0;
}

static int test_einval_unknown_flag(void)
{
	if (drop_all_caps() != 0)
		return 1;

	errno = 0;
	if (sys_landlock_restrict_self(-1,
				       LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS |
				       (1U << 31)) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr,
			"FAIL: expected EINVAL for unknown flag, got errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: no_new_privs set after EINVAL\n");
		return 1;
	}
	return 0;
}

static int test_e2big_leaves_nnp_unset(void)
{
	const struct landlock_ruleset_attr attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE,
	};
	int ruleset_fd;
	int layers = 0;

	ruleset_fd = sys_landlock_create_ruleset(&attr, sizeof(attr), 0);
	if (ruleset_fd < 0) {
		fprintf(stderr, "FAIL: create_ruleset failed: %s\n",
			strerror(errno));
		return 1;
	}

	/* Stack layers using CAP_SYS_ADMIN until the limit is reached. */
	while (layers < 1024) {
		errno = 0;
		if (sys_landlock_restrict_self(ruleset_fd, 0) == 0) {
			layers++;
			continue;
		}
		if (errno == E2BIG)
			break;
		fprintf(stderr,
			"FAIL: unexpected error at layer %d: %s\n",
			layers, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	if (layers == 0 || layers >= 1024) {
		fprintf(stderr, "FAIL: unexpected layer count %d\n", layers);
		close(ruleset_fd);
		return 1;
	}

	if (drop_all_caps() != 0) {
		close(ruleset_fd);
		return 1;
	}
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
		fprintf(stderr,
			"FAIL: no_new_privs unexpectedly set before E2BIG test\n");
		close(ruleset_fd);
		return 1;
	}

	errno = 0;
	if (sys_landlock_restrict_self(ruleset_fd,
				       LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS) != -1 ||
	    errno != E2BIG) {
		fprintf(stderr,
			"FAIL: expected E2BIG with NO_NEW_PRIVS, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
		fprintf(stderr,
			"FAIL: no_new_privs was set despite E2BIG failure\n");
		close(ruleset_fd);
		return 1;
	}

	close(ruleset_fd);
	return 0;
}

static int test_tsync_with_nnp(void)
{
	const struct landlock_ruleset_attr attr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE,
	};
	int ruleset_fd;

	if (drop_all_caps() != 0)
		return 1;

	ruleset_fd = sys_landlock_create_ruleset(&attr, sizeof(attr), 0);
	if (ruleset_fd < 0) {
		fprintf(stderr, "FAIL: create_ruleset failed: %s\n",
			strerror(errno));
		return 1;
	}

	if (sys_landlock_restrict_self(ruleset_fd,
				       LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS |
				       LANDLOCK_RESTRICT_SELF_TSYNC) != 0) {
		fprintf(stderr,
			"FAIL: restrict_self(NO_NEW_PRIVS|TSYNC) failed: %s\n",
			strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	close(ruleset_fd);

	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
		fprintf(stderr,
			"FAIL: no_new_privs not set after NO_NEW_PRIVS|TSYNC\n");
		return 1;
	}
	return 0;
}

int main(void)
{
	int abi;
	int fd;
	int failed = 0;

	if (LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS != (1U << 4)) {
		fprintf(stderr,
			"FAIL: LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS=0x%x != 0x%x\n",
			(unsigned int)LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS,
			1U << 4);
		return 1;
	}
	printf("PASS: LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS == (1U << 4)\n");

	abi = sys_landlock_create_ruleset(NULL, 0,
					  LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 11) {
		fprintf(stderr, "FAIL: Landlock ABI version %d < 11\n", abi);
		return 1;
	}
	printf("PASS: Landlock ABI version %d >= 11\n", abi);

	fd = open(test_file_path, O_CREAT | O_RDWR | O_TRUNC, 0644);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create %s failed: %s\n", test_file_path,
			strerror(errno));
		return 1;
	}
	close(fd);

	failed |= run_in_child("unprivileged_enforce_sets_nnp",
			       test_unprivileged_enforce_sets_nnp);
	failed |= run_in_child("ebadf_leaves_nnp_unset",
			       test_ebadf_leaves_nnp_unset);
	failed |= run_in_child("ebadfd_leaves_nnp_unset",
			       test_ebadfd_leaves_nnp_unset);
	failed |= run_in_child("einval_unknown_flag",
			       test_einval_unknown_flag);
	failed |= run_in_child("e2big_leaves_nnp_unset",
			       test_e2big_leaves_nnp_unset);
	failed |= run_in_child("tsync_with_nnp", test_tsync_with_nnp);

	unlink(test_file_path);
	return failed ? 1 : 0;
}
