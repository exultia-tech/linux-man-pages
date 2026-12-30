// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int ll_create_ruleset(const struct landlock_ruleset_attr *attr,
			     size_t size, __u32 flags)
{
	return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int ll_add_rule(int ruleset_fd, enum landlock_rule_type rule_type,
		       const void *rule_attr, __u32 flags)
{
	return (int)syscall(__NR_landlock_add_rule, ruleset_fd, rule_type,
			    rule_attr, flags);
}

static int ll_restrict_self(int ruleset_fd, __u32 flags)
{
	return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

static int run_in_child(int (*fn)(void), const char *label)
{
	pid_t pid;
	int status = 0;

	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: %s: fork failed: %s\n", label,
			strerror(errno));
		return -1;
	}
	if (pid == 0) {
		int rc = fn();

		fflush(NULL);
		_exit(rc == 0 ? 0 : 1);
	}
	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "FAIL: %s: waitpid failed: %s\n", label,
			strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr,
			"FAIL: %s: child exited abnormally (status=0x%x)\n",
			label, (unsigned int)status);
		return -1;
	}
	printf("PASS: %s\n", label);
	return 0;
}

static int child_unrestricted_unshare(void)
{
	if (unshare(CLONE_NEWNS) != 0) {
		fprintf(stderr,
			"FAIL: unrestricted unshare(CLONE_NEWNS) failed: %s\n",
			strerror(errno));
		return -1;
	}
	return 0;
}

static int child_deny_namespace_use(void)
{
	const struct landlock_ruleset_attr attr = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	int fd;

	fd = ll_create_ruleset(&attr, sizeof(attr), 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create namespace ruleset: %s\n",
			strerror(errno));
		return -1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: prctl(PR_SET_NO_NEW_PRIVS): %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	if (ll_restrict_self(fd, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_restrict_self(ns): %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);

	errno = 0;
	if (unshare(CLONE_NEWNS) != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: expected unshare(CLONE_NEWNS) EPERM, got errno=%d (%s)\n",
			errno, strerror(errno));
		return -1;
	}
	return 0;
}

static int child_deny_capability_use(void)
{
	const struct landlock_ruleset_attr attr = {
		.handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
	};
	int fd;

	fd = ll_create_ruleset(&attr, sizeof(attr), 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create capability ruleset: %s\n",
			strerror(errno));
		return -1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: prctl(PR_SET_NO_NEW_PRIVS): %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	if (ll_restrict_self(fd, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_restrict_self(cap deny): %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);

	errno = 0;
	if (unshare(CLONE_NEWNS) != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: expected denied CAP_SYS_ADMIN unshare EPERM, got errno=%d (%s)\n",
			errno, strerror(errno));
		return -1;
	}
	return 0;
}

static int child_allow_capability_use(void)
{
	const struct landlock_ruleset_attr attr = {
		.handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
	};
	const struct landlock_capability_attr cap_attr = {
		.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
		.allowed_capabilities = (1ULL << CAP_SYS_ADMIN),
	};
	int fd;

	fd = ll_create_ruleset(&attr, sizeof(attr), 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create capability ruleset (allow): %s\n",
			strerror(errno));
		return -1;
	}
	if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &cap_attr, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_add_rule(CAP_SYS_ADMIN): %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: prctl(PR_SET_NO_NEW_PRIVS): %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	if (ll_restrict_self(fd, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_restrict_self(cap allow): %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);

	if (unshare(CLONE_NEWNS) != 0) {
		fprintf(stderr,
			"FAIL: allowed CAP_SYS_ADMIN unshare(CLONE_NEWNS) failed: %s\n",
			strerror(errno));
		return -1;
	}
	return 0;
}

int main(void)
{
	int abi;
	int fd;
	__u64 mask;
	struct landlock_ruleset_attr attr;
	struct landlock_capability_attr cap_attr;

	abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 12) {
		fprintf(stderr, "FAIL: expected Landlock ABI >= 12, got %d (errno=%d)\n",
			abi, errno);
		return 1;
	}
	printf("PASS: Landlock ABI version %d >= 12\n", abi);

	/* Positive path: valid handled_permissions combinations. */
	memset(&attr, 0, sizeof(attr));
	attr.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE |
				   LANDLOCK_PERMISSION_CAPABILITY_USE;
	fd = ll_create_ruleset(&attr, sizeof(attr), 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create ruleset with both permissions: %s\n",
			strerror(errno));
		return 1;
	}
	close(fd);
	printf("PASS: landlock_create_ruleset accepts combined handled_permissions\n");

	/* EINVAL: unknown bits in handled_permissions must be rejected. */
	for (mask = 1ULL << 63; mask != LANDLOCK_PERMISSION_CAPABILITY_USE;
	     mask >>= 1) {
		memset(&attr, 0, sizeof(attr));
		attr.handled_permissions = mask;
		errno = 0;
		fd = ll_create_ruleset(&attr, sizeof(attr), 0);
		if (fd != -1 || errno != EINVAL) {
			fprintf(stderr,
				"FAIL: unknown handled_permissions 0x%llx returned fd=%d errno=%d\n",
				(unsigned long long)mask, fd, errno);
			if (fd >= 0)
				close(fd);
			return 1;
		}
	}
	printf("PASS: unknown handled_permissions bits rejected with EINVAL\n");

	/* EINVAL: adding a capability rule when ruleset only handles namespace use. */
	memset(&attr, 0, sizeof(attr));
	attr.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	fd = ll_create_ruleset(&attr, sizeof(attr), 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create namespace-only ruleset: %s\n",
			strerror(errno));
		return 1;
	}
	memset(&cap_attr, 0, sizeof(cap_attr));
	cap_attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	cap_attr.allowed_capabilities = (1ULL << CAP_SYS_ADMIN);
	errno = 0;
	if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &cap_attr, 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr,
			"FAIL: unhandled capability rule expected EINVAL, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);
	printf("PASS: rule for unhandled permission rejected with EINVAL\n");

	/* EINVAL: rule selector includes an extra unhandled permission bit. */
	memset(&attr, 0, sizeof(attr));
	attr.handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	fd = ll_create_ruleset(&attr, sizeof(attr), 0);
	if (fd < 0) {
		fprintf(stderr, "FAIL: create capability-only ruleset: %s\n",
			strerror(errno));
		return 1;
	}
	memset(&cap_attr, 0, sizeof(cap_attr));
	cap_attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE |
			       LANDLOCK_PERMISSION_NAMESPACE_USE;
	cap_attr.allowed_capabilities = (1ULL << CAP_SYS_ADMIN);
	errno = 0;
	if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &cap_attr, 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr,
			"FAIL: extra unhandled permission bit expected EINVAL, got errno=%d (%s)\n",
			errno, strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);
	printf("PASS: extra unhandled selector bit rejected with EINVAL\n");

	/* Runtime enforcement checks in isolated child processes. */
	if (run_in_child(child_unrestricted_unshare,
			 "unrestricted unshare(CLONE_NEWNS) succeeds") != 0)
		return 1;
	if (run_in_child(child_deny_namespace_use,
			 "handled_permissions LANDLOCK_PERMISSION_NAMESPACE_USE denies unshare with EPERM") != 0)
		return 1;
	if (run_in_child(child_deny_capability_use,
			 "handled_permissions LANDLOCK_PERMISSION_CAPABILITY_USE denies unshare with EPERM") != 0)
		return 1;
	if (run_in_child(child_allow_capability_use,
			 "handled_permissions LANDLOCK_PERMISSION_CAPABILITY_USE allows CAP_SYS_ADMIN rule") != 0)
		return 1;

	return 0;
}
