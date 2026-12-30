// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <sched.h>
#include <stdint.h>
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

static void fail(const char *msg, int err)
{
	fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, err, strerror(err));
	exit(1);
}

static void run_in_child(const char *name, void (*fn)(void))
{
	pid_t pid;
	int status = 0;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0)
		fail("fork failed", errno);
	if (pid == 0) {
		fn();
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid)
		fail("waitpid failed", errno);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child '%s' failed (status=%d)\n",
			name, status);
		exit(1);
	}
	printf("PASS: %s\n", name);
}

static void child_unshare_enforcement(void)
{
	struct landlock_ruleset_attr rs_attr = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	struct landlock_namespace_attr ns_attr = {
		.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
		.allowed_namespace_types = CLONE_NEWUTS,
		.quiet_namespace_types = CLONE_NEWNS,
	};
	int rs_fd;

	rs_fd = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
	if (rs_fd < 0) {
		fprintf(stderr, "FAIL: create_ruleset in child: %s\n",
			strerror(errno));
		_exit(1);
	}
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &ns_attr, 0) != 0) {
		fprintf(stderr, "FAIL: add_rule in child: %s\n",
			strerror(errno));
		_exit(1);
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: prctl NO_NEW_PRIVS: %s\n",
			strerror(errno));
		_exit(1);
	}
	if (ll_restrict_self(rs_fd, 0) != 0) {
		fprintf(stderr, "FAIL: restrict_self: %s\n", strerror(errno));
		_exit(1);
	}
	close(rs_fd);

	if (unshare(CLONE_NEWUTS) != 0) {
		fprintf(stderr, "FAIL: unshare(CLONE_NEWUTS) denied: %s\n",
			strerror(errno));
		_exit(1);
	}

	errno = 0;
	if (unshare(CLONE_NEWNS) != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: unshare(CLONE_NEWNS) expected EPERM, got errno=%d\n",
			errno);
		_exit(1);
	}

	errno = 0;
	if (unshare(CLONE_NEWIPC) != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: unshare(CLONE_NEWIPC) expected EPERM, got errno=%d\n",
			errno);
		_exit(1);
	}
}

static void child_stacked_layers(void)
{
	struct landlock_ruleset_attr rs_attr = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	struct landlock_namespace_attr layer1_attr = {
		.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
		.allowed_namespace_types = CLONE_NEWUTS | CLONE_NEWNS,
	};
	struct landlock_namespace_attr layer2_attr = {
		.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
		.allowed_namespace_types = CLONE_NEWNS,
	};
	int fd1, fd2;

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		_exit(1);

	fd1 = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
	if (fd1 < 0)
		_exit(1);
	if (ll_add_rule(fd1, LANDLOCK_RULE_NAMESPACE, &layer1_attr, 0) != 0)
		_exit(1);
	if (ll_restrict_self(fd1, 0) != 0)
		_exit(1);
	close(fd1);

	if (unshare(CLONE_NEWUTS) != 0) {
		fprintf(stderr, "FAIL: layer1 unshare(CLONE_NEWUTS): %s\n",
			strerror(errno));
		_exit(1);
	}

	fd2 = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
	if (fd2 < 0)
		_exit(1);
	if (ll_add_rule(fd2, LANDLOCK_RULE_NAMESPACE, &layer2_attr, 0) != 0)
		_exit(1);
	if (ll_restrict_self(fd2, 0) != 0)
		_exit(1);
	close(fd2);

	errno = 0;
	if (unshare(CLONE_NEWUTS) != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: layer2 unshare(CLONE_NEWUTS) expected EPERM, got %d\n",
			errno);
		_exit(1);
	}

	if (unshare(CLONE_NEWNS) != 0) {
		fprintf(stderr, "FAIL: layer2 unshare(CLONE_NEWNS): %s\n",
			strerror(errno));
		_exit(1);
	}
}

static void child_setns_deny(void)
{
	struct landlock_ruleset_attr rs_attr = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	int orig_uts_fd, rs_fd;

	orig_uts_fd = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);
	if (orig_uts_fd < 0) {
		fprintf(stderr, "FAIL: open /proc/self/ns/uts: %s\n",
			strerror(errno));
		_exit(1);
	}
	if (unshare(CLONE_NEWUTS) != 0) {
		fprintf(stderr, "FAIL: pre-restrict unshare(CLONE_NEWUTS): %s\n",
			strerror(errno));
		_exit(1);
	}

	rs_fd = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
	if (rs_fd < 0)
		_exit(1);
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		_exit(1);
	if (ll_restrict_self(rs_fd, 0) != 0)
		_exit(1);
	close(rs_fd);

	errno = 0;
	if (setns(orig_uts_fd, CLONE_NEWUTS) != -1 || errno != EPERM) {
		fprintf(stderr,
			"FAIL: setns(CLONE_NEWUTS) expected EPERM, got errno=%d\n",
			errno);
		_exit(1);
	}
	close(orig_uts_fd);
}

static void child_setns_allow(void)
{
	struct landlock_ruleset_attr rs_attr = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	struct landlock_namespace_attr ns_attr = {
		.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
		.allowed_namespace_types = CLONE_NEWUTS,
	};
	int orig_uts_fd, rs_fd;

	orig_uts_fd = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);
	if (orig_uts_fd < 0) {
		fprintf(stderr, "FAIL: open /proc/self/ns/uts: %s\n",
			strerror(errno));
		_exit(1);
	}
	if (unshare(CLONE_NEWUTS) != 0) {
		fprintf(stderr, "FAIL: pre-restrict unshare(CLONE_NEWUTS): %s\n",
			strerror(errno));
		_exit(1);
	}

	rs_fd = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
	if (rs_fd < 0)
		_exit(1);
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &ns_attr, 0) != 0)
		_exit(1);
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		_exit(1);
	if (ll_restrict_self(rs_fd, 0) != 0)
		_exit(1);
	close(rs_fd);

	if (setns(orig_uts_fd, CLONE_NEWUTS) != 0) {
		fprintf(stderr, "FAIL: allowed setns(CLONE_NEWUTS) failed: %s\n",
			strerror(errno));
		_exit(1);
	}
	close(orig_uts_fd);
}

int main(void)
{
	struct landlock_ruleset_attr ns_rs_attr = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	struct landlock_ruleset_attr cap_rs_attr = {
		.handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
	};
	struct landlock_namespace_attr attr;
	int abi, rs_fd, cap_rs_fd;

	abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 12) {
		fprintf(stderr,
			"FAIL: expected Landlock ABI >= 12, got %d (errno=%d)\n",
			abi, errno);
		return 1;
	}
	printf("PASS: Landlock ABI version %d >= 12\n", abi);

	rs_fd = ll_create_ruleset(&ns_rs_attr, sizeof(ns_rs_attr), 0);
	if (rs_fd < 0)
		fail("create ruleset with LANDLOCK_PERMISSION_NAMESPACE_USE",
		     errno);
	printf("PASS: create ruleset with LANDLOCK_PERMISSION_NAMESPACE_USE\n");

	errno = 0;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, NULL, 0) != -1 ||
	    errno != EFAULT)
		fail("expected EFAULT for NULL rule_attr", errno);
	printf("PASS: NULL rule_attr returns EFAULT\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = 0;
	attr.allowed_namespace_types = CLONE_NEWUTS;
	errno = 0;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != ENOMSG)
		fail("expected ENOMSG for zero permissions", errno);
	printf("PASS: zero permissions returns ENOMSG\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	errno = 0;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != ENOMSG)
		fail("expected ENOMSG for empty allowed and quiet masks", errno);
	printf("PASS: empty allowed and quiet masks returns ENOMSG\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	attr.allowed_namespace_types = CLONE_NEWUTS;
	errno = 0;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &attr,
			LANDLOCK_ADD_RULE_QUIET) != -1 || errno != EINVAL)
		fail("expected EINVAL for LANDLOCK_ADD_RULE_QUIET", errno);
	printf("PASS: LANDLOCK_ADD_RULE_QUIET returns EINVAL\n");

	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE |
			   LANDLOCK_PERMISSION_CAPABILITY_USE;
	errno = 0;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != EINVAL)
		fail("expected EINVAL for extra permission bit", errno);
	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	errno = 0;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != EINVAL)
		fail("expected EINVAL for wrong permission bit", errno);
	printf("PASS: mismatched permission bits return EINVAL\n");

	cap_rs_fd = ll_create_ruleset(&cap_rs_attr, sizeof(cap_rs_attr), 0);
	if (cap_rs_fd < 0)
		fail("create capability-only ruleset", errno);
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	attr.allowed_namespace_types = CLONE_NEWUTS;
	errno = 0;
	if (ll_add_rule(cap_rs_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != EINVAL)
		fail("expected EINVAL when ruleset does not handle NAMESPACE_USE",
		     errno);
	close(cap_rs_fd);
	printf("PASS: unhandled LANDLOCK_PERMISSION_NAMESPACE_USE returns EINVAL\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	attr.allowed_namespace_types = 1ULL << 63;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != 0)
		fail("unknown namespace bit should be silently accepted", errno);
	printf("PASS: unknown namespace bit accepted for forward compatibility\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	attr.quiet_namespace_types = CLONE_NEWIPC;
	if (ll_add_rule(rs_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != 0)
		fail("quiet-only namespace rule should be accepted", errno);
	printf("PASS: quiet-only namespace rule accepted\n");

	close(rs_fd);

	run_in_child("unshare allow/deny/quiet enforcement",
		     child_unshare_enforcement);
	run_in_child("stacked Landlock layers intersection",
		     child_stacked_layers);
	run_in_child("setns denied with EPERM", child_setns_deny);
	run_in_child("setns allowed", child_setns_allow);

	return 0;
}
