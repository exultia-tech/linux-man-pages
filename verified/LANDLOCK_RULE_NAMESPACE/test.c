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
			     size_t size, uint32_t flags)
{
	return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int ll_add_rule(int ruleset_fd, enum landlock_rule_type rule_type,
		       const void *rule_attr, uint32_t flags)
{
	return (int)syscall(__NR_landlock_add_rule, ruleset_fd, rule_type,
			    rule_attr, flags);
}

static int ll_restrict_self(int ruleset_fd, uint32_t flags)
{
	return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

struct ns_candidate {
	int clone_flag;
	const char *proc_name;
};

static const struct ns_candidate candidates[] = {
	{ CLONE_NEWUTS, "uts" },
	{ CLONE_NEWIPC, "ipc" },
	{ CLONE_NEWNET, "net" },
	{ CLONE_NEWNS, "mnt" },
};

static int create_ns_ruleset(void)
{
	struct landlock_ruleset_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	return ll_create_ruleset(&attr, sizeof(attr), 0);
}

static int test_rule_validation(void)
{
	struct landlock_namespace_attr attr;
	int ruleset_fd;

	ruleset_fd = create_ns_ruleset();
	if (ruleset_fd < 0) {
		fprintf(stderr, "FAIL: create_ns_ruleset failed: %s\n",
			strerror(errno));
		return 1;
	}

	/* NULL rule_attr must fail with EFAULT. */
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, NULL, 0) != -1 ||
	    errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for NULL attr, got %d (%s)\n",
			errno, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	printf("PASS: NULL rule_attr rejected with EFAULT\n");

	/* Empty permissions selector must fail with ENOMSG. */
	memset(&attr, 0, sizeof(attr));
	attr.permissions = 0;
	attr.allowed_namespace_types = CLONE_NEWUTS;
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != ENOMSG) {
		fprintf(stderr, "FAIL: expected ENOMSG for permissions=0, got %d (%s)\n",
			errno, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	printf("PASS: empty permissions selector rejected with ENOMSG\n");

	/* Extra unhandled permission bit must fail with EINVAL. */
	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE |
			   LANDLOCK_PERMISSION_CAPABILITY_USE;
	attr.allowed_namespace_types = CLONE_NEWUTS;
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for extra permission bit, got %d (%s)\n",
			errno, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	printf("PASS: extra permission bit rejected with EINVAL\n");

	/* Mismatched permission selector must fail with EINVAL. */
	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	attr.allowed_namespace_types = CLONE_NEWUTS;
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for mismatched permission, got %d (%s)\n",
			errno, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	printf("PASS: mismatched permission selector rejected with EINVAL\n");

	/* Both allowed and quiet masks zero must fail with ENOMSG. */
	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != -1 ||
	    errno != ENOMSG) {
		fprintf(stderr, "FAIL: expected ENOMSG for empty masks, got %d (%s)\n",
			errno, strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	printf("PASS: empty allowed and quiet masks rejected with ENOMSG\n");

	/* Unknown namespace bit must be accepted for forward compatibility. */
	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	attr.allowed_namespace_types = 1ULL << 63;
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != 0) {
		fprintf(stderr, "FAIL: unknown namespace bit rejected: %s\n",
			strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	printf("PASS: unknown namespace bit accepted for forward compatibility\n");

	/* Quiet-only rule must be accepted. */
	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	attr.quiet_namespace_types = CLONE_NEWUTS;
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, &attr, 0) != 0) {
		fprintf(stderr, "FAIL: quiet-only rule rejected: %s\n",
			strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	printf("PASS: quiet-only rule accepted\n");

	close(ruleset_fd);
	return 0;
}

static int run_in_child(int (*fn)(const struct ns_candidate *,
				  const struct ns_candidate *),
			const struct ns_candidate *a,
			const struct ns_candidate *b)
{
	pid_t pid;
	int status = 0;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		int rc = fn(a, b);
		fflush(stdout);
		fflush(stderr);
		_exit(rc);
	}
	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n",
			status);
		return 1;
	}
	return 0;
}

static int child_test_default_deny(const struct ns_candidate *ns_a,
				   const struct ns_candidate *ns_b)
{
	int ruleset_fd;

	(void)ns_b;
	ruleset_fd = create_ns_ruleset();
	if (ruleset_fd < 0) {
		fprintf(stderr, "FAIL: create_ns_ruleset failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: prctl(PR_SET_NO_NEW_PRIVS) failed: %s\n",
			strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	if (ll_restrict_self(ruleset_fd, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_restrict_self failed: %s\n",
			strerror(errno));
		close(ruleset_fd);
		return 1;
	}
	close(ruleset_fd);

	if (unshare(ns_a->clone_flag) != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: expected EPERM on empty ruleset unshare(%s), got %d (%s)\n",
			ns_a->proc_name, errno, strerror(errno));
		return 1;
	}
	printf("PASS: empty namespace ruleset denies unshare(%s) with EPERM\n",
	       ns_a->proc_name);
	return 0;
}

static int child_test_allow_deny_and_stack(const struct ns_candidate *allowed,
					   const struct ns_candidate *denied)
{
	char allowed_path[64];
	char denied_path[64];
	int allowed_fd = -1;
	int denied_fd = -1;
	int ruleset_fd = -1;
	int ruleset2_fd = -1;
	struct landlock_namespace_attr rule;

	snprintf(allowed_path, sizeof(allowed_path), "/proc/self/ns/%s",
		 allowed->proc_name);
	snprintf(denied_path, sizeof(denied_path), "/proc/self/ns/%s",
		 denied->proc_name);

	allowed_fd = open(allowed_path, O_RDONLY | O_CLOEXEC);
	if (allowed_fd < 0) {
		fprintf(stderr, "FAIL: open(%s) failed: %s\n",
			allowed_path, strerror(errno));
		return 1;
	}
	denied_fd = open(denied_path, O_RDONLY | O_CLOEXEC);
	if (denied_fd < 0) {
		fprintf(stderr, "FAIL: open(%s) failed: %s\n",
			denied_path, strerror(errno));
		close(allowed_fd);
		return 1;
	}

	/* Move into a fresh denied-type namespace so setns(denied_fd) switches namespaces. */
	if (unshare(denied->clone_flag) != 0) {
		fprintf(stderr, "FAIL: pre-sandbox unshare(%s) failed: %s\n",
			denied->proc_name, strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}

	ruleset_fd = create_ns_ruleset();
	if (ruleset_fd < 0) {
		fprintf(stderr, "FAIL: create_ns_ruleset failed: %s\n",
			strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}

	memset(&rule, 0, sizeof(rule));
	rule.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	rule.allowed_namespace_types = (uint64_t)(unsigned int)allowed->clone_flag;
	rule.quiet_namespace_types = (uint64_t)(unsigned int)denied->clone_flag;
	if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NAMESPACE, &rule, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_add_rule(LANDLOCK_RULE_NAMESPACE) failed: %s\n",
			strerror(errno));
		close(ruleset_fd);
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: prctl(PR_SET_NO_NEW_PRIVS) failed: %s\n",
			strerror(errno));
		close(ruleset_fd);
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	if (ll_restrict_self(ruleset_fd, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_restrict_self layer 1 failed: %s\n",
			strerror(errno));
		close(ruleset_fd);
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	close(ruleset_fd);

	/* Denied (and quieted) namespace type must fail unshare and setns with EPERM. */
	if (unshare(denied->clone_flag) != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: expected EPERM on denied unshare(%s), got %d (%s)\n",
			denied->proc_name, errno, strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	printf("PASS: unshare(%s) denied with EPERM (quiet does not grant)\n",
	       denied->proc_name);

	if (setns(denied_fd, 0) != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: expected EPERM on denied setns(%s), got %d (%s)\n",
			denied->proc_name, errno, strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	printf("PASS: setns(%s) denied with EPERM\n", denied->proc_name);

	/* Allowed namespace type must succeed for both unshare and setns. */
	if (unshare(allowed->clone_flag) != 0) {
		fprintf(stderr, "FAIL: allowed unshare(%s) failed: %s\n",
			allowed->proc_name, strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	printf("PASS: allowed unshare(%s) succeeded\n", allowed->proc_name);

	if (setns(allowed_fd, 0) != 0) {
		fprintf(stderr, "FAIL: allowed setns(%s) failed: %s\n",
			allowed->proc_name, strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	printf("PASS: allowed setns(%s) succeeded\n", allowed->proc_name);

	/* Stack a second layer allowing only 'denied' so neither type is permitted. */
	ruleset2_fd = create_ns_ruleset();
	if (ruleset2_fd < 0) {
		fprintf(stderr, "FAIL: create_ns_ruleset layer 2 failed: %s\n",
			strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	memset(&rule, 0, sizeof(rule));
	rule.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	rule.allowed_namespace_types = (uint64_t)(unsigned int)denied->clone_flag;
	if (ll_add_rule(ruleset2_fd, LANDLOCK_RULE_NAMESPACE, &rule, 0) != 0) {
		fprintf(stderr, "FAIL: layer 2 add_rule failed: %s\n",
			strerror(errno));
		close(ruleset2_fd);
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	if (ll_restrict_self(ruleset2_fd, 0) != 0) {
		fprintf(stderr, "FAIL: landlock_restrict_self layer 2 failed: %s\n",
			strerror(errno));
		close(ruleset2_fd);
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	close(ruleset2_fd);

	if (unshare(allowed->clone_flag) != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: stacked layer should deny unshare(%s) with EPERM, got %d (%s)\n",
			allowed->proc_name, errno, strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	if (unshare(denied->clone_flag) != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: stacked layer should still deny unshare(%s) with EPERM, got %d (%s)\n",
			denied->proc_name, errno, strerror(errno));
		close(allowed_fd);
		close(denied_fd);
		return 1;
	}
	printf("PASS: stacked layers intersect allowed_namespace_types (both denied with EPERM)\n");

	close(allowed_fd);
	close(denied_fd);
	return 0;
}

int main(void)
{
	int abi;
	size_t i;
	const struct ns_candidate *found[2] = { NULL, NULL };
	size_t nfound = 0;
	char path[64];

	abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 0) {
		fprintf(stderr, "FAIL: Landlock ABI query failed: %s\n",
			strerror(errno));
		return 1;
	}
	if (abi < 12) {
		fprintf(stderr, "FAIL: expected Landlock ABI >= 12, got %d\n", abi);
		return 1;
	}
	printf("PASS: Landlock ABI version %d (>= 12)\n", abi);

	if (test_rule_validation() != 0)
		return 1;

	for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]) && nfound < 2; i++) {
		snprintf(path, sizeof(path), "/proc/self/ns/%s",
			 candidates[i].proc_name);
		if (access(path, F_OK) == 0)
			found[nfound++] = &candidates[i];
	}
	if (nfound < 2) {
		fprintf(stderr, "FAIL: fewer than two supported namespace types found\n");
		return 1;
	}

	if (run_in_child(child_test_default_deny, found[0], found[1]) != 0)
		return 1;

	if (run_in_child(child_test_allow_deny_and_stack, found[0], found[1]) != 0)
		return 1;

	printf("PASS: all LANDLOCK_RULE_NAMESPACE checks passed\n");
	return 0;
}
