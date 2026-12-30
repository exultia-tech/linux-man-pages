// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int sys_landlock_create_ruleset(const struct landlock_ruleset_attr *attr,
				       size_t size, __u32 flags)
{
	return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int sys_landlock_add_rule(int ruleset_fd,
				 enum landlock_rule_type rule_type,
				 const void *rule_attr, __u32 flags)
{
	return (int)syscall(__NR_landlock_add_rule, ruleset_fd, rule_type,
			    rule_attr, flags);
}

static int sys_landlock_restrict_self(int ruleset_fd, __u32 flags)
{
	return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

static int create_cap_ruleset(void)
{
	const struct landlock_ruleset_attr attr = {
		.handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
	};

	return sys_landlock_create_ruleset(&attr, sizeof(attr), 0);
}

static int check_cap_sys_admin(const char *hostname)
{
	return sethostname(hostname, strlen(hostname));
}

static int check_cap_net_raw(void)
{
	int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

	if (fd < 0)
		return -1;
	close(fd);
	return 0;
}

static int run_in_child(const char *name, int (*fn)(const char *),
			const char *hostname)
{
	pid_t pid;
	int status;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: %s: fork failed: %s\n", name,
			strerror(errno));
		return -1;
	}
	if (pid == 0) {
		int rc = fn(hostname);

		fflush(stdout);
		fflush(stderr);
		_exit(rc == 0 ? 0 : 1);
	}
	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: %s: waitpid failed: %s\n", name,
			strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: %s: child exited abnormally (status=0x%x)\n",
			name, status);
		return -1;
	}
	return 0;
}

static int test_child_deny_all(const char *hostname)
{
	int fd;
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
		.pid = 0,
	};
	struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: deny_all: prctl failed: %s\n",
			strerror(errno));
		return -1;
	}
	fd = create_cap_ruleset();
	if (fd < 0) {
		fprintf(stderr, "FAIL: deny_all: create_ruleset failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (sys_landlock_restrict_self(fd, 0) != 0) {
		fprintf(stderr, "FAIL: deny_all: restrict_self failed: %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);

	errno = 0;
	if (check_cap_sys_admin(hostname) != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: deny_all: expected EPERM for CAP_SYS_ADMIN, got errno=%d\n",
			errno);
		return -1;
	}
	errno = 0;
	if (check_cap_net_raw() != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: deny_all: expected EPERM for CAP_NET_RAW, got errno=%d\n",
			errno);
		return -1;
	}

	memset(data, 0, sizeof(data));
	if (syscall(__NR_capget, &hdr, data) != 0) {
		fprintf(stderr, "FAIL: deny_all: capget failed: %s\n",
			strerror(errno));
		return -1;
	}
	if ((data[CAP_TO_INDEX(CAP_SYS_ADMIN)].effective &
	     CAP_TO_MASK(CAP_SYS_ADMIN)) == 0) {
		fprintf(stderr, "FAIL: deny_all: CAP_SYS_ADMIN unexpectedly cleared from capget\n");
		return -1;
	}
	printf("PASS: deny-all capability ruleset denies CAP_SYS_ADMIN and CAP_NET_RAW with EPERM while capget remains unchanged\n");
	return 0;
}

static int test_child_selective_allow(const char *hostname)
{
	int fd;
	const struct landlock_capability_attr rule = {
		.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
		.allowed_capabilities = (1ULL << CAP_SYS_ADMIN),
		.quiet_capabilities = (1ULL << CAP_NET_RAW),
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: selective_allow: prctl failed: %s\n",
			strerror(errno));
		return -1;
	}
	fd = create_cap_ruleset();
	if (fd < 0) {
		fprintf(stderr, "FAIL: selective_allow: create_ruleset failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &rule, 0) != 0) {
		fprintf(stderr, "FAIL: selective_allow: add_rule failed: %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	if (sys_landlock_restrict_self(fd, 0) != 0) {
		fprintf(stderr, "FAIL: selective_allow: restrict_self failed: %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);

	if (check_cap_sys_admin(hostname) != 0) {
		fprintf(stderr, "FAIL: selective_allow: CAP_SYS_ADMIN should be allowed, got %s\n",
			strerror(errno));
		return -1;
	}
	errno = 0;
	if (check_cap_net_raw() != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: selective_allow: quieted CAP_NET_RAW should fail with EPERM, got errno=%d\n",
			errno);
		return -1;
	}
	printf("PASS: selective capability rule allows CAP_SYS_ADMIN and still denies quieted CAP_NET_RAW with EPERM\n");
	return 0;
}

static int test_child_stacked_layers(const char *hostname)
{
	int fd1, fd2;
	const struct landlock_capability_attr rule1 = {
		.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
		.allowed_capabilities = (1ULL << CAP_SYS_ADMIN) |
					(1ULL << CAP_NET_RAW),
	};
	const struct landlock_capability_attr rule2 = {
		.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
		.allowed_capabilities = (1ULL << CAP_NET_RAW),
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "FAIL: stacked_layers: prctl failed: %s\n",
			strerror(errno));
		return -1;
	}

	fd1 = create_cap_ruleset();
	if (fd1 < 0 ||
	    sys_landlock_add_rule(fd1, LANDLOCK_RULE_CAPABILITY, &rule1, 0) != 0 ||
	    sys_landlock_restrict_self(fd1, 0) != 0) {
		fprintf(stderr, "FAIL: stacked_layers: layer 1 setup failed: %s\n",
			strerror(errno));
		if (fd1 >= 0)
			close(fd1);
		return -1;
	}
	close(fd1);

	if (check_cap_sys_admin(hostname) != 0 || check_cap_net_raw() != 0) {
		fprintf(stderr, "FAIL: stacked_layers: layer 1 should allow both capabilities\n");
		return -1;
	}

	fd2 = create_cap_ruleset();
	if (fd2 < 0 ||
	    sys_landlock_add_rule(fd2, LANDLOCK_RULE_CAPABILITY, &rule2, 0) != 0 ||
	    sys_landlock_restrict_self(fd2, 0) != 0) {
		fprintf(stderr, "FAIL: stacked_layers: layer 2 setup failed: %s\n",
			strerror(errno));
		if (fd2 >= 0)
			close(fd2);
		return -1;
	}
	close(fd2);

	if (check_cap_net_raw() != 0) {
		fprintf(stderr, "FAIL: stacked_layers: layer 2 should still allow CAP_NET_RAW\n");
		return -1;
	}
	errno = 0;
	if (check_cap_sys_admin(hostname) != -1 || errno != EPERM) {
		fprintf(stderr, "FAIL: stacked_layers: layer 2 should deny CAP_SYS_ADMIN with EPERM, got errno=%d\n",
			errno);
		return -1;
	}
	printf("PASS: stacked capability layers enforce flat per-layer intersection\n");
	return 0;
}

int main(void)
{
	int abi, fd, ns_fd;
	char hostname[256];
	struct landlock_ruleset_attr bad_rs = {
		.handled_permissions = (1ULL << 63),
	};
	struct landlock_ruleset_attr ns_rs = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	struct landlock_capability_attr attr;

	abi = sys_landlock_create_ruleset(NULL, 0,
					  LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 12) {
		fprintf(stderr, "FAIL: expected Landlock ABI >= 12, got %d (errno=%d)\n",
			abi, errno);
		return 1;
	}
	printf("PASS: Landlock ABI version %d >= 12\n", abi);

	if (gethostname(hostname, sizeof(hostname)) != 0) {
		fprintf(stderr, "FAIL: gethostname failed: %s\n",
			strerror(errno));
		return 1;
	}
	hostname[sizeof(hostname) - 1] = '\0';

	if (check_cap_sys_admin(hostname) != 0 || check_cap_net_raw() != 0) {
		fprintf(stderr, "FAIL: baseline capability checks failed before sandboxing: %s\n",
			strerror(errno));
		return 1;
	}
	printf("PASS: baseline CAP_SYS_ADMIN and CAP_NET_RAW succeed\n");

	errno = 0;
	if (sys_landlock_create_ruleset(&bad_rs, sizeof(bad_rs), 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for unknown handled_permissions, got errno=%d\n",
			errno);
		return 1;
	}
	printf("PASS: unknown handled_permissions rejected with EINVAL\n");

	fd = create_cap_ruleset();
	if (fd < 0) {
		fprintf(stderr, "FAIL: create_cap_ruleset failed: %s\n",
			strerror(errno));
		return 1;
	}

	errno = 0;
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, NULL, 0) != -1 ||
	    errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for NULL rule_attr, got errno=%d\n",
			errno);
		close(fd);
		return 1;
	}
	printf("PASS: NULL rule_attr rejected with EFAULT\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = 0;
	attr.allowed_capabilities = (1ULL << CAP_NET_RAW);
	errno = 0;
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
	    errno != ENOMSG) {
		fprintf(stderr, "FAIL: expected ENOMSG for zero permissions, got errno=%d\n",
			errno);
		close(fd);
		return 1;
	}

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	errno = 0;
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
	    errno != ENOMSG) {
		fprintf(stderr, "FAIL: expected ENOMSG for empty allowed/quiet masks, got errno=%d\n",
			errno);
		close(fd);
		return 1;
	}
	printf("PASS: zero permissions and empty capability masks rejected with ENOMSG\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
	attr.allowed_capabilities = (1ULL << CAP_NET_RAW);
	errno = 0;
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for wrong permission type, got errno=%d\n",
			errno);
		close(fd);
		return 1;
	}

	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE |
			   LANDLOCK_PERMISSION_NAMESPACE_USE;
	errno = 0;
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for extra permission bit, got errno=%d\n",
			errno);
		close(fd);
		return 1;
	}

	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	errno = 0;
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr,
				  LANDLOCK_ADD_RULE_QUIET) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for LANDLOCK_ADD_RULE_QUIET, got errno=%d\n",
			errno);
		close(fd);
		return 1;
	}
	printf("PASS: invalid permissions and LANDLOCK_ADD_RULE_QUIET rejected with EINVAL\n");

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	attr.quiet_capabilities = (1ULL << CAP_NET_RAW);
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != 0) {
		fprintf(stderr, "FAIL: quiet-only rule failed: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}

	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	attr.allowed_capabilities = (1ULL << 63);
	if (sys_landlock_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != 0) {
		fprintf(stderr, "FAIL: unknown capability bit rule failed: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	printf("PASS: quiet-only and forward-compatible unknown capability bit rules accepted\n");
	close(fd);

	ns_fd = sys_landlock_create_ruleset(&ns_rs, sizeof(ns_rs), 0);
	if (ns_fd < 0) {
		fprintf(stderr, "FAIL: create namespace-only ruleset failed: %s\n",
			strerror(errno));
		return 1;
	}
	memset(&attr, 0, sizeof(attr));
	attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
	attr.allowed_capabilities = (1ULL << CAP_NET_RAW);
	errno = 0;
	if (sys_landlock_add_rule(ns_fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
	    errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL adding capability rule to namespace-only ruleset, got errno=%d\n",
			errno);
		close(ns_fd);
		return 1;
	}
	close(ns_fd);
	printf("PASS: capability rule on unhandled ruleset rejected with EINVAL\n");

	if (run_in_child("deny_all", test_child_deny_all, hostname) != 0)
		return 1;
	if (run_in_child("selective_allow", test_child_selective_allow,
			 hostname) != 0)
		return 1;
	if (run_in_child("stacked_layers", test_child_stacked_layers,
			 hostname) != 0)
		return 1;

	return 0;
}
