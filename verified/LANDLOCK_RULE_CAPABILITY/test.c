// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/capability.h>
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

static int has_effective_cap(unsigned int cap)
{
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2];

    memset(data, 0, sizeof(data));
    if (syscall(__NR_capget, &hdr, data) != 0)
        return -1;
    if (cap >= 64U)
        return 0;
    return (data[cap / 32U].effective & (1U << (cap % 32U))) ? 1 : 0;
}

static int test_abi_version(void)
{
    int abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);

    if (abi < 12) {
        fprintf(stderr, "FAIL: Landlock ABI version=%d (expected >= 12), errno=%d\n",
                abi, errno);
        return -1;
    }
    printf("PASS: Landlock ABI version %d >= 12\n", abi);
    return 0;
}

static int test_add_rule_validation(void)
{
    const struct landlock_ruleset_attr cap_rs_attr = {
        .handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
    };
    const struct landlock_ruleset_attr ns_rs_attr = {
        .handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
    };
    struct landlock_capability_attr attr;
    int fd;
    int ns_fd;

    fd = ll_create_ruleset(&cap_rs_attr, sizeof(cap_rs_attr), 0);
    if (fd < 0) {
        fprintf(stderr, "FAIL: create capability ruleset failed: %s\n",
                strerror(errno));
        return -1;
    }

    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, NULL, 0) != -1 ||
        errno != EFAULT) {
        fprintf(stderr, "FAIL: NULL attr expected EFAULT, got errno=%d\n",
                errno);
        close(fd);
        return -1;
    }
    printf("PASS: NULL rule_attr returns EFAULT\n");

    memset(&attr, 0, sizeof(attr));
    attr.permissions = 0;
    attr.allowed_capabilities = (1ULL << CAP_SYS_CHROOT);
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
        errno != ENOMSG) {
        fprintf(stderr, "FAIL: empty permissions expected ENOMSG, got errno=%d\n",
                errno);
        close(fd);
        return -1;
    }
    printf("PASS: empty permissions returns ENOMSG\n");

    memset(&attr, 0, sizeof(attr));
    attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
        errno != ENOMSG) {
        fprintf(stderr, "FAIL: empty cap masks expected ENOMSG, got errno=%d\n",
                errno);
        close(fd);
        return -1;
    }
    printf("PASS: empty allowed and quiet masks return ENOMSG\n");

    memset(&attr, 0, sizeof(attr));
    attr.permissions = LANDLOCK_PERMISSION_NAMESPACE_USE;
    attr.allowed_capabilities = (1ULL << CAP_SYS_CHROOT);
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: wrong permission bit expected EINVAL, got errno=%d\n",
                errno);
        close(fd);
        return -1;
    }
    printf("PASS: wrong permission bit returns EINVAL\n");

    attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE |
                       LANDLOCK_PERMISSION_NAMESPACE_USE;
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: extra permission bit expected EINVAL, got errno=%d\n",
                errno);
        close(fd);
        return -1;
    }
    printf("PASS: extra permission bit returns EINVAL\n");

    attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
    attr.allowed_capabilities = (1ULL << CAP_SYS_CHROOT);
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr,
                    LANDLOCK_ADD_RULE_QUIET) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: LANDLOCK_ADD_RULE_QUIET expected EINVAL, got errno=%d\n",
                errno);
        close(fd);
        return -1;
    }
    printf("PASS: LANDLOCK_ADD_RULE_QUIET rejected with EINVAL\n");

    memset(&attr, 0, sizeof(attr));
    attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
    attr.quiet_capabilities = (1ULL << CAP_SYS_CHROOT);
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != 0) {
        fprintf(stderr, "FAIL: quiet-only rule failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("PASS: quiet-only capability rule accepted\n");

    memset(&attr, 0, sizeof(attr));
    attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
    attr.allowed_capabilities = (1ULL << 63);
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != 0) {
        fprintf(stderr, "FAIL: unknown capability bit rule failed: %s\n",
                strerror(errno));
        close(fd);
        return -1;
    }
    printf("PASS: unknown high capability bit accepted for forward compatibility\n");

    close(fd);

    ns_fd = ll_create_ruleset(&ns_rs_attr, sizeof(ns_rs_attr), 0);
    if (ns_fd < 0) {
        fprintf(stderr, "FAIL: create namespace ruleset failed: %s\n",
                strerror(errno));
        return -1;
    }
    memset(&attr, 0, sizeof(attr));
    attr.permissions = LANDLOCK_PERMISSION_CAPABILITY_USE;
    attr.allowed_capabilities = (1ULL << CAP_SYS_CHROOT);
    if (ll_add_rule(ns_fd, LANDLOCK_RULE_CAPABILITY, &attr, 0) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: capability rule on ns-only ruleset expected EINVAL, got errno=%d\n",
                errno);
        close(ns_fd);
        return -1;
    }
    printf("PASS: capability rule rejected on ruleset not handling capability permission\n");
    close(ns_fd);
    return 0;
}

static int child_allow_chroot_deny_admin(void)
{
    const struct landlock_ruleset_attr rs_attr = {
        .handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
    };
    const struct landlock_capability_attr cap_attr = {
        .permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
        .allowed_capabilities = (1ULL << CAP_SYS_CHROOT),
        .quiet_capabilities = 0,
    };
    int fd;

    if (unshare(CLONE_NEWUTS) != 0) {
        fprintf(stderr, "FAIL: unshare(CLONE_NEWUTS) failed: %s\n",
                strerror(errno));
        return -1;
    }

    fd = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
    if (fd < 0) {
        fprintf(stderr, "FAIL: create ruleset failed: %s\n", strerror(errno));
        return -1;
    }
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &cap_attr, 0) != 0) {
        fprintf(stderr, "FAIL: add CAP_SYS_CHROOT rule failed: %s\n",
                strerror(errno));
        close(fd);
        return -1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "FAIL: PR_SET_NO_NEW_PRIVS failed: %s\n",
                strerror(errno));
        close(fd);
        return -1;
    }
    if (ll_restrict_self(fd, 0) != 0) {
        fprintf(stderr, "FAIL: landlock_restrict_self failed: %s\n",
                strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);

    if (chroot("/") != 0) {
        fprintf(stderr, "FAIL: allowed chroot(/) failed: %s\n",
                strerror(errno));
        return -1;
    }
    printf("PASS: allowed CAP_SYS_CHROOT permits chroot(/)\n");

    if (sethostname("llcaptest", 9) != -1 || errno != EPERM) {
        fprintf(stderr, "FAIL: denied sethostname expected EPERM, got errno=%d\n",
                errno);
        return -1;
    }
    printf("PASS: disallowed CAP_SYS_ADMIN denies sethostname with EPERM\n");

    if (has_effective_cap(CAP_SYS_ADMIN) != 1) {
        fprintf(stderr, "FAIL: expected capget(2) to still report CAP_SYS_ADMIN\n");
        return -1;
    }
    printf("PASS: capget(2) still reports CAP_SYS_ADMIN despite Landlock denial\n");
    return 0;
}

static int child_allow_admin_quiet_chroot(void)
{
    const struct landlock_ruleset_attr rs_attr = {
        .handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
    };
    const struct landlock_capability_attr cap_attr = {
        .permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
        .allowed_capabilities = (1ULL << CAP_SYS_ADMIN),
        .quiet_capabilities = (1ULL << CAP_SYS_CHROOT),
    };
    int fd;

    if (unshare(CLONE_NEWUTS) != 0) {
        fprintf(stderr, "FAIL: unshare(CLONE_NEWUTS) failed: %s\n",
                strerror(errno));
        return -1;
    }

    fd = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
    if (fd < 0) {
        fprintf(stderr, "FAIL: create ruleset failed: %s\n", strerror(errno));
        return -1;
    }
    if (ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &cap_attr, 0) != 0) {
        fprintf(stderr, "FAIL: add allow+quiet rule failed: %s\n",
                strerror(errno));
        close(fd);
        return -1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "FAIL: PR_SET_NO_NEW_PRIVS failed: %s\n",
                strerror(errno));
        close(fd);
        return -1;
    }
    if (ll_restrict_self(fd, 0) != 0) {
        fprintf(stderr, "FAIL: landlock_restrict_self failed: %s\n",
                strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);

    if (sethostname("llcaptest", 9) != 0) {
        fprintf(stderr, "FAIL: allowed sethostname failed: %s\n",
                strerror(errno));
        return -1;
    }
    printf("PASS: allowed CAP_SYS_ADMIN permits sethostname\n");

    if (chroot("/") != -1 || errno != EPERM) {
        fprintf(stderr, "FAIL: quieted-only chroot(/) expected EPERM, got errno=%d\n",
                errno);
        return -1;
    }
    printf("PASS: quieted-only CAP_SYS_CHROOT is still denied with EPERM\n");
    return 0;
}

static int child_layered_restriction(void)
{
    const struct landlock_ruleset_attr rs_attr = {
        .handled_permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
    };
    const struct landlock_capability_attr cap_attr = {
        .permissions = LANDLOCK_PERMISSION_CAPABILITY_USE,
        .allowed_capabilities = (1ULL << CAP_SYS_CHROOT),
        .quiet_capabilities = 0,
    };
    int fd;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "FAIL: PR_SET_NO_NEW_PRIVS failed: %s\n",
                strerror(errno));
        return -1;
    }

    fd = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
    if (fd < 0 || ll_add_rule(fd, LANDLOCK_RULE_CAPABILITY, &cap_attr, 0) != 0 ||
        ll_restrict_self(fd, 0) != 0) {
        fprintf(stderr, "FAIL: layer 1 setup failed: %s\n", strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    close(fd);

    if (chroot("/") != 0) {
        fprintf(stderr, "FAIL: layer 1 chroot(/) failed: %s\n",
                strerror(errno));
        return -1;
    }

    fd = ll_create_ruleset(&rs_attr, sizeof(rs_attr), 0);
    if (fd < 0 || ll_restrict_self(fd, 0) != 0) {
        fprintf(stderr, "FAIL: layer 2 setup failed: %s\n", strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    close(fd);

    if (chroot("/") != -1 || errno != EPERM) {
        fprintf(stderr, "FAIL: layer 2 deny-all expected EPERM, got errno=%d\n",
                errno);
        return -1;
    }
    printf("PASS: second deny-all layer overrides first layer and denies chroot(/) with EPERM\n");
    return 0;
}

static int run_in_child(int (*fn)(void))
{
    pid_t pid;
    int status = 0;

    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int rc = fn();
        fflush(stdout);
        fflush(stderr);
        _exit(rc == 0 ? 0 : 1);
    }
    if (waitpid(pid, &status, 0) != pid) {
        fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child exited abnormally (status=%d)\n", status);
        return -1;
    }
    return 0;
}

int main(void)
{
    if (test_abi_version() != 0)
        return 1;
    if (test_add_rule_validation() != 0)
        return 1;
    if (run_in_child(child_allow_chroot_deny_admin) != 0)
        return 1;
    if (run_in_child(child_allow_admin_quiet_chroot) != 0)
        return 1;
    if (run_in_child(child_layered_restriction) != 0)
        return 1;
    printf("PASS: all LANDLOCK_RULE_CAPABILITY tests succeeded\n");
    return 0;
}
