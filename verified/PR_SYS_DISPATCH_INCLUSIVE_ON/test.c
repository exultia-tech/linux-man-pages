// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/prctl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

static char selector = SYSCALL_DISPATCH_FILTER_ALLOW;
static volatile sig_atomic_t sigsys_count = 0;
static volatile sig_atomic_t last_si_code = 0;
static volatile sig_atomic_t last_si_syscall = 0;
static volatile uintptr_t last_si_call_addr = 0;
static volatile sig_atomic_t clear_selector_in_handler = 1;

static void set_selector(char value)
{
	volatile char *p = &selector;
	*p = value;
}

static void handle_sigsys(int sig, siginfo_t *info, void *ucontext)
{
	(void)sig;
	(void)ucontext;

	if (clear_selector_in_handler)
		set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);

	sigsys_count++;
	if (info != NULL) {
		last_si_code = info->si_code;
		last_si_syscall = info->si_syscall;
		last_si_call_addr = (uintptr_t)info->si_call_addr;
	}
}

static int set_sud(unsigned long op, unsigned long offset, unsigned long len,
		   void *sel)
{
	return prctl(PR_SET_SYSCALL_USER_DISPATCH, op, offset, len, sel);
}

static void fail_msg(const char *msg)
{
	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
	(void)set_sud(PR_SYS_DISPATCH_OFF, 0UL, 0UL, NULL);
	fprintf(stderr, "FAIL: %s\n", msg);
	exit(EXIT_FAILURE);
}

static void fail_errno(const char *msg, int expected, int actual)
{
	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
	(void)set_sud(PR_SYS_DISPATCH_OFF, 0UL, 0UL, NULL);
	fprintf(stderr, "FAIL: %s (expected errno=%d, got errno=%d)\n",
		msg, expected, actual);
	exit(EXIT_FAILURE);
}

static void expect_prctl_err(const char *desc, unsigned long op,
			     unsigned long offset, unsigned long len,
			     void *sel, int expected_errno)
{
	int ret;
	int saved_errno;

	errno = 0;
	ret = set_sud(op, offset, len, sel);
	saved_errno = errno;
	if (ret != -1 || saved_errno != expected_errno) {
		set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
		(void)set_sud(PR_SYS_DISPATCH_OFF, 0UL, 0UL, NULL);
		fprintf(stderr,
			"FAIL: %s (ret=%d, expected_errno=%d, got_errno=%d)\n",
			desc, ret, expected_errno, saved_errno);
		exit(EXIT_FAILURE);
	}
}

static uintptr_t probe_syscall_pc(int use_sysinfo)
{
	struct sysinfo si;
	int expected_nr = use_sysinfo ? __NR_sysinfo : __NR_gettid;

	clear_selector_in_handler = 1;
	sigsys_count = 0;
	last_si_code = 0;
	last_si_syscall = 0;
	last_si_call_addr = 0;
	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);

	if (set_sud(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0UL, 0UL, &selector) != 0)
		fail_errno("probe PR_SYS_DISPATCH_EXCLUSIVE_ON", 0, errno);

	set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
	if (use_sysinfo)
		(void)sysinfo(&si);
	else
		(void)syscall(__NR_gettid);

	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
	if (set_sud(PR_SYS_DISPATCH_OFF, 0UL, 0UL, NULL) != 0)
		fail_errno("probe PR_SYS_DISPATCH_OFF", 0, errno);

	if (sigsys_count != 1)
		fail_msg("probe did not trigger exactly one SIGSYS");
	if (last_si_code != SYS_USER_DISPATCH)
		fail_msg("probe si_code != SYS_USER_DISPATCH");
	if (last_si_syscall != expected_nr)
		fail_msg("probe intercepted unexpected syscall number");
	if (last_si_call_addr == 0)
		fail_msg("probe si_call_addr is 0");

	return last_si_call_addr;
}

int main(void)
{
	struct sigaction sa;
	struct sysinfo si;
	uintptr_t target_pc;
	uintptr_t other_pc;
	long expected_tid;
	long tid;
	void *bad_selector = (void *)(uintptr_t)ULONG_MAX;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = handle_sigsys;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGSYS, &sa, NULL) != 0)
		fail_errno("sigaction(SIGSYS)", 0, errno);

	expected_tid = syscall(__NR_gettid);
	if (expected_tid <= 0)
		fail_msg("initial gettid failed");

	target_pc = probe_syscall_pc(0);
	other_pc = probe_syscall_pc(1);
	if (target_pc == other_pc)
		fail_msg("target_pc and other_pc unexpectedly match");
	printf("PASS: probed target_pc=0x%lx other_pc=0x%lx\n",
	       (unsigned long)target_pc, (unsigned long)other_pc);

	expect_prctl_err("inclusive len=0 offset=0",
			 PR_SYS_DISPATCH_INCLUSIVE_ON, 0UL, 0UL,
			 &selector, EINVAL);
	expect_prctl_err("inclusive len=0 offset=target_pc",
			 PR_SYS_DISPATCH_INCLUSIVE_ON,
			 (unsigned long)target_pc, 0UL,
			 &selector, EINVAL);
	expect_prctl_err("inclusive overflow offset=1 len=ULONG_MAX",
			 PR_SYS_DISPATCH_INCLUSIVE_ON, 1UL, ULONG_MAX,
			 &selector, EINVAL);
	expect_prctl_err("inclusive overflow offset=ULONG_MAX len=1",
			 PR_SYS_DISPATCH_INCLUSIVE_ON, ULONG_MAX, 1UL,
			 &selector, EINVAL);
	expect_prctl_err("inclusive overflow offset=target_pc len=ULONG_MAX",
			 PR_SYS_DISPATCH_INCLUSIVE_ON,
			 (unsigned long)target_pc, ULONG_MAX,
			 &selector, EINVAL);
	expect_prctl_err("invalid op", 99UL, (unsigned long)target_pc, 1UL,
			 &selector, EINVAL);
	expect_prctl_err("off with nonzero offset", PR_SYS_DISPATCH_OFF,
			 1UL, 0UL, NULL, EINVAL);
	expect_prctl_err("off with nonzero len", PR_SYS_DISPATCH_OFF,
			 0UL, 1UL, NULL, EINVAL);
	expect_prctl_err("off with nonzero selector", PR_SYS_DISPATCH_OFF,
			 0UL, 0UL, &selector, EINVAL);
	printf("PASS: EINVAL parameter validation cases\n");

	expect_prctl_err("inclusive invalid selector",
			 PR_SYS_DISPATCH_INCLUSIVE_ON,
			 (unsigned long)target_pc, 1UL,
			 bad_selector, EFAULT);
	printf("PASS: EFAULT invalid selector case\n");

	/* Verify EPERM when /proc/sys/kernel/syscall_user_dispatch is 0 */
	{
		int sfd = open("/proc/sys/kernel/syscall_user_dispatch", O_RDWR);
		char orig = '1';
		int perr_ret;
		int saved_errno;

		if (sfd < 0)
			fail_errno("open syscall_user_dispatch sysctl", 0, errno);
		if (read(sfd, &orig, 1) != 1) {
			int e = errno;
			close(sfd);
			fail_errno("read syscall_user_dispatch sysctl", 0, e);
		}
		if (pwrite(sfd, "0\n", 2, 0) != 2) {
			int e = errno;
			close(sfd);
			fail_errno("write 0 to syscall_user_dispatch sysctl", 0, e);
		}
		errno = 0;
		perr_ret = set_sud(PR_SYS_DISPATCH_INCLUSIVE_ON,
				   (unsigned long)target_pc, 1UL, &selector);
		saved_errno = errno;
		if (pwrite(sfd, &orig, 1, 0) != 1) {
			int e = errno;
			close(sfd);
			fail_errno("restore syscall_user_dispatch sysctl", 0, e);
		}
		close(sfd);
		if (perr_ret != -1 || saved_errno != EPERM) {
			fprintf(stderr,
				"FAIL: sysctl=0 expected -1/EPERM, got ret=%d errno=%d (%s)\n",
				perr_ret, saved_errno, strerror(saved_errno));
			exit(EXIT_FAILURE);
		}
		printf("PASS: sysctl syscall_user_dispatch=0 rejected arming with EPERM\n");
	}

	clear_selector_in_handler = 0;
	sigsys_count = 0;
	last_si_code = 0;
	last_si_syscall = 0;
	last_si_call_addr = 0;
	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);

	if (set_sud(PR_SYS_DISPATCH_INCLUSIVE_ON,
		    (unsigned long)target_pc, 1UL, &selector) != 0)
		fail_errno("enable PR_SYS_DISPATCH_INCLUSIVE_ON", 0, errno);

	tid = syscall(__NR_gettid);
	if (tid != expected_tid || sigsys_count != 0)
		fail_msg("inclusive ALLOW did not execute directly");
	printf("PASS: inclusive range executes directly when selector=ALLOW\n");

	set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);

	if (sysinfo(&si) != 0 || sigsys_count != 0)
		fail_msg("outside inclusive range was unexpectedly intercepted");
	printf("PASS: syscall outside inclusive range executes directly with selector=BLOCK\n");

	(void)syscall(__NR_gettid);
	if (sigsys_count != 1 || last_si_code != SYS_USER_DISPATCH ||
	    last_si_syscall != __NR_gettid || last_si_call_addr != target_pc)
		fail_msg("first syscall inside inclusive range not intercepted as expected");

	(void)syscall(__NR_gettid);
	if (sigsys_count != 2 || last_si_code != SYS_USER_DISPATCH ||
	    last_si_syscall != __NR_gettid || last_si_call_addr != target_pc)
		fail_msg("second syscall inside inclusive range not intercepted as expected");
	printf("PASS: syscalls inside inclusive range trigger SIGSYS (count=%d)\n",
	       (int)sigsys_count);

	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
	tid = syscall(__NR_gettid);
	if (tid != expected_tid || sigsys_count != 2)
		fail_msg("re-allowed syscall inside inclusive range failed");
	printf("PASS: switching selector back to ALLOW resumes direct execution\n");

	if (set_sud(PR_SYS_DISPATCH_INCLUSIVE_ON,
		    (unsigned long)(target_pc + 1U), 1UL, &selector) != 0)
		fail_errno("enable inclusive [target_pc+1, target_pc+2)", 0, errno);
	set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
	tid = syscall(__NR_gettid);
	if (tid != expected_tid || sigsys_count != 2)
		fail_msg("target_pc below inclusive range was unexpectedly intercepted");

	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
	if (set_sud(PR_SYS_DISPATCH_INCLUSIVE_ON,
		    (unsigned long)(target_pc - 1U), 1UL, &selector) != 0)
		fail_errno("enable inclusive [target_pc-1, target_pc)", 0, errno);
	set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
	tid = syscall(__NR_gettid);
	if (tid != expected_tid || sigsys_count != 2)
		fail_msg("target_pc at upper bound of half-open range was unexpectedly intercepted");
	printf("PASS: half-open interval boundaries verified\n");

	set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
	if (set_sud(PR_SYS_DISPATCH_OFF, 0UL, 0UL, NULL) != 0)
		fail_errno("disable PR_SYS_DISPATCH_OFF", 0, errno);
	set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
	tid = syscall(__NR_gettid);
	if (tid != expected_tid || sigsys_count != 2)
		fail_msg("PR_SYS_DISPATCH_OFF did not disable dispatch");
	printf("PASS: PR_SYS_DISPATCH_OFF disables inclusive dispatch\n");

	return EXIT_SUCCESS;
}
