// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

_Static_assert(PR_SYS_DISPATCH_EXCLUSIVE_ON == 1,
	       "PR_SYS_DISPATCH_EXCLUSIVE_ON must equal 1");
_Static_assert(PR_SYS_DISPATCH_ON == PR_SYS_DISPATCH_EXCLUSIVE_ON,
	       "PR_SYS_DISPATCH_ON must alias PR_SYS_DISPATCH_EXCLUSIVE_ON");

static volatile char g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
static volatile sig_atomic_t g_sigsys_count = 0;
static volatile int g_sigsys_code = 0;
static volatile int g_sigsys_syscall = 0;
static void *volatile g_sigsys_addr = NULL;

static void sigsys_handler(int sig, siginfo_t *info, void *ucontext)
{
	(void)sig;
	(void)ucontext;

	g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
	g_sigsys_count = g_sigsys_count + 1;
	if (info != NULL) {
		g_sigsys_code = info->si_code;
		g_sigsys_syscall = info->si_syscall;
		g_sigsys_addr = info->si_call_addr;
	}
}

static int check_prctl_err(const char *desc, unsigned long op,
			   unsigned long off, unsigned long len,
			   unsigned long sel_addr, int expected_errno)
{
	int ret;
	int saved_errno;

	errno = 0;
	ret = prctl(PR_SET_SYSCALL_USER_DISPATCH, op, off, len, sel_addr);
	saved_errno = errno;
	if (ret != -1 || saved_errno != expected_errno) {
		fprintf(stderr,
			"FAIL: %s: got ret=%d errno=%d (%s), expected ret=-1 errno=%d (%s)\n",
			desc, ret, saved_errno, strerror(saved_errno),
			expected_errno, strerror(expected_errno));
		return 1;
	}
	printf("PASS: %s -> -1 with errno=%d (%s)\n",
	       desc, expected_errno, strerror(expected_errno));
	return 0;
}

int main(void)
{
	struct sigaction sa;
	pid_t expected_pid;
	pid_t got_pid;
	unsigned long sel_addr = (unsigned long)(uintptr_t)&g_selector;
	unsigned long call_pc;
	int ret;

	expected_pid = (pid_t)syscall(__NR_getpid);
	if (expected_pid <= 0) {
		fprintf(stderr, "FAIL: baseline getpid returned %ld\n",
			(long)expected_pid);
		return 1;
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sigsys_handler;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGSYS, &sa, NULL) != 0) {
		fprintf(stderr, "FAIL: sigaction(SIGSYS): %s\n", strerror(errno));
		return 1;
	}

	/* Verify EINVAL and EFAULT error paths for PR_SYS_DISPATCH_EXCLUSIVE_ON */
	if (check_prctl_err("EINVAL offset=1 len=0",
			    PR_SYS_DISPATCH_EXCLUSIVE_ON, 1UL, 0UL,
			    sel_addr, EINVAL) != 0)
		return 1;

	if (check_prctl_err("EINVAL offset=-1 len=0",
			    PR_SYS_DISPATCH_EXCLUSIVE_ON, (unsigned long)-1, 0UL,
			    sel_addr, EINVAL) != 0)
		return 1;

	if (check_prctl_err("EINVAL offset+len overflow",
			    PR_SYS_DISPATCH_EXCLUSIVE_ON, 1UL, (unsigned long)-1,
			    sel_addr, EINVAL) != 0)
		return 1;

	if (check_prctl_err("EFAULT invalid selector",
			    PR_SYS_DISPATCH_EXCLUSIVE_ON, 0UL, 1UL,
			    (unsigned long)-1, EFAULT) != 0)
		return 1;

	/* Verify EPERM when /proc/sys/kernel/syscall_user_dispatch is 0 */
	{
		int sfd = open("/proc/sys/kernel/syscall_user_dispatch", O_RDWR);
		char orig = '1';
		ssize_t rn;
		int saved_errno;
		int perr_ret;

		if (sfd < 0) {
			fprintf(stderr, "FAIL: open syscall_user_dispatch sysctl: %s\n",
				strerror(errno));
			return 1;
		}
		rn = read(sfd, &orig, 1);
		if (rn != 1) {
			fprintf(stderr, "FAIL: read syscall_user_dispatch sysctl: %s\n",
				strerror(errno));
			close(sfd);
			return 1;
		}
		if (pwrite(sfd, "0\n", 2, 0) != 2) {
			fprintf(stderr, "FAIL: write 0 to syscall_user_dispatch sysctl: %s\n",
				strerror(errno));
			close(sfd);
			return 1;
		}
		errno = 0;
		perr_ret = prctl(PR_SET_SYSCALL_USER_DISPATCH,
				 (unsigned long)PR_SYS_DISPATCH_EXCLUSIVE_ON,
				 0UL, 0UL, sel_addr);
		saved_errno = errno;
		if (pwrite(sfd, &orig, 1, 0) != 1) {
			fprintf(stderr, "FAIL: restore syscall_user_dispatch sysctl: %s\n",
				strerror(errno));
			close(sfd);
			return 1;
		}
		close(sfd);
		if (perr_ret != -1 || saved_errno != EPERM) {
			fprintf(stderr,
				"FAIL: sysctl=0 expected -1/EPERM, got ret=%d errno=%d (%s)\n",
				perr_ret, saved_errno, strerror(saved_errno));
			return 1;
		}
		printf("PASS: sysctl syscall_user_dispatch=0 rejected arming with EPERM\n");
	}

	/* Enable PR_SYS_DISPATCH_EXCLUSIVE_ON with empty allowed range (0, 0) */
	g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
	ret = prctl(PR_SET_SYSCALL_USER_DISPATCH,
		    (unsigned long)PR_SYS_DISPATCH_EXCLUSIVE_ON,
		    0UL, 0UL, sel_addr);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0): ret=%d errno=%d (%s)\n",
			ret, errno, strerror(errno));
		return 1;
	}
	printf("PASS: prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, &selector) succeeded\n");

	/* With selector=ALLOW, syscall executes directly */
	g_sigsys_count = 0;
	got_pid = (pid_t)syscall(__NR_getpid);
	if (g_sigsys_count != 0 || got_pid != expected_pid) {
		fprintf(stderr,
			"FAIL: ALLOW mode: sigsys_count=%d pid=%ld expected=%ld\n",
			(int)g_sigsys_count, (long)got_pid, (long)expected_pid);
		return 1;
	}
	printf("PASS: ALLOW selector executes syscall directly (pid=%ld)\n",
	       (long)got_pid);

	/* With selector=BLOCK and empty range, syscall triggers SIGSYS */
	g_sigsys_count = 0;
	g_sigsys_code = 0;
	g_sigsys_syscall = 0;
	g_sigsys_addr = NULL;
	g_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ __volatile__("" ::: "memory");
	(void)syscall(__NR_getpid);
	__asm__ __volatile__("" ::: "memory");
	g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

	if (g_sigsys_count != 1 || g_sigsys_code != SYS_USER_DISPATCH ||
	    g_sigsys_syscall != __NR_getpid || g_sigsys_addr == NULL) {
		fprintf(stderr,
			"FAIL: BLOCK empty range: count=%d code=%d syscall=%d addr=%p\n",
			(int)g_sigsys_count, g_sigsys_code,
			g_sigsys_syscall, g_sigsys_addr);
		return 1;
	}
	call_pc = (unsigned long)(uintptr_t)g_sigsys_addr;
	printf("PASS: BLOCK intercepted syscall outside range (pc=%p, nr=%d)\n",
	       g_sigsys_addr, g_sigsys_syscall);

	/* Place call_pc inside exclusive (allowed) range: must execute directly under BLOCK */
	ret = prctl(PR_SET_SYSCALL_USER_DISPATCH,
		    (unsigned long)PR_SYS_DISPATCH_EXCLUSIVE_ON,
		    call_pc, 16UL, sel_addr);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, call_pc, 16): errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	g_sigsys_count = 0;
	g_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ __volatile__("" ::: "memory");
	got_pid = (pid_t)syscall(__NR_getpid);
	__asm__ __volatile__("" ::: "memory");
	g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

	if (g_sigsys_count != 0 || got_pid != expected_pid) {
		fprintf(stderr,
			"FAIL: inside allowed range: count=%d pid=%ld expected=%ld\n",
			(int)g_sigsys_count, (long)got_pid, (long)expected_pid);
		return 1;
	}
	printf("PASS: syscall inside [offset, offset+len) bypassed dispatch under BLOCK\n");

	/* Place exclusive range away from call_pc: must intercept under BLOCK */
	ret = prctl(PR_SET_SYSCALL_USER_DISPATCH,
		    (unsigned long)PR_SYS_DISPATCH_EXCLUSIVE_ON,
		    call_pc + 64UL, 64UL, sel_addr);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, call_pc+64, 64): errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	g_sigsys_count = 0;
	g_sigsys_code = 0;
	g_sigsys_syscall = 0;
	g_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ __volatile__("" ::: "memory");
	(void)syscall(__NR_getpid);
	__asm__ __volatile__("" ::: "memory");
	g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

	if (g_sigsys_count != 1 || g_sigsys_code != SYS_USER_DISPATCH ||
	    g_sigsys_syscall != __NR_getpid) {
		fprintf(stderr,
			"FAIL: outside allowed range: count=%d code=%d syscall=%d\n",
			(int)g_sigsys_count, g_sigsys_code, g_sigsys_syscall);
		return 1;
	}
	printf("PASS: syscall outside [offset, offset+len) triggered SIGSYS under BLOCK\n");

	/* Disable dispatch via PR_SYS_DISPATCH_OFF */
	ret = prctl(PR_SET_SYSCALL_USER_DISPATCH,
		    (unsigned long)PR_SYS_DISPATCH_OFF,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: prctl(PR_SYS_DISPATCH_OFF): errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	g_sigsys_count = 0;
	g_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ __volatile__("" ::: "memory");
	got_pid = (pid_t)syscall(__NR_getpid);
	__asm__ __volatile__("" ::: "memory");
	g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

	if (g_sigsys_count != 0 || got_pid != expected_pid) {
		fprintf(stderr,
			"FAIL: after PR_SYS_DISPATCH_OFF: count=%d pid=%ld expected=%ld\n",
			(int)g_sigsys_count, (long)got_pid, (long)expected_pid);
		return 1;
	}
	printf("PASS: PR_SYS_DISPATCH_OFF disabled dispatch cleanly\n");

	return 0;
}
