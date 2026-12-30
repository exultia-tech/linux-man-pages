// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/const.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(PR_GET_CFI == 80, "PR_GET_CFI must be 80");
_Static_assert(PR_SET_CFI == 81, "PR_SET_CFI must be 81");
_Static_assert(PR_CFI_BRANCH_LANDING_PADS == 0, "PR_CFI_BRANCH_LANDING_PADS must be 0");
_Static_assert(PR_CFI_ENABLE == (1UL << 0), "PR_CFI_ENABLE must be bit 0");
_Static_assert(PR_CFI_DISABLE == (1UL << 1), "PR_CFI_DISABLE must be bit 1");
_Static_assert(PR_CFI_LOCK == (1UL << 2), "PR_CFI_LOCK must be bit 2");

static int expect_einval(const char *label, long ret, int err)
{
	if (ret != -1 || err != EINVAL) {
		fprintf(stderr, "FAIL: %s: got ret=%ld errno=%d, expected -1/EINVAL\n",
			label, ret, err);
		return 1;
	}
	printf("PASS: %s returned -1 with EINVAL\n", label);
	return 0;
}

int main(void)
{
	unsigned long status = 0;
	long ret;

	errno = 0;
	ret = syscall(__NR_prctl, PR_SET_CFI, 1UL, PR_CFI_ENABLE, 0UL, 0UL);
	if (expect_einval("PR_SET_CFI invalid variant", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_GET_CFI, 1UL, (unsigned long)&status, 0UL, 0UL);
	if (expect_einval("PR_GET_CFI invalid variant", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_SET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      PR_CFI_ENABLE, 1UL, 0UL);
	if (expect_einval("PR_SET_CFI nonzero arg4", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_SET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      PR_CFI_ENABLE, 0UL, 1UL);
	if (expect_einval("PR_SET_CFI nonzero arg5", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_GET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      (unsigned long)&status, 1UL, 0UL);
	if (expect_einval("PR_GET_CFI nonzero arg4", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_GET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      (unsigned long)&status, 0UL, 1UL);
	if (expect_einval("PR_GET_CFI nonzero arg5", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_SET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      PR_CFI_ENABLE | PR_CFI_DISABLE, 0UL, 0UL);
	if (expect_einval("PR_SET_CFI PR_CFI_ENABLE|PR_CFI_DISABLE", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_SET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      0UL, 0UL, 0UL);
	if (expect_einval("PR_SET_CFI empty flags", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_SET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      PR_CFI_ENABLE | 0xffff0UL, 0UL, 0UL);
	if (expect_einval("PR_SET_CFI unknown flag bits", ret, errno))
		return 1;

	errno = 0;
	ret = syscall(__NR_prctl, PR_GET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
		      (unsigned long)&status, 0UL, 0UL);
	if (ret == 0) {
		unsigned long known_mask = PR_CFI_ENABLE | PR_CFI_DISABLE | PR_CFI_LOCK;

		if ((status & ~known_mask) != 0) {
			fprintf(stderr, "FAIL: PR_GET_CFI returned unknown bits: %#lx\n", status);
			return 1;
		}
		if (!!(status & PR_CFI_ENABLE) == !!(status & PR_CFI_DISABLE)) {
			fprintf(stderr, "FAIL: PR_GET_CFI status must set exactly one of ENABLE/DISABLE: %#lx\n",
				status);
			return 1;
		}
		printf("PASS: PR_GET_CFI succeeded with status=%#lx\n", status);

		errno = 0;
		ret = syscall(__NR_prctl, PR_GET_CFI, (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
			      0UL, 0UL, 0UL);
		if (ret != -1 || errno != EFAULT) {
			fprintf(stderr, "FAIL: PR_GET_CFI NULL ptr: got ret=%ld errno=%d, expected -1/EFAULT\n",
				ret, errno);
			return 1;
		}
		printf("PASS: PR_GET_CFI NULL pointer returned -1 with EFAULT\n");

		if (!(status & PR_CFI_LOCK)) {
			pid_t pid = fork();
			int wstatus = 0;

			if (pid < 0) {
				perror("FAIL: fork");
				return 1;
			}
			if (pid == 0) {
				unsigned long cstatus = 0;

				if (prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
					  PR_CFI_ENABLE, 0L, 0L) != 0) {
					fprintf(stderr, "FAIL: child PR_SET_CFI(PR_CFI_ENABLE) errno=%d\n",
						errno);
					_exit(1);
				}
				if (prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
					  &cstatus, 0L, 0L) != 0 ||
				    !(cstatus & PR_CFI_ENABLE) ||
				    (cstatus & PR_CFI_DISABLE)) {
					fprintf(stderr, "FAIL: child PR_GET_CFI after enable: %#lx\n",
						cstatus);
					_exit(1);
				}
				if (prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
					  PR_CFI_DISABLE, 0L, 0L) != 0) {
					fprintf(stderr, "FAIL: child PR_SET_CFI(PR_CFI_DISABLE) errno=%d\n",
						errno);
					_exit(1);
				}
				if (prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
					  &cstatus, 0L, 0L) != 0 ||
				    !(cstatus & PR_CFI_DISABLE) ||
				    (cstatus & PR_CFI_ENABLE)) {
					fprintf(stderr, "FAIL: child PR_GET_CFI after disable: %#lx\n",
						cstatus);
					_exit(1);
				}
				if (prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
					  PR_CFI_ENABLE | PR_CFI_LOCK, 0L, 0L) != 0) {
					fprintf(stderr, "FAIL: child PR_SET_CFI(ENABLE|LOCK) errno=%d\n",
						errno);
					_exit(1);
				}
				if (prctl(PR_GET_CFI, PR_CFI_BRANCH_LANDING_PADS,
					  &cstatus, 0L, 0L) != 0 ||
				    (cstatus & (PR_CFI_ENABLE | PR_CFI_LOCK)) !=
				    (PR_CFI_ENABLE | PR_CFI_LOCK)) {
					fprintf(stderr, "FAIL: child PR_GET_CFI after lock: %#lx\n",
						cstatus);
					_exit(1);
				}
				errno = 0;
				if (prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
					  PR_CFI_DISABLE, 0L, 0L) != -1 || errno != EINVAL) {
					fprintf(stderr, "FAIL: child disable after lock did not return EINVAL (errno=%d)\n",
						errno);
					_exit(1);
				}
				_exit(0);
			}
			if (waitpid(pid, &wstatus, 0) != pid ||
			    !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
				fprintf(stderr, "FAIL: child CFI state transition test failed (wstatus=%d)\n",
					wstatus);
				return 1;
			}
			printf("PASS: PR_SET_CFI enable, disable, lock, and locked-EINVAL transitions verified\n");
		} else {
			errno = 0;
			ret = syscall(__NR_prctl, PR_SET_CFI,
				      (unsigned long)PR_CFI_BRANCH_LANDING_PADS,
				      PR_CFI_DISABLE, 0UL, 0UL);
			if (expect_einval("PR_SET_CFI disable while locked", ret, errno))
				return 1;
		}
	} else if (ret == -1 && errno == EINVAL) {
		printf("PASS: PR_GET_CFI returned documented EINVAL on architecture without branch landing pad support\n");

		errno = 0;
		ret = prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
			    PR_CFI_ENABLE, 0L, 0L);
		if (expect_einval("PR_SET_CFI PR_CFI_ENABLE without hardware support", ret, errno))
			return 1;

		errno = 0;
		ret = prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
			    PR_CFI_DISABLE, 0L, 0L);
		if (expect_einval("PR_SET_CFI PR_CFI_DISABLE without hardware support", ret, errno))
			return 1;

		errno = 0;
		ret = prctl(PR_SET_CFI, PR_CFI_BRANCH_LANDING_PADS,
			    PR_CFI_ENABLE | PR_CFI_LOCK, 0L, 0L);
		if (expect_einval("PR_SET_CFI PR_CFI_ENABLE|PR_CFI_LOCK without hardware support", ret, errno))
			return 1;
	} else {
		fprintf(stderr, "FAIL: PR_GET_CFI unexpected result ret=%ld errno=%d\n",
			ret, errno);
		return 1;
	}

	printf("PASS: all PR_CFI_ENABLE checks succeeded\n");
	return 0;
}
