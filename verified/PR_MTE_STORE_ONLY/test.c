// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>

_Static_assert(PR_MTE_STORE_ONLY == (1UL << 19),
	       "PR_MTE_STORE_ONLY must equal (1UL << 19)");
_Static_assert((PR_MTE_STORE_ONLY & PR_TAGGED_ADDR_ENABLE) == 0,
	       "PR_MTE_STORE_ONLY must not overlap PR_TAGGED_ADDR_ENABLE");
_Static_assert((PR_MTE_STORE_ONLY & PR_MTE_TCF_MASK) == 0,
	       "PR_MTE_STORE_ONLY must not overlap PR_MTE_TCF_MASK");
_Static_assert((PR_MTE_STORE_ONLY & PR_MTE_TAG_MASK) == 0,
	       "PR_MTE_STORE_ONLY must not overlap PR_MTE_TAG_MASK");
_Static_assert((PR_MTE_STORE_ONLY & PR_PMLEN_MASK) == 0,
	       "PR_MTE_STORE_ONLY must not overlap PR_PMLEN_MASK");

static int
expect_einval(const char *desc, int option, unsigned long arg2,
	      unsigned long arg3, unsigned long arg4, unsigned long arg5)
{
	int ret;
	int err;

	errno = 0;
	ret = prctl(option, arg2, arg3, arg4, arg5);
	err = errno;
	if (ret != -1 || err != EINVAL) {
		fprintf(stderr,
			"FAIL: %s: expected -1/EINVAL, got ret=%d errno=%d (%s)\n",
			desc, ret, err, strerror(err));
		return -1;
	}
	printf("PASS: %s returned -1 with EINVAL\n", desc);
	return 0;
}

int
main(void)
{
	int orig;
	int err;
	int ret;
	size_t i;
	const struct {
		const char *name;
		unsigned long flags;
	} modes[] = {
		{ "SYNC|STORE_ONLY",
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC | PR_MTE_STORE_ONLY },
		{ "ASYNC|STORE_ONLY",
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_ASYNC | PR_MTE_STORE_ONLY },
		{ "SYNC|ASYNC|STORE_ONLY",
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC | PR_MTE_TCF_ASYNC |
		  PR_MTE_STORE_ONLY },
	};

	printf("PASS: PR_MTE_STORE_ONLY UAPI value verified as %#lx\n",
	       (unsigned long)PR_MTE_STORE_ONLY);

	errno = 0;
	ret = prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
	if (ret < 0) {
		fprintf(stderr, "FAIL: prctl(PR_GET_DUMPABLE) failed: %d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	printf("PASS: prctl(PR_GET_DUMPABLE) succeeded (%d)\n", ret);

	if (expect_einval("PR_SET_TAGGED_ADDR_CTRL with nonzero arg3",
			  PR_SET_TAGGED_ADDR_CTRL, PR_MTE_STORE_ONLY,
			  1UL, 0UL, 0UL) != 0)
		return 1;
	if (expect_einval("PR_SET_TAGGED_ADDR_CTRL with nonzero arg4",
			  PR_SET_TAGGED_ADDR_CTRL, PR_MTE_STORE_ONLY,
			  0UL, 1UL, 0UL) != 0)
		return 1;
	if (expect_einval("PR_SET_TAGGED_ADDR_CTRL with nonzero arg5",
			  PR_SET_TAGGED_ADDR_CTRL, PR_MTE_STORE_ONLY,
			  0UL, 0UL, 1UL) != 0)
		return 1;
	if (expect_einval("PR_SET_TAGGED_ADDR_CTRL with invalid high bit",
			  PR_SET_TAGGED_ADDR_CTRL,
			  PR_MTE_STORE_ONLY | (1UL << 63),
			  0UL, 0UL, 0UL) != 0)
		return 1;
	if (expect_einval("PR_GET_TAGGED_ADDR_CTRL with nonzero arg2",
			  PR_GET_TAGGED_ADDR_CTRL, PR_MTE_STORE_ONLY,
			  0UL, 0UL, 0UL) != 0)
		return 1;

	errno = 0;
	orig = prctl(PR_GET_TAGGED_ADDR_CTRL, 0UL, 0UL, 0UL, 0UL);
	err = errno;
	if (orig == -1) {
		if (err != EINVAL) {
			fprintf(stderr,
				"FAIL: PR_GET_TAGGED_ADDR_CTRL unexpected errno=%d (%s)\n",
				err, strerror(err));
			return 1;
		}
		printf("PASS: PR_GET_TAGGED_ADDR_CTRL returned EINVAL on non-MTE platform\n");

		for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
			if (expect_einval(modes[i].name,
					  PR_SET_TAGGED_ADDR_CTRL,
					  modes[i].flags,
					  0UL, 0UL, 0UL) != 0)
				return 1;
		}
		return 0;
	}

	printf("PASS: PR_GET_TAGGED_ADDR_CTRL returned initial mask %#x\n",
	       (unsigned int)orig);

	for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
		errno = 0;
		ret = prctl(PR_SET_TAGGED_ADDR_CTRL, modes[i].flags,
			    0UL, 0UL, 0UL);
		err = errno;
		if (ret == -1) {
			if (err != EINVAL) {
				fprintf(stderr,
					"FAIL: %s unexpected errno=%d (%s)\n",
					modes[i].name, err, strerror(err));
				return 1;
			}
			ret = prctl(PR_GET_TAGGED_ADDR_CTRL, 0UL, 0UL, 0UL, 0UL);
			if (ret != orig) {
				fprintf(stderr,
					"FAIL: %s modified state on EINVAL (got %#x, expected %#x)\n",
					modes[i].name, (unsigned int)ret,
					(unsigned int)orig);
				return 1;
			}
			printf("PASS: %s rejected with EINVAL and state preserved\n",
			       modes[i].name);
		} else if (ret == 0) {
			unsigned long mask = PR_TAGGED_ADDR_ENABLE |
					     PR_MTE_TCF_MASK |
					     PR_MTE_STORE_ONLY;
			ret = prctl(PR_GET_TAGGED_ADDR_CTRL, 0UL, 0UL, 0UL, 0UL);
			if (ret < 0) {
				fprintf(stderr,
					"FAIL: PR_GET_TAGGED_ADDR_CTRL after %s failed: %d (%s)\n",
					modes[i].name, errno, strerror(errno));
				return 1;
			}
			if (((unsigned long)ret & mask) != modes[i].flags) {
				fprintf(stderr,
					"FAIL: %s readback mismatch: got %#lx, expected %#lx\n",
					modes[i].name,
					(unsigned long)ret & mask,
					modes[i].flags);
				return 1;
			}
			printf("PASS: %s set and verified via PR_GET_TAGGED_ADDR_CTRL\n",
			       modes[i].name);
		} else {
			fprintf(stderr, "FAIL: %s unexpected return %d\n",
				modes[i].name, ret);
			return 1;
		}
	}

	if (prctl(PR_SET_TAGGED_ADDR_CTRL, (unsigned long)orig,
		  0UL, 0UL, 0UL) != 0) {
		fprintf(stderr,
			"FAIL: failed to restore original tagged addr ctrl %#x: %d (%s)\n",
			(unsigned int)orig, errno, strerror(errno));
		return 1;
	}
	printf("PASS: restored original tagged address control state %#x\n",
	       (unsigned int)orig);
	return 0;
}
