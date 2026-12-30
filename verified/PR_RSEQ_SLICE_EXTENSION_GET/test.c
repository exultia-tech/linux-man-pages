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

int main(void)
{
	int ret;

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: initial PR_RSEQ_SLICE_EXTENSION_GET returned %d (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: initial PR_RSEQ_SLICE_EXTENSION_GET returned 0\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: PR_RSEQ_SLICE_EXTENSION_SET(enable) returned %d (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: PR_RSEQ_SLICE_EXTENSION_SET enabled time slice extensions\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != PR_RSEQ_SLICE_EXT_ENABLE) {
		fprintf(stderr,
			"FAIL: enabled PR_RSEQ_SLICE_EXTENSION_GET returned %d, expected %d (errno=%d: %s)\n",
			ret, PR_RSEQ_SLICE_EXT_ENABLE, errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: PR_RSEQ_SLICE_EXTENSION_GET returned PR_RSEQ_SLICE_EXT_ENABLE (%d)\n",
	       ret);

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: PR_RSEQ_SLICE_EXTENSION_SET(disable) returned %d (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		fprintf(stderr,
			"FAIL: disabled PR_RSEQ_SLICE_EXTENSION_GET returned %d, expected 0 (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		return EXIT_FAILURE;
	}
	printf("PASS: PR_RSEQ_SLICE_EXTENSION_GET returned 0 after disable\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		    1UL, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: nonzero arg3 returned %d (errno=%d), expected -1 (EINVAL)\n",
			ret, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: PR_RSEQ_SLICE_EXTENSION_GET with nonzero arg3 failed with EINVAL\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 1UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: nonzero arg4 returned %d (errno=%d), expected -1 (EINVAL)\n",
			ret, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: PR_RSEQ_SLICE_EXTENSION_GET with nonzero arg4 failed with EINVAL\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION,
		    (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 1UL);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: nonzero arg5 returned %d (errno=%d), expected -1 (EINVAL)\n",
			ret, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: PR_RSEQ_SLICE_EXTENSION_GET with nonzero arg5 failed with EINVAL\n");

	return EXIT_SUCCESS;
}
