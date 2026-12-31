// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_listns
#ifdef __alpha__
#define __NR_listns 580
#else
#define __NR_listns 470
#endif
#endif

static ssize_t sys_listns(const struct ns_id_req *req, __u64 *ns_ids,
			  size_t nr_ns_ids, unsigned int flags)
{
	return (ssize_t)syscall(__NR_listns, req, ns_ids, nr_ns_ids, flags);
}

int main(void)
{
	struct ns_id_req req;
	__u64 ns_ids[128];
	ssize_t ret;

	/* 1. Positive test: global unified listing of all active namespaces */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.ns_id = 0;
	req.ns_type = 0;
	req.user_ns_id = 0;

	ret = sys_listns(&req, ns_ids, sizeof(ns_ids) / sizeof(ns_ids[0]), 0);
	if (ret <= 0) {
		fprintf(stderr, "FAIL: global listns() returned %zd (errno=%d: %s)\n",
			ret, errno, strerror(errno));
		return 1;
	}
	for (ssize_t i = 0; i < ret; i++) {
		if (ns_ids[i] == 0) {
			fprintf(stderr, "FAIL: ns_ids[%zd] is 0\n", i);
			return 1;
		}
	}
	printf("PASS: global listns() returned %zd nonzero namespace IDs\n", ret);

	/* 2. Positive test: filter by namespace type (CLONE_NEWNET) */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.ns_type = CLONE_NEWNET;

	ssize_t ret_net = sys_listns(&req, ns_ids, sizeof(ns_ids) / sizeof(ns_ids[0]), 0);
	if (ret_net <= 0) {
		fprintf(stderr, "FAIL: CLONE_NEWNET listns() returned %zd (errno=%d: %s)\n",
			ret_net, errno, strerror(errno));
		return 1;
	}
	if (ns_ids[0] == 0) {
		fprintf(stderr, "FAIL: first CLONE_NEWNET ns_id is 0\n");
		return 1;
	}
	printf("PASS: CLONE_NEWNET listns() returned %zd network namespace IDs (first=%llu)\n",
	       ret_net, (unsigned long long)ns_ids[0]);

	/* 3. Positive test: pagination in batches */
	if (ret >= 2) {
		__u64 batch1[1] = { 0 };
		__u64 batch2[1] = { 0 };

		memset(&req, 0, sizeof(req));
		req.size = sizeof(req);
		ssize_t r1 = sys_listns(&req, batch1, 1, 0);
		if (r1 != 1 || batch1[0] == 0) {
			fprintf(stderr, "FAIL: pagination batch1 returned %zd (id=%llu, errno=%d)\n",
				r1, (unsigned long long)batch1[0], errno);
			return 1;
		}

		req.ns_id = batch1[0];
		ssize_t r2 = sys_listns(&req, batch2, 1, 0);
		if (r2 != 1 || batch2[0] == 0 || batch2[0] == batch1[0]) {
			fprintf(stderr, "FAIL: pagination batch2 returned %zd (b1=%llu, b2=%llu, errno=%d)\n",
				r2, (unsigned long long)batch1[0],
				(unsigned long long)batch2[0], errno);
			return 1;
		}
		printf("PASS: pagination returned distinct IDs (%llu -> %llu)\n",
		       (unsigned long long)batch1[0], (unsigned long long)batch2[0]);
	}

	/* 4. Negative test: invalid flags -> EINVAL */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1, ~0U);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: invalid flags returned %zd (errno=%d, expected EINVAL=%d)\n",
			ret, errno, EINVAL);
		return 1;
	}
	printf("PASS: invalid flags rejected with EINVAL\n");

	/* 5. Negative test: invalid req.size -> EINVAL */
	memset(&req, 0, sizeof(req));
	req.size = 0;
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1, 0);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: zero req.size returned %zd (errno=%d, expected EINVAL=%d)\n",
			ret, errno, EINVAL);
		return 1;
	}
	printf("PASS: zero req.size rejected with EINVAL\n");

	/* 6. Negative test: inaccessible output buffer -> EFAULT */
	long page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed\n");
		return 1;
	}
	void *map = mmap(NULL, (size_t)page_size, PROT_NONE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (map == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap failed: %s\n", strerror(errno));
		return 1;
	}

	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	errno = 0;
	ret = sys_listns(&req, (__u64 *)map, 1, 0);
	if (ret != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: inaccessible ns_ids returned %zd (errno=%d, expected EFAULT=%d)\n",
			ret, errno, EFAULT);
		munmap(map, (size_t)page_size);
		return 1;
	}
	munmap(map, (size_t)page_size);
	printf("PASS: inaccessible ns_ids buffer rejected with EFAULT\n");

	/* 7. Negative test: req.size > PAGE_SIZE -> E2BIG */
	memset(&req, 0, sizeof(req));
	req.size = (uint32_t)page_size + 8U;
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1, 0);
	if (ret != -1 || errno != E2BIG) {
		fprintf(stderr, "FAIL: oversized req.size returned %zd (errno=%d, expected E2BIG)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: oversized req.size rejected with E2BIG\n");

	/* 8. Negative test: req.ns_id past all active IDs -> ENOENT */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.ns_id = UINT64_MAX;
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1, 0);
	if (ret != -1 || errno != ENOENT) {
		fprintf(stderr, "FAIL: unreachable req.ns_id returned %zd (errno=%d, expected ENOENT)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: unreachable req.ns_id rejected with ENOENT\n");

	/* 9. Negative test: unknown req.ns_type bit -> EOPNOTSUPP */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.ns_type = 0x1U;
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1, 0);
	if (ret != -1 || errno != EOPNOTSUPP) {
		fprintf(stderr, "FAIL: unknown ns_type bit returned %zd (errno=%d, expected EOPNOTSUPP)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: unknown req.ns_type bit rejected with EOPNOTSUPP\n");

	/* 10. Negative test: nr_ns_ids > 1000000 -> EOVERFLOW */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1000001UL, 0);
	if (ret != -1 || errno != EOVERFLOW) {
		fprintf(stderr, "FAIL: huge nr_ns_ids returned %zd (errno=%d, expected EOVERFLOW)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: nr_ns_ids > 1000000 rejected with EOVERFLOW\n");

	/* 11. Negative test: nonzero req.spare -> EINVAL */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.spare = 1U;
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1, 0);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: nonzero req.spare returned %zd (errno=%d, expected EINVAL)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: nonzero req.spare rejected with EINVAL\n");

	/* 12. Negative test: nonexistent req.user_ns_id -> EINVAL */
	memset(&req, 0, sizeof(req));
	req.size = sizeof(req);
	req.user_ns_id = UINT64_MAX - 1ULL;
	errno = 0;
	ret = sys_listns(&req, ns_ids, 1, 0);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: nonexistent req.user_ns_id returned %zd (errno=%d, expected EINVAL)\n",
			ret, errno);
		return 1;
	}
	printf("PASS: nonexistent req.user_ns_id rejected with EINVAL\n");

	return 0;
}
