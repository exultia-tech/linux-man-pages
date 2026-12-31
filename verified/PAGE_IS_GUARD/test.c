// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MADV_GUARD_INSTALL
#define MADV_GUARD_INSTALL 102
#endif

#ifndef MADV_GUARD_REMOVE
#define MADV_GUARD_REMOVE 103
#endif

#define NUM_PAGES 10

int main(void)
{
	long ps;
	size_t page_size;
	int proc_fd = -1;
	char *ptr = MAP_FAILED;
	struct page_region regs[NUM_PAGES];
	struct pm_scan_arg arg;
	uint64_t base;
	int ret;
	size_t i;

	ps = sysconf(_SC_PAGESIZE);
	if (ps <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed: %s\n", strerror(errno));
		return 1;
	}
	page_size = (size_t)ps;

	proc_fd = open("/proc/self/pagemap", O_RDONLY);
	if (proc_fd < 0) {
		fprintf(stderr, "FAIL: open(/proc/self/pagemap) failed: %s\n", strerror(errno));
		return 1;
	}

	ptr = mmap(NULL, NUM_PAGES * page_size, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap failed: %s\n", strerror(errno));
		close(proc_fd);
		return 1;
	}
	base = (uint64_t)(uintptr_t)ptr;

	/* 1. Initial scan: no guard regions installed yet. */
	memset(&arg, 0, sizeof(arg));
	arg.size = sizeof(arg);
	arg.start = base;
	arg.end = base + (uint64_t)(NUM_PAGES * page_size);
	arg.vec = (uint64_t)(uintptr_t)regs;
	arg.vec_len = NUM_PAGES;
	arg.category_anyof_mask = PAGE_IS_GUARD;
	arg.return_mask = PAGE_IS_GUARD;

	ret = ioctl(proc_fd, PAGEMAP_SCAN, &arg);
	if (ret != 0 || arg.walk_end != arg.end) {
		fprintf(stderr,
			"FAIL: initial PAGEMAP_SCAN returned %d (errno=%d), walk_end=0x%llx expected 0x%llx\n",
			ret, errno, (unsigned long long)arg.walk_end, (unsigned long long)arg.end);
		goto fail;
	}
	printf("PASS: initial scan found 0 PAGE_IS_GUARD regions\n");

	/* 2. Install guard regions on every other page and fault in a non-guard page. */
	ptr[page_size] = 0x5a;
	for (i = 0; i < NUM_PAGES; i += 2) {
		if (syscall(__NR_madvise, ptr + i * page_size, page_size,
			    MADV_GUARD_INSTALL) != 0) {
			fprintf(stderr, "FAIL: madvise(MADV_GUARD_INSTALL) page %zu failed: %s\n",
				i, strerror(errno));
			goto fail;
		}
	}

	memset(regs, 0, sizeof(regs));
	arg.walk_end = 0;
	ret = ioctl(proc_fd, PAGEMAP_SCAN, &arg);
	if (ret != 5 || arg.walk_end != arg.end) {
		fprintf(stderr,
			"FAIL: guard PAGEMAP_SCAN returned %d (errno=%d), walk_end=0x%llx expected 0x%llx\n",
			ret, errno, (unsigned long long)arg.walk_end, (unsigned long long)arg.end);
		goto fail;
	}
	for (i = 0; i < 5; i++) {
		uint64_t expected_start = base + (uint64_t)(2 * i * page_size);
		uint64_t expected_end = expected_start + (uint64_t)page_size;

		if (regs[i].start != expected_start ||
		    regs[i].end != expected_end ||
		    regs[i].categories != (uint64_t)PAGE_IS_GUARD) {
			fprintf(stderr,
				"FAIL: region %zu mismatch: start=0x%llx end=0x%llx cat=0x%llx (expected 0x%llx..0x%llx cat=0x%x)\n",
				i,
				(unsigned long long)regs[i].start,
				(unsigned long long)regs[i].end,
				(unsigned long long)regs[i].categories,
				(unsigned long long)expected_start,
				(unsigned long long)expected_end,
				(unsigned int)PAGE_IS_GUARD);
			goto fail;
		}
	}
	printf("PASS: PAGEMAP_SCAN reported all 5 alternating PAGE_IS_GUARD regions\n");

	/* 3. Install guard region on page 1 to verify coalescing of adjacent guard pages. */
	if (syscall(__NR_madvise, ptr + page_size, page_size, MADV_GUARD_INSTALL) != 0) {
		fprintf(stderr, "FAIL: madvise(MADV_GUARD_INSTALL) page 1 failed: %s\n",
			strerror(errno));
		goto fail;
	}
	memset(regs, 0, sizeof(regs));
	arg.walk_end = 0;
	ret = ioctl(proc_fd, PAGEMAP_SCAN, &arg);
	if (ret != 4 ||
	    regs[0].start != base ||
	    regs[0].end != base + (uint64_t)(3 * page_size) ||
	    regs[0].categories != (uint64_t)PAGE_IS_GUARD) {
		fprintf(stderr,
			"FAIL: coalesced guard scan returned %d, reg0=[0x%llx..0x%llx) cat=0x%llx\n",
			ret,
			(unsigned long long)regs[0].start,
			(unsigned long long)regs[0].end,
			(unsigned long long)regs[0].categories);
		goto fail;
	}
	printf("PASS: adjacent PAGE_IS_GUARD pages coalesced into 3-page region\n");

	/* 4. Remove all guard regions and verify scan reports 0 regions again. */
	if (syscall(__NR_madvise, ptr, NUM_PAGES * page_size, MADV_GUARD_REMOVE) != 0) {
		fprintf(stderr, "FAIL: madvise(MADV_GUARD_REMOVE) failed: %s\n",
			strerror(errno));
		goto fail;
	}
	arg.walk_end = 0;
	ret = ioctl(proc_fd, PAGEMAP_SCAN, &arg);
	if (ret != 0 || arg.walk_end != arg.end) {
		fprintf(stderr, "FAIL: post-remove PAGEMAP_SCAN returned %d (errno=%d)\n",
			ret, errno);
		goto fail;
	}
	printf("PASS: MADV_GUARD_REMOVE cleared all PAGE_IS_GUARD regions\n");

	/* 5. EINVAL: unknown category bit in category_anyof_mask. */
	arg.category_anyof_mask = (uint64_t)PAGE_IS_GUARD | (1ULL << 63);
	errno = 0;
	ret = ioctl(proc_fd, PAGEMAP_SCAN, &arg);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: unknown category bit returned %d errno=%d (expected -1/EINVAL)\n",
			ret, errno);
		goto fail;
	}
	printf("PASS: invalid category bit returned EINVAL\n");

	/* 6. EINVAL: invalid struct size. */
	arg.category_anyof_mask = PAGE_IS_GUARD;
	arg.size = 0;
	errno = 0;
	ret = ioctl(proc_fd, PAGEMAP_SCAN, &arg);
	if (ret != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: invalid arg.size returned %d errno=%d (expected -1/EINVAL)\n",
			ret, errno);
		goto fail;
	}
	printf("PASS: invalid arg.size returned EINVAL\n");

	/* 7. EFAULT: NULL arg pointer. */
	errno = 0;
	ret = ioctl(proc_fd, PAGEMAP_SCAN, (void *)NULL);
	if (ret != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: NULL arg pointer returned %d errno=%d (expected -1/EFAULT)\n",
			ret, errno);
		goto fail;
	}
	printf("PASS: NULL arg pointer returned EFAULT\n");

	munmap(ptr, NUM_PAGES * page_size);
	close(proc_fd);
	return 0;

fail:
	munmap(ptr, NUM_PAGES * page_size);
	close(proc_fd);
	return 1;
}
