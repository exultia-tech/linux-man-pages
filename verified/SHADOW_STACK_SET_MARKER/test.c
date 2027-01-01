// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <asm-generic/mman.h>

#ifndef __NR_map_shadow_stack
#define __NR_map_shadow_stack 453
#endif

_Static_assert(SHADOW_STACK_SET_TOKEN == (1ULL << 0),
	       "SHADOW_STACK_SET_TOKEN must be 1ULL << 0");
_Static_assert(SHADOW_STACK_SET_MARKER == (1ULL << 1),
	       "SHADOW_STACK_SET_MARKER must be 1ULL << 1");
_Static_assert((SHADOW_STACK_SET_MARKER & SHADOW_STACK_SET_TOKEN) == 0,
	       "SHADOW_STACK_SET_MARKER and SHADOW_STACK_SET_TOKEN must be distinct");

int main(void)
{
	long ps = sysconf(_SC_PAGESIZE);
	if (ps <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", ps);
		return 1;
	}
	size_t page_size = (size_t)ps;

	printf("PASS: SHADOW_STACK_SET_MARKER=0x%llx SHADOW_STACK_SET_TOKEN=0x%llx UAPI definitions verified\n",
	       (unsigned long long)SHADOW_STACK_SET_MARKER,
	       (unsigned long long)SHADOW_STACK_SET_TOKEN);

	errno = 0;
	long ret = syscall(__NR_map_shadow_stack, 0UL, (unsigned long)page_size,
			   (unsigned int)SHADOW_STACK_SET_MARKER);
	if (ret != -1 || errno != ENOSYS) {
		fprintf(stderr,
			"FAIL: map_shadow_stack(SHADOW_STACK_SET_MARKER) expected ENOSYS, got ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		return 1;
	}
	printf("PASS: map_shadow_stack(0, %zu, SHADOW_STACK_SET_MARKER) returned ENOSYS as expected when CONFIG_X86_USER_SHADOW_STACK is disabled\n",
	       page_size);

	errno = 0;
	ret = syscall(__NR_map_shadow_stack, 0UL, (unsigned long)page_size,
		      (unsigned int)(SHADOW_STACK_SET_MARKER | SHADOW_STACK_SET_TOKEN));
	if (ret != -1 || errno != ENOSYS) {
		fprintf(stderr,
			"FAIL: map_shadow_stack(SHADOW_STACK_SET_MARKER | SHADOW_STACK_SET_TOKEN) expected ENOSYS, got ret=%ld errno=%d (%s)\n",
			ret, errno, strerror(errno));
		return 1;
	}
	printf("PASS: map_shadow_stack(0, %zu, SHADOW_STACK_SET_MARKER | SHADOW_STACK_SET_TOKEN) returned ENOSYS as expected when CONFIG_X86_USER_SHADOW_STACK is disabled\n",
	       page_size);

	void *addr = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (addr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap positive path failed: errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	volatile uint64_t *p = (volatile uint64_t *)addr;
	p[0] = 0x123456789abcdef0ULL;
	if (p[0] != 0x123456789abcdef0ULL) {
		fprintf(stderr, "FAIL: mapped memory readback mismatch\n");
		munmap(addr, page_size);
		return 1;
	}
	if (munmap(addr, page_size) != 0) {
		fprintf(stderr, "FAIL: munmap failed: errno=%d (%s)\n",
			errno, strerror(errno));
		return 1;
	}
	printf("PASS: mmap/munmap anonymous mapping succeeded\n");

	errno = 0;
	addr = mmap(NULL, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (addr != MAP_FAILED || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: mmap(length=0) expected EINVAL, got addr=%p errno=%d (%s)\n",
			addr, errno, strerror(errno));
		return 1;
	}
	printf("PASS: mmap(length=0) failed with EINVAL\n");

	errno = 0;
	addr = mmap(NULL, page_size, PROT_READ, MAP_ANONYMOUS, -1, 0);
	if (addr != MAP_FAILED || errno != EINVAL) {
		fprintf(stderr,
			"FAIL: mmap(MAP_ANONYMOUS without MAP_PRIVATE/MAP_SHARED) expected EINVAL, got addr=%p errno=%d (%s)\n",
			addr, errno, strerror(errno));
		if (addr != MAP_FAILED)
			munmap(addr, page_size);
		return 1;
	}
	printf("PASS: mmap(MAP_ANONYMOUS without MAP_PRIVATE/MAP_SHARED) failed with EINVAL\n");

	return 0;
}
