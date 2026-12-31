// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <linux/prctl.h>
#include <linux/rseq.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/prctl.h>

static unsigned char child_stack[65536] __attribute__((aligned(16)));
static int child_done;
static int child_get_rc;
static int child_get_err;
static int child_set_on_rc;
static int child_set_on_err;
static int child_set_off_rc;
static int child_set_off_err;

static volatile sig_atomic_t ext_saw_segv;
static int ext_v1_rc, ext_v1_err, ext_efault_rc, ext_efault_err;
static void *ext_ro_area;
static void ext_segv_handler(int sig) { (void)sig; ext_saw_segv = 1; }

static int v1_rseq_thread(void *arg)
{
	(void)arg;
	if (syscall(__NR_rseq, ext_ro_area, 32U, 0, 0x53053053U) != 0) {
		ext_v1_rc = -99;
		ext_v1_err = errno;
		__atomic_store_n(&child_done, 1, __ATOMIC_RELEASE);
		return 0;
	}
	errno = 0;
	ext_v1_rc = prctl(PR_RSEQ_SLICE_EXTENSION, (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
			  (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	ext_v1_err = errno;
	__atomic_store_n(&child_done, 1, __ATOMIC_RELEASE);
	return 0;
}

static int efault_rseq_thread(void *arg)
{
	struct sigaction sa;
	(void)arg;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = ext_segv_handler;
	sigemptyset(&sa.sa_mask);
	ext_saw_segv = 0;
	if (sigaction(SIGSEGV, &sa, NULL) != 0 ||
	    syscall(__NR_rseq, ext_ro_area, 64U, 0, 0x53053053U) != 0 ||
	    mprotect(ext_ro_area, 4096, PROT_READ) != 0) {
		ext_efault_rc = -99;
		ext_efault_err = errno;
		__atomic_store_n(&child_done, 1, __ATOMIC_RELEASE);
		return 0;
	}
	errno = 0;
	ext_efault_rc = prctl(PR_RSEQ_SLICE_EXTENSION, (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
			      (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	ext_efault_err = errno;
	__atomic_store_n(&child_done, 1, __ATOMIC_RELEASE);
	return 0;
}

static int unregistered_rseq_thread(void *arg)
{
	(void)arg;

	errno = 0;
	child_get_rc = prctl(PR_RSEQ_SLICE_EXTENSION,
			     (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			     0UL, 0UL, 0UL);
	child_get_err = errno;

	errno = 0;
	child_set_on_rc = prctl(PR_RSEQ_SLICE_EXTENSION,
				(unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
				(unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
				0UL, 0UL);
	child_set_on_err = errno;

	errno = 0;
	child_set_off_rc = prctl(PR_RSEQ_SLICE_EXTENSION,
				 (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
				 0UL, 0UL, 0UL);
	child_set_off_err = errno;

	__atomic_store_n(&child_done, 1, __ATOMIC_RELEASE);
	return 0;
}

static int check_einval(const char *label, unsigned long arg2,
			unsigned long arg3, unsigned long arg4,
			unsigned long arg5)
{
	int rc;

	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION, arg2, arg3, arg4, arg5);
	if (rc != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: %s expected rc=-1 errno=EINVAL, got rc=%d errno=%d\n",
			label, rc, errno);
		return -1;
	}
	printf("PASS: %s returned EINVAL\n", label);
	return 0;
}

int main(void)
{
	int rc;
	int tid;

	/* Positive path: initial state should be disabled (0) */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: initial GET expected 0, got rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: initial GET returned 0\n");

	/* Enable PR_RSEQ_SLICE_EXT_ENABLE */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
		   0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: SET(PR_RSEQ_SLICE_EXT_ENABLE) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: SET(PR_RSEQ_SLICE_EXT_ENABLE) succeeded\n");

	/* Verify GET returns PR_RSEQ_SLICE_EXT_ENABLE */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		   0UL, 0UL, 0UL);
	if (rc != PR_RSEQ_SLICE_EXT_ENABLE) {
		fprintf(stderr, "FAIL: GET after enable expected %d, got rc=%d errno=%d\n",
			PR_RSEQ_SLICE_EXT_ENABLE, rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: GET returned PR_RSEQ_SLICE_EXT_ENABLE\n");

	/* Idempotent enable */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
		   0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: idempotent SET(enable) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: idempotent SET(PR_RSEQ_SLICE_EXT_ENABLE) succeeded\n");

	/* Disable slice extensions */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: SET(0) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: SET(0) disabled slice extensions\n");

	/* Verify GET returns 0 after disable */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: GET after disable expected 0, got rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: GET returned 0 after disable\n");

	/* Idempotent disable */
	errno = 0;
	rc = prctl(PR_RSEQ_SLICE_EXTENSION,
		   (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
		   0UL, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "FAIL: idempotent SET(0) failed: rc=%d errno=%d\n",
			rc, errno);
		return EXIT_FAILURE;
	}
	printf("PASS: idempotent SET(0) succeeded\n");

	/* EINVAL error cases */
	if (check_einval("nonzero arg4",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			 0UL, 1UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("nonzero arg5",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			 0UL, 0UL, 1UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("invalid op 0", 0UL, 0UL, 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("invalid op 99", 99UL, 0UL, 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("GET with nonzero flags",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_GET,
			 (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
			 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("SET with unknown flag 0x02",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
			 0x02UL, 0UL, 0UL) != 0)
		return EXIT_FAILURE;
	if (check_einval("SET with ENABLE | 0x02",
			 (unsigned long)PR_RSEQ_SLICE_EXTENSION_SET,
			 (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE | 0x02UL,
			 0UL, 0UL) != 0)
		return EXIT_FAILURE;

	/* ENXIO error case in a raw cloned thread with no rseq registered */
	child_done = 0;
	tid = clone(unregistered_rseq_thread,
		    child_stack + sizeof(child_stack),
		    CLONE_VM | CLONE_FS | CLONE_FILES |
		    CLONE_SIGHAND | CLONE_THREAD,
		    NULL);
	if (tid < 0) {
		fprintf(stderr, "FAIL: clone() failed: errno=%d\n", errno);
		return EXIT_FAILURE;
	}
	while (!__atomic_load_n(&child_done, __ATOMIC_ACQUIRE))
		sched_yield();

	if (child_get_rc != 0) {
		fprintf(stderr, "FAIL: unregistered thread GET expected 0, got rc=%d errno=%d\n",
			child_get_rc, child_get_err);
		return EXIT_FAILURE;
	}
	if (child_set_on_rc != -1 || child_set_on_err != ENXIO) {
		fprintf(stderr, "FAIL: unregistered thread SET(enable) expected ENXIO, got rc=%d errno=%d\n",
			child_set_on_rc, child_set_on_err);
		return EXIT_FAILURE;
	}
	if (child_set_off_rc != -1 || child_set_off_err != ENXIO) {
		fprintf(stderr, "FAIL: unregistered thread SET(0) expected ENXIO, got rc=%d errno=%d\n",
			child_set_off_rc, child_set_off_err);
		return EXIT_FAILURE;
	}
	printf("PASS: unregistered rseq thread SET returned ENXIO\n");

	ext_ro_area = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ext_ro_area == MAP_FAILED) return EXIT_FAILURE;
	child_done = 0;
	tid = clone(v1_rseq_thread, child_stack + sizeof(child_stack),
		    CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD, NULL);
	if (tid < 0) { munmap(ext_ro_area, 4096); return EXIT_FAILURE; }
	while (!__atomic_load_n(&child_done, __ATOMIC_ACQUIRE)) sched_yield();
	if (ext_v1_rc != -1 || ext_v1_err != 524) {
		fprintf(stderr, "FAIL: v1 rseq expected -1/524 (ENOTSUPP), got rc=%d errno=%d\n", ext_v1_rc, ext_v1_err);
		munmap(ext_ro_area, 4096); return EXIT_FAILURE;
	}
	printf("PASS: legacy v1 rseq SET returned ENOTSUPP (errno=524)\n");
	munmap(ext_ro_area, 4096);

	ext_ro_area = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ext_ro_area == MAP_FAILED) return EXIT_FAILURE;
	child_done = 0;
	tid = clone(efault_rseq_thread, child_stack + sizeof(child_stack),
		    CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD, NULL);
	if (tid < 0) { munmap(ext_ro_area, 4096); return EXIT_FAILURE; }
	while (!__atomic_load_n(&child_done, __ATOMIC_ACQUIRE)) sched_yield();
	if (ext_efault_rc != -1 || ext_efault_err != EFAULT || !ext_saw_segv) {
		fprintf(stderr, "FAIL: ro rseq expected -1/EFAULT+SIGSEGV, got rc=%d errno=%d segv=%d\n", ext_efault_rc, ext_efault_err, (int)ext_saw_segv);
		munmap(ext_ro_area, 4096); return EXIT_FAILURE;
	}
	printf("PASS: read-only rseq SET returned EFAULT and delivered SIGSEGV\n");
	munmap(ext_ro_area, 4096);

	return EXIT_SUCCESS;
}
