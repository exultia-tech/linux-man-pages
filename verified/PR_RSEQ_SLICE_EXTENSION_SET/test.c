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
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_RSEQ_FEATURE_SIZE
#define AT_RSEQ_FEATURE_SIZE 27
#endif
#ifndef AT_RSEQ_ALIGN
#define AT_RSEQ_ALIGN 28
#endif

#define CHILD_STACK_SIZE (64 * 1024)
#define TEST_RSEQ_SIG 0x53053053U

struct child_ctx {
	struct rseq *rseq_area;
	size_t rseq_len;
	int fail_step;
	int fail_ret;
	int fail_errno;
	uint32_t observed_flags;
};

static size_t compute_rseq_len(void)
{
	unsigned long feat_size = getauxval(AT_RSEQ_FEATURE_SIZE);
	unsigned long align = getauxval(AT_RSEQ_ALIGN);
	size_t len = sizeof(struct rseq);

	if (align < 32)
		align = 32;
	if (feat_size > len)
		len = feat_size;
	if (len < 32)
		len = 32;
	len = (len + align - 1) & ~(align - 1);
	return len;
}

static int wait_child(pid_t pid, int *status)
{
	for (;;) {
		pid_t r = waitpid(pid, status, __WALL);

		if (r < 0 && errno == EINTR)
			continue;
		return (r == pid) ? 0 : -1;
	}
}

static int run_cloned(int (*fn)(void *), struct child_ctx *ctx, int *status)
{
	void *stack;
	pid_t pid;

	memset(ctx, 0, sizeof(*ctx));
	ctx->rseq_len = compute_rseq_len();
	ctx->rseq_area = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ctx->rseq_area == MAP_FAILED) {
		printf("FAIL: mmap rseq_area failed: %d (%s)\n", errno, strerror(errno));
		return -1;
	}

	stack = mmap(NULL, CHILD_STACK_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (stack == MAP_FAILED) {
		printf("FAIL: mmap child stack failed: %d (%s)\n", errno, strerror(errno));
		munmap(ctx->rseq_area, 4096);
		return -1;
	}

	pid = clone(fn, (char *)stack + CHILD_STACK_SIZE, CLONE_VM | SIGCHLD, ctx);
	if (pid < 0) {
		printf("FAIL: clone failed: %d (%s)\n", errno, strerror(errno));
		munmap(stack, CHILD_STACK_SIZE);
		munmap(ctx->rseq_area, 4096);
		return -1;
	}

	if (wait_child(pid, status) < 0) {
		printf("FAIL: waitpid failed: %d (%s)\n", errno, strerror(errno));
		munmap(stack, CHILD_STACK_SIZE);
		munmap(ctx->rseq_area, 4096);
		return -1;
	}

	munmap(stack, CHILD_STACK_SIZE);
	munmap(ctx->rseq_area, 4096);
	return 0;
}

/*
 * Child 1: CLONE_VM starts with no rseq registered.
 * Tests ENXIO before registration, registration + flags transitions, and
 * ENXIO again after unregistration.
 */
static int child_enxio_and_register(void *arg)
{
	struct child_ctx *ctx = arg;
	volatile uint32_t *rflags = (volatile uint32_t *)&ctx->rseq_area->flags;
	int ret;
	long sret;

	/* Step 1: SET(ENABLE) without rseq -> ENXIO */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	if (ret != -1 || errno != ENXIO) {
		ctx->fail_step = 1;
		ctx->fail_ret = ret;
		ctx->fail_errno = errno;
		return 1;
	}

	/* Step 2: SET(0) without rseq -> ENXIO */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    0UL, 0UL, 0UL);
	if (ret != -1 || errno != ENXIO) {
		ctx->fail_step = 2;
		ctx->fail_ret = ret;
		ctx->fail_errno = errno;
		return 2;
	}

	/* Step 3: GET without rseq -> 0 */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		ctx->fail_step = 3;
		ctx->fail_ret = ret;
		ctx->fail_errno = errno;
		return 3;
	}

	/* Step 4: Register fresh rseq area */
	errno = 0;
	sret = syscall(__NR_rseq, ctx->rseq_area, (uint32_t)ctx->rseq_len,
		       0, TEST_RSEQ_SIG);
	if (sret != 0) {
		ctx->fail_step = 4;
		ctx->fail_ret = (int)sret;
		ctx->fail_errno = errno;
		return 4;
	}

	/* Step 5: Verify AVAILABLE set and ENABLED clear after registration */
	ctx->observed_flags = *rflags;
	if ((ctx->observed_flags & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) == 0 ||
	    (ctx->observed_flags & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
		ctx->fail_step = 5;
		return 5;
	}

	/* Step 6: SET(ENABLE) on fresh rseq */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	if (ret != 0) {
		ctx->fail_step = 6;
		ctx->fail_ret = ret;
		ctx->fail_errno = errno;
		return 6;
	}

	/* Step 7: Verify both AVAILABLE and ENABLED set in rseq->flags */
	ctx->observed_flags = *rflags;
	if ((ctx->observed_flags & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) == 0 ||
	    (ctx->observed_flags & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) == 0) {
		ctx->fail_step = 7;
		return 7;
	}

	/* Step 8: GET returns PR_RSEQ_SLICE_EXT_ENABLE */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != PR_RSEQ_SLICE_EXT_ENABLE) {
		ctx->fail_step = 8;
		ctx->fail_ret = ret;
		ctx->fail_errno = errno;
		return 8;
	}

	/* Step 9: SET(0) disables slice extension */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		ctx->fail_step = 9;
		ctx->fail_ret = ret;
		ctx->fail_errno = errno;
		return 9;
	}

	/* Step 10: Verify AVAILABLE preserved and ENABLED cleared */
	ctx->observed_flags = *rflags;
	if ((ctx->observed_flags & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) == 0 ||
	    (ctx->observed_flags & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
		ctx->fail_step = 10;
		return 10;
	}

	/* Step 11: Unregister rseq */
	errno = 0;
	sret = syscall(__NR_rseq, ctx->rseq_area, (uint32_t)ctx->rseq_len,
		       RSEQ_FLAG_UNREGISTER, TEST_RSEQ_SIG);
	if (sret != 0) {
		ctx->fail_step = 11;
		ctx->fail_ret = (int)sret;
		ctx->fail_errno = errno;
		return 11;
	}

	/* Step 12: SET(ENABLE) after unregister -> ENXIO */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	if (ret != -1 || errno != ENXIO) {
		ctx->fail_step = 12;
		ctx->fail_ret = ret;
		ctx->fail_errno = errno;
		return 12;
	}

	return 0;
}

/* Child 2: Clearing RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE before enable triggers SIGSEGV */
static int child_corrupt_available_flag(void *arg)
{
	struct child_ctx *ctx = arg;
	volatile uint32_t *rflags = (volatile uint32_t *)&ctx->rseq_area->flags;

	if (syscall(__NR_rseq, ctx->rseq_area, (uint32_t)ctx->rseq_len,
		    0, TEST_RSEQ_SIG) != 0)
		return 20;

	*rflags &= ~(uint32_t)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE;

	prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
	      (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	return 21;
}

/* Child 3: Clearing RSEQ_CS_FLAG_SLICE_EXT_ENABLED while enabled triggers SIGSEGV */
static int child_corrupt_enabled_flag(void *arg)
{
	struct child_ctx *ctx = arg;
	volatile uint32_t *rflags = (volatile uint32_t *)&ctx->rseq_area->flags;

	if (syscall(__NR_rseq, ctx->rseq_area, (uint32_t)ctx->rseq_len,
		    0, TEST_RSEQ_SIG) != 0)
		return 30;

	if (prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		  (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL) != 0)
		return 31;

	*rflags &= ~(uint32_t)RSEQ_CS_FLAG_SLICE_EXT_ENABLED;

	prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
	      0UL, 0UL, 0UL);
	return 32;
}

static volatile sig_atomic_t g_saw_sigsegv;
static void on_sigsegv(int sig) { (void)sig; g_saw_sigsegv = 1; }

/* Child 4: Read-only rseq mapping causes put_user failure (EFAULT + SIGSEGV) */
static int child_readonly_rseq(void *arg)
{
	struct child_ctx *ctx = arg;
	struct sigaction sa;
	int r;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sigsegv;
	sigemptyset(&sa.sa_mask);
	g_saw_sigsegv = 0;
	if (sigaction(SIGSEGV, &sa, NULL) != 0)
		return 40;
	if (syscall(__NR_rseq, ctx->rseq_area, (uint32_t)ctx->rseq_len,
		    0, TEST_RSEQ_SIG) != 0)
		return 41;
	if (mprotect(ctx->rseq_area, 4096, PROT_READ) != 0)
		return 42;
	errno = 0;
	r = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		  (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	ctx->fail_ret = r;
	ctx->fail_errno = errno;
	if (r != -1 || errno != EFAULT || !g_saw_sigsegv)
		return 43;
	return 0;
}

/* Child 5: Legacy v1 rseq (len=32) returns literal -ENOTSUPP (524) */
static int child_v1_rseq(void *arg)
{
	struct child_ctx *ctx = arg;
	int r;
	if (syscall(__NR_rseq, ctx->rseq_area, 32U, 0, TEST_RSEQ_SIG) != 0)
		return 50;
	errno = 0;
	r = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		  (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	ctx->fail_ret = r;
	ctx->fail_errno = errno;
	if (r != -1 || errno != 524)
		return 51;
	return 0;
}

int main(void)
{
	int ret;
	int status;
	struct child_ctx ctx;

	/* 1. Initial GET on main thread (static glibc registers rseq) */
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		printf("FAIL: initial GET returned %d (errno=%d: %s)\n",
		       ret, errno, strerror(errno));
		return 1;
	}
	printf("PASS: initial PR_RSEQ_SLICE_EXTENSION_GET returned 0\n");

	/* 2. EINVAL tests */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    0x2UL, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		printf("FAIL: SET(0x2) expected EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: SET with invalid flag 0x2 failed with EINVAL\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)(PR_RSEQ_SLICE_EXT_ENABLE | 0x2), 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		printf("FAIL: SET(ENABLE|0x2) expected EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: SET with ENABLE|0x2 failed with EINVAL\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    ~(unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		printf("FAIL: SET(~ENABLE) expected EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: SET with ~ENABLE failed with EINVAL\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 1UL, 0UL);
	if (ret != -1 || errno != EINVAL) {
		printf("FAIL: SET with nonzero arg4 expected EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: SET with nonzero arg4 failed with EINVAL\n");

	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 1UL);
	if (ret != -1 || errno != EINVAL) {
		printf("FAIL: SET with nonzero arg5 expected EINVAL, got ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: SET with nonzero arg5 failed with EINVAL\n");

	/* 3. Enable, idempotency, disable, idempotency on main thread */
	errno = 0;
	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	if (ret != 0) {
		printf("FAIL: SET(ENABLE) on main thread failed: ret=%d errno=%d (%s)\n",
		       ret, errno, strerror(errno));
		return 1;
	}
	printf("PASS: SET(ENABLE) succeeded on main thread\n");

	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != PR_RSEQ_SLICE_EXT_ENABLE) {
		printf("FAIL: GET after enable returned %d (expected %d)\n",
		       ret, PR_RSEQ_SLICE_EXT_ENABLE);
		return 1;
	}
	printf("PASS: GET returned PR_RSEQ_SLICE_EXT_ENABLE after enable\n");

	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE, 0UL, 0UL);
	if (ret != 0) {
		printf("FAIL: idempotent SET(ENABLE) failed: ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: idempotent SET(ENABLE) succeeded\n");

	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		printf("FAIL: SET(0) on main thread failed: ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: SET(0) disabled slice extension on main thread\n");

	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_GET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		printf("FAIL: GET after disable returned %d\n", ret);
		return 1;
	}
	printf("PASS: GET returned 0 after disable\n");

	ret = prctl(PR_RSEQ_SLICE_EXTENSION, PR_RSEQ_SLICE_EXTENSION_SET,
		    0UL, 0UL, 0UL);
	if (ret != 0) {
		printf("FAIL: idempotent SET(0) failed: ret=%d errno=%d\n", ret, errno);
		return 1;
	}
	printf("PASS: idempotent SET(0) succeeded\n");

	/* 4. ENXIO without rseq, custom rseq registration, and rseq->flags checks */
	if (run_cloned(child_enxio_and_register, &ctx, &status) < 0)
		return 1;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("FAIL: child_enxio_and_register status=0x%x step=%d ret=%d errno=%d (%s) flags=0x%x\n",
		       status, ctx.fail_step, ctx.fail_ret, ctx.fail_errno,
		       strerror(ctx.fail_errno), ctx.observed_flags);
		return 1;
	}
	printf("PASS: ENXIO without rseq, fresh rseq registration, rseq->flags updates, and post-unregister ENXIO verified\n");

	/* 5. Corrupted RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE -> SIGSEGV */
	if (run_cloned(child_corrupt_available_flag, &ctx, &status) < 0)
		return 1;
	if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
		printf("FAIL: child_corrupt_available_flag expected SIGSEGV, got status=0x%x\n", status);
		return 1;
	}
	printf("PASS: missing RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE triggered SIGSEGV\n");

	/* 6. Corrupted RSEQ_CS_FLAG_SLICE_EXT_ENABLED while enabled -> SIGSEGV */
	if (run_cloned(child_corrupt_enabled_flag, &ctx, &status) < 0)
		return 1;
	if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
		printf("FAIL: child_corrupt_enabled_flag expected SIGSEGV, got status=0x%x\n", status);
		return 1;
	}
	printf("PASS: missing RSEQ_CS_FLAG_SLICE_EXT_ENABLED on disable triggered SIGSEGV\n");

	/* 7. Read-only rseq mapping -> put_user fault -> EFAULT + SIGSEGV */
	if (run_cloned(child_readonly_rseq, &ctx, &status) < 0)
		return 1;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("FAIL: child_readonly_rseq status=0x%x ret=%d errno=%d\n", status, ctx.fail_ret, ctx.fail_errno);
		return 1;
	}
	printf("PASS: read-only rseq mapping returned EFAULT and delivered SIGSEGV\n");

	/* 8. Legacy v1 rseq (len=32) -> ENOTSUPP (524) */
	if (run_cloned(child_v1_rseq, &ctx, &status) < 0)
		return 1;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("FAIL: child_v1_rseq status=0x%x ret=%d errno=%d\n", status, ctx.fail_ret, ctx.fail_errno);
		return 1;
	}
	printf("PASS: legacy v1 rseq SET returned ENOTSUPP (errno=524)\n");

	return 0;
}
