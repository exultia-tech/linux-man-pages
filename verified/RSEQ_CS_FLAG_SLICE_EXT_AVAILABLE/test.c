// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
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

struct test_ctx {
	void *rseq_buf;
	void *ro_page;
	uint32_t v2_len;

	long einval_flags_ret;
	int einval_flags_err;

	long einval_align_ret;
	int einval_align_err;

	long efault_ret;
	int efault_err;

	long v1_reg_ret;
	int v1_reg_err;
	uint32_t v1_flags;
	long v1_unreg_ret;
	int v1_unreg_err;

	long v2_reg_ret;
	int v2_reg_err;
	uint32_t v2_flags;
	uint32_t v2_slice_ctrl;
	uint32_t v2_cpu_id;

	long prctl_get0_ret;
	int prctl_get0_err;
	long prctl_en_ret;
	int prctl_en_err;
	uint32_t v2_flags_after_en;
	long prctl_get1_ret;
	int prctl_get1_err;
	long prctl_dis_ret;
	int prctl_dis_err;
	uint32_t v2_flags_after_dis;
	long prctl_get2_ret;
	int prctl_get2_err;

	long v2_unreg_ret;
	int v2_unreg_err;

	long def_reg_ret;
	int def_reg_err;
	uint32_t def_flags;
	uint32_t def_slice_ctrl;
	long def_unreg_ret;
	int def_unreg_err;
};

static int
child_fn(void *arg)
{
	struct test_ctx *ctx = arg;
	struct rseq *rs = ctx->rseq_buf;

	/* Negative test 1: EINVAL on invalid flags combination */
	errno = 0;
	ctx->einval_flags_ret = syscall(__NR_rseq, rs, ctx->v2_len,
					RSEQ_FLAG_UNREGISTER |
					RSEQ_FLAG_SLICE_EXT_DEFAULT_ON,
					TEST_RSEQ_SIG);
	ctx->einval_flags_err = errno;

	/* Negative test 2: EINVAL on misaligned rseq pointer */
	errno = 0;
	ctx->einval_align_ret = syscall(__NR_rseq, (char *)rs + 1, ctx->v2_len,
					0, TEST_RSEQ_SIG);
	ctx->einval_align_err = errno;

	/* Negative test 3: EFAULT on unwritable PROT_READ page */
	errno = 0;
	ctx->efault_ret = syscall(__NR_rseq, ctx->ro_page, ctx->v2_len,
				  0, TEST_RSEQ_SIG);
	ctx->efault_err = errno;

	/* Legacy v1 registration (len=32): AVAILABLE must stay clear */
	__atomic_store_n(&rs->flags, 0xdeadbeefU, __ATOMIC_RELAXED);
	errno = 0;
	ctx->v1_reg_ret = syscall(__NR_rseq, rs, (uint32_t)32, 0,
				  TEST_RSEQ_SIG);
	ctx->v1_reg_err = errno;
	if (ctx->v1_reg_ret == 0) {
		ctx->v1_flags = __atomic_load_n(&rs->flags, __ATOMIC_RELAXED);
		errno = 0;
		ctx->v1_unreg_ret = syscall(__NR_rseq, rs, (uint32_t)32,
					    RSEQ_FLAG_UNREGISTER,
					    TEST_RSEQ_SIG);
		ctx->v1_unreg_err = errno;
	}

	/* Positive test 1: v2 registration (flags=0) sets AVAILABLE */
	if (ctx->v1_reg_ret == 0 && ctx->v1_unreg_ret == 0) {
		__atomic_store_n(&rs->flags, 0xdeadbeefU, __ATOMIC_RELAXED);
		__atomic_store_n(&rs->slice_ctrl.all, 0x12345678U,
				 __ATOMIC_RELAXED);
		errno = 0;
		ctx->v2_reg_ret = syscall(__NR_rseq, rs, ctx->v2_len, 0,
					  TEST_RSEQ_SIG);
		ctx->v2_reg_err = errno;
		if (ctx->v2_reg_ret == 0) {
			ctx->v2_flags = __atomic_load_n(&rs->flags,
							__ATOMIC_RELAXED);
			ctx->v2_slice_ctrl = __atomic_load_n(&rs->slice_ctrl.all,
							     __ATOMIC_RELAXED);
			ctx->v2_cpu_id = __atomic_load_n(&rs->cpu_id,
							 __ATOMIC_RELAXED);

			errno = 0;
			ctx->prctl_get0_ret = syscall(__NR_prctl,
						      PR_RSEQ_SLICE_EXTENSION,
						      PR_RSEQ_SLICE_EXTENSION_GET,
						      0UL, 0UL, 0UL);
			ctx->prctl_get0_err = errno;

			errno = 0;
			ctx->prctl_en_ret = syscall(__NR_prctl,
						    PR_RSEQ_SLICE_EXTENSION,
						    PR_RSEQ_SLICE_EXTENSION_SET,
						    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
						    0UL, 0UL);
			ctx->prctl_en_err = errno;
			ctx->v2_flags_after_en = __atomic_load_n(&rs->flags,
								 __ATOMIC_RELAXED);

			errno = 0;
			ctx->prctl_get1_ret = syscall(__NR_prctl,
						      PR_RSEQ_SLICE_EXTENSION,
						      PR_RSEQ_SLICE_EXTENSION_GET,
						      0UL, 0UL, 0UL);
			ctx->prctl_get1_err = errno;

			errno = 0;
			ctx->prctl_dis_ret = syscall(__NR_prctl,
						     PR_RSEQ_SLICE_EXTENSION,
						     PR_RSEQ_SLICE_EXTENSION_SET,
						     0UL, 0UL, 0UL);
			ctx->prctl_dis_err = errno;
			ctx->v2_flags_after_dis = __atomic_load_n(&rs->flags,
								  __ATOMIC_RELAXED);

			errno = 0;
			ctx->prctl_get2_ret = syscall(__NR_prctl,
						      PR_RSEQ_SLICE_EXTENSION,
						      PR_RSEQ_SLICE_EXTENSION_GET,
						      0UL, 0UL, 0UL);
			ctx->prctl_get2_err = errno;

			errno = 0;
			ctx->v2_unreg_ret = syscall(__NR_rseq, rs, ctx->v2_len,
						    RSEQ_FLAG_UNREGISTER,
						    TEST_RSEQ_SIG);
			ctx->v2_unreg_err = errno;
		}
	}

	/* Positive test 2: v2 registration with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON */
	if (ctx->v2_reg_ret == 0 && ctx->v2_unreg_ret == 0) {
		__atomic_store_n(&rs->flags, 0U, __ATOMIC_RELAXED);
		__atomic_store_n(&rs->slice_ctrl.all, 0xabcdef01U,
				 __ATOMIC_RELAXED);
		errno = 0;
		ctx->def_reg_ret = syscall(__NR_rseq, rs, ctx->v2_len,
					   RSEQ_FLAG_SLICE_EXT_DEFAULT_ON,
					   TEST_RSEQ_SIG);
		ctx->def_reg_err = errno;
		if (ctx->def_reg_ret == 0) {
			ctx->def_flags = __atomic_load_n(&rs->flags,
							 __ATOMIC_RELAXED);
			ctx->def_slice_ctrl = __atomic_load_n(&rs->slice_ctrl.all,
							      __ATOMIC_RELAXED);
			errno = 0;
			ctx->def_unreg_ret = syscall(__NR_rseq, rs, ctx->v2_len,
						     RSEQ_FLAG_UNREGISTER,
						     TEST_RSEQ_SIG);
			ctx->def_unreg_err = errno;
		}
	}

	return 0;
}

int
main(void)
{
	void *stack = MAP_FAILED;
	void *rseq_buf = MAP_FAILED;
	void *ro_page = MAP_FAILED;
	struct test_ctx ctx;
	unsigned long feat_sz;
	unsigned long align;
	size_t min_len;
	size_t v2_len = 64;
	pid_t pid, w;
	int status = 0;
	int rc = 1;

	if ((unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT != 4U ||
	    (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE != (1U << 4) ||
	    (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT != 5U ||
	    (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_ENABLED != (1U << 5)) {
		fprintf(stderr, "FAIL: unexpected slice extension flag constants\n");
		return 1;
	}
	printf("PASS: constants RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT=%u RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE=0x%x\n",
	       (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT,
	       (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE);

	feat_sz = getauxval(AT_RSEQ_FEATURE_SIZE);
	align = getauxval(AT_RSEQ_ALIGN);
	min_len = sizeof(struct rseq);
	if (feat_sz > min_len)
		min_len = (size_t)feat_sz;
	if (align > min_len)
		min_len = (size_t)align;
	while (v2_len < min_len && v2_len < 4096)
		v2_len <<= 1;

	stack = mmap(NULL, CHILD_STACK_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	if (stack == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap stack: %s\n", strerror(errno));
		goto cleanup;
	}

	rseq_buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (rseq_buf == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap rseq_buf: %s\n", strerror(errno));
		goto cleanup;
	}

	ro_page = mmap(NULL, 4096, PROT_READ,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ro_page == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap ro_page: %s\n", strerror(errno));
		goto cleanup;
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.rseq_buf = rseq_buf;
	ctx.ro_page = ro_page;
	ctx.v2_len = (uint32_t)v2_len;
	ctx.v1_reg_ret = -1;
	ctx.v1_unreg_ret = -1;
	ctx.v2_reg_ret = -1;
	ctx.v2_unreg_ret = -1;
	ctx.def_reg_ret = -1;
	ctx.def_unreg_ret = -1;

	/*
	 * Static glibc registers rseq on the main thread at startup. Use
	 * clone(CLONE_VM | SIGCHLD) so the child starts with an unregistered
	 * rseq state per kernel rseq_fork().
	 */
	pid = clone(child_fn, (char *)stack + CHILD_STACK_SIZE,
		    CLONE_VM | SIGCHLD, &ctx);
	if (pid < 0) {
		fprintf(stderr, "FAIL: clone: %s\n", strerror(errno));
		goto cleanup;
	}

	do {
		w = waitpid(pid, &status, 0);
	} while (w == -1 && errno == EINTR);
	if (w != pid) {
		fprintf(stderr, "FAIL: waitpid: %s\n", strerror(errno));
		goto cleanup;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n",
			(unsigned int)status);
		goto cleanup;
	}

	if (ctx.einval_flags_ret != -1 || ctx.einval_flags_err != EINVAL) {
		fprintf(stderr, "FAIL: invalid flags expected -1/EINVAL, got %ld/%d (%s)\n",
			ctx.einval_flags_ret, ctx.einval_flags_err,
			strerror(ctx.einval_flags_err));
		goto cleanup;
	}
	printf("PASS: EINVAL returned for invalid rseq flags combination\n");

	if (ctx.einval_align_ret != -1 || ctx.einval_align_err != EINVAL) {
		fprintf(stderr, "FAIL: misaligned rseq expected -1/EINVAL, got %ld/%d (%s)\n",
			ctx.einval_align_ret, ctx.einval_align_err,
			strerror(ctx.einval_align_err));
		goto cleanup;
	}
	printf("PASS: EINVAL returned for misaligned rseq pointer\n");

	if (ctx.efault_ret != -1 || ctx.efault_err != EFAULT) {
		fprintf(stderr, "FAIL: unwritable rseq expected -1/EFAULT, got %ld/%d (%s)\n",
			ctx.efault_ret, ctx.efault_err,
			strerror(ctx.efault_err));
		goto cleanup;
	}
	printf("PASS: EFAULT returned for unwritable PROT_READ rseq area\n");

	if (ctx.v1_reg_ret != 0) {
		fprintf(stderr, "FAIL: v1 rseq register failed: %ld/%d (%s)\n",
			ctx.v1_reg_ret, ctx.v1_reg_err,
			strerror(ctx.v1_reg_err));
		goto cleanup;
	}
	if ((ctx.v1_flags & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) != 0) {
		fprintf(stderr, "FAIL: v1 rseq unexpectedly set RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE (flags=0x%x)\n",
			(unsigned int)ctx.v1_flags);
		goto cleanup;
	}
	if (ctx.v1_unreg_ret != 0) {
		fprintf(stderr, "FAIL: v1 rseq unregister failed: %ld/%d (%s)\n",
			ctx.v1_unreg_ret, ctx.v1_unreg_err,
			strerror(ctx.v1_unreg_err));
		goto cleanup;
	}
	printf("PASS: v1 rseq registration (len=32) left RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE clear (flags=0x%x)\n",
	       (unsigned int)ctx.v1_flags);

	if (ctx.v2_reg_ret != 0) {
		fprintf(stderr, "FAIL: v2 rseq register (len=%u) failed: %ld/%d (%s)\n",
			(unsigned int)ctx.v2_len, ctx.v2_reg_ret,
			ctx.v2_reg_err, strerror(ctx.v2_reg_err));
		goto cleanup;
	}
	if ((ctx.v2_flags & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) !=
	    RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE ||
	    (ctx.v2_flags & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
		fprintf(stderr, "FAIL: v2 rseq flags=0x%x expected AVAILABLE set and ENABLED clear\n",
			(unsigned int)ctx.v2_flags);
		goto cleanup;
	}
	if (ctx.v2_slice_ctrl != 0) {
		fprintf(stderr, "FAIL: v2 rseq did not zero slice_ctrl (got 0x%x)\n",
			(unsigned int)ctx.v2_slice_ctrl);
		goto cleanup;
	}
	if (ctx.v2_cpu_id == (uint32_t)RSEQ_CPU_ID_UNINITIALIZED ||
	    ctx.v2_cpu_id == (uint32_t)RSEQ_CPU_ID_REGISTRATION_FAILED) {
		fprintf(stderr, "FAIL: v2 rseq did not initialize cpu_id (%d)\n",
			(int)ctx.v2_cpu_id);
		goto cleanup;
	}
	printf("PASS: v2 rseq registration (len=%u) set RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE (flags=0x%x, slice_ctrl=0, cpu_id=%u)\n",
	       (unsigned int)ctx.v2_len, (unsigned int)ctx.v2_flags,
	       (unsigned int)ctx.v2_cpu_id);

	if (ctx.prctl_get0_ret != 0 || ctx.prctl_en_ret != 0 ||
	    ctx.prctl_get1_ret != PR_RSEQ_SLICE_EXT_ENABLE ||
	    ctx.prctl_dis_ret != 0 || ctx.prctl_get2_ret != 0) {
		fprintf(stderr, "FAIL: prctl PR_RSEQ_SLICE_EXTENSION sequence failed (get0=%ld/%d en=%ld/%d get1=%ld/%d dis=%ld/%d get2=%ld/%d)\n",
			ctx.prctl_get0_ret, ctx.prctl_get0_err,
			ctx.prctl_en_ret, ctx.prctl_en_err,
			ctx.prctl_get1_ret, ctx.prctl_get1_err,
			ctx.prctl_dis_ret, ctx.prctl_dis_err,
			ctx.prctl_get2_ret, ctx.prctl_get2_err);
		goto cleanup;
	}
	if ((ctx.v2_flags_after_en &
	     (RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE | RSEQ_CS_FLAG_SLICE_EXT_ENABLED)) !=
	    (RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE | RSEQ_CS_FLAG_SLICE_EXT_ENABLED)) {
		fprintf(stderr, "FAIL: after prctl enable expected AVAILABLE|ENABLED, got flags=0x%x\n",
			(unsigned int)ctx.v2_flags_after_en);
		goto cleanup;
	}
	if ((ctx.v2_flags_after_dis & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) !=
	    RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE ||
	    (ctx.v2_flags_after_dis & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
		fprintf(stderr, "FAIL: after prctl disable expected AVAILABLE only, got flags=0x%x\n",
			(unsigned int)ctx.v2_flags_after_dis);
		goto cleanup;
	}
	if (ctx.v2_unreg_ret != 0) {
		fprintf(stderr, "FAIL: v2 rseq unregister failed: %ld/%d (%s)\n",
			ctx.v2_unreg_ret, ctx.v2_unreg_err,
			strerror(ctx.v2_unreg_err));
		goto cleanup;
	}
	printf("PASS: prctl PR_RSEQ_SLICE_EXTENSION toggled RSEQ_CS_FLAG_SLICE_EXT_ENABLED while preserving RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE\n");

	if (ctx.def_reg_ret != 0) {
		fprintf(stderr, "FAIL: v2 rseq register with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON failed: %ld/%d (%s)\n",
			ctx.def_reg_ret, ctx.def_reg_err,
			strerror(ctx.def_reg_err));
		goto cleanup;
	}
	if ((ctx.def_flags &
	     (RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE | RSEQ_CS_FLAG_SLICE_EXT_ENABLED)) !=
	    (RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE | RSEQ_CS_FLAG_SLICE_EXT_ENABLED) ||
	    ctx.def_slice_ctrl != 0) {
		fprintf(stderr, "FAIL: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON got flags=0x%x slice_ctrl=0x%x\n",
			(unsigned int)ctx.def_flags,
			(unsigned int)ctx.def_slice_ctrl);
		goto cleanup;
	}
	if (ctx.def_unreg_ret != 0) {
		fprintf(stderr, "FAIL: default-on rseq unregister failed: %ld/%d (%s)\n",
			ctx.def_unreg_ret, ctx.def_unreg_err,
			strerror(ctx.def_unreg_err));
		goto cleanup;
	}
	printf("PASS: v2 rseq registration with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON set RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE | RSEQ_CS_FLAG_SLICE_EXT_ENABLED (flags=0x%x)\n",
	       (unsigned int)ctx.def_flags);

	rc = 0;

cleanup:
	if (ro_page != MAP_FAILED)
		munmap(ro_page, 4096);
	if (rseq_buf != MAP_FAILED)
		munmap(rseq_buf, 4096);
	if (stack != MAP_FAILED)
		munmap(stack, CHILD_STACK_SIZE);
	return rc;
}
