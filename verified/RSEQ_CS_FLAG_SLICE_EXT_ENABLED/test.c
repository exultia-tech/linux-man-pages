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

struct child_ctx {
	struct rseq *rs;
	void *prot_none_page;
	uint32_t rseq_len;

	long einval_flags_ret;
	int einval_flags_err;

	long einval_align_ret;
	int einval_align_err;

	long efault_ret;
	int efault_err;

	long reg0_ret;
	int reg0_err;
	uint32_t flags_reg0;
	uint32_t slice_ctrl_reg0;

	long prctl_get0_ret;
	int prctl_get0_err;

	long prctl_en_ret;
	int prctl_en_err;
	uint32_t flags_after_en;

	long prctl_get1_ret;
	int prctl_get1_err;

	long prctl_dis_ret;
	int prctl_dis_err;
	uint32_t flags_after_dis;

	long prctl_get2_ret;
	int prctl_get2_err;

	long unreg1_ret;
	int unreg1_err;

	long reg_defon_ret;
	int reg_defon_err;
	uint32_t flags_defon;

	long prctl_get_defon_ret;
	int prctl_get_defon_err;

	long unreg2_ret;
	int unreg2_err;
};

static uint32_t read_u32_volatile(const volatile __u32 *p)
{
	return (uint32_t)*p;
}

static int child_fn(void *arg)
{
	struct child_ctx *ctx = (struct child_ctx *)arg;
	const uint32_t sig = 0x53053053U;

	errno = 0;
	ctx->einval_flags_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len,
					RSEQ_FLAG_UNREGISTER | (1 << 30), sig);
	ctx->einval_flags_err = errno;

	errno = 0;
	ctx->einval_align_ret = syscall(SYS_rseq, (char *)ctx->rs + 1,
					ctx->rseq_len, 0, sig);
	ctx->einval_align_err = errno;

	errno = 0;
	ctx->efault_ret = syscall(SYS_rseq, ctx->prot_none_page,
				  ctx->rseq_len, 0, sig);
	ctx->efault_err = errno;

	errno = 0;
	ctx->reg0_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len, 0, sig);
	ctx->reg0_err = errno;
	if (ctx->reg0_ret != 0)
		return 0;

	ctx->flags_reg0 = read_u32_volatile(&ctx->rs->flags);
	ctx->slice_ctrl_reg0 = read_u32_volatile(&ctx->rs->slice_ctrl.all);

	errno = 0;
	ctx->prctl_get0_ret = syscall(SYS_prctl, PR_RSEQ_SLICE_EXTENSION,
				      PR_RSEQ_SLICE_EXTENSION_GET,
				      0UL, 0UL, 0UL);
	ctx->prctl_get0_err = errno;

	errno = 0;
	ctx->prctl_en_ret = syscall(SYS_prctl, PR_RSEQ_SLICE_EXTENSION,
				    PR_RSEQ_SLICE_EXTENSION_SET,
				    (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE,
				    0UL, 0UL);
	ctx->prctl_en_err = errno;
	ctx->flags_after_en = read_u32_volatile(&ctx->rs->flags);

	if (ctx->flags_reg0 & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) {
		errno = 0;
		ctx->prctl_get1_ret = syscall(SYS_prctl, PR_RSEQ_SLICE_EXTENSION,
					      PR_RSEQ_SLICE_EXTENSION_GET,
					      0UL, 0UL, 0UL);
		ctx->prctl_get1_err = errno;

		errno = 0;
		ctx->prctl_dis_ret = syscall(SYS_prctl, PR_RSEQ_SLICE_EXTENSION,
					     PR_RSEQ_SLICE_EXTENSION_SET,
					     0UL, 0UL, 0UL);
		ctx->prctl_dis_err = errno;
		ctx->flags_after_dis = read_u32_volatile(&ctx->rs->flags);

		errno = 0;
		ctx->prctl_get2_ret = syscall(SYS_prctl, PR_RSEQ_SLICE_EXTENSION,
					      PR_RSEQ_SLICE_EXTENSION_GET,
					      0UL, 0UL, 0UL);
		ctx->prctl_get2_err = errno;

		errno = 0;
		ctx->unreg1_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len,
					  RSEQ_FLAG_UNREGISTER, sig);
		ctx->unreg1_err = errno;

		if (ctx->unreg1_ret == 0) {
			errno = 0;
			ctx->reg_defon_ret =
				syscall(SYS_rseq, ctx->rs, ctx->rseq_len,
					RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, sig);
			ctx->reg_defon_err = errno;
			if (ctx->reg_defon_ret == 0) {
				ctx->flags_defon =
					read_u32_volatile(&ctx->rs->flags);

				errno = 0;
				ctx->prctl_get_defon_ret =
					syscall(SYS_prctl,
						PR_RSEQ_SLICE_EXTENSION,
						PR_RSEQ_SLICE_EXTENSION_GET,
						0UL, 0UL, 0UL);
				ctx->prctl_get_defon_err = errno;

				errno = 0;
				ctx->unreg2_ret =
					syscall(SYS_rseq, ctx->rs,
						ctx->rseq_len,
						RSEQ_FLAG_UNREGISTER, sig);
				ctx->unreg2_err = errno;
			}
		}
	} else {
		errno = 0;
		ctx->unreg1_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len,
					  RSEQ_FLAG_UNREGISTER, sig);
		ctx->unreg1_err = errno;
	}

	return 0;
}

int main(void)
{
	const size_t stack_sz = 65536;
	long page_sz_l;
	size_t page_sz;
	unsigned long aux_feat;
	unsigned long aux_align;
	size_t align;
	size_t rseq_len;
	size_t map_sz;
	void *rs_page = MAP_FAILED;
	void *bad_page = MAP_FAILED;
	void *child_stack = MAP_FAILED;
	struct child_ctx ctx;
	pid_t pid;
	int status = 0;

	if (RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT != 5 ||
	    RSEQ_CS_FLAG_SLICE_EXT_ENABLED != (1U << 5) ||
	    RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT != 4 ||
	    RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE != (1U << 4)) {
		fprintf(stderr, "FAIL: unexpected slice extension flag constants\n");
		return EXIT_FAILURE;
	}
	printf("PASS: RSEQ_CS_FLAG_SLICE_EXT_ENABLED bit=%u mask=0x%x verified\n",
	       RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT,
	       RSEQ_CS_FLAG_SLICE_EXT_ENABLED);

	page_sz_l = sysconf(_SC_PAGESIZE);
	page_sz = (page_sz_l > 0) ? (size_t)page_sz_l : 4096U;

	aux_feat = getauxval(AT_RSEQ_FEATURE_SIZE);
	aux_align = getauxval(AT_RSEQ_ALIGN);
	align = (aux_align > 32UL) ? (size_t)aux_align : 32U;

	rseq_len = sizeof(struct rseq);
	if (aux_feat > rseq_len)
		rseq_len = (size_t)aux_feat;
	if (rseq_len <= 32U)
		rseq_len = 64U;
	if ((align & (align - 1U)) == 0U)
		rseq_len = (rseq_len + align - 1U) & ~(align - 1U);

	map_sz = ((rseq_len + page_sz - 1U) / page_sz) * page_sz;

	rs_page = mmap(NULL, map_sz, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	bad_page = mmap(NULL, map_sz, PROT_NONE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	child_stack = mmap(NULL, stack_sz, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (rs_page == MAP_FAILED || bad_page == MAP_FAILED ||
	    child_stack == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap failed: %s\n", strerror(errno));
		if (rs_page != MAP_FAILED)
			munmap(rs_page, map_sz);
		if (bad_page != MAP_FAILED)
			munmap(bad_page, map_sz);
		if (child_stack != MAP_FAILED)
			munmap(child_stack, stack_sz);
		return EXIT_FAILURE;
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.rs = (struct rseq *)rs_page;
	ctx.prot_none_page = bad_page;
	ctx.rseq_len = (uint32_t)rseq_len;

	fflush(stdout);
	/* Use CLONE_VM so the child starts without glibc's inherited rseq area. */
	pid = clone(child_fn, (char *)child_stack + stack_sz,
		    CLONE_VM | CLONE_VFORK | SIGCHLD, &ctx);
	if (pid < 0) {
		fprintf(stderr, "FAIL: clone failed: %s\n", strerror(errno));
		munmap(rs_page, map_sz);
		munmap(bad_page, map_sz);
		munmap(child_stack, stack_sz);
		return EXIT_FAILURE;
	}

	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child waitpid/exit failed (status=0x%x)\n",
			status);
		munmap(rs_page, map_sz);
		munmap(bad_page, map_sz);
		munmap(child_stack, stack_sz);
		return EXIT_FAILURE;
	}

	munmap(rs_page, map_sz);
	munmap(bad_page, map_sz);
	munmap(child_stack, stack_sz);

	if (ctx.einval_flags_ret != -1 || ctx.einval_flags_err != EINVAL) {
		fprintf(stderr,
			"FAIL: invalid flags expected EINVAL, got ret=%ld errno=%d\n",
			ctx.einval_flags_ret, ctx.einval_flags_err);
		return EXIT_FAILURE;
	}
	printf("PASS: rseq invalid flags returned EINVAL\n");

	if (ctx.einval_align_ret != -1 || ctx.einval_align_err != EINVAL) {
		fprintf(stderr,
			"FAIL: misaligned pointer expected EINVAL, got ret=%ld errno=%d\n",
			ctx.einval_align_ret, ctx.einval_align_err);
		return EXIT_FAILURE;
	}
	printf("PASS: rseq misaligned pointer returned EINVAL\n");

	if (ctx.efault_ret != -1 || ctx.efault_err != EFAULT) {
		fprintf(stderr,
			"FAIL: PROT_NONE pointer expected EFAULT, got ret=%ld errno=%d\n",
			ctx.efault_ret, ctx.efault_err);
		return EXIT_FAILURE;
	}
	printf("PASS: rseq unwritable pointer returned EFAULT\n");

	if (ctx.reg0_ret != 0) {
		fprintf(stderr,
			"FAIL: rseq v2 registration (len=%u) failed: ret=%ld errno=%d\n",
			ctx.rseq_len, ctx.reg0_ret, ctx.reg0_err);
		return EXIT_FAILURE;
	}
	if (ctx.slice_ctrl_reg0 != 0U) {
		fprintf(stderr,
			"FAIL: rseq registration did not zero slice_ctrl (0x%x)\n",
			ctx.slice_ctrl_reg0);
		return EXIT_FAILURE;
	}
	if ((ctx.flags_reg0 & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0U) {
		fprintf(stderr,
			"FAIL: RSEQ_CS_FLAG_SLICE_EXT_ENABLED unexpectedly set on flags=0 registration (0x%x)\n",
			ctx.flags_reg0);
		return EXIT_FAILURE;
	}
	printf("PASS: rseq v2 registration (len=%u) zeroed slice_ctrl and left RSEQ_CS_FLAG_SLICE_EXT_ENABLED clear (flags=0x%x)\n",
	       ctx.rseq_len, ctx.flags_reg0);

	if (ctx.flags_reg0 & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) {
		if (ctx.prctl_get0_ret != 0) {
			fprintf(stderr,
				"FAIL: initial PR_RSEQ_SLICE_EXTENSION_GET expected 0, got %ld errno=%d\n",
				ctx.prctl_get0_ret, ctx.prctl_get0_err);
			return EXIT_FAILURE;
		}
		if (ctx.prctl_en_ret != 0 ||
		    (ctx.flags_after_en & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) == 0U ||
		    (ctx.flags_after_en & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) == 0U ||
		    ctx.prctl_get1_ret != PR_RSEQ_SLICE_EXT_ENABLE) {
			fprintf(stderr,
				"FAIL: enable failed: ret=%ld err=%d flags=0x%x get=%ld\n",
				ctx.prctl_en_ret, ctx.prctl_en_err,
				ctx.flags_after_en, ctx.prctl_get1_ret);
			return EXIT_FAILURE;
		}
		printf("PASS: prctl enable set RSEQ_CS_FLAG_SLICE_EXT_ENABLED in rseq->flags (0x%x)\n",
		       ctx.flags_after_en);

		if (ctx.prctl_dis_ret != 0 ||
		    (ctx.flags_after_dis & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0U ||
		    (ctx.flags_after_dis & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) == 0U ||
		    ctx.prctl_get2_ret != 0) {
			fprintf(stderr,
				"FAIL: disable failed: ret=%ld err=%d flags=0x%x get=%ld\n",
				ctx.prctl_dis_ret, ctx.prctl_dis_err,
				ctx.flags_after_dis, ctx.prctl_get2_ret);
			return EXIT_FAILURE;
		}
		printf("PASS: prctl disable cleared RSEQ_CS_FLAG_SLICE_EXT_ENABLED in rseq->flags (0x%x)\n",
		       ctx.flags_after_dis);

		if (ctx.unreg1_ret != 0) {
			fprintf(stderr, "FAIL: first unregister failed: ret=%ld err=%d\n",
				ctx.unreg1_ret, ctx.unreg1_err);
			return EXIT_FAILURE;
		}

		if (ctx.reg_defon_ret != 0 ||
		    (ctx.flags_defon & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) == 0U ||
		    (ctx.flags_defon & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) == 0U ||
		    ctx.prctl_get_defon_ret != PR_RSEQ_SLICE_EXT_ENABLE ||
		    ctx.unreg2_ret != 0) {
			fprintf(stderr,
				"FAIL: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON failed: ret=%ld err=%d flags=0x%x get=%ld unreg=%ld\n",
				ctx.reg_defon_ret, ctx.reg_defon_err,
				ctx.flags_defon, ctx.prctl_get_defon_ret,
				ctx.unreg2_ret);
			return EXIT_FAILURE;
		}
		printf("PASS: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON set RSEQ_CS_FLAG_SLICE_EXT_ENABLED on registration (0x%x)\n",
		       ctx.flags_defon);
	} else {
		if (ctx.prctl_en_ret != -1 ||
		    (ctx.prctl_en_err != EINVAL && ctx.prctl_en_err != 524) ||
		    (ctx.flags_after_en & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0U ||
		    ctx.unreg1_ret != 0) {
			fprintf(stderr,
				"FAIL: disabled slice ext path unexpected: ret=%ld err=%d flags=0x%x unreg=%ld\n",
				ctx.prctl_en_ret, ctx.prctl_en_err,
				ctx.flags_after_en, ctx.unreg1_ret);
			return EXIT_FAILURE;
		}
		printf("PASS: kernel slice extension off; RSEQ_CS_FLAG_SLICE_EXT_ENABLED remained clear (0x%x) and prctl returned errno=%d\n",
		       ctx.flags_after_en, ctx.prctl_en_err);
	}

	return EXIT_SUCCESS;
}
