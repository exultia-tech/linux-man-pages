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

#define TEST_RSEQ_SIG 0x53053053U
#define CHILD_STACK_SIZE (64 * 1024)

struct test_ctx {
    struct rseq *rs;
    void *noaccess_page;
    uint32_t rseq_len;

    long reg_off_ret;
    int reg_off_err;
    uint32_t flags_off;
    long pr_off_ret;
    int pr_off_err;
    long unreg_off_ret;
    int unreg_off_err;

    long reg_on_ret;
    int reg_on_err;
    uint32_t flags_on;
    uint32_t slice_ctrl_on;
    long pr_on_ret;
    int pr_on_err;
    long unreg_on_ret;
    int unreg_on_err;

    long reg_v1_ret;
    int reg_v1_err;
    uint32_t flags_v1;
    long unreg_v1_ret;
    int unreg_v1_err;

    long einval_unreg_combo_ret;
    int einval_unreg_combo_err;
    long einval_bad_flag_ret;
    int einval_bad_flag_err;
    long einval_misaligned_ret;
    int einval_misaligned_err;
    long einval_short_len_ret;
    int einval_short_len_err;
    long efault_ret;
    int efault_err;
};

static int
child_fn(void *arg)
{
    struct test_ctx *ctx = (struct test_ctx *)arg;

    /* 1. Baseline extended registration with flags = 0 */
    memset(ctx->rs, 0, ctx->rseq_len);
    errno = 0;
    ctx->reg_off_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len, 0,
                               TEST_RSEQ_SIG);
    ctx->reg_off_err = errno;
    if (ctx->reg_off_ret == 0) {
        ctx->flags_off = ctx->rs->flags;
        errno = 0;
        ctx->pr_off_ret = syscall(SYS_prctl, PR_RSEQ_SLICE_EXTENSION,
                                  PR_RSEQ_SLICE_EXTENSION_GET, 0L, 0L, 0L);
        ctx->pr_off_err = errno;
        errno = 0;
        ctx->unreg_off_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len,
                                     RSEQ_FLAG_UNREGISTER, TEST_RSEQ_SIG);
        ctx->unreg_off_err = errno;
    }

    /* 2. Extended registration with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON */
    memset(ctx->rs, 0, ctx->rseq_len);
    ctx->rs->slice_ctrl.all = 0xdeadbeefU;
    errno = 0;
    ctx->reg_on_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len,
                              RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, TEST_RSEQ_SIG);
    ctx->reg_on_err = errno;
    if (ctx->reg_on_ret == 0) {
        ctx->flags_on = ctx->rs->flags;
        ctx->slice_ctrl_on = ctx->rs->slice_ctrl.all;
        errno = 0;
        ctx->pr_on_ret = syscall(SYS_prctl, PR_RSEQ_SLICE_EXTENSION,
                                 PR_RSEQ_SLICE_EXTENSION_GET, 0L, 0L, 0L);
        ctx->pr_on_err = errno;
        errno = 0;
        ctx->unreg_on_ret = syscall(SYS_rseq, ctx->rs, ctx->rseq_len,
                                    RSEQ_FLAG_UNREGISTER, TEST_RSEQ_SIG);
        ctx->unreg_on_err = errno;
    }

    /* 3. Legacy 32-byte registration with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON */
    memset(ctx->rs, 0, ctx->rseq_len);
    errno = 0;
    ctx->reg_v1_ret = syscall(SYS_rseq, ctx->rs, 32U,
                              RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, TEST_RSEQ_SIG);
    ctx->reg_v1_err = errno;
    if (ctx->reg_v1_ret == 0) {
        ctx->flags_v1 = ctx->rs->flags;
        errno = 0;
        ctx->unreg_v1_ret = syscall(SYS_rseq, ctx->rs, 32U,
                                    RSEQ_FLAG_UNREGISTER, TEST_RSEQ_SIG);
        ctx->unreg_v1_err = errno;
    }

    /* 4. EINVAL: RSEQ_FLAG_UNREGISTER | RSEQ_FLAG_SLICE_EXT_DEFAULT_ON */
    errno = 0;
    ctx->einval_unreg_combo_ret = syscall(
        SYS_rseq, ctx->rs, ctx->rseq_len,
        RSEQ_FLAG_UNREGISTER | RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, TEST_RSEQ_SIG);
    ctx->einval_unreg_combo_err = errno;

    /* 5. EINVAL: unsupported flag bit with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON */
    errno = 0;
    ctx->einval_bad_flag_ret = syscall(
        SYS_rseq, ctx->rs, ctx->rseq_len,
        RSEQ_FLAG_SLICE_EXT_DEFAULT_ON | (1 << 30), TEST_RSEQ_SIG);
    ctx->einval_bad_flag_err = errno;

    /* 6. EINVAL: misaligned rseq pointer */
    errno = 0;
    ctx->einval_misaligned_ret = syscall(
        SYS_rseq, (char *)ctx->rs + 1, ctx->rseq_len,
        RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, TEST_RSEQ_SIG);
    ctx->einval_misaligned_err = errno;

    /* 7. EINVAL: undersized rseq_len (< 32) */
    errno = 0;
    ctx->einval_short_len_ret = syscall(
        SYS_rseq, ctx->rs, 16U,
        RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, TEST_RSEQ_SIG);
    ctx->einval_short_len_err = errno;

    /* 8. EFAULT: unwritable (PROT_NONE) page-aligned rseq pointer */
    errno = 0;
    ctx->efault_ret = syscall(
        SYS_rseq, ctx->noaccess_page, ctx->rseq_len,
        RSEQ_FLAG_SLICE_EXT_DEFAULT_ON, TEST_RSEQ_SIG);
    ctx->efault_err = errno;

    return 0;
}

int
main(void)
{
    struct test_ctx ctx;
    unsigned long feat;
    uint32_t rseq_len;
    void *rs_mem = MAP_FAILED;
    void *noaccess_page = MAP_FAILED;
    char *stack = MAP_FAILED;
    int pid;
    int status = 0;
    pid_t w;
    int rc = EXIT_FAILURE;

    if ((unsigned int)RSEQ_FLAG_SLICE_EXT_DEFAULT_ON != (1U << 1)) {
        fprintf(stderr, "FAIL: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON=0x%x != 0x2\n",
                (unsigned int)RSEQ_FLAG_SLICE_EXT_DEFAULT_ON);
        return EXIT_FAILURE;
    }
    printf("PASS: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON constant is 0x%x\n",
           (unsigned int)RSEQ_FLAG_SLICE_EXT_DEFAULT_ON);

    feat = getauxval(AT_RSEQ_FEATURE_SIZE);
    rseq_len = (uint32_t)sizeof(struct rseq);
    if (feat > (unsigned long)rseq_len)
        rseq_len = (uint32_t)feat;
    if (rseq_len <= 32U)
        rseq_len = 64U;
    if (rseq_len > 4096U) {
        fprintf(stderr, "FAIL: unexpected rseq_len=%u\n", (unsigned int)rseq_len);
        return EXIT_FAILURE;
    }

    rs_mem = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rs_mem == MAP_FAILED) {
        perror("FAIL: mmap rs_mem");
        goto out;
    }

    noaccess_page = mmap(NULL, 4096, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (noaccess_page == MAP_FAILED) {
        perror("FAIL: mmap noaccess_page");
        goto out;
    }

    stack = mmap(NULL, CHILD_STACK_SIZE, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        perror("FAIL: mmap child stack");
        goto out;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.rs = (struct rseq *)rs_mem;
    ctx.noaccess_page = noaccess_page;
    ctx.rseq_len = rseq_len;

    /*
     * Use clone(CLONE_VM | SIGCHLD) so the kernel resets rseq in the child
     * (bypassing static glibc's startup rseq registration).
     */
    pid = clone(child_fn, stack + CHILD_STACK_SIZE, CLONE_VM | SIGCHLD, &ctx);
    if (pid == -1) {
        perror("FAIL: clone");
        goto out;
    }

    do {
        w = waitpid((pid_t)pid, &status, 0);
    } while (w == -1 && errno == EINTR);
    if (w == -1) {
        perror("FAIL: waitpid");
        goto out;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child exited abnormally (status=0x%x)\n", status);
        goto out;
    }

    if (ctx.reg_off_ret != 0) {
        fprintf(stderr, "FAIL: baseline rseq(flags=0) returned %ld (errno=%d: %s)\n",
                ctx.reg_off_ret, ctx.reg_off_err, strerror(ctx.reg_off_err));
        goto out;
    }
    if ((ctx.flags_off & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
        fprintf(stderr, "FAIL: flags=0 unexpectedly set RSEQ_CS_FLAG_SLICE_EXT_ENABLED (0x%x)\n",
                (unsigned int)ctx.flags_off);
        goto out;
    }
    if (ctx.unreg_off_ret != 0) {
        fprintf(stderr, "FAIL: baseline unregister returned %ld (errno=%d: %s)\n",
                ctx.unreg_off_ret, ctx.unreg_off_err, strerror(ctx.unreg_off_err));
        goto out;
    }
    printf("PASS: baseline rseq(flags=0, len=%u) left RSEQ_CS_FLAG_SLICE_EXT_ENABLED clear (flags=0x%x)\n",
           (unsigned int)rseq_len, (unsigned int)ctx.flags_off);

    if (ctx.reg_on_ret != 0) {
        fprintf(stderr, "FAIL: rseq(RSEQ_FLAG_SLICE_EXT_DEFAULT_ON) returned %ld (errno=%d: %s)\n",
                ctx.reg_on_ret, ctx.reg_on_err, strerror(ctx.reg_on_err));
        goto out;
    }
    if (ctx.unreg_on_ret != 0) {
        fprintf(stderr, "FAIL: unregister after DEFAULT_ON returned %ld (errno=%d: %s)\n",
                ctx.unreg_on_ret, ctx.unreg_on_err, strerror(ctx.unreg_on_err));
        goto out;
    }
    if ((ctx.flags_on & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) != 0) {
        if ((ctx.flags_on & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) == 0) {
            fprintf(stderr, "FAIL: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON did not set RSEQ_CS_FLAG_SLICE_EXT_ENABLED (flags=0x%x)\n",
                    (unsigned int)ctx.flags_on);
            goto out;
        }
        if (ctx.slice_ctrl_on != 0U) {
            fprintf(stderr, "FAIL: slice_ctrl.all not zeroed on registration (0x%x)\n",
                    (unsigned int)ctx.slice_ctrl_on);
            goto out;
        }
        if (ctx.pr_off_ret != 0L) {
            fprintf(stderr, "FAIL: prctl GET after flags=0 returned %ld (errno=%d)\n",
                    ctx.pr_off_ret, ctx.pr_off_err);
            goto out;
        }
        if (ctx.pr_on_ret < 0L ||
            ((unsigned long)ctx.pr_on_ret & (unsigned long)PR_RSEQ_SLICE_EXT_ENABLE) == 0UL) {
            fprintf(stderr, "FAIL: prctl GET after DEFAULT_ON returned %ld (errno=%d)\n",
                    ctx.pr_on_ret, ctx.pr_on_err);
            goto out;
        }
        printf("PASS: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON enabled slice extension (flags=0x%x, slice_ctrl=0, prctl=%ld)\n",
               (unsigned int)ctx.flags_on, ctx.pr_on_ret);
    } else {
        if ((ctx.flags_on & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
            fprintf(stderr, "FAIL: ENABLED set without AVAILABLE (flags=0x%x)\n",
                    (unsigned int)ctx.flags_on);
            goto out;
        }
        printf("PASS: RSEQ_FLAG_SLICE_EXT_DEFAULT_ON registration succeeded with feature bit clear (flags=0x%x)\n",
               (unsigned int)ctx.flags_on);
    }

    if (ctx.reg_v1_ret != 0 || ctx.unreg_v1_ret != 0 ||
        (ctx.flags_v1 & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
        fprintf(stderr, "FAIL: legacy 32-byte registration check failed (reg=%ld err=%d flags=0x%x unreg=%ld)\n",
                ctx.reg_v1_ret, ctx.reg_v1_err, (unsigned int)ctx.flags_v1, ctx.unreg_v1_ret);
        goto out;
    }
    printf("PASS: legacy 32-byte registration with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON succeeded without ENABLED (flags=0x%x)\n",
           (unsigned int)ctx.flags_v1);

    if (ctx.einval_unreg_combo_ret != -1 || ctx.einval_unreg_combo_err != EINVAL) {
        fprintf(stderr, "FAIL: RSEQ_FLAG_UNREGISTER | RSEQ_FLAG_SLICE_EXT_DEFAULT_ON returned %ld (errno=%d, expected EINVAL)\n",
                ctx.einval_unreg_combo_ret, ctx.einval_unreg_combo_err);
        goto out;
    }
    printf("PASS: RSEQ_FLAG_UNREGISTER | RSEQ_FLAG_SLICE_EXT_DEFAULT_ON failed with EINVAL\n");

    if (ctx.einval_bad_flag_ret != -1 || ctx.einval_bad_flag_err != EINVAL) {
        fprintf(stderr, "FAIL: unsupported flag bit returned %ld (errno=%d, expected EINVAL)\n",
                ctx.einval_bad_flag_ret, ctx.einval_bad_flag_err);
        goto out;
    }
    printf("PASS: unsupported flag bit combined with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON failed with EINVAL\n");

    if (ctx.einval_misaligned_ret != -1 || ctx.einval_misaligned_err != EINVAL) {
        fprintf(stderr, "FAIL: misaligned rseq pointer returned %ld (errno=%d, expected EINVAL)\n",
                ctx.einval_misaligned_ret, ctx.einval_misaligned_err);
        goto out;
    }
    printf("PASS: misaligned rseq pointer with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON failed with EINVAL\n");

    if (ctx.einval_short_len_ret != -1 || ctx.einval_short_len_err != EINVAL) {
        fprintf(stderr, "FAIL: undersized rseq_len returned %ld (errno=%d, expected EINVAL)\n",
                ctx.einval_short_len_ret, ctx.einval_short_len_err);
        goto out;
    }
    printf("PASS: undersized rseq_len with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON failed with EINVAL\n");

    if (ctx.efault_ret != -1 || ctx.efault_err != EFAULT) {
        fprintf(stderr, "FAIL: unwritable rseq pointer returned %ld (errno=%d, expected EFAULT)\n",
                ctx.efault_ret, ctx.efault_err);
        goto out;
    }
    printf("PASS: unwritable rseq pointer with RSEQ_FLAG_SLICE_EXT_DEFAULT_ON failed with EFAULT\n");

    rc = EXIT_SUCCESS;

out:
    if (stack != MAP_FAILED)
        munmap(stack, CHILD_STACK_SIZE);
    if (noaccess_page != MAP_FAILED)
        munmap(noaccess_page, 4096);
    if (rs_mem != MAP_FAILED)
        munmap(rs_mem, 4096);
    return rc;
}
