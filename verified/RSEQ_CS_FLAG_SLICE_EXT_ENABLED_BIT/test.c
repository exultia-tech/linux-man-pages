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
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_RSEQ_SIG 0x53053053U

_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT == 4,
               "RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT must be 4");
_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT == 5,
               "RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT must be 5");
_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE ==
                   (1U << RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT),
               "RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE mask mismatch");
_Static_assert(RSEQ_CS_FLAG_SLICE_EXT_ENABLED ==
                   (1U << RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT),
               "RSEQ_CS_FLAG_SLICE_EXT_ENABLED mask mismatch");

struct test_ctx {
    struct rseq rs __attribute__((aligned(64)));
    long bad_flags_ret;
    int bad_flags_err;
    long misalign_ret;
    int misalign_err;
    long efault_ret;
    int efault_err;
    long reg_ret;
    int reg_err;
    uint32_t flags_after_reg;
    uint32_t slice_ctrl_after_reg;
    long get_before_ret;
    int get_before_err;
    long set_en_ret;
    int set_en_err;
    uint32_t flags_after_en;
    long get_after_en_ret;
    int get_after_en_err;
    long set_dis_ret;
    int set_dis_err;
    uint32_t flags_after_dis;
    long get_after_dis_ret;
    int get_after_dis_err;
    long unreg_ret;
    int unreg_err;
};

static struct test_ctx g_ctx;

static int
child_fn(void *arg)
{
    struct test_ctx *ctx = (struct test_ctx *)arg;
    void *bad_addr = (void *)(~(uintptr_t)0xfffULL);

    errno = 0;
    ctx->bad_flags_ret = syscall(SYS_rseq, &ctx->rs, (uint32_t)sizeof(ctx->rs),
                                 RSEQ_FLAG_UNREGISTER | (1 << 30), 0U);
    ctx->bad_flags_err = errno;

    errno = 0;
    ctx->misalign_ret = syscall(SYS_rseq, (void *)((char *)&ctx->rs + 1),
                                (uint32_t)sizeof(ctx->rs), 0, TEST_RSEQ_SIG);
    ctx->misalign_err = errno;

    errno = 0;
    ctx->efault_ret = syscall(SYS_rseq, bad_addr, (uint32_t)sizeof(ctx->rs),
                              0, TEST_RSEQ_SIG);
    ctx->efault_err = errno;

    errno = 0;
    ctx->reg_ret = syscall(SYS_rseq, &ctx->rs, (uint32_t)sizeof(ctx->rs),
                           0, TEST_RSEQ_SIG);
    ctx->reg_err = errno;
    if (ctx->reg_ret != 0)
        return 0;

    ctx->flags_after_reg = __atomic_load_n(&ctx->rs.flags, __ATOMIC_ACQUIRE);
    ctx->slice_ctrl_after_reg =
        __atomic_load_n(&ctx->rs.slice_ctrl.all, __ATOMIC_ACQUIRE);

    errno = 0;
    ctx->get_before_ret = syscall(SYS_prctl, (long)PR_RSEQ_SLICE_EXTENSION,
                                  (long)PR_RSEQ_SLICE_EXTENSION_GET,
                                  0L, 0L, 0L);
    ctx->get_before_err = errno;

    errno = 0;
    ctx->set_en_ret = syscall(SYS_prctl, (long)PR_RSEQ_SLICE_EXTENSION,
                              (long)PR_RSEQ_SLICE_EXTENSION_SET,
                              (long)PR_RSEQ_SLICE_EXT_ENABLE, 0L, 0L);
    ctx->set_en_err = errno;

    ctx->flags_after_en = __atomic_load_n(&ctx->rs.flags, __ATOMIC_ACQUIRE);

    if (ctx->set_en_ret == 0) {
        errno = 0;
        ctx->get_after_en_ret = syscall(SYS_prctl,
                                        (long)PR_RSEQ_SLICE_EXTENSION,
                                        (long)PR_RSEQ_SLICE_EXTENSION_GET,
                                        0L, 0L, 0L);
        ctx->get_after_en_err = errno;

        errno = 0;
        ctx->set_dis_ret = syscall(SYS_prctl, (long)PR_RSEQ_SLICE_EXTENSION,
                                   (long)PR_RSEQ_SLICE_EXTENSION_SET,
                                   0L, 0L, 0L);
        ctx->set_dis_err = errno;

        ctx->flags_after_dis =
            __atomic_load_n(&ctx->rs.flags, __ATOMIC_ACQUIRE);

        errno = 0;
        ctx->get_after_dis_ret = syscall(SYS_prctl,
                                         (long)PR_RSEQ_SLICE_EXTENSION,
                                         (long)PR_RSEQ_SLICE_EXTENSION_GET,
                                         0L, 0L, 0L);
        ctx->get_after_dis_err = errno;
    }

    errno = 0;
    ctx->unreg_ret = syscall(SYS_rseq, &ctx->rs, (uint32_t)sizeof(ctx->rs),
                             RSEQ_FLAG_UNREGISTER, TEST_RSEQ_SIG);
    ctx->unreg_err = errno;
    return 0;
}

int
main(void)
{
    const size_t stack_size = 65536;
    void *stack;
    void *stack_top;
    pid_t pid;
    int status = 0;

    printf("PASS: RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT=%u mask=0x%x "
           "(AVAILABLE_BIT=%u mask=0x%x)\n",
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT,
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_ENABLED,
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT,
           (unsigned int)RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE);

    memset(&g_ctx, 0, sizeof(g_ctx));

    stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap child stack failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    stack_top = (void *)((char *)stack + stack_size);

    pid = clone(child_fn, stack_top, CLONE_VM | CLONE_VFORK | SIGCHLD, &g_ctx);
    if (pid < 0) {
        fprintf(stderr, "FAIL: clone failed: %s\n", strerror(errno));
        munmap(stack, stack_size);
        return EXIT_FAILURE;
    }

    if (waitpid(pid, &status, 0) < 0) {
        fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
        munmap(stack, stack_size);
        return EXIT_FAILURE;
    }
    munmap(stack, stack_size);

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child did not exit cleanly (status=0x%x)\n",
                (unsigned int)status);
        return EXIT_FAILURE;
    }

    if (g_ctx.bad_flags_ret != -1 || g_ctx.bad_flags_err != EINVAL) {
        fprintf(stderr, "FAIL: invalid flags expected -1/EINVAL, got %ld/%d\n",
                g_ctx.bad_flags_ret, g_ctx.bad_flags_err);
        return EXIT_FAILURE;
    }
    printf("PASS: rseq(RSEQ_FLAG_UNREGISTER | (1 << 30)) returned EINVAL\n");

    if (g_ctx.misalign_ret != -1 || g_ctx.misalign_err != EINVAL) {
        fprintf(stderr, "FAIL: misaligned rseq expected -1/EINVAL, got %ld/%d\n",
                g_ctx.misalign_ret, g_ctx.misalign_err);
        return EXIT_FAILURE;
    }
    printf("PASS: rseq(misaligned) returned EINVAL\n");

    if (g_ctx.efault_ret != -1 || g_ctx.efault_err != EFAULT) {
        fprintf(stderr, "FAIL: invalid addr expected -1/EFAULT, got %ld/%d\n",
                g_ctx.efault_ret, g_ctx.efault_err);
        return EXIT_FAILURE;
    }
    printf("PASS: rseq(invalid_addr) returned EFAULT\n");

    if (g_ctx.reg_ret != 0) {
        fprintf(stderr, "FAIL: rseq registration failed: ret=%ld errno=%d (%s)\n",
                g_ctx.reg_ret, g_ctx.reg_err, strerror(g_ctx.reg_err));
        return EXIT_FAILURE;
    }
    if (g_ctx.slice_ctrl_after_reg != 0) {
        fprintf(stderr, "FAIL: expected slice_ctrl.all==0 after reg, got 0x%x\n",
                (unsigned int)g_ctx.slice_ctrl_after_reg);
        return EXIT_FAILURE;
    }
    if ((g_ctx.flags_after_reg & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
        fprintf(stderr, "FAIL: RSEQ_CS_FLAG_SLICE_EXT_ENABLED unexpectedly set "
                "after initial reg (flags=0x%x)\n",
                (unsigned int)g_ctx.flags_after_reg);
        return EXIT_FAILURE;
    }
    printf("PASS: rseq registration succeeded with flags=0x%x "
           "(RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT clear) and slice_ctrl=0\n",
           (unsigned int)g_ctx.flags_after_reg);

    if ((g_ctx.flags_after_reg & RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE) != 0) {
        if (g_ctx.get_before_ret != 0) {
            fprintf(stderr, "FAIL: PR_RSEQ_SLICE_EXTENSION_GET before enable "
                    "expected 0, got %ld (errno=%d)\n",
                    g_ctx.get_before_ret, g_ctx.get_before_err);
            return EXIT_FAILURE;
        }
        if (g_ctx.set_en_ret != 0) {
            fprintf(stderr, "FAIL: PR_RSEQ_SLICE_EXTENSION_SET(ENABLE) failed: "
                    "ret=%ld errno=%d\n", g_ctx.set_en_ret, g_ctx.set_en_err);
            return EXIT_FAILURE;
        }
        if ((g_ctx.flags_after_en & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) !=
            RSEQ_CS_FLAG_SLICE_EXT_ENABLED) {
            fprintf(stderr, "FAIL: RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT not set "
                    "in rseq->flags after enable (flags=0x%x)\n",
                    (unsigned int)g_ctx.flags_after_en);
            return EXIT_FAILURE;
        }
        if (g_ctx.get_after_en_ret != (long)PR_RSEQ_SLICE_EXT_ENABLE) {
            fprintf(stderr, "FAIL: PR_RSEQ_SLICE_EXTENSION_GET after enable "
                    "expected %ld, got %ld (errno=%d)\n",
                    (long)PR_RSEQ_SLICE_EXT_ENABLE, g_ctx.get_after_en_ret,
                    g_ctx.get_after_en_err);
            return EXIT_FAILURE;
        }
        printf("PASS: prctl(PR_RSEQ_SLICE_EXT_ENABLE) set "
               "RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT in rseq->flags (0x%x) and "
               "GET returned %ld\n",
               (unsigned int)g_ctx.flags_after_en, g_ctx.get_after_en_ret);

        if (g_ctx.set_dis_ret != 0) {
            fprintf(stderr, "FAIL: PR_RSEQ_SLICE_EXTENSION_SET(0) failed: "
                    "ret=%ld errno=%d\n", g_ctx.set_dis_ret, g_ctx.set_dis_err);
            return EXIT_FAILURE;
        }
        if ((g_ctx.flags_after_dis & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
            fprintf(stderr, "FAIL: RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT still set "
                    "in rseq->flags after disable (flags=0x%x)\n",
                    (unsigned int)g_ctx.flags_after_dis);
            return EXIT_FAILURE;
        }
        if (g_ctx.get_after_dis_ret != 0) {
            fprintf(stderr, "FAIL: PR_RSEQ_SLICE_EXTENSION_GET after disable "
                    "expected 0, got %ld (errno=%d)\n",
                    g_ctx.get_after_dis_ret, g_ctx.get_after_dis_err);
            return EXIT_FAILURE;
        }
        printf("PASS: prctl(disable) cleared "
               "RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT in rseq->flags (0x%x) and "
               "GET returned 0\n",
               (unsigned int)g_ctx.flags_after_dis);
    } else {
        if (g_ctx.set_en_ret != -1 ||
            (g_ctx.set_en_err != EINVAL && g_ctx.set_en_err != 524)) {
            fprintf(stderr, "FAIL: expected prctl(ENABLE) to fail with EINVAL "
                    "or ENOTSUPP(524) when AVAILABLE bit is clear, got %ld/%d\n",
                    g_ctx.set_en_ret, g_ctx.set_en_err);
            return EXIT_FAILURE;
        }
        if ((g_ctx.flags_after_en & RSEQ_CS_FLAG_SLICE_EXT_ENABLED) != 0) {
            fprintf(stderr, "FAIL: RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT set "
                    "despite failed enable (flags=0x%x)\n",
                    (unsigned int)g_ctx.flags_after_en);
            return EXIT_FAILURE;
        }
        printf("PASS: RSEQ_CS_FLAG_SLICE_EXT_AVAILABLE_BIT clear; "
               "prctl(PR_RSEQ_SLICE_EXT_ENABLE) failed with errno=%d and "
               "RSEQ_CS_FLAG_SLICE_EXT_ENABLED_BIT remained clear\n",
               g_ctx.set_en_err);
    }

    if (g_ctx.unreg_ret != 0) {
        fprintf(stderr, "FAIL: rseq(RSEQ_FLAG_UNREGISTER) failed: "
                "ret=%ld errno=%d (%s)\n",
                g_ctx.unreg_ret, g_ctx.unreg_err, strerror(g_ctx.unreg_err));
        return EXIT_FAILURE;
    }
    printf("PASS: rseq(RSEQ_FLAG_UNREGISTER) succeeded\n");

    return EXIT_SUCCESS;
}
