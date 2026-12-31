// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/xattr.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static long sys_setxattrat(int dfd, const char *pathname, unsigned int at_flags,
                           const char *name, const struct xattr_args *args,
                           size_t size)
{
    return syscall(__NR_setxattrat, dfd, pathname, at_flags, name, args, size);
}

static long sys_getxattrat(int dfd, const char *pathname, unsigned int at_flags,
                           const char *name, struct xattr_args *args,
                           size_t size)
{
    return syscall(__NR_getxattrat, dfd, pathname, at_flags, name, args, size);
}

static int verify_xattr(int dfd, const char *pathname, unsigned int at_flags,
                        const char *name, const char *expected)
{
    char buf[64];
    struct xattr_args gargs = {0};
    long ret;
    size_t exp_len = strlen(expected);

    memset(buf, 0, sizeof(buf));
    gargs.value = (uint64_t)(uintptr_t)buf;
    gargs.size = (uint32_t)sizeof(buf);
    gargs.flags = 0;

    ret = sys_getxattrat(dfd, pathname, at_flags, name, &gargs, sizeof(gargs));
    if (ret < 0) {
        fprintf(stderr, "FAIL: getxattrat verification failed: %s\n", strerror(errno));
        return -1;
    }
    if ((size_t)ret != exp_len || memcmp(buf, expected, exp_len) != 0) {
        fprintf(stderr, "FAIL: xattr value mismatch (got len=%ld, expected len=%zu)\n",
                ret, exp_len);
        return -1;
    }
    return 0;
}

int main(void)
{
    char tmpdir[] = "/tmp/setxattrat_test_XXXXXX";
    int dirfd = -1;
    int filefd = -1;
    int pathfd = -1;
    int rc = 1;
    struct xattr_args args;
    long ret;

    if (!mkdtemp(tmpdir)) {
        fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
        return 1;
    }

    dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) {
        fprintf(stderr, "FAIL: open tmpdir: %s\n", strerror(errno));
        goto cleanup;
    }

    filefd = openat(dirfd, "target", O_CREAT | O_RDWR, 0600);
    if (filefd < 0) {
        fprintf(stderr, "FAIL: openat target: %s\n", strerror(errno));
        goto cleanup;
    }

    if (symlinkat("target", dirfd, "sym") < 0) {
        fprintf(stderr, "FAIL: symlinkat: %s\n", strerror(errno));
        goto cleanup;
    }

    /* 1. Positive: XATTR_CREATE via dirfd + relative path */
    memset(&args, 0, sizeof(args));
    args.value = (uint64_t)(uintptr_t)"alpha";
    args.size = 5;
    args.flags = XATTR_CREATE;
    ret = sys_setxattrat(dirfd, "target", 0, "user.test", &args, sizeof(args));
    if (ret != 0) {
        fprintf(stderr, "FAIL: setxattrat XATTR_CREATE via dirfd + relative path: %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (verify_xattr(dirfd, "target", 0, "user.test", "alpha") != 0)
        goto cleanup;
    printf("PASS: setxattrat XATTR_CREATE via dirfd + relative path\n");

    /* 2. Negative: XATTR_CREATE on existing attribute returns EEXIST */
    ret = sys_setxattrat(dirfd, "target", 0, "user.test", &args, sizeof(args));
    if (ret != -1 || errno != EEXIST) {
        fprintf(stderr, "FAIL: expected EEXIST for duplicate XATTR_CREATE, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat XATTR_CREATE on existing attribute returns EEXIST\n");

    /* 3. Positive: XATTR_REPLACE updates existing attribute */
    memset(&args, 0, sizeof(args));
    args.value = (uint64_t)(uintptr_t)"beta12";
    args.size = 6;
    args.flags = XATTR_REPLACE;
    ret = sys_setxattrat(dirfd, "target", 0, "user.test", &args, sizeof(args));
    if (ret != 0) {
        fprintf(stderr, "FAIL: setxattrat XATTR_REPLACE: %s\n", strerror(errno));
        goto cleanup;
    }
    if (verify_xattr(dirfd, "target", 0, "user.test", "beta12") != 0)
        goto cleanup;
    printf("PASS: setxattrat XATTR_REPLACE updates existing attribute\n");

    /* 4. Negative: XATTR_REPLACE on nonexistent attribute returns ENODATA */
    ret = sys_setxattrat(dirfd, "target", 0, "user.missing", &args, sizeof(args));
    if (ret != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: expected ENODATA for XATTR_REPLACE on missing attr, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat XATTR_REPLACE on missing attribute returns ENODATA\n");

    /* 5. Positive: AT_EMPTY_PATH with empty string on open regular fd */
    memset(&args, 0, sizeof(args));
    args.value = (uint64_t)(uintptr_t)"gamma";
    args.size = 5;
    args.flags = 0;
    ret = sys_setxattrat(filefd, "", AT_EMPTY_PATH, "user.test", &args, sizeof(args));
    if (ret != 0) {
        fprintf(stderr, "FAIL: setxattrat AT_EMPTY_PATH empty string on regular fd: %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (verify_xattr(filefd, "", AT_EMPTY_PATH, "user.test", "gamma") != 0)
        goto cleanup;
    printf("PASS: setxattrat AT_EMPTY_PATH empty string on regular fd\n");

    /* 6. Positive: AT_EMPTY_PATH with NULL pathname on open regular fd */
    memset(&args, 0, sizeof(args));
    args.value = (uint64_t)(uintptr_t)"delta";
    args.size = 5;
    args.flags = 0;
    ret = sys_setxattrat(filefd, NULL, AT_EMPTY_PATH, "user.test", &args, sizeof(args));
    if (ret != 0) {
        fprintf(stderr, "FAIL: setxattrat AT_EMPTY_PATH NULL on regular fd: %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (verify_xattr(filefd, NULL, AT_EMPTY_PATH, "user.test", "delta") != 0)
        goto cleanup;
    printf("PASS: setxattrat AT_EMPTY_PATH NULL pathname on regular fd\n");

    /* 7. Negative: AT_EMPTY_PATH on O_PATH fd returns EBADF */
    pathfd = openat(dirfd, "target", O_PATH);
    if (pathfd < 0) {
        fprintf(stderr, "FAIL: openat O_PATH: %s\n", strerror(errno));
        goto cleanup;
    }
    ret = sys_setxattrat(pathfd, "", AT_EMPTY_PATH, "user.test", &args, sizeof(args));
    if (ret != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: expected EBADF for AT_EMPTY_PATH on O_PATH fd, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat AT_EMPTY_PATH on O_PATH fd returns EBADF\n");

    /* 8. Positive & Negative: symlink dereference vs AT_SYMLINK_NOFOLLOW */
    memset(&args, 0, sizeof(args));
    args.value = (uint64_t)(uintptr_t)"via_sym";
    args.size = 7;
    args.flags = 0;
    ret = sys_setxattrat(dirfd, "sym", 0, "user.sym", &args, sizeof(args));
    if (ret != 0) {
        fprintf(stderr, "FAIL: setxattrat following symlink: %s\n", strerror(errno));
        goto cleanup;
    }
    if (verify_xattr(dirfd, "target", 0, "user.sym", "via_sym") != 0)
        goto cleanup;
    ret = sys_setxattrat(dirfd, "sym", AT_SYMLINK_NOFOLLOW, "user.sym", &args, sizeof(args));
    if (ret != -1 || errno != EPERM) {
        fprintf(stderr, "FAIL: expected EPERM for AT_SYMLINK_NOFOLLOW user xattr on symlink, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat symlink dereference and AT_SYMLINK_NOFOLLOW EPERM\n");

    /* 9. Negative: invalid at_flags returns EINVAL */
    ret = sys_setxattrat(dirfd, "target", 0x80000000U, "user.test", &args, sizeof(args));
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for invalid at_flags, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat invalid at_flags returns EINVAL\n");

    /* 10. Negative: undersized xattr_args returns EINVAL */
    ret = sys_setxattrat(dirfd, "target", 0, "user.test", &args, 0);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for undersized args, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat undersized args struct returns EINVAL\n");

    /* 11. Negative: empty pathname without AT_EMPTY_PATH returns ENOENT */
    ret = sys_setxattrat(filefd, "", 0, "user.test", &args, sizeof(args));
    if (ret != -1 || errno != ENOENT) {
        fprintf(stderr, "FAIL: expected ENOENT for empty path without AT_EMPTY_PATH, got ret=%ld errno=%d\n",
                ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat empty pathname without AT_EMPTY_PATH returns ENOENT\n");

    /* 12. Oversized usize (> PAGE_SIZE) returns E2BIG */
    errno = 0;
    ret = sys_setxattrat(dirfd, "target", 0, "user.test", &args, 8192UL);
    if (ret != -1 || errno != E2BIG) {
        fprintf(stderr, "FAIL: expected E2BIG for oversized usize, got ret=%ld errno=%d\n", ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat oversized usize returns E2BIG\n");

    /* 13. Unmapped args returns EFAULT */
    void *bad_p = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_p == MAP_FAILED) goto cleanup;
    errno = 0;
    ret = sys_setxattrat(dirfd, "target", 0, "user.test", (const struct xattr_args *)bad_p, sizeof(args));
    munmap(bad_p, 4096);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for unmapped args, got ret=%ld errno=%d\n", ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat unmapped args returns EFAULT\n");

    /* 14. Non-directory dirfd with relative path returns ENOTDIR */
    errno = 0;
    ret = sys_setxattrat(filefd, "child", 0, "user.test", &args, sizeof(args));
    if (ret != -1 || errno != ENOTDIR) {
        fprintf(stderr, "FAIL: expected ENOTDIR for non-dir dirfd, got ret=%ld errno=%d\n", ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat non-directory dirfd returns ENOTDIR\n");

    /* 15. Unsupported filesystem (/proc/self/stat) returns ENOTSUP/EOPNOTSUPP */
    int pfd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (pfd < 0) goto cleanup;
    errno = 0;
    ret = sys_setxattrat(pfd, "", AT_EMPTY_PATH, "user.test", &args, sizeof(args));
    close(pfd);
    if (ret != -1 || (errno != EOPNOTSUPP && errno != ENOTSUP)) {
        fprintf(stderr, "FAIL: expected ENOTSUP on /proc/self/stat, got ret=%ld errno=%d\n", ret, errno);
        goto cleanup;
    }
    printf("PASS: setxattrat on /proc/self/stat returns ENOTSUP\n");

    rc = 0;

cleanup:
    if (pathfd >= 0)
        close(pathfd);
    if (filefd >= 0)
        close(filefd);
    if (dirfd >= 0) {
        unlinkat(dirfd, "sym", 0);
        unlinkat(dirfd, "target", 0);
        close(dirfd);
    }
    rmdir(tmpdir);
    return rc;
}
