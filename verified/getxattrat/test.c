// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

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

static int sys_setxattrat(int dfd, const char *pathname,
                          unsigned int at_flags, const char *name,
                          const struct xattr_args *uargs, size_t usize)
{
    return (int)syscall(__NR_setxattrat, dfd, pathname, at_flags,
                        name, uargs, usize);
}

static ssize_t sys_getxattrat(int dfd, const char *pathname,
                              unsigned int at_flags, const char *name,
                              struct xattr_args *uargs, size_t usize)
{
    return (ssize_t)syscall(__NR_getxattrat, dfd, pathname, at_flags,
                            name, uargs, usize);
}

int main(void)
{
    char tmpl[] = "/tmp/getxattrat_test.XXXXXX";
    const char *attr_name = "user.getxattrat_test";
    const char *attr_val = "hello_getxattrat_world";
    const size_t val_len = strlen(attr_val);
    int dirfd = -1;
    int fd = -1;
    int wfd = -1;
    int opath_fd = -1;
    int rc = 1;

    if (mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "FAIL: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    dirfd = open(tmpl, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        fprintf(stderr, "FAIL: open dirfd failed: %s\n", strerror(errno));
        goto cleanup;
    }

    fd = openat(dirfd, "target", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        fprintf(stderr, "FAIL: openat target failed: %s\n", strerror(errno));
        goto cleanup;
    }
    close(fd);
    fd = -1;

    if (symlinkat("target", dirfd, "link") < 0) {
        fprintf(stderr, "FAIL: symlinkat failed: %s\n", strerror(errno));
        goto cleanup;
    }

    /* 1. Set xattr using setxattrat relative to dirfd */
    struct xattr_args set_args = {0};
    set_args.value = (uintptr_t)attr_val;
    set_args.size = (uint32_t)val_len;
    set_args.flags = XATTR_CREATE;
    if (sys_setxattrat(dirfd, "target", 0U, attr_name,
                       &set_args, sizeof(set_args)) != 0) {
        fprintf(stderr, "FAIL: setxattrat failed (errno=%d: %s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: setxattrat succeeded with %s\n", attr_name);

    /* 2. Query attribute size with value=0, size=0 */
    struct xattr_args size_args = {0};
    ssize_t n = sys_getxattrat(dirfd, "target", 0U, attr_name,
                               &size_args, sizeof(size_args));
    if (n != (ssize_t)val_len) {
        fprintf(stderr, "FAIL: size query returned %zd (expected %zu, errno=%d)\n",
                n, val_len, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat size query returned %zd\n", n);

    /* 3. Retrieve value relative to dirfd */
    char buf[64];
    memset(buf, 0, sizeof(buf));
    struct xattr_args get_args = {0};
    get_args.value = (uintptr_t)buf;
    get_args.size = (uint32_t)sizeof(buf);
    n = sys_getxattrat(dirfd, "target", 0U, attr_name,
                       &get_args, sizeof(get_args));
    if (n != (ssize_t)val_len || memcmp(buf, attr_val, val_len) != 0) {
        fprintf(stderr, "FAIL: relative getxattrat returned %zd (errno=%d)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat relative to dirfd retrieved exact value\n");

    /* 4. Follow symlink when AT_SYMLINK_NOFOLLOW is not set */
    memset(buf, 0, sizeof(buf));
    n = sys_getxattrat(dirfd, "link", 0U, attr_name,
                       &get_args, sizeof(get_args));
    if (n != (ssize_t)val_len || memcmp(buf, attr_val, val_len) != 0) {
        fprintf(stderr, "FAIL: symlink follow getxattrat returned %zd (errno=%d)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat followed symlink and retrieved exact value\n");

    /* 5. AT_SYMLINK_NOFOLLOW operates on symlink itself (returns ENODATA for user.*) */
    errno = 0;
    n = sys_getxattrat(dirfd, "link", AT_SYMLINK_NOFOLLOW, attr_name,
                       &get_args, sizeof(get_args));
    if (n != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: AT_SYMLINK_NOFOLLOW returned %zd (errno=%d, expected ENODATA)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat AT_SYMLINK_NOFOLLOW on symlink returned ENODATA\n");

    /* 6. AT_EMPTY_PATH with empty string and NULL on O_WRONLY fd (no read access) */
    wfd = openat(dirfd, "target", O_WRONLY | O_CLOEXEC);
    if (wfd < 0) {
        fprintf(stderr, "FAIL: openat O_WRONLY failed: %s\n", strerror(errno));
        goto cleanup;
    }

    memset(buf, 0, sizeof(buf));
    n = sys_getxattrat(wfd, "", AT_EMPTY_PATH, attr_name,
                       &get_args, sizeof(get_args));
    if (n != (ssize_t)val_len || memcmp(buf, attr_val, val_len) != 0) {
        fprintf(stderr, "FAIL: AT_EMPTY_PATH empty string on O_WRONLY fd returned %zd (errno=%d)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat AT_EMPTY_PATH with empty string on O_WRONLY fd succeeded\n");

    memset(buf, 0, sizeof(buf));
    n = sys_getxattrat(wfd, NULL, AT_EMPTY_PATH, attr_name,
                       &get_args, sizeof(get_args));
    if (n != (ssize_t)val_len || memcmp(buf, attr_val, val_len) != 0) {
        fprintf(stderr, "FAIL: AT_EMPTY_PATH NULL on O_WRONLY fd returned %zd (errno=%d)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat AT_EMPTY_PATH with NULL on O_WRONLY fd succeeded\n");
    close(wfd);
    wfd = -1;

    /* 7. AT_EMPTY_PATH on O_PATH fd returns EBADF */
    opath_fd = openat(dirfd, "target", O_PATH | O_CLOEXEC);
    if (opath_fd < 0) {
        fprintf(stderr, "FAIL: openat O_PATH failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    n = sys_getxattrat(opath_fd, "", AT_EMPTY_PATH, attr_name,
                       &get_args, sizeof(get_args));
    if (n != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: AT_EMPTY_PATH on O_PATH fd returned %zd (errno=%d, expected EBADF)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat AT_EMPTY_PATH on O_PATH fd returned EBADF\n");
    close(opath_fd);
    opath_fd = -1;

    /* 8. Buffer too small returns ERANGE */
    struct xattr_args small_args = {0};
    small_args.value = (uintptr_t)buf;
    small_args.size = 4;
    errno = 0;
    n = sys_getxattrat(dirfd, "target", 0U, attr_name,
                       &small_args, sizeof(small_args));
    if (n != -1 || errno != ERANGE) {
        fprintf(stderr, "FAIL: small buffer returned %zd (errno=%d, expected ERANGE)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat small buffer returned ERANGE\n");

    /* 9. Invalid at_flags returns EINVAL */
    errno = 0;
    n = sys_getxattrat(dirfd, "target", 0xffffffffU, attr_name,
                       &get_args, sizeof(get_args));
    if (n != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: invalid at_flags returned %zd (errno=%d, expected EINVAL)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat invalid at_flags returned EINVAL\n");

    /* 10. Nonzero uargs.flags returns EINVAL */
    struct xattr_args bad_flags_args = get_args;
    bad_flags_args.flags = XATTR_CREATE;
    errno = 0;
    n = sys_getxattrat(dirfd, "target", 0U, attr_name,
                       &bad_flags_args, sizeof(bad_flags_args));
    if (n != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: nonzero uargs.flags returned %zd (errno=%d, expected EINVAL)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat nonzero uargs.flags returned EINVAL\n");

    /* 11. Too-small usize returns EINVAL */
    errno = 0;
    n = sys_getxattrat(dirfd, "target", 0U, attr_name, &get_args, 0);
    if (n != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: small usize returned %zd (errno=%d, expected EINVAL)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat small usize returned EINVAL\n");

    /* 12. Nonexistent attribute returns ENODATA */
    errno = 0;
    n = sys_getxattrat(dirfd, "target", 0U, "user.getxattrat_missing",
                       &get_args, sizeof(get_args));
    if (n != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: missing attr returned %zd (errno=%d, expected ENODATA)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat nonexistent attribute returned ENODATA\n");

    /* 13. Nonexistent path returns ENOENT */
    errno = 0;
    n = sys_getxattrat(dirfd, "no_such_file", 0U, attr_name,
                       &get_args, sizeof(get_args));
    if (n != -1 || errno != ENOENT) {
        fprintf(stderr, "FAIL: missing path returned %zd (errno=%d, expected ENOENT)\n",
                n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat nonexistent path returned ENOENT\n");

    /* 14. Oversized usize (> PAGE_SIZE) returns E2BIG */
    errno = 0;
    n = sys_getxattrat(dirfd, "target", 0U, attr_name, &get_args, 8192UL);
    if (n != -1 || errno != E2BIG) {
        fprintf(stderr, "FAIL: oversized usize expected E2BIG, got %zd errno=%d\n", n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat oversized usize returned E2BIG\n");

    /* 15. Unmapped uargs returns EFAULT */
    void *bad_p = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_p == MAP_FAILED) goto cleanup;
    errno = 0;
    n = sys_getxattrat(dirfd, "target", 0U, attr_name, (struct xattr_args *)bad_p, sizeof(get_args));
    munmap(bad_p, 4096);
    if (n != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: unmapped uargs expected EFAULT, got %zd errno=%d\n", n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat unmapped uargs returned EFAULT\n");

    /* 16. Non-directory dirfd with relative path returns ENOTDIR */
    int regfd = openat(dirfd, "target", O_RDONLY | O_CLOEXEC);
    if (regfd < 0) goto cleanup;
    errno = 0;
    n = sys_getxattrat(regfd, "child", 0U, attr_name, &get_args, sizeof(get_args));
    close(regfd);
    if (n != -1 || errno != ENOTDIR) {
        fprintf(stderr, "FAIL: non-dir dirfd expected ENOTDIR, got %zd errno=%d\n", n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat non-directory dirfd returned ENOTDIR\n");

    /* 17. Unsupported filesystem (/proc/self/stat) returns ENOTSUP/EOPNOTSUPP */
    int pfd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (pfd < 0) goto cleanup;
    errno = 0;
    n = sys_getxattrat(pfd, "", AT_EMPTY_PATH, attr_name, &get_args, sizeof(get_args));
    close(pfd);
    if (n != -1 || (errno != EOPNOTSUPP && errno != ENOTSUP)) {
        fprintf(stderr, "FAIL: /proc/self/stat expected ENOTSUP, got %zd errno=%d\n", n, errno);
        goto cleanup;
    }
    printf("PASS: getxattrat on /proc/self/stat returned ENOTSUP\n");

    rc = 0;

cleanup:
    if (opath_fd >= 0)
        close(opath_fd);
    if (wfd >= 0)
        close(wfd);
    if (fd >= 0)
        close(fd);
    if (dirfd >= 0) {
        unlinkat(dirfd, "link", 0);
        unlinkat(dirfd, "target", 0);
        close(dirfd);
    }
    rmdir(tmpl);
    return rc;
}
