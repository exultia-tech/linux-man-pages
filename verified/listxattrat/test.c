// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef __NR_listxattrat
#error "__NR_listxattrat is not defined by UAPI headers"
#endif

static ssize_t
sys_listxattrat(int dirfd, const char *pathname, unsigned int at_flags,
                char *list, size_t size)
{
    return (ssize_t)syscall(__NR_listxattrat, dirfd, pathname, at_flags,
                            list, size);
}

static bool
has_xattr(const char *buf, ssize_t len, const char *target)
{
    size_t pos = 0;
    size_t target_len = strlen(target);

    if (len <= 0)
        return false;

    while (pos < (size_t)len) {
        size_t entry_len = strnlen(buf + pos, (size_t)len - pos);
        if (entry_len == target_len && memcmp(buf + pos, target, target_len) == 0)
            return true;
        pos += entry_len + 1;
    }
    return false;
}

int
main(void)
{
    char tmpdir[] = "/tmp/listxattrat_test_XXXXXX";
    char fullpath[512];
    char buf[4096];
    char small_buf[1];
    bool created_dir = false;
    int dirfd = -1;
    int opath_dirfd = -1;
    int tfd = -1;
    int wfd = -1;
    int rc = 1;
    int plen;
    const char *attr_name = "user.listxattrat_test";
    const char *attr_val = "hello";
    ssize_t needed;
    ssize_t n;

    if (!mkdtemp(tmpdir)) {
        fprintf(stderr, "FAIL: mkdtemp failed: %s\n", strerror(errno));
        goto cleanup;
    }
    created_dir = true;

    dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) {
        fprintf(stderr, "FAIL: open(%s) failed: %s\n", tmpdir, strerror(errno));
        goto cleanup;
    }

    tfd = openat(dirfd, "target", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (tfd < 0) {
        fprintf(stderr, "FAIL: openat(target) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    if (fsetxattr(tfd, attr_name, attr_val, strlen(attr_val), 0) < 0) {
        if (errno == EOPNOTSUPP || errno == EPERM) {
            attr_name = "trusted.listxattrat_test";
            if (fsetxattr(tfd, attr_name, attr_val, strlen(attr_val), 0) < 0) {
                fprintf(stderr, "FAIL: fsetxattr(%s) failed: %s\n",
                        attr_name, strerror(errno));
                goto cleanup;
            }
        } else {
            fprintf(stderr, "FAIL: fsetxattr(%s) failed: %s\n",
                    attr_name, strerror(errno));
            goto cleanup;
        }
    }

    needed = sys_listxattrat(dirfd, "target", 0, NULL, 0);
    if (needed < (ssize_t)(strlen(attr_name) + 1) || needed > (ssize_t)sizeof(buf)) {
        fprintf(stderr, "FAIL: listxattrat size query returned %zd (errno=%d: %s)\n",
                needed, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat size query via dirfd (needed=%zd)\n", needed);

    n = sys_listxattrat(dirfd, "target", 0, buf, sizeof(buf));
    if (n != needed || !has_xattr(buf, n, attr_name)) {
        fprintf(stderr, "FAIL: listxattrat relative path returned %zd (expected %zd, errno=%d: %s)\n",
                n, needed, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat relative path via dirfd (size=%zd, attr=%s)\n", n, attr_name);

    opath_dirfd = open(tmpdir, O_PATH | O_DIRECTORY);
    if (opath_dirfd < 0) {
        fprintf(stderr, "FAIL: open(O_PATH|O_DIRECTORY) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    n = sys_listxattrat(opath_dirfd, "target", 0, buf, sizeof(buf));
    if (n != needed || !has_xattr(buf, n, attr_name)) {
        fprintf(stderr, "FAIL: listxattrat via O_PATH dirfd returned %zd (errno=%d: %s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat relative path via O_PATH dirfd (size=%zd)\n", n);

    wfd = openat(dirfd, "target", O_WRONLY);
    if (wfd < 0) {
        fprintf(stderr, "FAIL: openat(O_WRONLY) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    n = sys_listxattrat(wfd, "", AT_EMPTY_PATH, buf, sizeof(buf));
    if (n != needed || !has_xattr(buf, n, attr_name)) {
        fprintf(stderr, "FAIL: listxattrat O_WRONLY + AT_EMPTY_PATH empty returned %zd (errno=%d: %s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat O_WRONLY + AT_EMPTY_PATH empty string (size=%zd)\n", n);

    n = sys_listxattrat(wfd, NULL, AT_EMPTY_PATH, buf, sizeof(buf));
    if (n != needed || !has_xattr(buf, n, attr_name)) {
        fprintf(stderr, "FAIL: listxattrat O_WRONLY + AT_EMPTY_PATH NULL returned %zd (errno=%d: %s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat O_WRONLY + AT_EMPTY_PATH NULL (size=%zd)\n", n);

    if (symlinkat("target", dirfd, "link") < 0) {
        fprintf(stderr, "FAIL: symlinkat failed: %s\n", strerror(errno));
        goto cleanup;
    }
    n = sys_listxattrat(dirfd, "link", 0, buf, sizeof(buf));
    if (n != needed || !has_xattr(buf, n, attr_name)) {
        fprintf(stderr, "FAIL: listxattrat symlink follow returned %zd (errno=%d: %s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat follows symlink by default (size=%zd)\n", n);

    n = sys_listxattrat(dirfd, "link", AT_SYMLINK_NOFOLLOW, buf, sizeof(buf));
    if (n < 0 || has_xattr(buf, n, attr_name)) {
        fprintf(stderr, "FAIL: listxattrat AT_SYMLINK_NOFOLLOW returned %zd (errno=%d: %s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat AT_SYMLINK_NOFOLLOW operates on symlink (size=%zd)\n", n);

    plen = snprintf(fullpath, sizeof(fullpath), "%s/target", tmpdir);
    if (plen < 0 || (size_t)plen >= sizeof(fullpath)) {
        fprintf(stderr, "FAIL: snprintf failed\n");
        goto cleanup;
    }
    n = sys_listxattrat(AT_FDCWD, fullpath, 0, buf, sizeof(buf));
    if (n != needed || !has_xattr(buf, n, attr_name)) {
        fprintf(stderr, "FAIL: listxattrat AT_FDCWD returned %zd (errno=%d: %s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat AT_FDCWD absolute path (size=%zd)\n", n);

    errno = 0;
    n = sys_listxattrat(dirfd, "target", 0xffffffffU, buf, sizeof(buf));
    if (n != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: invalid at_flags expected -1/EINVAL, got %zd/%d (%s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat invalid at_flags returns EINVAL\n");

    errno = 0;
    n = sys_listxattrat(dirfd, "target", 0, small_buf, sizeof(small_buf));
    if (n != -1 || errno != ERANGE) {
        fprintf(stderr, "FAIL: small buffer expected -1/ERANGE, got %zd/%d (%s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat small buffer returns ERANGE\n");

    errno = 0;
    n = sys_listxattrat(dirfd, "nonexistent", 0, buf, sizeof(buf));
    if (n != -1 || errno != ENOENT) {
        fprintf(stderr, "FAIL: nonexistent expected -1/ENOENT, got %zd/%d (%s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat nonexistent path returns ENOENT\n");

    errno = 0;
    n = sys_listxattrat(wfd, "", 0, buf, sizeof(buf));
    if (n != -1 || errno != ENOENT) {
        fprintf(stderr, "FAIL: empty path without AT_EMPTY_PATH expected -1/ENOENT, got %zd/%d (%s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat empty path without AT_EMPTY_PATH returns ENOENT\n");

    errno = 0;
    n = sys_listxattrat(tfd, "child", 0, buf, sizeof(buf));
    if (n != -1 || errno != ENOTDIR) {
        fprintf(stderr, "FAIL: non-dir dirfd expected -1/ENOTDIR, got %zd/%d (%s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat non-directory dirfd returns ENOTDIR\n");

    errno = 0;
    n = sys_listxattrat(-1, "target", 0, buf, sizeof(buf));
    if (n != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: invalid dirfd expected -1/EBADF, got %zd/%d (%s)\n",
                n, errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: listxattrat invalid dirfd returns EBADF\n");

    void *bad_buf = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_buf == MAP_FAILED) goto cleanup;
    errno = 0;
    n = sys_listxattrat(dirfd, "target", 0, (char *)bad_buf, 64);
    munmap(bad_buf, 4096);
    if (n != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: unmapped list buffer expected -1/EFAULT, got %zd/%d\n", n, errno);
        goto cleanup;
    }
    printf("PASS: listxattrat unmapped list buffer returns EFAULT\n");

    /* Filesystems without i_op->listxattr (/proc/self/stat) return 0 (not ENOTSUP) */
    int pfd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (pfd < 0) goto cleanup;
    errno = 0;
    n = sys_listxattrat(pfd, "", AT_EMPTY_PATH, buf, sizeof(buf));
    close(pfd);
    if (n == 0) {
        printf("PASS: listxattrat on /proc/self/stat returned 0 (no i_op->listxattr handler)\n");
    } else {
        fprintf(stderr, "FAIL: expected 0 on /proc/self/stat, got %zd/%d (%s)\n", n, errno, strerror(errno));
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (wfd >= 0)
        close(wfd);
    if (tfd >= 0)
        close(tfd);
    if (opath_dirfd >= 0)
        close(opath_dirfd);
    if (dirfd >= 0) {
        unlinkat(dirfd, "link", 0);
        unlinkat(dirfd, "target", 0);
        close(dirfd);
    }
    if (created_dir)
        rmdir(tmpdir);
    return rc;
}
