// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

static int sys_removexattrat(int dfd, const char *pathname,
                             unsigned int at_flags, const char *name)
{
    return (int)syscall(__NR_removexattrat, dfd, pathname, at_flags, name);
}

int main(void)
{
    char tmpdir[] = "/tmp/removexattrat_test.XXXXXX";
    char filepath[256] = "";
    char linkpath[256] = "";
    char buf[64];
    int dirfd = -1;
    int fd = -1;
    int rc = 1;
    int n;
    ssize_t len;

    if (!mkdtemp(tmpdir)) {
        fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
        return 1;
    }

    n = snprintf(filepath, sizeof(filepath), "%s/target", tmpdir);
    if (n < 0 || (size_t)n >= sizeof(filepath)) {
        fprintf(stderr, "FAIL: snprintf filepath\n");
        goto cleanup;
    }
    n = snprintf(linkpath, sizeof(linkpath), "%s/link", tmpdir);
    if (n < 0 || (size_t)n >= sizeof(linkpath)) {
        fprintf(stderr, "FAIL: snprintf linkpath\n");
        goto cleanup;
    }

    dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) {
        fprintf(stderr, "FAIL: open dirfd: %s\n", strerror(errno));
        goto cleanup;
    }

    fd = open(filepath, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open target: %s\n", strerror(errno));
        goto cleanup;
    }

    /* 1. Positive: dirfd + relative pathname */
    if (setxattr(filepath, "user.test_rel", "val1", 4, 0) != 0) {
        fprintf(stderr, "FAIL: setxattr user.test_rel: %s\n", strerror(errno));
        goto cleanup;
    }
    if (sys_removexattrat(dirfd, "target", 0, "user.test_rel") != 0) {
        fprintf(stderr, "FAIL: removexattrat(dirfd, relative): %s\n", strerror(errno));
        goto cleanup;
    }
    if (getxattr(filepath, "user.test_rel", buf, sizeof(buf)) != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: user.test_rel still present (errno=%d)\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat removed user.test_rel via dirfd + relative pathname\n");

    /* 2. Positive: AT_FDCWD + absolute pathname */
    if (setxattr(filepath, "user.test_cwd", "val2", 4, 0) != 0) {
        fprintf(stderr, "FAIL: setxattr user.test_cwd: %s\n", strerror(errno));
        goto cleanup;
    }
    if (sys_removexattrat(AT_FDCWD, filepath, 0, "user.test_cwd") != 0) {
        fprintf(stderr, "FAIL: removexattrat(AT_FDCWD, filepath): %s\n", strerror(errno));
        goto cleanup;
    }
    if (getxattr(filepath, "user.test_cwd", buf, sizeof(buf)) != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: user.test_cwd still present (errno=%d)\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat removed user.test_cwd via AT_FDCWD + pathname\n");

    /* 3. Positive: AT_EMPTY_PATH with empty string on regular fd */
    if (fsetxattr(fd, "user.test_empty", "val3", 4, 0) != 0) {
        fprintf(stderr, "FAIL: fsetxattr user.test_empty: %s\n", strerror(errno));
        goto cleanup;
    }
    if (sys_removexattrat(fd, "", AT_EMPTY_PATH, "user.test_empty") != 0) {
        fprintf(stderr, "FAIL: removexattrat(fd, \"\", AT_EMPTY_PATH): %s\n", strerror(errno));
        goto cleanup;
    }
    if (fgetxattr(fd, "user.test_empty", buf, sizeof(buf)) != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: user.test_empty still present (errno=%d)\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat removed user.test_empty via fd + AT_EMPTY_PATH (\"\")\n");

    /* 4. Positive: AT_EMPTY_PATH with NULL pathname on regular fd */
    if (fsetxattr(fd, "user.test_null", "val4", 4, 0) != 0) {
        fprintf(stderr, "FAIL: fsetxattr user.test_null: %s\n", strerror(errno));
        goto cleanup;
    }
    if (sys_removexattrat(fd, NULL, AT_EMPTY_PATH, "user.test_null") != 0) {
        fprintf(stderr, "FAIL: removexattrat(fd, NULL, AT_EMPTY_PATH): %s\n", strerror(errno));
        goto cleanup;
    }
    if (fgetxattr(fd, "user.test_null", buf, sizeof(buf)) != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: user.test_null still present (errno=%d)\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat removed user.test_null via fd + AT_EMPTY_PATH (NULL)\n");

    /* 5. Positive: AT_SYMLINK_NOFOLLOW does not dereference symlink, 0 does */
    if (symlink(filepath, linkpath) != 0) {
        fprintf(stderr, "FAIL: symlink: %s\n", strerror(errno));
        goto cleanup;
    }
    if (setxattr(filepath, "user.test_sym", "val5", 4, 0) != 0) {
        fprintf(stderr, "FAIL: setxattr user.test_sym: %s\n", strerror(errno));
        goto cleanup;
    }
    if (sys_removexattrat(dirfd, "link", AT_SYMLINK_NOFOLLOW, "user.test_sym") != -1) {
        fprintf(stderr, "FAIL: removexattrat(AT_SYMLINK_NOFOLLOW) unexpectedly succeeded on symlink\n");
        goto cleanup;
    }
    len = getxattr(filepath, "user.test_sym", buf, sizeof(buf));
    if (len != 4) {
        fprintf(stderr, "FAIL: AT_SYMLINK_NOFOLLOW removed target xattr (len=%zd, errno=%d)\n", len, errno);
        goto cleanup;
    }
    if (sys_removexattrat(dirfd, "link", 0, "user.test_sym") != 0) {
        fprintf(stderr, "FAIL: removexattrat(dirfd, link, 0): %s\n", strerror(errno));
        goto cleanup;
    }
    if (getxattr(filepath, "user.test_sym", buf, sizeof(buf)) != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: user.test_sym still present after following symlink\n");
        goto cleanup;
    }
    printf("PASS: removexattrat honored AT_SYMLINK_NOFOLLOW and followed symlink when flags=0\n");

    /* 6. Negative: EINVAL on invalid at_flags */
    if (sys_removexattrat(dirfd, "target", ~0U, "user.test_inv") != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for invalid at_flags, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat rejected invalid at_flags with EINVAL\n");

    /* 7. Negative: ENODATA on nonexistent attribute */
    if (sys_removexattrat(dirfd, "target", 0, "user.nonexistent_attr") != -1 || errno != ENODATA) {
        fprintf(stderr, "FAIL: expected ENODATA for missing attribute, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat returned ENODATA for missing attribute\n");

    /* 8. Negative: ENOENT on missing file and empty pathname without AT_EMPTY_PATH */
    if (sys_removexattrat(dirfd, "no_such_file", 0, "user.test") != -1 || errno != ENOENT) {
        fprintf(stderr, "FAIL: expected ENOENT for missing file, got errno=%d\n", errno);
        goto cleanup;
    }
    if (sys_removexattrat(fd, "", 0, "user.test") != -1 || errno != ENOENT) {
        fprintf(stderr, "FAIL: expected ENOENT for empty path without AT_EMPTY_PATH, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat returned ENOENT for missing file and empty path without AT_EMPTY_PATH\n");

    /* 9. Negative: EBADF on invalid dirfd */
    if (sys_removexattrat(-1, "target", 0, "user.test") != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: expected EBADF for invalid dirfd, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat returned EBADF for invalid dirfd\n");

    /* 10. Negative: ENOTDIR on non-directory dirfd with relative pathname */
    if (sys_removexattrat(fd, "target", 0, "user.test") != -1 || errno != ENOTDIR) {
        fprintf(stderr, "FAIL: expected ENOTDIR for non-directory dirfd, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: removexattrat returned ENOTDIR for non-directory dirfd\n");

    rc = 0;

cleanup:
    if (fd >= 0)
        close(fd);
    if (dirfd >= 0)
        close(dirfd);
    if (linkpath[0] != '\0')
        unlink(linkpath);
    if (filepath[0] != '\0')
        unlink(filepath);
    rmdir(tmpdir);
    return rc;
}
