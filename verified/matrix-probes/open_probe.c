// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/fcntl.h>

#ifndef O_EMPTYPATH
#define O_EMPTYPATH (1 << 26)
#endif

static const char *err_name(int e)
{
    switch (e) {
    case ENOENT: return "ENOENT";
    case EINVAL: return "EINVAL";
    case ENOSYS: return "ENOSYS";
    case EBADF:  return "EBADF";
    case EPERM:  return "EPERM";
    case EACCES: return "EACCES";
    default:     return strerror(e);
    }
}

int main(void)
{
    /* Baseline: classic open(2) on /proc/self/cmdline */
    int bfd = (int)syscall(__NR_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY, 0);
    if (bfd >= 0) {
        char tmp[16];
        (void)read(bfd, tmp, sizeof(tmp));
        close(bfd);
        printf("BASELINE=PASS\n");
    } else {
        printf("BASELINE=FAIL\n");
        printf("DETAIL=baseline openat failed: %s (%d)\n", err_name(errno), errno);
        return 0;
    }

    /* Feature: O_EMPTYPATH reopening an O_PATH fd via openat(opath_fd, "", O_RDONLY|O_EMPTYPATH) */
    const char *path = "/tmp/kvm_matrix_open";
    const char payload[] = "kvm-o-emptypath";
    int fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        printf("FEATURE=FAIL\nERRNO=%s\nDETAIL=create temp file failed: %d\n", err_name(errno), errno);
        return 0;
    }
    (void)write(fd, payload, sizeof(payload) - 1);
    close(fd);

    int opath_fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_PATH, 0);
    if (opath_fd < 0) {
        unlink(path);
        printf("FEATURE=FAIL\nERRNO=%s\nDETAIL=open O_PATH failed: %d\n", err_name(errno), errno);
        return 0;
    }

    errno = 0;
    int rfd = (int)syscall(__NR_openat, opath_fd, "", O_RDONLY | O_EMPTYPATH, 0);
    if (rfd < 0) {
        int e = errno;
        close(opath_fd);
        unlink(path);
        printf("FEATURE=UNSUPPORTED\n");
        printf("ERRNO=%s\n", err_name(e));
        printf("DETAIL=openat(opath_fd, \"\", O_RDONLY|O_EMPTYPATH) returned -1/%s (errno=%d); kernel ignores O_EMPTYPATH before Linux 7.2\n",
               err_name(e), e);
        return 0;
    }

    char buf[64];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(rfd, buf, sizeof(buf) - 1);
    close(rfd);
    close(opath_fd);
    unlink(path);

    if (n == (ssize_t)(sizeof(payload) - 1) && memcmp(buf, payload, sizeof(payload) - 1) == 0) {
        printf("FEATURE=PASS\n");
        printf("ERRNO=NONE\n");
        printf("DETAIL=reopened O_PATH fd via O_EMPTYPATH and read %zd bytes ('%s')\n", n, buf);
    } else {
        printf("FEATURE=FAIL\nERRNO=EIO\nDETAIL=readback mismatch n=%zd\n", n);
    }
    return 0;
}
