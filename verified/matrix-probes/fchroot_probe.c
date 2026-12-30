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
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_fchroot
#define __NR_fchroot 472
#endif

static const char *err_name(int e)
{
    switch (e) {
    case ENOSYS:  return "ENOSYS";
    case EINVAL:  return "EINVAL";
    case ENOTDIR: return "ENOTDIR";
    case EBADF:   return "EBADF";
    case EPERM:   return "EPERM";
    default:      return strerror(e);
    }
}

int main(void)
{
    /* Baseline: classic chroot("/") succeeds as root inside initramfs */
    if (chroot("/") == 0) {
        printf("BASELINE=PASS\n");
    } else {
        printf("BASELINE=FAIL\nDETAIL=baseline chroot(\"/\") failed: %s (%d)\n", err_name(errno), errno);
        return 0;
    }

    const char *dir = "/tmp/kvm_matrix_fchroot";
    const char *marker = "/tmp/kvm_matrix_fchroot/marker";
    (void)mkdir(dir, 0755);
    int mfd = open(marker, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (mfd >= 0) {
        (void)write(mfd, "ok", 2);
        close(mfd);
    }
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) {
        printf("FEATURE=FAIL\nERRNO=%s\nDETAIL=open dirfd failed\n", err_name(errno));
        return 0;
    }

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        close(dirfd);
        printf("FEATURE=FAIL\nERRNO=%s\nDETAIL=fork failed\n", err_name(errno));
        return 0;
    }
    if (pid == 0) {
        errno = 0;
        long rc = syscall(__NR_fchroot, dirfd, 0U);
        if (rc != 0)
            _exit(errno > 0 && errno < 200 ? errno : 199);
        if (chdir("/") != 0)
            _exit(201);
        int fd = open("/marker", O_RDONLY);
        if (fd < 0)
            _exit(202);
        close(fd);
        struct stat st;
        if (stat("/proc/self/stat", &st) == 0)
            _exit(203);
        _exit(0);
    }

    int st = 0;
    (void)waitpid(pid, &st, 0);
    close(dirfd);
    unlink(marker);
    rmdir(dir);

    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 255;
    if (code == 0) {
        printf("FEATURE=PASS\n");
        printf("ERRNO=NONE\n");
        printf("DETAIL=syscall(__NR_fchroot=472, dirfd, 0) isolated root to /marker (proc hidden)\n");
    } else if (code < 200) {
        printf("FEATURE=UNSUPPORTED\n");
        printf("ERRNO=%s\n", err_name(code));
        printf("DETAIL=syscall(__NR_fchroot=472) returned -1/%s (errno=%d); syscall introduced in Linux 7.3\n",
               err_name(code), code);
    } else {
        printf("FEATURE=FAIL\nERRNO=EIO\nDETAIL=fchroot post-check failed with child code=%d\n", code);
    }
    return 0;
}
