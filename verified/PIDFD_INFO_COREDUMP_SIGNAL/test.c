// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/pidfd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int sys_pidfd_open(pid_t pid, unsigned int flags) {
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

int main(void) {
    struct pidfd_info info;
    int pidfd;

    pidfd = sys_pidfd_open(getpid(), 0);
    if (pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(self) failed: %s\n", strerror(errno));
        return 1;
    }

    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_SUPPORTED_MASK | PIDFD_INFO_COREDUMP_SIGNAL;
    if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_GET_INFO failed: %s\n", strerror(errno));
        close(pidfd);
        return 1;
    }
    if (!(info.supported_mask & PIDFD_INFO_COREDUMP_SIGNAL)) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP_SIGNAL missing from supported_mask=0x%llx\n",
                (unsigned long long)info.supported_mask);
        close(pidfd);
        return 1;
    }
    printf("PASS: PIDFD_INFO_COREDUMP_SIGNAL advertised in supported_mask=0x%llx\n",
           (unsigned long long)info.supported_mask);

    if (info.mask & PIDFD_INFO_COREDUMP_SIGNAL) {
        fprintf(stderr, "FAIL: live task unexpectedly set PIDFD_INFO_COREDUMP_SIGNAL\n");
        close(pidfd);
        return 1;
    }
    printf("PASS: live task leaves PIDFD_INFO_COREDUMP_SIGNAL unset\n");

    /* fs/pidfs.c checks if (!uinfo) return -EINVAL before copy_from_user(). */
    errno = 0;
    if (ioctl(pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d (%s)\n",
                errno, strerror(errno));
        close(pidfd);
        return 1;
    }
    printf("PASS: NULL arg to PIDFD_GET_INFO rejected with EINVAL\n");

    /* Non-NULL unmapped pointer triggers copy_from_user() -> EFAULT. */
    errno = 0;
    if (ioctl(pidfd, PIDFD_GET_INFO, (void *)(uintptr_t)0x1000) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for unmapped arg, got errno=%d (%s)\n",
                errno, strerror(errno));
        close(pidfd);
        return 1;
    }
    printf("PASS: unmapped arg to PIDFD_GET_INFO rejected with EFAULT\n");

    /* Verify coredump_signal field size/presence on VER0 request leaves memory untouched. */
    memset(&info, 0xaa, sizeof(info));
    info.mask = PIDFD_INFO_SUPPORTED_MASK;
    unsigned int ver0_cmd = _IOWR(PIDFS_IOCTL_MAGIC, 11, char[PIDFD_INFO_SIZE_VER0]);
    if (ioctl(pidfd, ver0_cmd, &info) != 0) {
        fprintf(stderr, "FAIL: PIDFD_INFO_SIZE_VER0 ioctl failed: %s\n", strerror(errno));
        close(pidfd);
        return 1;
    }
    if (info.coredump_signal != 0xaaaaaaaaU) {
        fprintf(stderr, "FAIL: VER0 request modified coredump_signal (0x%x)\n", info.coredump_signal);
        close(pidfd);
        return 1;
    }
    printf("PASS: PIDFD_INFO_SIZE_VER0 leaves coredump_signal untouched\n");

    close(pidfd);
    return 0;
}
