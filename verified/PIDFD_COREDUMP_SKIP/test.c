// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/pidfd.h>

struct small_pidfd_info {
    __u64 mask;
};

static int
sys_pidfd_open(pid_t pid, unsigned int flags)
{
    return (int)syscall(__NR_pidfd_open, pid, flags);
}

int
main(void)
{
    int c2p[2];
    int p2c[2];
    pid_t child;
    int pidfd;
    struct pidfd_info info;
    struct small_pidfd_info small;
    unsigned long bad_cmd;
    char ch;
    int status;
    long page_size;
    void *fault_ptr;

    if (pipe(c2p) != 0 || pipe(p2c) != 0) {
        perror("FAIL: pipe");
        return 1;
    }

    child = fork();
    if (child < 0) {
        perror("FAIL: fork");
        return 1;
    }

    if (child == 0) {
        close(c2p[0]);
        close(p2c[1]);

        if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
            perror("FAIL: child prctl(PR_SET_DUMPABLE, 0)");
            _exit(2);
        }
        ch = '1';
        if (write(c2p[1], &ch, 1) != 1)
            _exit(3);
        if (read(p2c[0], &ch, 1) != 1)
            _exit(4);

        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
            perror("FAIL: child prctl(PR_SET_DUMPABLE, 1)");
            _exit(5);
        }
        ch = '2';
        if (write(c2p[1], &ch, 1) != 1)
            _exit(6);
        if (read(p2c[0], &ch, 1) != 1)
            _exit(7);

        close(c2p[1]);
        close(p2c[0]);
        _exit(0);
    }

    close(c2p[1]);
    close(p2c[0]);

    if (read(c2p[0], &ch, 1) != 1 || ch != '1') {
        fprintf(stderr, "FAIL: failed to synchronize step 1 with child\n");
        return 1;
    }

    pidfd = sys_pidfd_open(child, 0);
    if (pidfd < 0) {
        perror("FAIL: pidfd_open");
        return 1;
    }

    /* Positive path: undumpable task reports PIDFD_COREDUMP_SKIP */
    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP;
    if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
        perror("FAIL: ioctl(PIDFD_GET_INFO) undumpable");
        return 1;
    }
    if ((info.mask & PIDFD_INFO_COREDUMP) == 0) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not set in mask (%#llx)\n",
                (unsigned long long)info.mask);
        return 1;
    }
    if ((info.coredump_mask & PIDFD_COREDUMP_SKIP) == 0) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMP_SKIP not set for undumpable child (coredump_mask=%#x)\n",
                (unsigned int)info.coredump_mask);
        return 1;
    }
    if ((info.coredump_mask & (PIDFD_COREDUMPED | PIDFD_COREDUMP_USER | PIDFD_COREDUMP_ROOT)) != 0) {
        fprintf(stderr, "FAIL: unexpected flags alongside PIDFD_COREDUMP_SKIP (coredump_mask=%#x)\n",
                (unsigned int)info.coredump_mask);
        return 1;
    }
    printf("PASS: undumpable task reports PIDFD_COREDUMP_SKIP (mask=%#llx, coredump_mask=%#x)\n",
           (unsigned long long)info.mask, (unsigned int)info.coredump_mask);

    /* Contrast path: dumpable task clears PIDFD_COREDUMP_SKIP and sets PIDFD_COREDUMP_USER */
    ch = 'a';
    if (write(p2c[1], &ch, 1) != 1) {
        perror("FAIL: write step 2");
        return 1;
    }
    if (read(c2p[0], &ch, 1) != 1 || ch != '2') {
        fprintf(stderr, "FAIL: failed to synchronize step 2 with child\n");
        return 1;
    }

    memset(&info, 0, sizeof(info));
    info.mask = PIDFD_INFO_COREDUMP;
    if (ioctl(pidfd, PIDFD_GET_INFO, &info) != 0) {
        perror("FAIL: ioctl(PIDFD_GET_INFO) dumpable");
        return 1;
    }
    if ((info.mask & PIDFD_INFO_COREDUMP) == 0) {
        fprintf(stderr, "FAIL: PIDFD_INFO_COREDUMP not set for dumpable child\n");
        return 1;
    }
    if ((info.coredump_mask & PIDFD_COREDUMP_SKIP) != 0) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMP_SKIP unexpectedly set for dumpable child (coredump_mask=%#x)\n",
                (unsigned int)info.coredump_mask);
        return 1;
    }
    if ((info.coredump_mask & PIDFD_COREDUMP_USER) == 0) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMP_USER not set for dumpable child (coredump_mask=%#x)\n",
                (unsigned int)info.coredump_mask);
        return 1;
    }
    if ((info.coredump_mask & PIDFD_COREDUMPED) != 0) {
        fprintf(stderr, "FAIL: PIDFD_COREDUMPED unexpectedly set for live child (coredump_mask=%#x)\n",
                (unsigned int)info.coredump_mask);
        return 1;
    }
    printf("PASS: dumpable task reports PIDFD_COREDUMP_USER without PIDFD_COREDUMP_SKIP (coredump_mask=%#x)\n",
           (unsigned int)info.coredump_mask);

    /* Error case: NULL arg -> EINVAL */
    errno = 0;
    if (ioctl(pidfd, PIDFD_GET_INFO, NULL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for NULL arg, got errno=%d\n", errno);
        return 1;
    }
    printf("PASS: NULL arg fails with EINVAL\n");

    /* Error case: invalid non-NULL pointer -> EFAULT */
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
        page_size = 4096;
    fault_ptr = mmap(NULL, (size_t)page_size, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fault_ptr == MAP_FAILED) {
        perror("FAIL: mmap PROT_NONE");
        return 1;
    }
    errno = 0;
    if (ioctl(pidfd, PIDFD_GET_INFO, fault_ptr) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE arg, got errno=%d\n", errno);
        munmap(fault_ptr, (size_t)page_size);
        return 1;
    }
    munmap(fault_ptr, (size_t)page_size);
    printf("PASS: invalid non-NULL pointer fails with EFAULT\n");

    /* Error case: undersized ioctl command -> ENOTTY */
    memset(&small, 0, sizeof(small));
    bad_cmd = _IOWR(PIDFS_IOCTL_MAGIC, _IOC_NR(PIDFD_GET_INFO),
                    struct small_pidfd_info);
    errno = 0;
    if (ioctl(pidfd, bad_cmd, &small) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: expected ENOTTY for undersized command, got errno=%d\n", errno);
        return 1;
    }
    printf("PASS: undersized PIDFD_GET_INFO command fails with ENOTTY\n");

    ch = 'b';
    if (write(p2c[1], &ch, 1) != 1) {
        perror("FAIL: write exit signal");
        return 1;
    }
    close(p2c[1]);
    close(c2p[0]);
    close(pidfd);

    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child exited abnormally (status=%#x)\n", status);
        return 1;
    }

    printf("PASS: all PIDFD_COREDUMP_SKIP checks succeeded\n");
    return 0;
}
