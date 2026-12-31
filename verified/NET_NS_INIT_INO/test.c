// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(NET_NS_INIT_INO == 0xEFFFFFF9U,
               "NET_NS_INIT_INO must equal 0xEFFFFFF9U");
_Static_assert(NET_NS_INIT_INO != IPC_NS_INIT_INO &&
               NET_NS_INIT_INO != UTS_NS_INIT_INO &&
               NET_NS_INIT_INO != USER_NS_INIT_INO &&
               NET_NS_INIT_INO != PID_NS_INIT_INO &&
               NET_NS_INIT_INO != CGROUP_NS_INIT_INO &&
               NET_NS_INIT_INO != TIME_NS_INIT_INO &&
               NET_NS_INIT_INO != MNT_NS_INIT_INO,
               "NET_NS_INIT_INO must be unique within enum init_ns_ino");

int main(void)
{
    struct stat st_init;
    struct stat st_self;
    struct stat st_fd;
    int ns_fd;
    int devnull_fd;
    int ret;
    int saved_errno;
    pid_t pid;
    int status;

    if (stat("/proc/1/ns/net", &st_init) != 0) {
        fprintf(stderr, "FAIL: stat(/proc/1/ns/net): %s\n", strerror(errno));
        return 1;
    }
    if (st_init.st_ino != (ino_t)NET_NS_INIT_INO) {
        fprintf(stderr,
                "FAIL: /proc/1/ns/net st_ino=0x%llx, expected NET_NS_INIT_INO=0x%x\n",
                (unsigned long long)st_init.st_ino,
                (unsigned int)NET_NS_INIT_INO);
        return 1;
    }
    printf("PASS: stat(/proc/1/ns/net) st_ino matches NET_NS_INIT_INO (0x%x)\n",
           (unsigned int)NET_NS_INIT_INO);

    if (stat("/proc/self/ns/net", &st_self) != 0) {
        fprintf(stderr, "FAIL: stat(/proc/self/ns/net): %s\n", strerror(errno));
        return 1;
    }
    if (st_self.st_ino != (ino_t)NET_NS_INIT_INO) {
        fprintf(stderr,
                "FAIL: /proc/self/ns/net st_ino=0x%llx, expected NET_NS_INIT_INO=0x%x\n",
                (unsigned long long)st_self.st_ino,
                (unsigned int)NET_NS_INIT_INO);
        return 1;
    }
    printf("PASS: stat(/proc/self/ns/net) st_ino matches NET_NS_INIT_INO (0x%x)\n",
           (unsigned int)NET_NS_INIT_INO);

    ns_fd = open("/proc/self/ns/net", O_RDONLY);
    if (ns_fd < 0) {
        fprintf(stderr, "FAIL: open(/proc/self/ns/net): %s\n", strerror(errno));
        return 1;
    }
    if (fstat(ns_fd, &st_fd) != 0) {
        fprintf(stderr, "FAIL: fstat(/proc/self/ns/net): %s\n", strerror(errno));
        close(ns_fd);
        return 1;
    }
    if (st_fd.st_ino != (ino_t)NET_NS_INIT_INO) {
        fprintf(stderr,
                "FAIL: fstat(/proc/self/ns/net) st_ino=0x%llx, expected 0x%x\n",
                (unsigned long long)st_fd.st_ino,
                (unsigned int)NET_NS_INIT_INO);
        close(ns_fd);
        return 1;
    }
    ret = ioctl(ns_fd, NS_GET_NSTYPE);
    if (ret < 0 || (unsigned int)ret != (unsigned int)CLONE_NEWNET) {
        fprintf(stderr,
                "FAIL: ioctl(/proc/self/ns/net, NS_GET_NSTYPE) returned %d (errno=%d: %s), expected CLONE_NEWNET\n",
                ret, errno, strerror(errno));
        close(ns_fd);
        return 1;
    }
    close(ns_fd);
    printf("PASS: fstat and ioctl(NS_GET_NSTYPE) confirmed initial network namespace\n");

    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork(): %s\n", strerror(errno));
        return 1;
    }
    if (pid == 0) {
        struct stat st_child;
        struct stat st_child_fd;
        struct stat st_pid1;
        int cfd;
        int cret;

        if (unshare(CLONE_NEWNET) != 0) {
            fprintf(stderr, "FAIL: child unshare(CLONE_NEWNET): %s\n", strerror(errno));
            fflush(stderr);
            _exit(1);
        }
        if (stat("/proc/self/ns/net", &st_child) != 0) {
            fprintf(stderr, "FAIL: child stat(/proc/self/ns/net): %s\n", strerror(errno));
            fflush(stderr);
            _exit(1);
        }
        if (st_child.st_ino == (ino_t)NET_NS_INIT_INO) {
            fprintf(stderr,
                    "FAIL: child non-initial netns unexpectedly has NET_NS_INIT_INO (0x%llx)\n",
                    (unsigned long long)st_child.st_ino);
            fflush(stderr);
            _exit(1);
        }
        cfd = open("/proc/self/ns/net", O_RDONLY);
        if (cfd < 0) {
            fprintf(stderr, "FAIL: child open(/proc/self/ns/net): %s\n", strerror(errno));
            fflush(stderr);
            _exit(1);
        }
        if (fstat(cfd, &st_child_fd) != 0 || st_child_fd.st_ino != st_child.st_ino) {
            fprintf(stderr, "FAIL: child fstat mismatch\n");
            close(cfd);
            fflush(stderr);
            _exit(1);
        }
        cret = ioctl(cfd, NS_GET_NSTYPE);
        close(cfd);
        if (cret < 0 || (unsigned int)cret != (unsigned int)CLONE_NEWNET) {
            fprintf(stderr,
                    "FAIL: child ioctl(NS_GET_NSTYPE) returned %d, expected CLONE_NEWNET\n",
                    cret);
            fflush(stderr);
            _exit(1);
        }
        if (stat("/proc/1/ns/net", &st_pid1) != 0 ||
            st_pid1.st_ino != (ino_t)NET_NS_INIT_INO) {
            fprintf(stderr, "FAIL: child view of /proc/1/ns/net did not match NET_NS_INIT_INO\n");
            fflush(stderr);
            _exit(1);
        }
        printf("PASS: child non-initial netns has distinct st_ino=0x%llx (!= 0x%x)\n",
               (unsigned long long)st_child.st_ino,
               (unsigned int)NET_NS_INIT_INO);
        fflush(stdout);
        _exit(0);
    }

    if (waitpid(pid, &status, 0) != pid) {
        fprintf(stderr, "FAIL: waitpid(): %s\n", strerror(errno));
        return 1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child verification failed (status=0x%x)\n", status);
        return 1;
    }

    devnull_fd = open("/dev/null", O_RDONLY);
    if (devnull_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/null): %s\n", strerror(errno));
        return 1;
    }
    errno = 0;
    ret = ioctl(devnull_fd, NS_GET_NSTYPE);
    saved_errno = errno;
    close(devnull_fd);
    if (ret != -1 || saved_errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: ioctl(/dev/null, NS_GET_NSTYPE) returned %d errno=%d (%s), expected -1 ENOTTY\n",
                ret, saved_errno, strerror(saved_errno));
        return 1;
    }
    printf("PASS: ioctl(/dev/null, NS_GET_NSTYPE) failed with ENOTTY as expected\n");

    return 0;
}
