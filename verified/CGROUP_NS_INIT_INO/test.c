// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/nsfs.h>

#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif

_Static_assert(CGROUP_NS_INIT_INO == 0xEFFFFFFBU,
               "CGROUP_NS_INIT_INO must equal 0xEFFFFFFBU");

int main(void)
{
    enum init_ns_ino expected = CGROUP_NS_INIT_INO;
    struct stat st_init;
    struct stat st_self;
    struct stat st_fd;
    int fd;
    int nstype;
    int pfd[2];
    pid_t pid;
    int status;

    if ((unsigned int)expected != 0xEFFFFFFBU) {
        fprintf(stderr, "FAIL: CGROUP_NS_INIT_INO is 0x%x, expected 0xEFFFFFFB\n",
                (unsigned int)expected);
        return EXIT_FAILURE;
    }
    printf("PASS: CGROUP_NS_INIT_INO constant equals 0x%x\n",
           (unsigned int)expected);

    if (stat("/proc/1/ns/cgroup", &st_init) != 0) {
        fprintf(stderr, "FAIL: stat(/proc/1/ns/cgroup) failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    if (st_init.st_ino != (ino_t)CGROUP_NS_INIT_INO) {
        fprintf(stderr,
                "FAIL: /proc/1/ns/cgroup st_ino=0x%llx, expected 0x%x\n",
                (unsigned long long)st_init.st_ino,
                (unsigned int)CGROUP_NS_INIT_INO);
        return EXIT_FAILURE;
    }
    printf("PASS: stat(/proc/1/ns/cgroup) st_ino matches CGROUP_NS_INIT_INO (0x%llx)\n",
           (unsigned long long)st_init.st_ino);

    if (stat("/proc/self/ns/cgroup", &st_self) != 0) {
        fprintf(stderr, "FAIL: stat(/proc/self/ns/cgroup) failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    if (st_self.st_ino != (ino_t)CGROUP_NS_INIT_INO) {
        fprintf(stderr,
                "FAIL: /proc/self/ns/cgroup st_ino=0x%llx, expected 0x%x\n",
                (unsigned long long)st_self.st_ino,
                (unsigned int)CGROUP_NS_INIT_INO);
        return EXIT_FAILURE;
    }
    printf("PASS: stat(/proc/self/ns/cgroup) st_ino matches CGROUP_NS_INIT_INO (0x%llx)\n",
           (unsigned long long)st_self.st_ino);

    fd = open("/proc/self/ns/cgroup", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open(/proc/self/ns/cgroup) failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    if (fstat(fd, &st_fd) != 0) {
        fprintf(stderr, "FAIL: fstat(/proc/self/ns/cgroup) failed: %s\n",
                strerror(errno));
        close(fd);
        return EXIT_FAILURE;
    }
    if (st_fd.st_ino != (ino_t)CGROUP_NS_INIT_INO) {
        fprintf(stderr,
                "FAIL: fstat(/proc/self/ns/cgroup) st_ino=0x%llx, expected 0x%x\n",
                (unsigned long long)st_fd.st_ino,
                (unsigned int)CGROUP_NS_INIT_INO);
        close(fd);
        return EXIT_FAILURE;
    }
    nstype = ioctl(fd, NS_GET_NSTYPE);
    if (nstype != CLONE_NEWCGROUP) {
        fprintf(stderr,
                "FAIL: ioctl(NS_GET_NSTYPE) returned %d (errno=%d), expected CLONE_NEWCGROUP (0x%x)\n",
                nstype, errno, CLONE_NEWCGROUP);
        close(fd);
        return EXIT_FAILURE;
    }
    close(fd);
    printf("PASS: fstat() matches CGROUP_NS_INIT_INO and NS_GET_NSTYPE returns CLONE_NEWCGROUP\n");

    fflush(stdout);
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork() failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    if (pid == 0) {
        struct stat st_child;
        struct stat st_child_fd;
        int cfd;
        int child_nstype;

        if (unshare(CLONE_NEWCGROUP) != 0) {
            fprintf(stderr, "FAIL: unshare(CLONE_NEWCGROUP) failed: %s\n",
                    strerror(errno));
            _exit(EXIT_FAILURE);
        }
        if (stat("/proc/self/ns/cgroup", &st_child) != 0) {
            fprintf(stderr, "FAIL: child stat(/proc/self/ns/cgroup) failed: %s\n",
                    strerror(errno));
            _exit(EXIT_FAILURE);
        }
        if (st_child.st_ino == (ino_t)CGROUP_NS_INIT_INO) {
            fprintf(stderr,
                    "FAIL: child after unshare(CLONE_NEWCGROUP) still has CGROUP_NS_INIT_INO (0x%llx)\n",
                    (unsigned long long)st_child.st_ino);
            _exit(EXIT_FAILURE);
        }
        cfd = open("/proc/self/ns/cgroup", O_RDONLY | O_CLOEXEC);
        if (cfd < 0) {
            fprintf(stderr, "FAIL: child open(/proc/self/ns/cgroup) failed: %s\n",
                    strerror(errno));
            _exit(EXIT_FAILURE);
        }
        if (fstat(cfd, &st_child_fd) != 0) {
            fprintf(stderr, "FAIL: child fstat(/proc/self/ns/cgroup) failed: %s\n",
                    strerror(errno));
            close(cfd);
            _exit(EXIT_FAILURE);
        }
        if (st_child_fd.st_ino != st_child.st_ino ||
            st_child_fd.st_ino == (ino_t)CGROUP_NS_INIT_INO) {
            fprintf(stderr,
                    "FAIL: child fstat st_ino=0x%llx does not match non-initial st_ino=0x%llx\n",
                    (unsigned long long)st_child_fd.st_ino,
                    (unsigned long long)st_child.st_ino);
            close(cfd);
            _exit(EXIT_FAILURE);
        }
        child_nstype = ioctl(cfd, NS_GET_NSTYPE);
        if (child_nstype != CLONE_NEWCGROUP) {
            fprintf(stderr,
                    "FAIL: child NS_GET_NSTYPE returned %d (errno=%d), expected CLONE_NEWCGROUP\n",
                    child_nstype, errno);
            close(cfd);
            _exit(EXIT_FAILURE);
        }
        close(cfd);
        printf("PASS: unshare(CLONE_NEWCGROUP) yields non-initial st_ino=0x%llx != CGROUP_NS_INIT_INO\n",
               (unsigned long long)st_child.st_ino);
        fflush(stdout);
        _exit(EXIT_SUCCESS);
    }
    if (waitpid(pid, &status, 0) < 0) {
        fprintf(stderr, "FAIL: waitpid() failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child process failed (status=0x%x)\n", status);
        return EXIT_FAILURE;
    }

    if (pipe(pfd) != 0) {
        fprintf(stderr, "FAIL: pipe() failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    errno = 0;
    nstype = ioctl(pfd[0], NS_GET_NSTYPE);
    if (nstype != -1 || errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: ioctl(NS_GET_NSTYPE) on pipe fd returned %d with errno=%d (%s), expected -1 with ENOTTY\n",
                nstype, errno, strerror(errno));
        close(pfd[0]);
        close(pfd[1]);
        return EXIT_FAILURE;
    }
    close(pfd[0]);
    close(pfd[1]);
    printf("PASS: ioctl(NS_GET_NSTYPE) on non-nsfs fd fails with ENOTTY\n");

    return EXIT_SUCCESS;
}
