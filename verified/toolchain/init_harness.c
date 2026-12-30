// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void ensure_mount(const char *src, const char *target,
                         const char *fstype, unsigned long flags,
                         const char *data) {
    if (mkdir(target, 0755) == -1 && errno != EEXIST) {
        fprintf(stderr, "init_harness: mkdir(%s): %s\n", target, strerror(errno));
    }
    if (mount(src, target, fstype, flags, data) == -1 && errno != EBUSY && errno != ENODEV) {
        fprintf(stderr, "init_harness: mount(%s -> %s, %s): %s\n",
                src, target, fstype, strerror(errno));
    }
}

static void setup_devpts(void) {
    struct stat st;

    ensure_mount("devpts", "/dev/pts", "devpts",
                 MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666");
    if (stat("/dev/ptmx", &st) != 0) {
        if (symlink("/dev/pts/ptmx", "/dev/ptmx") != 0 && errno != EEXIST) {
            fprintf(stderr, "init_harness: symlink(/dev/ptmx): %s\n", strerror(errno));
        }
    }
}

static void bring_up_loopback(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    struct sockaddr_in addr;

    if (fd < 0) {
        return;
    }
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    memcpy(&ifr.ifr_addr, &addr, sizeof(addr));
    (void)ioctl(fd, SIOCSIFADDR, &ifr);

    addr.sin_addr.s_addr = htonl(0xff000000U);
    memcpy(&ifr.ifr_addr, &addr, sizeof(addr));
    (void)ioctl(fd, SIOCSIFNETMASK, &ifr);

    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        (void)ioctl(fd, SIOCSIFFLAGS, &ifr);
    }
    close(fd);
}

static int cmdline_has_unpriv(void) {
    char buf[4096];
    int fd = open("/proc/cmdline", O_RDONLY);
    ssize_t n;

    if (fd < 0) {
        return 0;
    }
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    return strstr(buf, "kvm.unpriv=1") != NULL;
}

int main(void) {
    struct utsname uts;
    int status = 0;
    int rc = 127;
    int unpriv = 0;
    pid_t pid;
    const int timeout_sec = 20;
    struct timespec start, now, nap = { .tv_sec = 0, .tv_nsec = 20000000L };

    ensure_mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    ensure_mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    ensure_mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, NULL);
    setup_devpts();
    ensure_mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, NULL);
    ensure_mount("cgroup2", "/sys/fs/cgroup", "cgroup2", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    ensure_mount("tracefs", "/sys/kernel/tracing", "tracefs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    ensure_mount("debugfs", "/sys/kernel/debug", "debugfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    mkdir("/run", 0755);
    bring_up_loopback();
    unpriv = cmdline_has_unpriv();

    if (uname(&uts) == 0) {
        printf("===FORGE_UNAME=%s %s %s %s===\n",
               uts.sysname, uts.release, uts.version, uts.machine);
    } else {
        printf("===FORGE_UNAME=UNKNOWN===\n");
    }
    printf("===FORGE_UID=%d===\n", unpriv ? 65534 : 0);
    printf("===FORGE_TEST_START===\n");
    fflush(stdout);

    clock_gettime(CLOCK_MONOTONIC, &start);
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "init_harness: fork: %s\n", strerror(errno));
        printf("===FORGE_TEST_END===\n");
        printf("===FORGE_TEST_RC=126===\n");
        fflush(stdout);
        sync();
        reboot(RB_POWER_OFF);
        return 126;
    }
    if (pid == 0) {
        char *argv[] = { "/test_bin", NULL };
        char *envp[] = {
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            unpriv ? "HOME=/tmp" : "HOME=/root",
            "TMPDIR=/tmp",
            NULL
        };
        if (unpriv) {
            if (setgroups(0, NULL) != 0 ||
                setresgid(65534, 65534, 65534) != 0 ||
                setresuid(65534, 65534, 65534) != 0) {
                fprintf(stderr, "init_harness: drop privileges failed: %s\n", strerror(errno));
                _exit(125);
            }
        }
        if (chdir("/tmp") != 0) {
            /* ignore */
        }
        execve("/test_bin", argv, envp);
        fprintf(stderr, "init_harness: execve(/test_bin): %s\n", strerror(errno));
        _exit(127);
    }

    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            break;
        }
        if (w == -1 && errno != EINTR) {
            fprintf(stderr, "init_harness: waitpid: %s\n", strerror(errno));
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        if ((now.tv_sec - start.tv_sec) >= timeout_sec) {
            fprintf(stderr, "init_harness: test timed out after %ds\n", timeout_sec);
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            printf("===FORGE_TEST_END===\n");
            printf("===FORGE_TEST_TIMEOUT=1===\n");
            printf("===FORGE_TEST_RC=124===\n");
            fflush(stdout);
            sync();
            reboot(RB_POWER_OFF);
            return 124;
        }
        nanosleep(&nap, NULL);
    }

    fflush(stdout);
    fflush(stderr);
    printf("\n===FORGE_TEST_END===\n");
    if (WIFEXITED(status)) {
        rc = WEXITSTATUS(status);
        printf("===FORGE_TEST_RC=%d===\n", rc);
    } else if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        rc = 128 + sig;
        printf("===FORGE_TEST_SIGNAL=%d===\n", sig);
        printf("===FORGE_TEST_RC=%d===\n", rc);
    } else {
        printf("===FORGE_TEST_RC=125===\n");
    }
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    return rc;
}
