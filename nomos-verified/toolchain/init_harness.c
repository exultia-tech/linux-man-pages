#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void ensure_mount(const char *src, const char *target,
                         const char *fstype, unsigned long flags) {
    if (mkdir(target, 0755) == -1 && errno != EEXIST) {
        fprintf(stderr, "init_harness: mkdir(%s): %s\n", target, strerror(errno));
    }
    if (mount(src, target, fstype, flags, NULL) == -1 && errno != EBUSY) {
        fprintf(stderr, "init_harness: mount(%s -> %s, %s): %s\n",
                src, target, fstype, strerror(errno));
    }
}

int main(void) {
    struct utsname uts;
    int status = 0;
    int rc = 127;
    pid_t pid;
    const int timeout_sec = 20;
    struct timespec start, now, nap = { .tv_sec = 0, .tv_nsec = 20000000L };

    ensure_mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV);
    ensure_mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV);
    ensure_mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID);
    ensure_mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV);
    mkdir("/run", 0755);

    if (uname(&uts) == 0) {
        printf("===FORGE_UNAME=%s %s %s %s===\n",
               uts.sysname, uts.release, uts.version, uts.machine);
    } else {
        printf("===FORGE_UNAME=UNKNOWN===\n");
    }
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
            "HOME=/root",
            "TMPDIR=/tmp",
            NULL
        };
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
