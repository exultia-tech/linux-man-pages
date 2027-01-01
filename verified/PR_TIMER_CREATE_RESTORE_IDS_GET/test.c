// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/prctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int do_timer_create(int *id)
{
    return (int)syscall(__NR_timer_create, CLOCK_MONOTONIC, NULL, id);
}

static int do_timer_delete(int id)
{
    return (int)syscall(__NR_timer_delete, id);
}

int main(int argc, char **argv)
{
    int rc;

    if (argc == 2 && strcmp(argv[1], "--check-exec-reset") == 0) {
        errno = 0;
        rc = prctl(PR_TIMER_CREATE_RESTORE_IDS,
                   (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
                   0UL, 0UL, 0UL);
        if (rc != PR_TIMER_CREATE_RESTORE_IDS_OFF) {
            fprintf(stderr,
                    "FAIL: post-exec PR_TIMER_CREATE_RESTORE_IDS_GET=%d errno=%d\n",
                    rc, errno);
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }

    errno = 0;
    rc = prctl(PR_TIMER_CREATE_RESTORE_IDS,
               (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
               0UL, 0UL, 0UL);
    if (rc != PR_TIMER_CREATE_RESTORE_IDS_OFF) {
        fprintf(stderr,
                "FAIL: initial PR_TIMER_CREATE_RESTORE_IDS_GET=%d errno=%d\n",
                rc, errno);
        return EXIT_FAILURE;
    }
    printf("PASS: initial PR_TIMER_CREATE_RESTORE_IDS_GET returned 0 (OFF)\n");

    errno = 0;
    rc = prctl(PR_TIMER_CREATE_RESTORE_IDS,
               (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_ON,
               0UL, 0UL, 0UL);
    if (rc != 0) {
        fprintf(stderr,
                "FAIL: PR_TIMER_CREATE_RESTORE_IDS_ON rc=%d errno=%d\n",
                rc, errno);
        return EXIT_FAILURE;
    }
    errno = 0;
    rc = prctl(PR_TIMER_CREATE_RESTORE_IDS,
               (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
               0UL, 0UL, 0UL);
    if (rc != PR_TIMER_CREATE_RESTORE_IDS_ON) {
        fprintf(stderr,
                "FAIL: PR_TIMER_CREATE_RESTORE_IDS_GET after ON=%d errno=%d\n",
                rc, errno);
        return EXIT_FAILURE;
    }
    printf("PASS: PR_TIMER_CREATE_RESTORE_IDS_GET returned 1 (ON)\n");

    int id = 42;
    errno = 0;
    if (do_timer_create(&id) != 0 || id != 42) {
        fprintf(stderr,
                "FAIL: explicit timer_create(42) failed id=%d errno=%d\n",
                id, errno);
        return EXIT_FAILURE;
    }
    printf("PASS: timer_create allocated explicit timer ID 42\n");

    int dup_id = 42;
    errno = 0;
    if (do_timer_create(&dup_id) != -1 || errno != EBUSY) {
        fprintf(stderr,
                "FAIL: duplicate timer_create(42) expected EBUSY, got errno=%d\n",
                errno);
        (void)do_timer_delete(id);
        return EXIT_FAILURE;
    }
    printf("PASS: duplicate explicit timer_create failed with EBUSY\n");

    if (do_timer_delete(id) != 0) {
        fprintf(stderr, "FAIL: timer_delete(42) failed errno=%d\n", errno);
        return EXIT_FAILURE;
    }

    int neg_id = -1;
    errno = 0;
    if (do_timer_create(&neg_id) != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: timer_create(-1) expected EINVAL, got errno=%d\n",
                errno);
        return EXIT_FAILURE;
    }
    printf("PASS: negative explicit timer ID in timer_create failed with EINVAL\n");

    void *bad_ptr = mmap(NULL, 4096, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_ptr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    errno = 0;
    long fault_rc = syscall(__NR_timer_create, CLOCK_MONOTONIC, NULL, bad_ptr);
    int fault_err = errno;
    (void)munmap(bad_ptr, 4096);
    if (fault_rc != -1 || fault_err != EFAULT) {
        fprintf(stderr,
                "FAIL: timer_create(PROT_NONE) expected EFAULT, got rc=%ld errno=%d\n",
                fault_rc, fault_err);
        return EXIT_FAILURE;
    }
    printf("PASS: unreadable timerid pointer in timer_create failed with EFAULT\n");

    errno = 0;
    rc = prctl(PR_TIMER_CREATE_RESTORE_IDS,
               (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_OFF,
               0UL, 0UL, 0UL);
    if (rc != 0) {
        fprintf(stderr,
                "FAIL: PR_TIMER_CREATE_RESTORE_IDS_OFF rc=%d errno=%d\n",
                rc, errno);
        return EXIT_FAILURE;
    }
    errno = 0;
    rc = prctl(PR_TIMER_CREATE_RESTORE_IDS,
               (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
               0UL, 0UL, 0UL);
    if (rc != PR_TIMER_CREATE_RESTORE_IDS_OFF) {
        fprintf(stderr,
                "FAIL: PR_TIMER_CREATE_RESTORE_IDS_GET after OFF=%d errno=%d\n",
                rc, errno);
        return EXIT_FAILURE;
    }
    printf("PASS: PR_TIMER_CREATE_RESTORE_IDS_GET returned 0 (OFF) after disabling\n");

    int next_id = 1000;
    errno = 0;
    if (do_timer_create(&next_id) != 0 || next_id != 43) {
        fprintf(stderr,
                "FAIL: normal timer_create expected ID 43, got %d errno=%d\n",
                next_id, errno);
        return EXIT_FAILURE;
    }
    if (do_timer_delete(next_id) != 0) {
        fprintf(stderr, "FAIL: timer_delete(43) failed errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    printf("PASS: normal timer_create after OFF allocated sequential ID 43\n");

    errno = 0;
    if (prctl(PR_TIMER_CREATE_RESTORE_IDS, 3UL, 0UL, 0UL, 0UL) != -1 ||
        errno != EINVAL) {
        fprintf(stderr, "FAIL: invalid arg2 expected EINVAL, got errno=%d\n",
                errno);
        return EXIT_FAILURE;
    }
    printf("PASS: invalid arg2 for PR_TIMER_CREATE_RESTORE_IDS failed with EINVAL\n");

    errno = 0;
    if (prctl(PR_TIMER_CREATE_RESTORE_IDS,
              (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
              1UL, 0UL, 0UL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: nonzero arg3 expected EINVAL, got errno=%d\n",
                errno);
        return EXIT_FAILURE;
    }
    printf("PASS: nonzero arg3 for PR_TIMER_CREATE_RESTORE_IDS_GET failed with EINVAL\n");

    errno = 0;
    if (prctl(PR_TIMER_CREATE_RESTORE_IDS,
              (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
              0UL, 1UL, 0UL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: nonzero arg4 expected EINVAL, got errno=%d\n",
                errno);
        return EXIT_FAILURE;
    }
    printf("PASS: nonzero arg4 for PR_TIMER_CREATE_RESTORE_IDS_GET failed with EINVAL\n");

    errno = 0;
    if (prctl(PR_TIMER_CREATE_RESTORE_IDS,
              (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
              0UL, 0UL, 1UL) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: nonzero arg5 expected EINVAL, got errno=%d\n",
                errno);
        return EXIT_FAILURE;
    }
    printf("PASS: nonzero arg5 for PR_TIMER_CREATE_RESTORE_IDS_GET failed with EINVAL\n");

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork failed errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    if (pid == 0) {
        if (prctl(PR_TIMER_CREATE_RESTORE_IDS,
                  (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_ON,
                  0UL, 0UL, 0UL) != 0)
            _exit(2);
        if (prctl(PR_TIMER_CREATE_RESTORE_IDS,
                  (unsigned long)PR_TIMER_CREATE_RESTORE_IDS_GET,
                  0UL, 0UL, 0UL) != PR_TIMER_CREATE_RESTORE_IDS_ON)
            _exit(3);
        char flag[] = "--check-exec-reset";
        char *child_argv[] = { argv[0], flag, NULL };
        char *child_envp[] = { NULL };
        execve("/proc/self/exe", child_argv, child_envp);
        _exit(4);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
        fprintf(stderr, "FAIL: waitpid failed errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: execve reset child failed status=0x%x\n", status);
        return EXIT_FAILURE;
    }
    printf("PASS: execve reset PR_TIMER_CREATE_RESTORE_IDS_GET to 0 (OFF)\n");

    return EXIT_SUCCESS;
}
