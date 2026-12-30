// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/pidfd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void)
{
    int pidfd = -1;
    int rc = 1;
    int ret;
    struct pidfd_info full_info;
    struct pidfd_info unreq_info;
    union {
        struct pidfd_info info;
        unsigned char raw[sizeof(struct pidfd_info) + 16];
    } ver2_buf;
    unsigned long cmd_ver2;
    unsigned long cmd_small;
    long pg;
    size_t pagesz;
    void *bad_ptr;
    uint64_t expected_supported;
    size_t i;

    if (PIDFD_INFO_SIZE_VER0 != 64 || PIDFD_INFO_SIZE_VER1 != 72 ||
        PIDFD_INFO_SIZE_VER2 != 80) {
        fprintf(stderr,
                "FAIL: unexpected size constants: VER0=%d VER1=%d VER2=%d\n",
                PIDFD_INFO_SIZE_VER0, PIDFD_INFO_SIZE_VER1,
                PIDFD_INFO_SIZE_VER2);
        return 1;
    }
    if (sizeof(struct pidfd_info) < (size_t)PIDFD_INFO_SIZE_VER2) {
        fprintf(stderr,
                "FAIL: sizeof(struct pidfd_info)=%zu < PIDFD_INFO_SIZE_VER2=%d\n",
                sizeof(struct pidfd_info), PIDFD_INFO_SIZE_VER2);
        return 1;
    }
    printf("PASS: PIDFD_INFO_SIZE_VER2 == %d (sizeof(struct pidfd_info) == %zu)\n",
           PIDFD_INFO_SIZE_VER2, sizeof(struct pidfd_info));

    pidfd = (int)syscall(__NR_pidfd_open, getpid(), 0);
    if (pidfd < 0) {
        fprintf(stderr, "FAIL: pidfd_open(self): %s\n", strerror(errno));
        return 1;
    }

    /* 1. Full PIDFD_GET_INFO requesting PIDFD_INFO_SUPPORTED_MASK */
    memset(&full_info, 0, sizeof(full_info));
    full_info.mask = PIDFD_INFO_SUPPORTED_MASK;
    ret = ioctl(pidfd, PIDFD_GET_INFO, &full_info);
    if (ret != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO, SUPPORTED_MASK): %s\n",
                strerror(errno));
        goto out;
    }
    if (!(full_info.mask & PIDFD_INFO_PID) ||
        full_info.pid != (uint32_t)getpid() ||
        full_info.tgid != (uint32_t)getpid()) {
        fprintf(stderr,
                "FAIL: unexpected pid/tgid: mask=%#llx pid=%u tgid=%u\n",
                (unsigned long long)full_info.mask,
                (unsigned int)full_info.pid,
                (unsigned int)full_info.tgid);
        goto out;
    }
    if (!(full_info.mask & PIDFD_INFO_CREDS) ||
        full_info.ruid != (uint32_t)getuid()) {
        fprintf(stderr, "FAIL: unexpected creds: mask=%#llx ruid=%u\n",
                (unsigned long long)full_info.mask,
                (unsigned int)full_info.ruid);
        goto out;
    }
    if (!(full_info.mask & PIDFD_INFO_SUPPORTED_MASK)) {
        fprintf(stderr,
                "FAIL: PIDFD_INFO_SUPPORTED_MASK not set in returned mask (%#llx)\n",
                (unsigned long long)full_info.mask);
        goto out;
    }
    expected_supported = PIDFD_INFO_PID | PIDFD_INFO_CREDS |
                         PIDFD_INFO_EXIT | PIDFD_INFO_COREDUMP |
                         PIDFD_INFO_SUPPORTED_MASK;
    if ((full_info.supported_mask & expected_supported) != expected_supported) {
        fprintf(stderr,
                "FAIL: supported_mask=%#llx missing expected bits %#llx\n",
                (unsigned long long)full_info.supported_mask,
                (unsigned long long)expected_supported);
        goto out;
    }
    if ((~full_info.supported_mask & full_info.mask) != 0) {
        fprintf(stderr,
                "FAIL: returned mask=%#llx has bits outside supported_mask=%#llx\n",
                (unsigned long long)full_info.mask,
                (unsigned long long)full_info.supported_mask);
        goto out;
    }
    printf("PASS: PIDFD_GET_INFO returned supported_mask=%#llx\n",
           (unsigned long long)full_info.supported_mask);

    /* 2. Full PIDFD_GET_INFO without requesting PIDFD_INFO_SUPPORTED_MASK */
    memset(&unreq_info, 0, sizeof(unreq_info));
    ret = ioctl(pidfd, PIDFD_GET_INFO, &unreq_info);
    if (ret != 0) {
        fprintf(stderr, "FAIL: ioctl(PIDFD_GET_INFO, mask=0): %s\n",
                strerror(errno));
        goto out;
    }
    if ((unreq_info.mask & PIDFD_INFO_SUPPORTED_MASK) != 0 ||
        unreq_info.supported_mask != 0) {
        fprintf(stderr,
                "FAIL: supported_mask returned when not requested: mask=%#llx supported=%#llx\n",
                (unsigned long long)unreq_info.mask,
                (unsigned long long)unreq_info.supported_mask);
        goto out;
    }
    printf("PASS: PIDFD_INFO_SUPPORTED_MASK omitted when not requested\n");

    /* 3. Explicit PIDFD_INFO_SIZE_VER2 (80-byte) ioctl command */
    cmd_ver2 = _IOC(_IOC_DIR(PIDFD_GET_INFO), _IOC_TYPE(PIDFD_GET_INFO),
                    _IOC_NR(PIDFD_GET_INFO), PIDFD_INFO_SIZE_VER2);
    memset(ver2_buf.raw, 0xAA, sizeof(ver2_buf.raw));
    memset(ver2_buf.raw, 0, PIDFD_INFO_SIZE_VER2);
    ver2_buf.info.mask = PIDFD_INFO_SUPPORTED_MASK;
    ret = ioctl(pidfd, cmd_ver2, &ver2_buf.info);
    if (ret != 0) {
        fprintf(stderr, "FAIL: ioctl(VER2, size=%d): %s\n",
                PIDFD_INFO_SIZE_VER2, strerror(errno));
        goto out;
    }
    if (!(ver2_buf.info.mask & PIDFD_INFO_PID) ||
        ver2_buf.info.pid != (uint32_t)getpid()) {
        fprintf(stderr, "FAIL: VER2 ioctl bad pid: mask=%#llx pid=%u\n",
                (unsigned long long)ver2_buf.info.mask,
                (unsigned int)ver2_buf.info.pid);
        goto out;
    }
    for (i = PIDFD_INFO_SIZE_VER2; i < sizeof(ver2_buf.raw); i++) {
        if (ver2_buf.raw[i] != 0xAA) {
            fprintf(stderr, "FAIL: VER2 ioctl overwrote byte %zu (got %#x)\n",
                    i, (unsigned int)ver2_buf.raw[i]);
            goto out;
        }
    }
    if (offsetof(struct pidfd_info, supported_mask) +
        sizeof(ver2_buf.info.supported_mask) <= (size_t)PIDFD_INFO_SIZE_VER2) {
        if (!(ver2_buf.info.mask & PIDFD_INFO_SUPPORTED_MASK)) {
            fprintf(stderr,
                    "FAIL: VER2 ioctl did not set PIDFD_INFO_SUPPORTED_MASK\n");
            goto out;
        }
        if (ver2_buf.info.supported_mask != full_info.supported_mask) {
            fprintf(stderr,
                    "FAIL: VER2 supported_mask=%#llx != full=%#llx\n",
                    (unsigned long long)ver2_buf.info.supported_mask,
                    (unsigned long long)full_info.supported_mask);
            goto out;
        }
    }
    printf("PASS: PIDFD_INFO_SIZE_VER2 ioctl succeeded and respected 80-byte boundary\n");

    /* 4. Error case: EINVAL for NULL arg */
    errno = 0;
    ret = ioctl(pidfd, cmd_ver2, NULL);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: expected EINVAL for NULL arg, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    printf("PASS: VER2 ioctl with NULL arg failed with EINVAL\n");

    /* 5. Error case: EFAULT for invalid non-NULL user pointer */
    pg = sysconf(_SC_PAGESIZE);
    pagesz = (pg > 0) ? (size_t)pg : 4096;
    bad_ptr = mmap(NULL, pagesz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_ptr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE): %s\n", strerror(errno));
        goto out;
    }
    errno = 0;
    ret = ioctl(pidfd, cmd_ver2, bad_ptr);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr,
                "FAIL: expected EFAULT for PROT_NONE arg, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        munmap(bad_ptr, pagesz);
        goto out;
    }
    munmap(bad_ptr, pagesz);
    printf("PASS: VER2 ioctl with inaccessible pointer failed with EFAULT\n");

    /* 6. Error case: ENOTTY for undersized ioctl command (< PIDFD_INFO_SIZE_VER0) */
    cmd_small = _IOC(_IOC_DIR(PIDFD_GET_INFO), _IOC_TYPE(PIDFD_GET_INFO),
                     _IOC_NR(PIDFD_GET_INFO), PIDFD_INFO_SIZE_VER0 - 8);
    memset(&full_info, 0, sizeof(full_info));
    errno = 0;
    ret = ioctl(pidfd, cmd_small, &full_info);
    if (ret != -1 || errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: expected ENOTTY for undersized cmd, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    printf("PASS: undersized PIDFD_GET_INFO ioctl failed with ENOTTY\n");

    rc = 0;
out:
    if (pidfd >= 0)
        close(pidfd);
    return rc;
}
