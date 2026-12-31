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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <linux/fs.h>
#include <linux/ioctl.h>

_Static_assert(LBMD_PI_CSUM_NONE == 0, "LBMD_PI_CSUM_NONE must be 0");
_Static_assert(LBMD_PI_CSUM_IP == 1, "LBMD_PI_CSUM_IP must be 1");
_Static_assert(LBMD_PI_CSUM_CRC16_T10DIF == 2,
               "LBMD_PI_CSUM_CRC16_T10DIF must be 2");
_Static_assert(LBMD_PI_CSUM_CRC64_NVME == 4,
               "LBMD_PI_CSUM_CRC64_NVME must be 4");
_Static_assert(LBMD_PI_CAP_INTEGRITY == (1 << 0),
               "LBMD_PI_CAP_INTEGRITY must be (1 << 0)");
_Static_assert(LBMD_PI_CAP_REFTAG == (1 << 1),
               "LBMD_PI_CAP_REFTAG must be (1 << 1)");
_Static_assert(LBMD_SIZE_VER0 == 16, "LBMD_SIZE_VER0 must be 16");
_Static_assert(sizeof(struct logical_block_metadata_cap) >= LBMD_SIZE_VER0,
               "struct logical_block_metadata_cap must be >= LBMD_SIZE_VER0");

int main(void)
{
    int rc = EXIT_FAILURE;
    int loop_fd = -1;
    int null_fd = -1;
    int reg_fd = -1;
    void *prot_none = MAP_FAILED;
    long page_size = 4096;
    struct logical_block_metadata_cap cap;
    unsigned long short_cmd;
    char tmpl[] = "/tmp/lbmd_cap_test_XXXXXX";
    int saved_errno;
    int csum_ip = LBMD_PI_CSUM_IP;

    if (csum_ip != 1 ||
        csum_ip == LBMD_PI_CSUM_NONE ||
        csum_ip == LBMD_PI_CSUM_CRC16_T10DIF ||
        csum_ip == LBMD_PI_CSUM_CRC64_NVME) {
        fprintf(stderr, "FAIL: unexpected LBMD_PI_CSUM_IP value %d\n", csum_ip);
        goto cleanup;
    }
    printf("PASS: LBMD_PI_CSUM_IP=%d and UAPI constants verified\n", csum_ip);

    loop_fd = open("/dev/loop0", O_RDONLY);
    if (loop_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/loop0) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    /* Positive path: kernel zeroes all fields including lbmd_guard_tag_type */
    memset(&cap, 0xaa, sizeof(cap));
    cap.lbmd_flags = LBMD_PI_CAP_INTEGRITY | LBMD_PI_CAP_REFTAG;
    cap.lbmd_guard_tag_type = LBMD_PI_CSUM_IP;
    if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, &cap) != 0) {
        fprintf(stderr, "FAIL: ioctl(/dev/loop0, FS_IOC_GETLBMD_CAP) failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (cap.lbmd_flags != 0 || cap.lbmd_interval != 0 ||
        cap.lbmd_size != 0 || cap.lbmd_opaque_size != 0 ||
        cap.lbmd_opaque_offset != 0 || cap.lbmd_pi_size != 0 ||
        cap.lbmd_pi_offset != 0 ||
        cap.lbmd_guard_tag_type != LBMD_PI_CSUM_NONE ||
        cap.lbmd_guard_tag_type == LBMD_PI_CSUM_IP ||
        cap.lbmd_app_tag_size != 0 || cap.lbmd_ref_tag_size != 0 ||
        cap.lbmd_storage_tag_size != 0 || cap.pad != 0) {
        fprintf(stderr,
                "FAIL: expected zeroed cap on /dev/loop0, got flags=0x%x guard=%u\n",
                (unsigned int)cap.lbmd_flags,
                (unsigned int)cap.lbmd_guard_tag_type);
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on /dev/loop0 succeeded with zeroed cap (lbmd_guard_tag_type=%u != LBMD_PI_CSUM_IP)\n",
           (unsigned int)cap.lbmd_guard_tag_type);

    /* Negative path: EFAULT with NULL pointer */
    errno = 0;
    if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, NULL) != -1 || errno != EFAULT) {
        saved_errno = errno;
        fprintf(stderr, "FAIL: expected EFAULT for NULL argp, got errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP with NULL argp failed with EFAULT\n");

    /* Negative path: EFAULT with PROT_NONE mapping */
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
        page_size = 4096;
    prot_none = mmap(NULL, (size_t)page_size, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (prot_none == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, prot_none) != -1 || errno != EFAULT) {
        saved_errno = errno;
        fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE argp, got errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP with PROT_NONE argp failed with EFAULT\n");

    /* Negative path: EINVAL with undersized ioctl command */
    short_cmd = (unsigned long)_IOWR(0x15, 2, char[LBMD_SIZE_VER0 - 1]);
    if (_IOC_SIZE(short_cmd) != (unsigned long)(LBMD_SIZE_VER0 - 1)) {
        fprintf(stderr, "FAIL: unexpected short_cmd size %u\n",
                (unsigned int)_IOC_SIZE(short_cmd));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(loop_fd, short_cmd, &cap) != -1 || errno != EINVAL) {
        saved_errno = errno;
        fprintf(stderr, "FAIL: expected EINVAL for undersized cmd, got errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        goto cleanup;
    }
    printf("PASS: undersized FS_IOC_GETLBMD_CAP failed with EINVAL\n");

    /* Negative path: ENOTTY on /dev/null */
    null_fd = open("/dev/null", O_RDONLY);
    if (null_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/null) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(null_fd, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != ENOTTY) {
        saved_errno = errno;
        fprintf(stderr, "FAIL: expected ENOTTY on /dev/null, got errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on /dev/null failed with ENOTTY\n");

    /* Negative path: ENOTTY on regular file */
    reg_fd = mkstemp(tmpl);
    if (reg_fd < 0) {
        fprintf(stderr, "FAIL: mkstemp failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if (unlink(tmpl) != 0) {
        fprintf(stderr, "FAIL: unlink(%s) failed: %s\n", tmpl, strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(reg_fd, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != ENOTTY) {
        saved_errno = errno;
        fprintf(stderr, "FAIL: expected ENOTTY on regular file, got errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on regular file failed with ENOTTY\n");

    /* Negative path: EBADF on invalid fd */
    errno = 0;
    if (ioctl(-1, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != EBADF) {
        saved_errno = errno;
        fprintf(stderr, "FAIL: expected EBADF on invalid fd, got errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on invalid fd failed with EBADF\n");

    rc = EXIT_SUCCESS;

cleanup:
    if (reg_fd >= 0)
        close(reg_fd);
    if (null_fd >= 0)
        close(null_fd);
    if (prot_none != MAP_FAILED)
        munmap(prot_none, (size_t)page_size);
    if (loop_fd >= 0)
        close(loop_fd);
    return rc;
}
