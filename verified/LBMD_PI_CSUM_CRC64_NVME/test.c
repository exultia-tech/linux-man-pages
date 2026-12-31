// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

_Static_assert(LBMD_PI_CAP_INTEGRITY == (1 << 0),
               "LBMD_PI_CAP_INTEGRITY value mismatch");
_Static_assert(LBMD_PI_CAP_REFTAG == (1 << 1),
               "LBMD_PI_CAP_REFTAG value mismatch");
_Static_assert(LBMD_PI_CSUM_NONE == 0,
               "LBMD_PI_CSUM_NONE value mismatch");
_Static_assert(LBMD_PI_CSUM_IP == 1,
               "LBMD_PI_CSUM_IP value mismatch");
_Static_assert(LBMD_PI_CSUM_CRC16_T10DIF == 2,
               "LBMD_PI_CSUM_CRC16_T10DIF value mismatch");
_Static_assert(LBMD_PI_CSUM_CRC64_NVME == 4,
               "LBMD_PI_CSUM_CRC64_NVME value mismatch");
_Static_assert(LBMD_SIZE_VER0 == 16,
               "LBMD_SIZE_VER0 value mismatch");
_Static_assert(sizeof(struct logical_block_metadata_cap) >= LBMD_SIZE_VER0,
               "struct logical_block_metadata_cap smaller than LBMD_SIZE_VER0");

struct undersized_lbmd_cap {
    uint8_t data[LBMD_SIZE_VER0 - 1];
};

int main(void)
{
    int loop_fd = -1;
    int null_fd = -1;
    int reg_fd = -1;
    int rc = EXIT_FAILURE;
    int csum_nvme = LBMD_PI_CSUM_CRC64_NVME;
    struct logical_block_metadata_cap cap;
    struct undersized_lbmd_cap small_cap;
    unsigned long small_cmd;
    long page_size = 0;
    void *bad_ptr = MAP_FAILED;
    char tmpl[] = "/tmp/fs_ioc_getlbmd_cap_XXXXXX";

    /* 1. Verify UAPI checksum constants including LBMD_PI_CSUM_CRC64_NVME */
    if (csum_nvme != 4 ||
        csum_nvme == LBMD_PI_CSUM_NONE ||
        csum_nvme == LBMD_PI_CSUM_IP ||
        csum_nvme == LBMD_PI_CSUM_CRC16_T10DIF) {
        fprintf(stderr, "FAIL: unexpected LBMD_PI_CSUM_CRC64_NVME value %d\n",
                csum_nvme);
        goto cleanup;
    }
    printf("PASS: LBMD_PI_CSUM_CRC64_NVME == %d and distinct from other csum types\n",
           csum_nvme);

    /* 2. Positive path on /dev/loop0 (no integrity profile attached) */
    loop_fd = open("/dev/loop0", O_RDONLY | O_CLOEXEC);
    if (loop_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/loop0) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    memset(&cap, 0xA5, sizeof(cap));
    cap.lbmd_guard_tag_type = LBMD_PI_CSUM_CRC64_NVME;
    errno = 0;
    if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, &cap) != 0) {
        fprintf(stderr, "FAIL: ioctl(/dev/loop0, FS_IOC_GETLBMD_CAP) failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (cap.lbmd_flags != 0U || cap.lbmd_interval != 0U || cap.lbmd_size != 0U ||
        cap.lbmd_opaque_size != 0U || cap.lbmd_opaque_offset != 0U ||
        cap.lbmd_pi_size != 0U || cap.lbmd_pi_offset != 0U ||
        cap.lbmd_guard_tag_type != LBMD_PI_CSUM_NONE ||
        cap.lbmd_app_tag_size != 0U || cap.lbmd_ref_tag_size != 0U ||
        cap.lbmd_storage_tag_size != 0U || cap.pad != 0U) {
        fprintf(stderr,
                "FAIL: expected zeroed cap on /dev/loop0, got flags=%u guard=%u\n",
                (unsigned int)cap.lbmd_flags,
                (unsigned int)cap.lbmd_guard_tag_type);
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on /dev/loop0 succeeded with zeroed fields (guard=%u != LBMD_PI_CSUM_CRC64_NVME)\n",
           (unsigned int)cap.lbmd_guard_tag_type);

    /* 3. EFAULT on NULL pointer */
    errno = 0;
    if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, NULL) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for NULL argp, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP with NULL argp failed with EFAULT\n");

    /* 4. EFAULT on PROT_NONE pointer */
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", page_size);
        goto cleanup;
    }
    bad_ptr = mmap(NULL, (size_t)page_size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_ptr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, bad_ptr) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE argp, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP with PROT_NONE argp failed with EFAULT\n");

    /* 5. EINVAL on undersized ioctl command (< LBMD_SIZE_VER0) */
    small_cmd = (unsigned long)_IOWR(_IOC_TYPE(FS_IOC_GETLBMD_CAP),
                                     _IOC_NR(FS_IOC_GETLBMD_CAP),
                                     struct undersized_lbmd_cap);
    if (_IOC_SIZE(small_cmd) != (unsigned long)(LBMD_SIZE_VER0 - 1)) {
        fprintf(stderr, "FAIL: unexpected undersized cmd size %lu\n",
                (unsigned long)_IOC_SIZE(small_cmd));
        goto cleanup;
    }
    memset(&small_cap, 0, sizeof(small_cap));
    errno = 0;
    if (ioctl(loop_fd, small_cmd, &small_cap) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for undersized command, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: undersized FS_IOC_GETLBMD_CAP command failed with EINVAL\n");

    /* 6. ENOTTY on /dev/null */
    null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/null) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    errno = 0;
    if (ioctl(null_fd, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: expected ENOTTY on /dev/null, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on /dev/null failed with ENOTTY\n");

    /* 7. ENOTTY on a regular file */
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
        fprintf(stderr, "FAIL: expected ENOTTY on regular file, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on regular file failed with ENOTTY\n");

    /* 8. EBADF on invalid fd */
    errno = 0;
    if (ioctl(-1, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: expected EBADF on invalid fd, got errno=%d (%s)\n",
                errno, strerror(errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on invalid fd failed with EBADF\n");

    rc = EXIT_SUCCESS;

cleanup:
    if (bad_ptr != MAP_FAILED)
        (void)munmap(bad_ptr, (size_t)page_size);
    if (reg_fd >= 0)
        close(reg_fd);
    if (null_fd >= 0)
        close(null_fd);
    if (loop_fd >= 0)
        close(loop_fd);
    return rc;
}
