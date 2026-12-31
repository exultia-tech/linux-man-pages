// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

_Static_assert(LBMD_SIZE_VER0 == 16, "LBMD_SIZE_VER0 must be 16");
_Static_assert(sizeof(struct logical_block_metadata_cap) >= LBMD_SIZE_VER0,
               "struct logical_block_metadata_cap smaller than LBMD_SIZE_VER0");
_Static_assert(LBMD_PI_CAP_INTEGRITY == (1 << 0), "LBMD_PI_CAP_INTEGRITY");
_Static_assert(LBMD_PI_CAP_REFTAG == (1 << 1), "LBMD_PI_CAP_REFTAG");
_Static_assert(LBMD_PI_CSUM_NONE == 0, "LBMD_PI_CSUM_NONE");
_Static_assert(LBMD_PI_CSUM_IP == 1, "LBMD_PI_CSUM_IP");
_Static_assert(LBMD_PI_CSUM_CRC16_T10DIF == 2, "LBMD_PI_CSUM_CRC16_T10DIF");
_Static_assert(LBMD_PI_CSUM_CRC64_NVME == 4, "LBMD_PI_CSUM_CRC64_NVME");

int main(void)
{
    struct logical_block_metadata_cap cap;
    struct stat st;
    int loop_fd = -1;
    int null_fd = -1;
    int reg_fd = -1;
    int ret;
    int rc = 1;
    long page_size = 0;
    void *bad_ptr = MAP_FAILED;
    unsigned long small_cmd;
    char tiny = 0;
    char tmpl[] = "/tmp/fs_ioc_getlbmd_cap_XXXXXX";

    loop_fd = open("/dev/loop0", O_RDONLY);
    if (loop_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/loop0) failed: %d (%s)\n",
                errno, strerror(errno));
        goto out;
    }
    if (fstat(loop_fd, &st) != 0) {
        fprintf(stderr, "FAIL: fstat(/dev/loop0) failed: %d (%s)\n",
                errno, strerror(errno));
        goto out;
    }
    if (!S_ISBLK(st.st_mode)) {
        fprintf(stderr, "FAIL: /dev/loop0 is not a block device\n");
        goto out;
    }

    memset(&cap, 0xaa, sizeof(cap));
    errno = 0;
    ret = ioctl(loop_fd, FS_IOC_GETLBMD_CAP, &cap);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: ioctl(/dev/loop0, FS_IOC_GETLBMD_CAP) returned %d, errno=%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    if (cap.lbmd_flags != 0 || cap.lbmd_interval != 0 ||
        cap.lbmd_size != 0 || cap.lbmd_opaque_size != 0 ||
        cap.lbmd_opaque_offset != 0 || cap.lbmd_pi_size != 0 ||
        cap.lbmd_pi_offset != 0 || cap.lbmd_guard_tag_type != 0 ||
        cap.lbmd_app_tag_size != 0 || cap.lbmd_ref_tag_size != 0 ||
        cap.lbmd_storage_tag_size != 0 || cap.pad != 0) {
        fprintf(stderr,
                "FAIL: expected zeroed cap on /dev/loop0, got flags=0x%x size=%u\n",
                (unsigned int)cap.lbmd_flags, (unsigned int)cap.lbmd_size);
        goto out;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP succeeded on /dev/loop0 with zeroed capability descriptor\n");

    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed\n");
        goto out;
    }
    bad_ptr = mmap(NULL, (size_t)page_size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_ptr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %d (%s)\n",
                errno, strerror(errno));
        goto out;
    }
    errno = 0;
    ret = ioctl(loop_fd, FS_IOC_GETLBMD_CAP, bad_ptr);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr,
                "FAIL: PROT_NONE pointer expected -1/EFAULT, got %d/%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    errno = 0;
    ret = ioctl(loop_fd, FS_IOC_GETLBMD_CAP, NULL);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr,
                "FAIL: NULL pointer expected -1/EFAULT, got %d/%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP returned EFAULT for PROT_NONE and NULL pointers\n");

    small_cmd = _IOWR(_IOC_TYPE(FS_IOC_GETLBMD_CAP),
                      _IOC_NR(FS_IOC_GETLBMD_CAP), char);
    errno = 0;
    ret = ioctl(loop_fd, small_cmd, &tiny);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: undersized cmd expected -1/EINVAL, got %d/%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP with undersized command returned EINVAL\n");

    null_fd = open("/dev/null", O_RDONLY);
    if (null_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/null) failed: %d (%s)\n",
                errno, strerror(errno));
        goto out;
    }
    errno = 0;
    ret = ioctl(null_fd, FS_IOC_GETLBMD_CAP, &cap);
    if (ret != -1 || errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: /dev/null expected -1/ENOTTY, got %d/%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }

    reg_fd = mkstemp(tmpl);
    if (reg_fd < 0) {
        fprintf(stderr, "FAIL: mkstemp failed: %d (%s)\n",
                errno, strerror(errno));
        goto out;
    }
    if (unlink(tmpl) != 0) {
        fprintf(stderr, "FAIL: unlink(%s) failed: %d (%s)\n",
                tmpl, errno, strerror(errno));
        goto out;
    }
    errno = 0;
    ret = ioctl(reg_fd, FS_IOC_GETLBMD_CAP, &cap);
    if (ret != -1 || errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: regular file expected -1/ENOTTY, got %d/%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP returned ENOTTY on /dev/null and regular file\n");

    errno = 0;
    ret = ioctl(-1, FS_IOC_GETLBMD_CAP, &cap);
    if (ret != -1 || errno != EBADF) {
        fprintf(stderr,
                "FAIL: invalid fd expected -1/EBADF, got %d/%d (%s)\n",
                ret, errno, strerror(errno));
        goto out;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP returned EBADF on invalid fd\n");

    rc = 0;

out:
    if (bad_ptr != MAP_FAILED)
        munmap(bad_ptr, (size_t)page_size);
    if (reg_fd >= 0)
        close(reg_fd);
    if (null_fd >= 0)
        close(null_fd);
    if (loop_fd >= 0)
        close(loop_fd);
    return rc;
}
