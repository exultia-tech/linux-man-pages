// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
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

_Static_assert(LBMD_PI_CSUM_NONE == 0, "LBMD_PI_CSUM_NONE must be 0");
_Static_assert(LBMD_PI_CSUM_IP == 1, "LBMD_PI_CSUM_IP must be 1");
_Static_assert(LBMD_PI_CSUM_CRC16_T10DIF == 2,
               "LBMD_PI_CSUM_CRC16_T10DIF must be 2");
_Static_assert(LBMD_PI_CSUM_CRC64_NVME == 4,
               "LBMD_PI_CSUM_CRC64_NVME must be 4");
_Static_assert(LBMD_PI_CAP_INTEGRITY == (1 << 0),
               "LBMD_PI_CAP_INTEGRITY must be 1 << 0");
_Static_assert(LBMD_PI_CAP_REFTAG == (1 << 1),
               "LBMD_PI_CAP_REFTAG must be 1 << 1");
_Static_assert(LBMD_SIZE_VER0 == 16, "LBMD_SIZE_VER0 must be 16");
_Static_assert(sizeof(struct logical_block_metadata_cap) >= LBMD_SIZE_VER0,
               "struct logical_block_metadata_cap too small");

struct lbmd_undersized {
    __u8 raw[LBMD_SIZE_VER0 - 1];
};

int main(void)
{
    struct logical_block_metadata_cap cap;
    const unsigned char *raw;
    struct stat st;
    int loop_fd = -1;
    int null_fd = -1;
    int reg_fd = -1;
    void *bad_ptr = MAP_FAILED;
    long page_size;
    unsigned long bad_cmd;
    size_t i;
    int ret;
    char tmpl[] = "/tmp/lbmd_test_XXXXXX";

    /* 1. Positive path on /dev/loop0 (no integrity profile attached) */
    loop_fd = open("/dev/loop0", O_RDONLY);
    if (loop_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/loop0) failed: %s (errno=%d)\n",
                strerror(errno), errno);
        return 1;
    }

    if (fstat(loop_fd, &st) < 0 || !S_ISBLK(st.st_mode)) {
        fprintf(stderr, "FAIL: /dev/loop0 is not a block device\n");
        close(loop_fd);
        return 1;
    }

    memset(&cap, 0xAA, sizeof(cap));
    errno = 0;
    ret = ioctl(loop_fd, FS_IOC_GETLBMD_CAP, &cap);
    if (ret != 0) {
        fprintf(stderr,
                "FAIL: ioctl(/dev/loop0, FS_IOC_GETLBMD_CAP) returned %d: %s (errno=%d)\n",
                ret, strerror(errno), errno);
        close(loop_fd);
        return 1;
    }

    if (cap.lbmd_flags != 0 ||
        cap.lbmd_guard_tag_type != LBMD_PI_CSUM_NONE ||
        cap.lbmd_interval != 0 ||
        cap.lbmd_size != 0 ||
        cap.lbmd_opaque_size != 0 ||
        cap.lbmd_opaque_offset != 0 ||
        cap.lbmd_pi_size != 0 ||
        cap.lbmd_pi_offset != 0 ||
        cap.lbmd_app_tag_size != 0 ||
        cap.lbmd_ref_tag_size != 0 ||
        cap.lbmd_storage_tag_size != 0) {
        fprintf(stderr,
                "FAIL: expected zeroed cap with LBMD_PI_CSUM_NONE, got flags=0x%x guard_tag_type=%u size=%u\n",
                (unsigned int)cap.lbmd_flags,
                (unsigned int)cap.lbmd_guard_tag_type,
                (unsigned int)cap.lbmd_size);
        close(loop_fd);
        return 1;
    }

    raw = (const unsigned char *)&cap;
    for (i = 0; i < sizeof(cap); i++) {
        if (raw[i] != 0) {
            fprintf(stderr, "FAIL: non-zero byte at offset %zu: 0x%02x\n",
                    i, (unsigned int)raw[i]);
            close(loop_fd);
            return 1;
        }
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on /dev/loop0 returned 0 with lbmd_flags=0 and lbmd_guard_tag_type=LBMD_PI_CSUM_NONE (%u)\n",
           (unsigned int)cap.lbmd_guard_tag_type);

    /* 2. EFAULT on inaccessible PROT_NONE pointer and NULL pointer */
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) returned %ld\n", page_size);
        close(loop_fd);
        return 1;
    }

    bad_ptr = mmap(NULL, (size_t)page_size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad_ptr == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap(PROT_NONE) failed: %s\n", strerror(errno));
        close(loop_fd);
        return 1;
    }

    errno = 0;
    ret = ioctl(loop_fd, FS_IOC_GETLBMD_CAP, bad_ptr);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr,
                "FAIL: expected EFAULT for PROT_NONE pointer, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        munmap(bad_ptr, (size_t)page_size);
        close(loop_fd);
        return 1;
    }
    munmap(bad_ptr, (size_t)page_size);

    errno = 0;
    ret = ioctl(loop_fd, FS_IOC_GETLBMD_CAP, NULL);
    if (ret != -1 || errno != EFAULT) {
        fprintf(stderr,
                "FAIL: expected EFAULT for NULL pointer, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        close(loop_fd);
        return 1;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP with PROT_NONE and NULL pointers failed with EFAULT\n");

    /* 3. EINVAL for undersized ioctl command (_IOC_SIZE < LBMD_SIZE_VER0) */
    bad_cmd = _IOWR(0x15, 2, struct lbmd_undersized);
    if ((size_t)_IOC_SIZE(bad_cmd) >= (size_t)LBMD_SIZE_VER0) {
        fprintf(stderr, "FAIL: bad_cmd size %zu is not < LBMD_SIZE_VER0 (%d)\n",
                (size_t)_IOC_SIZE(bad_cmd), LBMD_SIZE_VER0);
        close(loop_fd);
        return 1;
    }

    errno = 0;
    ret = ioctl(loop_fd, bad_cmd, &cap);
    if (ret != -1 || errno != EINVAL) {
        fprintf(stderr,
                "FAIL: expected EINVAL for undersized command, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        close(loop_fd);
        return 1;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP with undersized command failed with EINVAL\n");

    close(loop_fd);

    /* 4. ENOTTY on /dev/null and regular file */
    null_fd = open("/dev/null", O_RDONLY);
    if (null_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/null) failed: %s\n", strerror(errno));
        return 1;
    }
    errno = 0;
    ret = ioctl(null_fd, FS_IOC_GETLBMD_CAP, &cap);
    if (ret != -1 || errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: expected ENOTTY on /dev/null, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        close(null_fd);
        return 1;
    }
    close(null_fd);

    reg_fd = mkstemp(tmpl);
    if (reg_fd < 0) {
        fprintf(stderr, "FAIL: mkstemp failed: %s\n", strerror(errno));
        return 1;
    }
    if (unlink(tmpl) < 0) {
        fprintf(stderr, "FAIL: unlink(%s) failed: %s\n", tmpl, strerror(errno));
        close(reg_fd);
        return 1;
    }

    errno = 0;
    ret = ioctl(reg_fd, FS_IOC_GETLBMD_CAP, &cap);
    if (ret != -1 || errno != ENOTTY) {
        fprintf(stderr,
                "FAIL: expected ENOTTY on regular file, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        close(reg_fd);
        return 1;
    }
    close(reg_fd);
    printf("PASS: FS_IOC_GETLBMD_CAP on /dev/null and regular file failed with ENOTTY\n");

    /* 5. EBADF on invalid fd */
    errno = 0;
    if (ioctl(-1, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != EBADF) {
        fprintf(stderr, "FAIL: expected EBADF on invalid fd, got ret=%d errno=%d (%s)\n",
                ret, errno, strerror(errno));
        return 1;
    }
    printf("PASS: FS_IOC_GETLBMD_CAP on invalid fd failed with EBADF\n");

    return 0;
}
