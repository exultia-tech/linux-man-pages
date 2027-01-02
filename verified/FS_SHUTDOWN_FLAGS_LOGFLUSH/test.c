// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

_Static_assert(FS_SHUTDOWN_FLAGS_DEFAULT == 0x0,
               "FS_SHUTDOWN_FLAGS_DEFAULT must be 0x0");
_Static_assert(FS_SHUTDOWN_FLAGS_LOGFLUSH == 0x1,
               "FS_SHUTDOWN_FLAGS_LOGFLUSH must be 0x1");
_Static_assert(FS_SHUTDOWN_FLAGS_NOLOGFLUSH == 0x2,
               "FS_SHUTDOWN_FLAGS_NOLOGFLUSH must be 0x2");

#define BLK_SIZE 4096U
#define NUM_BLOCKS 512U
#define NUM_INODES 128U
#define INODE_SIZE 128U
#define IMG_SIZE (NUM_BLOCKS * BLK_SIZE)

static void put_le16(uint8_t *buf, size_t off, uint16_t v)
{
    buf[off + 0] = (uint8_t)(v & 0xffU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xffU);
}

static void put_le32(uint8_t *buf, size_t off, uint32_t v)
{
    buf[off + 0] = (uint8_t)(v & 0xffU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xffU);
    buf[off + 2] = (uint8_t)((v >> 16) & 0xffU);
    buf[off + 3] = (uint8_t)((v >> 24) & 0xffU);
}

static void build_minimal_ext4(uint8_t *img)
{
    static const uint8_t uuid[16] = {
        0x53, 0x48, 0x55, 0x54, 0x44, 0x4f, 0x57, 0x4e,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    };
    uint8_t *sb = img + 1024;
    uint8_t *gd = img + 1 * BLK_SIZE;
    uint8_t *bbm = img + 2 * BLK_SIZE;
    uint8_t *ibm = img + 3 * BLK_SIZE;
    uint8_t *ino2 = img + 4 * BLK_SIZE + 1 * INODE_SIZE;
    uint8_t *rootdir = img + 8 * BLK_SIZE;
    uint32_t used_blocks = 9;
    uint32_t free_blocks = NUM_BLOCKS - used_blocks;
    uint32_t used_inodes = 10;
    uint32_t free_inodes = NUM_INODES - used_inodes;

    memset(img, 0, IMG_SIZE);

    put_le32(sb, 0x00, NUM_INODES);
    put_le32(sb, 0x04, NUM_BLOCKS);
    put_le32(sb, 0x08, 0);
    put_le32(sb, 0x0c, free_blocks);
    put_le32(sb, 0x10, free_inodes);
    put_le32(sb, 0x14, 0);
    put_le32(sb, 0x18, 2);
    put_le32(sb, 0x1c, 2);
    put_le32(sb, 0x20, NUM_BLOCKS);
    put_le32(sb, 0x24, NUM_BLOCKS);
    put_le32(sb, 0x28, NUM_INODES);
    put_le16(sb, 0x36, 0xffffU);
    put_le16(sb, 0x38, 0xef53U);
    put_le16(sb, 0x3a, 1);
    put_le16(sb, 0x3c, 1);
    put_le32(sb, 0x48, 0);
    put_le32(sb, 0x4c, 1);
    put_le32(sb, 0x54, 11);
    put_le16(sb, 0x58, INODE_SIZE);
    put_le16(sb, 0x5a, 0);
    put_le32(sb, 0x5c, 0);
    put_le32(sb, 0x60, 0x0002U);
    put_le32(sb, 0x64, 0);
    memcpy(sb + 0x68, uuid, sizeof(uuid));

    put_le32(gd, 0x00, 2);
    put_le32(gd, 0x04, 3);
    put_le32(gd, 0x08, 4);
    put_le16(gd, 0x0c, (uint16_t)free_blocks);
    put_le16(gd, 0x0e, (uint16_t)free_inodes);
    put_le16(gd, 0x10, 1);

    bbm[0] = 0xffU;
    bbm[1] = 0x01U;
    memset(bbm + (NUM_BLOCKS / 8U), 0xff, BLK_SIZE - (NUM_BLOCKS / 8U));

    ibm[0] = 0xffU;
    ibm[1] = 0x03U;
    memset(ibm + (NUM_INODES / 8U), 0xff, BLK_SIZE - (NUM_INODES / 8U));

    put_le16(ino2, 0x00, 0x41edU);
    put_le32(ino2, 0x04, BLK_SIZE);
    put_le32(ino2, 0x08, 1);
    put_le32(ino2, 0x0c, 1);
    put_le32(ino2, 0x10, 1);
    put_le16(ino2, 0x1a, 2);
    put_le32(ino2, 0x1c, BLK_SIZE / 512U);
    put_le32(ino2, 0x28, 8);

    put_le32(rootdir, 0x00, 2);
    put_le16(rootdir, 0x04, 12);
    rootdir[0x06] = 1;
    rootdir[0x07] = 2;
    rootdir[0x08] = '.';

    put_le32(rootdir, 12 + 0x00, 2);
    put_le16(rootdir, 12 + 0x04, BLK_SIZE - 12);
    rootdir[12 + 0x06] = 2;
    rootdir[12 + 0x07] = 2;
    rootdir[12 + 0x08] = '.';
    rootdir[12 + 0x09] = '.';
}

static int write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

int main(void)
{
    int rc = 1;
    int null_fd = -1;
    int ctl_fd = -1;
    int img_fd = -1;
    int loop_fd = -1;
    int dir_fd = -1;
    int file_fd = -1;
    int loop_num = -1;
    int loop_attached = 0;
    int mounted = 0;
    int img_created = 0;
    int dir_created = 0;
    uint8_t *img_buf = NULL;
    char img_path[128];
    char mnt_dir[128];
    char file_path[256];
    char loop_dev[64];
    __u32 flags;
    __u32 bad_flags;
    void *null_arg = NULL;
    const char payload[] = "shutdown-test\n";
    pid_t pid = getpid();

    if (_IOC_TYPE(FS_IOC_SHUTDOWN) != 'X' ||
        _IOC_NR(FS_IOC_SHUTDOWN) != 125 ||
        _IOC_SIZE(FS_IOC_SHUTDOWN) != sizeof(__u32)) {
        fprintf(stderr, "FAIL: unexpected FS_IOC_SHUTDOWN encoding\n");
        return 1;
    }
    printf("PASS: FS_SHUTDOWN_FLAGS_LOGFLUSH (0x1) and FS_IOC_SHUTDOWN constants verified\n");

    null_fd = open("/dev/null", O_RDONLY);
    if (null_fd < 0) {
        fprintf(stderr, "FAIL: open(/dev/null): %s\n", strerror(errno));
        goto cleanup;
    }
    flags = FS_SHUTDOWN_FLAGS_LOGFLUSH;
    errno = 0;
    if (ioctl(null_fd, FS_IOC_SHUTDOWN, &flags) != -1 || errno != ENOTTY) {
        fprintf(stderr, "FAIL: expected ENOTTY on /dev/null, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: ioctl(FS_IOC_SHUTDOWN) on /dev/null failed with ENOTTY\n");
    close(null_fd);
    null_fd = -1;

    img_buf = malloc(IMG_SIZE);
    if (!img_buf) {
        fprintf(stderr, "FAIL: malloc failed\n");
        goto cleanup;
    }
    build_minimal_ext4(img_buf);

    snprintf(img_path, sizeof(img_path), "/tmp/fs_shutdown_img_%ld.ext4", (long)pid);
    snprintf(mnt_dir, sizeof(mnt_dir), "/tmp/fs_shutdown_mnt_%ld", (long)pid);
    snprintf(file_path, sizeof(file_path), "%s/testfile", mnt_dir);

    img_fd = open(img_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (img_fd < 0) {
        fprintf(stderr, "FAIL: open(%s): %s\n", img_path, strerror(errno));
        goto cleanup;
    }
    img_created = 1;
    if (write_all(img_fd, img_buf, IMG_SIZE) < 0 || fsync(img_fd) < 0) {
        fprintf(stderr, "FAIL: writing ext4 image failed: %s\n", strerror(errno));
        goto cleanup;
    }
    free(img_buf);
    img_buf = NULL;

    ctl_fd = open("/dev/loop-control", O_RDWR);
    if (ctl_fd >= 0) {
        loop_num = ioctl(ctl_fd, LOOP_CTL_GET_FREE);
        close(ctl_fd);
        ctl_fd = -1;
    }
    if (loop_num < 0)
        loop_num = 0;
    snprintf(loop_dev, sizeof(loop_dev), "/dev/loop%d", loop_num);

    loop_fd = open(loop_dev, O_RDWR);
    if (loop_fd < 0) {
        fprintf(stderr, "FAIL: open(%s): %s\n", loop_dev, strerror(errno));
        goto cleanup;
    }
    if (ioctl(loop_fd, LOOP_SET_FD, img_fd) < 0) {
        fprintf(stderr, "FAIL: LOOP_SET_FD on %s: %s\n", loop_dev, strerror(errno));
        goto cleanup;
    }
    loop_attached = 1;

    if (mkdir(mnt_dir, 0700) < 0) {
        fprintf(stderr, "FAIL: mkdir(%s): %s\n", mnt_dir, strerror(errno));
        goto cleanup;
    }
    dir_created = 1;

    if (syscall(__NR_mount, loop_dev, mnt_dir, "ext4", 0UL, NULL) != 0) {
        fprintf(stderr, "FAIL: mount ext4 on %s: %s\n", loop_dev, strerror(errno));
        goto cleanup;
    }
    mounted = 1;

    dir_fd = open(mnt_dir, O_RDONLY | O_DIRECTORY);
    if (dir_fd < 0) {
        fprintf(stderr, "FAIL: open(%s): %s\n", mnt_dir, strerror(errno));
        goto cleanup;
    }
    file_fd = open(file_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (file_fd < 0) {
        fprintf(stderr, "FAIL: open(%s): %s\n", file_path, strerror(errno));
        goto cleanup;
    }
    if (write_all(file_fd, (const uint8_t *)payload, sizeof(payload) - 1U) < 0) {
        fprintf(stderr, "FAIL: write(%s): %s\n", file_path, strerror(errno));
        goto cleanup;
    }

    errno = 0;
    if (ioctl(dir_fd, FS_IOC_SHUTDOWN, null_arg) != -1 || errno != EFAULT) {
        fprintf(stderr, "FAIL: expected EFAULT for NULL pointer, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: ioctl(FS_IOC_SHUTDOWN) with NULL pointer failed with EFAULT\n");

    bad_flags = 0x3;
    errno = 0;
    if (ioctl(dir_fd, FS_IOC_SHUTDOWN, &bad_flags) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL: expected EINVAL for invalid flag 0x3, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: ioctl(FS_IOC_SHUTDOWN) with invalid flag 0x3 failed with EINVAL\n");

    flags = FS_SHUTDOWN_FLAGS_LOGFLUSH;
    if (ioctl(dir_fd, FS_IOC_SHUTDOWN, &flags) != 0) {
        fprintf(stderr, "FAIL: ioctl(FS_IOC_SHUTDOWN, FS_SHUTDOWN_FLAGS_LOGFLUSH): %s\n",
                strerror(errno));
        goto cleanup;
    }
    printf("PASS: ioctl(FS_IOC_SHUTDOWN) with FS_SHUTDOWN_FLAGS_LOGFLUSH succeeded\n");

    flags = FS_SHUTDOWN_FLAGS_LOGFLUSH;
    if (ioctl(dir_fd, FS_IOC_SHUTDOWN, &flags) != 0) {
        fprintf(stderr, "FAIL: repeated ioctl(FS_IOC_SHUTDOWN): %s\n", strerror(errno));
        goto cleanup;
    }
    printf("PASS: repeated ioctl(FS_IOC_SHUTDOWN) with FS_SHUTDOWN_FLAGS_LOGFLUSH returned 0\n");

    errno = 0;
    if (fsync(file_fd) != -1 || errno != EIO) {
        fprintf(stderr, "FAIL: expected EIO from fsync() after shutdown, got errno=%d\n", errno);
        goto cleanup;
    }
    printf("PASS: fsync() after FS_SHUTDOWN_FLAGS_LOGFLUSH failed with EIO\n");

    rc = 0;

cleanup:
    if (file_fd >= 0)
        close(file_fd);
    if (dir_fd >= 0)
        close(dir_fd);
    if (mounted) {
        if (syscall(__NR_umount2, mnt_dir, 0) != 0)
            (void)syscall(__NR_umount2, mnt_dir, 2);
    }
    if (loop_attached)
        (void)ioctl(loop_fd, LOOP_CLR_FD, 0);
    if (loop_fd >= 0)
        close(loop_fd);
    if (img_fd >= 0)
        close(img_fd);
    if (ctl_fd >= 0)
        close(ctl_fd);
    if (null_fd >= 0)
        close(null_fd);
    free(img_buf);
    if (dir_created)
        (void)rmdir(mnt_dir);
    if (img_created)
        (void)unlink(img_path);
    return rc;
}
