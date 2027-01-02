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
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(FS_SHUTDOWN_FLAGS_DEFAULT == 0x0,
               "FS_SHUTDOWN_FLAGS_DEFAULT must be 0x0");
_Static_assert(FS_SHUTDOWN_FLAGS_LOGFLUSH == 0x1,
               "FS_SHUTDOWN_FLAGS_LOGFLUSH must be 0x1");
_Static_assert(FS_SHUTDOWN_FLAGS_NOLOGFLUSH == 0x2,
               "FS_SHUTDOWN_FLAGS_NOLOGFLUSH must be 0x2");

#define BLK_SIZE    4096U
#define NUM_BLOCKS  512U
#define NUM_INODES  128U
#define INODE_SIZE  128U
#define USED_BLOCKS 9U
#define FREE_BLOCKS (NUM_BLOCKS - USED_BLOCKS)
#define USED_INODES 10U
#define FREE_INODES (NUM_INODES - USED_INODES)

static void put_le16(uint8_t *buf, size_t off, uint16_t val)
{
    buf[off] = (uint8_t)(val & 0xffU);
    buf[off + 1] = (uint8_t)((val >> 8) & 0xffU);
}

static void put_le32(uint8_t *buf, size_t off, uint32_t val)
{
    buf[off] = (uint8_t)(val & 0xffU);
    buf[off + 1] = (uint8_t)((val >> 8) & 0xffU);
    buf[off + 2] = (uint8_t)((val >> 16) & 0xffU);
    buf[off + 3] = (uint8_t)((val >> 24) & 0xffU);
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

static int create_ext4_image(const char *path)
{
    size_t img_size = (size_t)NUM_BLOCKS * BLK_SIZE;
    uint8_t *img = calloc(1, img_size);
    if (!img) {
        perror("calloc");
        return -1;
    }

    /* Superblock at byte offset 1024 */
    uint8_t *sb = img + 1024;
    put_le32(sb, 0x00, NUM_INODES);      /* s_inodes_count */
    put_le32(sb, 0x04, NUM_BLOCKS);      /* s_blocks_count_lo */
    put_le32(sb, 0x08, 0);               /* s_r_blocks_count_lo */
    put_le32(sb, 0x0c, FREE_BLOCKS);     /* s_free_blocks_count_lo */
    put_le32(sb, 0x10, FREE_INODES);     /* s_free_inodes_count */
    put_le32(sb, 0x14, 0);               /* s_first_data_block */
    put_le32(sb, 0x18, 2);               /* s_log_block_size (4096) */
    put_le32(sb, 0x1c, 2);               /* s_log_cluster_size (4096) */
    put_le32(sb, 0x20, NUM_BLOCKS);      /* s_blocks_per_group */
    put_le32(sb, 0x24, NUM_BLOCKS);      /* s_clusters_per_group */
    put_le32(sb, 0x28, NUM_INODES);      /* s_inodes_per_group */
    put_le16(sb, 0x36, 0xffffU);         /* s_max_mnt_count */
    put_le16(sb, 0x38, 0xef53U);         /* s_magic (EXT4_SUPER_MAGIC) */
    put_le16(sb, 0x3a, 1);               /* s_state (EXT4_VALID_FS) */
    put_le16(sb, 0x3c, 1);               /* s_errors (CONTINUE) */
    put_le32(sb, 0x48, 0);               /* s_creator_os (LINUX) */
    put_le32(sb, 0x4c, 1);               /* s_rev_level (DYNAMIC_REV) */
    put_le32(sb, 0x54, 11);              /* s_first_ino */
    put_le16(sb, 0x58, INODE_SIZE);      /* s_inode_size */
    put_le32(sb, 0x5c, 0);               /* s_feature_compat */
    put_le32(sb, 0x60, 0x2);             /* s_feature_incompat (FILETYPE) */
    put_le32(sb, 0x64, 0);               /* s_feature_ro_compat */
    for (size_t i = 0; i < 16; i++)
        sb[0x68 + i] = (uint8_t)(i + 1);
    put_le16(sb, 0xfe, 32);              /* s_desc_size */

    /* Block group 0 descriptor at block 1 */
    uint8_t *gd = img + BLK_SIZE;
    put_le32(gd, 0x00, 2);               /* bg_block_bitmap_lo */
    put_le32(gd, 0x04, 3);               /* bg_inode_bitmap_lo */
    put_le32(gd, 0x08, 4);               /* bg_inode_table_lo */
    put_le16(gd, 0x0c, FREE_BLOCKS);     /* bg_free_blocks_count_lo */
    put_le16(gd, 0x0e, FREE_INODES);     /* bg_free_inodes_count_lo */
    put_le16(gd, 0x10, 1);               /* bg_used_dirs_count_lo */

    /* Block bitmap at block 2: blocks 0..8 used, padding beyond 512 set */
    uint8_t *bbmp = img + 2 * BLK_SIZE;
    bbmp[0] = 0xffU;
    bbmp[1] = 0x01U;
    memset(bbmp + (NUM_BLOCKS / 8U), 0xff, BLK_SIZE - (NUM_BLOCKS / 8U));

    /* Inode bitmap at block 3: inodes 1..10 used, padding beyond 128 set */
    uint8_t *ibmp = img + 3 * BLK_SIZE;
    ibmp[0] = 0xffU;
    ibmp[1] = 0x03U;
    memset(ibmp + (NUM_INODES / 8U), 0xff, BLK_SIZE - (NUM_INODES / 8U));

    /* Root inode (inode 2) in inode table starting at block 4 */
    uint8_t *ino = img + 4 * BLK_SIZE + INODE_SIZE;
    put_le16(ino, 0x00, 0x41edU);        /* i_mode: S_IFDIR | 0755 */
    put_le32(ino, 0x04, BLK_SIZE);       /* i_size_lo */
    put_le32(ino, 0x08, 1);              /* i_atime */
    put_le32(ino, 0x0c, 1);              /* i_ctime */
    put_le32(ino, 0x10, 1);              /* i_mtime */
    put_le16(ino, 0x1a, 2);              /* i_links_count */
    put_le32(ino, 0x1c, BLK_SIZE / 512U);/* i_blocks_lo (512-byte sectors) */
    put_le32(ino, 0x28, 8);              /* i_block[0] = block 8 */

    /* Root directory entries at block 8 */
    uint8_t *dir = img + 8 * BLK_SIZE;
    put_le32(dir, 0x00, 2);              /* '.' inode */
    put_le16(dir, 0x04, 12);             /* rec_len */
    dir[0x06] = 1;                       /* name_len */
    dir[0x07] = 2;                       /* EXT4_FT_DIR */
    dir[0x08] = '.';

    put_le32(dir, 0x0c, 2);              /* '..' inode */
    put_le16(dir, 0x10, BLK_SIZE - 12);  /* rec_len */
    dir[0x12] = 2;                       /* name_len */
    dir[0x13] = 2;                       /* EXT4_FT_DIR */
    dir[0x14] = '.';
    dir[0x15] = '.';

    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror("open image");
        free(img);
        return -1;
    }
    if (write_all(fd, img, img_size) < 0) {
        perror("write image");
        close(fd);
        free(img);
        return -1;
    }
    free(img);
    return fd;
}

static int attach_loop(int img_fd, char *loop_path, size_t path_len)
{
    int dev_nr = 0;
    int ctl_fd = open("/dev/loop-control", O_RDWR);
    if (ctl_fd >= 0) {
        int nr = ioctl(ctl_fd, LOOP_CTL_GET_FREE);
        close(ctl_fd);
        if (nr >= 0)
            dev_nr = nr;
    }

    snprintf(loop_path, path_len, "/dev/loop%d", dev_nr);
    int loop_fd = open(loop_path, O_RDWR);
    if (loop_fd < 0 && errno == ENOENT) {
        if (mknod(loop_path, S_IFBLK | 0600,
                  makedev(7, (unsigned int)dev_nr)) == 0)
            loop_fd = open(loop_path, O_RDWR);
    }
    if (loop_fd < 0) {
        fprintf(stderr, "FAIL: open(%s): %s\n", loop_path, strerror(errno));
        return -1;
    }
    if (ioctl(loop_fd, LOOP_SET_FD, img_fd) < 0) {
        fprintf(stderr, "FAIL: LOOP_SET_FD(%s): %s\n",
                loop_path, strerror(errno));
        close(loop_fd);
        return -1;
    }
    return loop_fd;
}

static int run_shutdown_case(uint32_t flag, const char *flag_name,
                             int run_negative)
{
    const char *img_path = "/tmp/fs_ioc_shutdown.img";
    const char *mnt_dir = "/tmp/fs_ioc_shutdown_mnt";
    char loop_path[64];
    char probe_file[128];
    int img_fd = -1;
    int loop_fd = -1;
    int mnt_fd = -1;
    int img_created = 0;
    int dir_created = 0;
    int loop_attached = 0;
    int mounted = 0;
    int rc = -1;

    img_fd = create_ext4_image(img_path);
    if (img_fd < 0)
        goto cleanup;
    img_created = 1;

    if (mkdir(mnt_dir, 0755) < 0 && errno != EEXIST) {
        perror("mkdir");
        goto cleanup;
    }
    dir_created = 1;

    loop_fd = attach_loop(img_fd, loop_path, sizeof(loop_path));
    if (loop_fd < 0)
        goto cleanup;
    loop_attached = 1;

    if (syscall(__NR_mount, loop_path, mnt_dir, "ext4", 0UL, NULL) < 0) {
        fprintf(stderr, "FAIL: mount(%s, %s, ext4): %s\n",
                loop_path, mnt_dir, strerror(errno));
        goto cleanup;
    }
    mounted = 1;

    mnt_fd = open(mnt_dir, O_RDONLY | O_DIRECTORY);
    if (mnt_fd < 0) {
        perror("open mountpoint");
        goto cleanup;
    }

    if (run_negative) {
        uint32_t def_flag = FS_SHUTDOWN_FLAGS_DEFAULT;

        /* EBADF */
        if (ioctl(-1, FS_IOC_SHUTDOWN, &def_flag) != -1 || errno != EBADF) {
            fprintf(stderr, "FAIL: expected EBADF, got errno=%d\n", errno);
            goto cleanup;
        }
        printf("PASS: EBADF returned for invalid file descriptor\n");

        /* ENOTTY on unsupported tmpfs file */
        const char *tmp_probe = "/tmp/fs_ioc_shutdown_tmpfs_probe";
        int tmp_fd = open(tmp_probe, O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (tmp_fd < 0) {
            perror("open tmpfs probe");
            goto cleanup;
        }
        int tmp_ret = ioctl(tmp_fd, FS_IOC_SHUTDOWN, &def_flag);
        int tmp_err = errno;
        close(tmp_fd);
        unlink(tmp_probe);
        if (tmp_ret != -1 || tmp_err != ENOTTY) {
            fprintf(stderr, "FAIL: expected ENOTTY on tmpfs, got ret=%d errno=%d\n",
                    tmp_ret, tmp_err);
            goto cleanup;
        }
        printf("PASS: ENOTTY returned on unsupported tmpfs file\n");

        /* EPERM for unprivileged caller */
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            goto cleanup;
        }
        if (pid == 0) {
            if (setgid(65534) != 0 || setuid(65534) != 0)
                _exit(2);
            uint32_t uf = FS_SHUTDOWN_FLAGS_DEFAULT;
            if (ioctl(mnt_fd, FS_IOC_SHUTDOWN, &uf) == -1 && errno == EPERM)
                _exit(0);
            _exit(3);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0) {
            fprintf(stderr, "FAIL: expected EPERM for unprivileged caller (status=%d)\n",
                    status);
            goto cleanup;
        }
        printf("PASS: EPERM returned for unprivileged caller\n");

        /* EFAULT for inaccessible flags pointer */
        void *bad_ptr = mmap(NULL, 4096, PROT_NONE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (bad_ptr == MAP_FAILED) {
            perror("mmap");
            goto cleanup;
        }
        int fault_ret = ioctl(mnt_fd, FS_IOC_SHUTDOWN, bad_ptr);
        int fault_err = errno;
        munmap(bad_ptr, 4096);
        if (fault_ret != -1 || fault_err != EFAULT) {
            fprintf(stderr, "FAIL: expected EFAULT, got ret=%d errno=%d\n",
                    fault_ret, fault_err);
            goto cleanup;
        }
        printf("PASS: EFAULT returned for inaccessible flags pointer\n");

        /* EINVAL for invalid flag value */
        uint32_t bad_flags = 0x3U;
        if (ioctl(mnt_fd, FS_IOC_SHUTDOWN, &bad_flags) != -1 ||
            errno != EINVAL) {
            fprintf(stderr, "FAIL: expected EINVAL for flags=0x3, got errno=%d\n",
                    errno);
            goto cleanup;
        }
        printf("PASS: EINVAL returned for invalid flag value 0x3\n");
    }

    /* Create a regular file prior to shutdown */
    snprintf(probe_file, sizeof(probe_file), "%s/probe", mnt_dir);
    int pfd = open(probe_file, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (pfd < 0) {
        fprintf(stderr, "FAIL: pre-shutdown create failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (write(pfd, "ok\n", 3) != 3) {
        fprintf(stderr, "FAIL: pre-shutdown write failed: %s\n",
                strerror(errno));
        close(pfd);
        goto cleanup;
    }
    close(pfd);

    /* Positive path: shut down the mounted filesystem */
    uint32_t shut_flag = flag;
    if (ioctl(mnt_fd, FS_IOC_SHUTDOWN, &shut_flag) != 0) {
        fprintf(stderr, "FAIL: FS_IOC_SHUTDOWN(%s) failed: %s\n",
                flag_name, strerror(errno));
        goto cleanup;
    }
    printf("PASS: FS_IOC_SHUTDOWN(%s) succeeded\n", flag_name);

    /* Post-shutdown operations must fail with EIO */
    int after_fd = open(probe_file, O_RDONLY);
    if (after_fd >= 0) {
        close(after_fd);
        fprintf(stderr, "FAIL: open succeeded after FS_IOC_SHUTDOWN(%s)\n",
                flag_name);
        goto cleanup;
    }
    if (errno != EIO) {
        fprintf(stderr, "FAIL: expected EIO after FS_IOC_SHUTDOWN(%s), got errno=%d\n",
                flag_name, errno);
        goto cleanup;
    }
    printf("PASS: EIO returned when opening file after FS_IOC_SHUTDOWN(%s)\n",
           flag_name);

    rc = 0;

cleanup:
    if (mnt_fd >= 0)
        close(mnt_fd);
    if (mounted)
        syscall(__NR_umount2, mnt_dir, 0);
    if (loop_attached)
        ioctl(loop_fd, LOOP_CLR_FD, 0);
    if (loop_fd >= 0)
        close(loop_fd);
    if (img_fd >= 0)
        close(img_fd);
    if (dir_created)
        rmdir(mnt_dir);
    if (img_created)
        unlink(img_path);
    return rc;
}

int main(void)
{
    if (FS_IOC_SHUTDOWN != _IOR('X', 125, __u32)) {
        fprintf(stderr, "FAIL: FS_IOC_SHUTDOWN value mismatch\n");
        return 1;
    }
    printf("PASS: FS_IOC_SHUTDOWN matches _IOR('X', 125, __u32)\n");

    if (run_shutdown_case(FS_SHUTDOWN_FLAGS_DEFAULT,
                          "FS_SHUTDOWN_FLAGS_DEFAULT", 1) != 0)
        return 1;
    if (run_shutdown_case(FS_SHUTDOWN_FLAGS_LOGFLUSH,
                          "FS_SHUTDOWN_FLAGS_LOGFLUSH", 0) != 0)
        return 1;
    if (run_shutdown_case(FS_SHUTDOWN_FLAGS_NOLOGFLUSH,
                          "FS_SHUTDOWN_FLAGS_NOLOGFLUSH", 0) != 0)
        return 1;

    return 0;
}
