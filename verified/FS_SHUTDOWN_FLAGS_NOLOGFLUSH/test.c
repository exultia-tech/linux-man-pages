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

#define IMG_BLK_SIZE    4096U
#define IMG_NUM_BLOCKS  256U
#define IMG_NUM_INODES  128U
#define IMG_USED_BLOCKS 9U
#define IMG_USED_INODES 10U
#define IMG_FREE_BLOCKS (IMG_NUM_BLOCKS - IMG_USED_BLOCKS)
#define IMG_FREE_INODES (IMG_NUM_INODES - IMG_USED_INODES)
#define UMOUNT_DETACH   2

static void put_le16(unsigned char *buf, size_t off, uint16_t v)
{
	buf[off] = (unsigned char)(v & 0xffU);
	buf[off + 1] = (unsigned char)((v >> 8) & 0xffU);
}

static void put_le32(unsigned char *buf, size_t off, uint32_t v)
{
	buf[off] = (unsigned char)(v & 0xffU);
	buf[off + 1] = (unsigned char)((v >> 8) & 0xffU);
	buf[off + 2] = (unsigned char)((v >> 16) & 0xffU);
	buf[off + 3] = (unsigned char)((v >> 24) & 0xffU);
}

static void build_ext4_image(unsigned char *img)
{
	static const unsigned char uuid[16] = {
		0x53, 0x48, 0x55, 0x54, 0x44, 0x4f, 0x57, 0x4e,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
	};
	unsigned char *sb = img + 1024U;
	unsigned char *gd = img + 1U * IMG_BLK_SIZE;
	unsigned char *bbm = img + 2U * IMG_BLK_SIZE;
	unsigned char *ibm = img + 3U * IMG_BLK_SIZE;
	unsigned char *root_ino = img + 4U * IMG_BLK_SIZE + 128U;
	unsigned char *root_dir = img + 8U * IMG_BLK_SIZE;

	put_le32(sb, 0x00, IMG_NUM_INODES);  /* s_inodes_count */
	put_le32(sb, 0x04, IMG_NUM_BLOCKS);  /* s_blocks_count_lo */
	put_le32(sb, 0x08, 0U);              /* s_r_blocks_count_lo */
	put_le32(sb, 0x0c, IMG_FREE_BLOCKS); /* s_free_blocks_count_lo */
	put_le32(sb, 0x10, IMG_FREE_INODES); /* s_free_inodes_count */
	put_le32(sb, 0x14, 0U);              /* s_first_data_block */
	put_le32(sb, 0x18, 2U);              /* s_log_block_size (4096) */
	put_le32(sb, 0x1c, 2U);              /* s_log_cluster_size (4096) */
	put_le32(sb, 0x20, IMG_NUM_BLOCKS);  /* s_blocks_per_group */
	put_le32(sb, 0x24, IMG_NUM_BLOCKS);  /* s_clusters_per_group */
	put_le32(sb, 0x28, IMG_NUM_INODES);  /* s_inodes_per_group */
	put_le16(sb, 0x36, 0xffffU);         /* s_max_mnt_count */
	put_le16(sb, 0x38, 0xef53U);         /* s_magic */
	put_le16(sb, 0x3a, 1U);              /* s_state: EXT4_VALID_FS */
	put_le16(sb, 0x3c, 1U);              /* s_errors: CONTINUE */
	put_le32(sb, 0x48, 0U);              /* s_creator_os: LINUX */
	put_le32(sb, 0x4c, 1U);              /* s_rev_level: DYNAMIC_REV */
	put_le32(sb, 0x54, 11U);             /* s_first_ino */
	put_le16(sb, 0x58, 128U);            /* s_inode_size */
	put_le16(sb, 0x5a, 0U);              /* s_block_group_nr */
	put_le32(sb, 0x5c, 0U);              /* s_feature_compat */
	put_le32(sb, 0x60, 2U);              /* s_feature_incompat: FILETYPE */
	put_le32(sb, 0x64, 0U);              /* s_feature_ro_compat */
	memcpy(sb + 0x68, uuid, sizeof(uuid));

	put_le32(gd, 0x00, 2U);                      /* bg_block_bitmap_lo */
	put_le32(gd, 0x04, 3U);                      /* bg_inode_bitmap_lo */
	put_le32(gd, 0x08, 4U);                      /* bg_inode_table_lo */
	put_le16(gd, 0x0c, (uint16_t)IMG_FREE_BLOCKS);
	put_le16(gd, 0x0e, (uint16_t)IMG_FREE_INODES);
	put_le16(gd, 0x10, 1U);                      /* bg_used_dirs_count_lo */

	bbm[0] = 0xffU;
	bbm[1] = 0x01U;
	memset(bbm + (IMG_NUM_BLOCKS / 8U), 0xff, IMG_BLK_SIZE - (IMG_NUM_BLOCKS / 8U));

	ibm[0] = 0xffU;
	ibm[1] = 0x03U;
	memset(ibm + (IMG_NUM_INODES / 8U), 0xff, IMG_BLK_SIZE - (IMG_NUM_INODES / 8U));

	put_le16(root_ino, 0x00, 0x41edU);           /* S_IFDIR | 0755 */
	put_le32(root_ino, 0x04, IMG_BLK_SIZE);      /* i_size_lo */
	put_le32(root_ino, 0x08, 1700000000U);       /* i_atime */
	put_le32(root_ino, 0x0c, 1700000000U);       /* i_ctime */
	put_le32(root_ino, 0x10, 1700000000U);       /* i_mtime */
	put_le16(root_ino, 0x1a, 2U);                /* i_links_count */
	put_le32(root_ino, 0x1c, IMG_BLK_SIZE / 512U); /* i_blocks_lo */
	put_le32(root_ino, 0x28, 8U);                /* i_block[0] */

	put_le32(root_dir, 0x00, 2U);                /* "." inode */
	put_le16(root_dir, 0x04, 12U);               /* rec_len */
	root_dir[0x06] = 1U;                         /* name_len */
	root_dir[0x07] = 2U;                         /* EXT4_FT_DIR */
	root_dir[0x08] = '.';

	put_le32(root_dir, 12U + 0x00, 2U);          /* ".." inode */
	put_le16(root_dir, 12U + 0x04, (uint16_t)(IMG_BLK_SIZE - 12U));
	root_dir[12U + 0x06] = 2U;
	root_dir[12U + 0x07] = 2U;
	root_dir[12U + 0x08] = '.';
	root_dir[12U + 0x09] = '.';
}

static int write_all(int fd, const unsigned char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0) {
			errno = EIO;
			return -1;
		}
		off += (size_t)n;
	}
	return 0;
}

static int attach_loop_device(int img_fd, char *loop_path, size_t path_sz)
{
	int ctl_fd = open("/dev/loop-control", O_RDWR);

	if (ctl_fd >= 0) {
		int nr = ioctl(ctl_fd, LOOP_CTL_GET_FREE);
		close(ctl_fd);
		if (nr >= 0) {
			int loop_fd;
			snprintf(loop_path, path_sz, "/dev/loop%d", nr);
			loop_fd = open(loop_path, O_RDWR);
			if (loop_fd >= 0) {
				if (ioctl(loop_fd, LOOP_SET_FD, img_fd) == 0)
					return loop_fd;
				close(loop_fd);
			}
		}
	}

	for (int i = 0; i < 8; i++) {
		int loop_fd;
		snprintf(loop_path, path_sz, "/dev/loop%d", i);
		loop_fd = open(loop_path, O_RDWR);
		if (loop_fd < 0)
			continue;
		if (ioctl(loop_fd, LOOP_SET_FD, img_fd) == 0)
			return loop_fd;
		close(loop_fd);
	}
	return -1;
}

int main(void)
{
	char img_path[64];
	char mnt_dir[64];
	char loop_path[64];
	char before_path[128];
	char after_path[128];
	unsigned char *img = NULL;
	int img_fd = -1;
	int loop_fd = -1;
	int dir_fd = -1;
	int test_fd = -1;
	int null_fd = -1;
	int img_created = 0;
	int mnt_created = 0;
	int mounted = 0;
	int ret = EXIT_FAILURE;
	__u32 flags;

	if (FS_IOC_SHUTDOWN != _IOR('X', 125, __u32) ||
	    FS_SHUTDOWN_FLAGS_DEFAULT != 0x0U ||
	    FS_SHUTDOWN_FLAGS_LOGFLUSH != 0x1U ||
	    FS_SHUTDOWN_FLAGS_NOLOGFLUSH != 0x2U) {
		fprintf(stderr, "FAIL: unexpected UAPI macro definitions\n");
		return EXIT_FAILURE;
	}
	printf("PASS: UAPI macros verified (FS_IOC_SHUTDOWN, FS_SHUTDOWN_FLAGS_DEFAULT=0, FS_SHUTDOWN_FLAGS_LOGFLUSH=1, FS_SHUTDOWN_FLAGS_NOLOGFLUSH=2)\n");

	snprintf(img_path, sizeof(img_path), "/tmp/fs_shutdown_%d.img", (int)getpid());
	snprintf(mnt_dir, sizeof(mnt_dir), "/tmp/fs_shutdown_%d.mnt", (int)getpid());
	snprintf(before_path, sizeof(before_path), "%s/before", mnt_dir);
	snprintf(after_path, sizeof(after_path), "%s/after", mnt_dir);

	img = calloc(IMG_NUM_BLOCKS, IMG_BLK_SIZE);
	if (!img) {
		fprintf(stderr, "FAIL: calloc failed\n");
		goto cleanup;
	}
	build_ext4_image(img);

	img_fd = open(img_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (img_fd < 0) {
		fprintf(stderr, "FAIL: open(%s): errno=%d (%s)\n",
		        img_path, errno, strerror(errno));
		goto cleanup;
	}
	img_created = 1;

	if (write_all(img_fd, img, (size_t)IMG_NUM_BLOCKS * IMG_BLK_SIZE) != 0 ||
	    fsync(img_fd) != 0) {
		fprintf(stderr, "FAIL: write image: errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}

	loop_fd = attach_loop_device(img_fd, loop_path, sizeof(loop_path));
	if (loop_fd < 0) {
		fprintf(stderr, "FAIL: attach_loop_device: errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}

	if (mkdir(mnt_dir, 0700) != 0) {
		fprintf(stderr, "FAIL: mkdir(%s): errno=%d (%s)\n",
		        mnt_dir, errno, strerror(errno));
		goto cleanup;
	}
	mnt_created = 1;

	if (syscall(__NR_mount, loop_path, mnt_dir, "ext4", 0UL, NULL) != 0) {
		fprintf(stderr, "FAIL: mount ext4 on %s (%s): errno=%d (%s)\n",
		        mnt_dir, loop_path, errno, strerror(errno));
		goto cleanup;
	}
	mounted = 1;

	dir_fd = open(mnt_dir, O_RDONLY | O_DIRECTORY);
	if (dir_fd < 0) {
		fprintf(stderr, "FAIL: open(%s): errno=%d (%s)\n",
		        mnt_dir, errno, strerror(errno));
		goto cleanup;
	}

	test_fd = open(before_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (test_fd < 0) {
		fprintf(stderr, "FAIL: pre-shutdown open(%s): errno=%d (%s)\n",
		        before_path, errno, strerror(errno));
		goto cleanup;
	}
	if (write_all(test_fd, (const unsigned char *)"ok\n", 3) != 0 ||
	    fsync(test_fd) != 0) {
		fprintf(stderr, "FAIL: pre-shutdown write/fsync: errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}
	close(test_fd);
	test_fd = -1;

	null_fd = open("/dev/null", O_RDONLY);
	if (null_fd < 0) {
		fprintf(stderr, "FAIL: open(/dev/null): errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}
	flags = FS_SHUTDOWN_FLAGS_NOLOGFLUSH;
	errno = 0;
	if (ioctl(null_fd, FS_IOC_SHUTDOWN, &flags) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY on /dev/null, got errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: ioctl(FS_IOC_SHUTDOWN) on /dev/null rejected with ENOTTY\n");
	close(null_fd);
	null_fd = -1;

	errno = 0;
	if (ioctl(dir_fd, FS_IOC_SHUTDOWN, (void *)0) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for NULL pointer, got errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: ioctl(FS_IOC_SHUTDOWN) with NULL pointer rejected with EFAULT\n");

	flags = 0x3U;
	errno = 0;
	if (ioctl(dir_fd, FS_IOC_SHUTDOWN, &flags) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for flags=0x3, got errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: ioctl(FS_IOC_SHUTDOWN) rejected invalid flags (0x3) with EINVAL\n");

	flags = FS_SHUTDOWN_FLAGS_NOLOGFLUSH;
	errno = 0;
	if (ioctl(dir_fd, FS_IOC_SHUTDOWN, &flags) != 0) {
		fprintf(stderr, "FAIL: ioctl(FS_IOC_SHUTDOWN, FS_SHUTDOWN_FLAGS_NOLOGFLUSH): errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: ioctl(FS_IOC_SHUTDOWN, FS_SHUTDOWN_FLAGS_NOLOGFLUSH) succeeded (ret=0)\n");

	errno = 0;
	test_fd = open(after_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (test_fd >= 0 || errno != EIO) {
		fprintf(stderr, "FAIL: expected EIO after shutdown, got fd=%d errno=%d (%s)\n",
		        test_fd, errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: post-shutdown open(O_CREAT) failed with EIO as expected\n");

	errno = 0;
	if (ioctl(dir_fd, FS_IOC_SHUTDOWN, &flags) != 0) {
		fprintf(stderr, "FAIL: repeated FS_IOC_SHUTDOWN failed: errno=%d (%s)\n",
		        errno, strerror(errno));
		goto cleanup;
	}
	printf("PASS: repeated ioctl(FS_IOC_SHUTDOWN, FS_SHUTDOWN_FLAGS_NOLOGFLUSH) returned 0\n");

	ret = EXIT_SUCCESS;

cleanup:
	if (null_fd >= 0)
		close(null_fd);
	if (test_fd >= 0)
		close(test_fd);
	if (dir_fd >= 0)
		close(dir_fd);
	if (mounted) {
		if (syscall(__NR_umount2, mnt_dir, 0) != 0)
			(void)syscall(__NR_umount2, mnt_dir, UMOUNT_DETACH);
	}
	if (loop_fd >= 0) {
		(void)ioctl(loop_fd, LOOP_CLR_FD, 0);
		close(loop_fd);
	}
	if (img_fd >= 0)
		close(img_fd);
	if (mnt_created)
		(void)rmdir(mnt_dir);
	if (img_created)
		(void)unlink(img_path);
	free(img);
	return ret;
}
