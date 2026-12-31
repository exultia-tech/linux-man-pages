// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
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
	       "LBMD_PI_CAP_INTEGRITY mismatch");
_Static_assert(LBMD_PI_CAP_REFTAG == (1 << 1),
	       "LBMD_PI_CAP_REFTAG mismatch");
_Static_assert(LBMD_PI_CSUM_NONE == 0,
	       "LBMD_PI_CSUM_NONE mismatch");
_Static_assert(LBMD_PI_CSUM_IP == 1,
	       "LBMD_PI_CSUM_IP mismatch");
_Static_assert(LBMD_PI_CSUM_CRC16_T10DIF == 2,
	       "LBMD_PI_CSUM_CRC16_T10DIF mismatch");
_Static_assert(LBMD_PI_CSUM_CRC64_NVME == 4,
	       "LBMD_PI_CSUM_CRC64_NVME mismatch");
_Static_assert(LBMD_SIZE_VER0 == 16,
	       "LBMD_SIZE_VER0 mismatch");
_Static_assert(sizeof(struct logical_block_metadata_cap) >= LBMD_SIZE_VER0,
	       "logical_block_metadata_cap smaller than LBMD_SIZE_VER0");
_Static_assert(_IOC_SIZE(FS_IOC_GETLBMD_CAP) ==
	       sizeof(struct logical_block_metadata_cap),
	       "FS_IOC_GETLBMD_CAP ioctl size mismatch");

struct extended_lbmd_cap {
	struct logical_block_metadata_cap base;
	uint8_t extra[16];
};

struct small_lbmd_cap {
	uint8_t data[LBMD_SIZE_VER0 - 1];
};

static int check_all_zero(const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	for (size_t i = 0; i < len; i++) {
		if (p[i] != 0)
			return 0;
	}
	return 1;
}

int main(void)
{
	int loop_fd = -1;
	int null_fd = -1;
	int reg_fd = -1;
	int rc = 1;
	struct logical_block_metadata_cap cap;
	struct extended_lbmd_cap ext;
	struct small_lbmd_cap small;
	unsigned long ext_cmd;
	unsigned long small_cmd;
	long page_size = 0;
	void *bad_ptr = MAP_FAILED;
	char tmpl[] = "/tmp/lbmd_test_XXXXXX";

	printf("PASS: UAPI constants verified (LBMD_PI_CSUM_CRC16_T10DIF=%d, LBMD_SIZE_VER0=%d)\n",
	       LBMD_PI_CSUM_CRC16_T10DIF, LBMD_SIZE_VER0);

	loop_fd = open("/dev/loop0", O_RDONLY);
	if (loop_fd < 0) {
		fprintf(stderr, "FAIL: open loop0 failed: %s\n", strerror(errno));
		goto out;
	}

	/* Positive test 1: standard FS_IOC_GETLBMD_CAP on loop0 */
	memset(&cap, 0xAA, sizeof(cap));
	cap.lbmd_guard_tag_type = LBMD_PI_CSUM_CRC16_T10DIF;
	if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, &cap) != 0) {
		fprintf(stderr, "FAIL: ioctl(FS_IOC_GETLBMD_CAP) failed: %s\n",
			strerror(errno));
		goto out;
	}
	if (!check_all_zero(&cap, sizeof(cap)) ||
	    cap.lbmd_flags != 0 ||
	    cap.lbmd_guard_tag_type != LBMD_PI_CSUM_NONE) {
		fprintf(stderr, "FAIL: expected zeroed cap on loop0, got flags=0x%x guard=%u\n",
			(unsigned int)cap.lbmd_flags,
			(unsigned int)cap.lbmd_guard_tag_type);
		goto out;
	}
	printf("PASS: FS_IOC_GETLBMD_CAP on /dev/loop0 succeeded and zeroed struct\n");

	/* Positive test 2: oversized extensible command zero-pads trailing bytes */
	memset(&ext, 0x55, sizeof(ext));
	ext.base.lbmd_guard_tag_type = LBMD_PI_CSUM_CRC16_T10DIF;
	ext_cmd = _IOWR(_IOC_TYPE(FS_IOC_GETLBMD_CAP),
			_IOC_NR(FS_IOC_GETLBMD_CAP),
			struct extended_lbmd_cap);
	if (ioctl(loop_fd, ext_cmd, &ext) != 0) {
		fprintf(stderr, "FAIL: oversized FS_IOC_GETLBMD_CAP failed: %s\n",
			strerror(errno));
		goto out;
	}
	if (!check_all_zero(&ext, sizeof(ext))) {
		fprintf(stderr, "FAIL: oversized FS_IOC_GETLBMD_CAP did not zero-pad buffer\n");
		goto out;
	}
	printf("PASS: oversized extensible FS_IOC_GETLBMD_CAP succeeded and zero-padded extra bytes\n");

	/* Error test 1: EFAULT on NULL and PROT_NONE argp */
	errno = 0;
	if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, NULL) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for NULL argp, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto out;
	}

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		fprintf(stderr, "FAIL: sysconf(_SC_PAGESIZE) failed\n");
		goto out;
	}
	bad_ptr = mmap(NULL, (size_t)page_size, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (bad_ptr == MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_NONE): %s\n", strerror(errno));
		goto out;
	}
	errno = 0;
	if (ioctl(loop_fd, FS_IOC_GETLBMD_CAP, bad_ptr) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL: expected EFAULT for PROT_NONE argp, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto out;
	}
	munmap(bad_ptr, (size_t)page_size);
	bad_ptr = MAP_FAILED;
	printf("PASS: FS_IOC_GETLBMD_CAP returned EFAULT for NULL and PROT_NONE argp\n");

	/* Error test 2: EINVAL on undersized command (< LBMD_SIZE_VER0) */
	memset(&small, 0, sizeof(small));
	small_cmd = _IOWR(_IOC_TYPE(FS_IOC_GETLBMD_CAP),
			  _IOC_NR(FS_IOC_GETLBMD_CAP),
			  struct small_lbmd_cap);
	errno = 0;
	if (ioctl(loop_fd, small_cmd, &small) != -1 || errno != EINVAL) {
		fprintf(stderr, "FAIL: expected EINVAL for undersized cmd, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto out;
	}
	printf("PASS: undersized FS_IOC_GETLBMD_CAP returned EINVAL\n");

	/* Error test 3: ENOTTY on null device and regular file */
	null_fd = open("/dev/null", O_RDONLY);
	if (null_fd < 0) {
		fprintf(stderr, "FAIL: open null device failed: %s\n", strerror(errno));
		goto out;
	}
	errno = 0;
	if (ioctl(null_fd, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY on /dev/null, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto out;
	}

	reg_fd = mkstemp(tmpl);
	if (reg_fd < 0) {
		fprintf(stderr, "FAIL: mkstemp: %s\n", strerror(errno));
		goto out;
	}
	if (unlink(tmpl) != 0) {
		fprintf(stderr, "FAIL: unlink: %s\n", strerror(errno));
		goto out;
	}
	errno = 0;
	if (ioctl(reg_fd, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != ENOTTY) {
		fprintf(stderr, "FAIL: expected ENOTTY on regular file, got errno=%d (%s)\n",
			errno, strerror(errno));
		goto out;
	}
	printf("PASS: FS_IOC_GETLBMD_CAP returned ENOTTY on /dev/null and regular file\n");

	/* Error test 4: EBADF on invalid fd */
	errno = 0;
	if (ioctl(-1, FS_IOC_GETLBMD_CAP, &cap) != -1 || errno != EBADF) {
		fprintf(stderr, "FAIL: expected EBADF on invalid fd, got errno=%d (%s)\n",
			errno, strerror(errno));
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
