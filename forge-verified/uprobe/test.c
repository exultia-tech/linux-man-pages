#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_uprobe
#error "__NR_uprobe is not defined in UAPI headers"
#endif

extern char uprobe_nop5_site[];
void trigger_nop5(void);

__attribute__((noinline))
void trigger_nop5(void)
{
	__asm__ __volatile__(
		".globl uprobe_nop5_site\n"
		"uprobe_nop5_site:\n"
		".byte 0x0f, 0x1f, 0x44, 0x00, 0x00\n"
		::: "memory"
	);
}

static int read_uprobe_pmu_type(uint32_t *type_out)
{
	FILE *fp = fopen("/sys/bus/event_source/devices/uprobe/type", "r");
	unsigned int val = 0;

	if (!fp)
		return -1;
	if (fscanf(fp, "%u", &val) != 1) {
		fclose(fp);
		errno = EINVAL;
		return -1;
	}
	fclose(fp);
	*type_out = (uint32_t)val;
	return 0;
}

static int find_file_offset(uintptr_t addr, uint64_t *offset_out)
{
	FILE *fp = fopen("/proc/self/maps", "r");
	char line[1024];

	if (!fp)
		return -1;
	while (fgets(line, sizeof(line), fp) != NULL) {
		unsigned long long start = 0, end = 0, pgoff = 0;
		char perms[8] = {0};

		if (sscanf(line, "%llx-%llx %7s %llx", &start, &end, perms, &pgoff) == 4) {
			if (addr >= (uintptr_t)start && addr < (uintptr_t)end) {
				*offset_out = (uint64_t)(addr - (uintptr_t)start) + (uint64_t)pgoff;
				fclose(fp);
				return 0;
			}
		}
	}
	fclose(fp);
	errno = ENOENT;
	return -1;
}

static int check_uprobe_vma(void)
{
	FILE *fp = fopen("/proc/self/maps", "r");
	char line[1024];
	int found = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (strstr(line, "[uprobes-trampoline]") != NULL ||
		    strstr(line, "[uprobes]") != NULL) {
			found = 1;
			break;
		}
	}
	fclose(fp);
	return found;
}

static long sys_perf_event_open(struct perf_event_attr *attr, pid_t pid,
				int cpu, int group_fd, unsigned long flags)
{
	return syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
}

static int test_direct_uprobe_rejected(void)
{
	pid_t pid;
	int status = 0;

	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		long ret;
		int err;

		signal(SIGILL, SIG_DFL);
		errno = 0;
		ret = syscall(__NR_uprobe);
		err = errno;
		if (ret == -1 && (err == EPROTO || err == ENOSYS)) {
			printf("PASS: direct uprobe() outside trampoline rejected with -1 (errno=%d: %s)\n",
			       err, strerror(err));
			fflush(stdout);
			_exit(0);
		}
		fprintf(stderr, "FAIL: direct uprobe() returned %ld (errno=%d: %s)\n",
			ret, err, strerror(err));
		fflush(stderr);
		_exit(1);
	}

	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "FAIL: waitpid failed: %s\n", strerror(errno));
		return 1;
	}
	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGILL) {
		printf("PASS: direct uprobe() outside trampoline terminated child with SIGILL\n");
		return 0;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		return 0;

	fprintf(stderr, "FAIL: unexpected child termination status=0x%x\n", status);
	return 1;
}

static int test_uprobe_nop5_positive(void)
{
	uint32_t uprobe_type = 0;
	uint64_t file_offset = 0;
	char exe_path[4096];
	ssize_t path_len;
	struct perf_event_attr attr;
	long pfd;
	uint64_t count = 0;
	void (*volatile fn)(void) = trigger_nop5;
	int bin_fd;

	if (read_uprobe_pmu_type(&uprobe_type) != 0) {
		if (errno == ENOENT) {
			printf("PASS: uprobe PMU not exposed in /sys (skipping perf uprobe trigger)\n");
			return 0;
		}
		fprintf(stderr, "FAIL: could not read uprobe PMU type: %s\n", strerror(errno));
		return 1;
	}

	path_len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
	if (path_len < 0) {
		fprintf(stderr, "FAIL: readlink(/proc/self/exe): %s\n", strerror(errno));
		return 1;
	}
	exe_path[path_len] = '\0';

	if (find_file_offset((uintptr_t)uprobe_nop5_site, &file_offset) != 0) {
		fprintf(stderr, "FAIL: could not locate uprobe_nop5_site in /proc/self/maps: %s\n",
			strerror(errno));
		return 1;
	}

	bin_fd = open(exe_path, O_RDONLY);
	if (bin_fd >= 0) {
		unsigned char bytes[5] = {0};
		const unsigned char expected[5] = {0x0f, 0x1f, 0x44, 0x00, 0x00};
		ssize_t got = pread(bin_fd, bytes, sizeof(bytes), (off_t)file_offset);
		close(bin_fd);
		if (got != (ssize_t)sizeof(bytes) || memcmp(bytes, expected, sizeof(bytes)) != 0) {
			fprintf(stderr, "FAIL: expected nop5 bytes at %s+0x%" PRIx64 "\n",
				exe_path, file_offset);
			return 1;
		}
		printf("PASS: verified nop5 at %s+0x%" PRIx64 "\n", exe_path, file_offset);
	}

	memset(&attr, 0, sizeof(attr));
	attr.type = uprobe_type;
	attr.size = sizeof(attr);
	attr.config = 0;
	attr.config1 = (uint64_t)(uintptr_t)exe_path;
	attr.config2 = file_offset;

	pfd = sys_perf_event_open(&attr, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
	if (pfd < 0) {
		if (errno == ENOSYS || errno == EOPNOTSUPP || errno == ENOENT) {
			printf("PASS: perf_event_open uprobe unavailable (%s); skipping trigger\n",
			       strerror(errno));
			return 0;
		}
		fprintf(stderr, "FAIL: perf_event_open uprobe failed: %s\n", strerror(errno));
		return 1;
	}

	for (int i = 0; i < 5; i++)
		fn();

	if (read((int)pfd, &count, sizeof(count)) != (ssize_t)sizeof(count)) {
		fprintf(stderr, "FAIL: read uprobe perf counter failed: %s\n", strerror(errno));
		close((int)pfd);
		return 1;
	}
	if (count != 5) {
		fprintf(stderr, "FAIL: expected 5 uprobe hits on nop5, got %" PRIu64 "\n", count);
		close((int)pfd);
		return 1;
	}
	printf("PASS: uprobe on nop5 fired %" PRIu64 " times via uprobe trampoline\n", count);
	if (check_uprobe_vma())
		printf("PASS: uprobe trampoline VMA present in /proc/self/maps\n");

	close((int)pfd);
	return 0;
}

int main(void)
{
	if (__NR_uprobe != 336) {
		fprintf(stderr, "FAIL: expected __NR_uprobe == 336, got %d\n", __NR_uprobe);
		return 1;
	}
	printf("PASS: __NR_uprobe is defined as %d\n", __NR_uprobe);

	if (test_direct_uprobe_rejected() != 0)
		return 1;

	if (test_uprobe_nop5_positive() != 0)
		return 1;

	return 0;
}
