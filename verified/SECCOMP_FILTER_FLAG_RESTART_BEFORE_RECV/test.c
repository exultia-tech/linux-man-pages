// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum scenario_mode {
	MODE_BASELINE_EINTR,
	MODE_RESTART_PRE_RECV,
	MODE_POST_RECV_EINTR,
	MODE_RESTART_AND_KILLABLE,
};

static volatile int *g_shared_sig_count;

static void sigusr1_handler(int signo)
{
	(void)signo;
	if (g_shared_sig_count != NULL)
		__atomic_add_fetch(g_shared_sig_count, 1, __ATOMIC_SEQ_CST);
}

static long do_seccomp(unsigned int op, unsigned int flags, void *args)
{
	return syscall(__NR_seccomp, op, flags, args);
}

static void sleep_ms(int ms)
{
	struct timespec ts = {
		.tv_sec = ms / 1000,
		.tv_nsec = (long)(ms % 1000) * 1000000L,
	};

	while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
		;
}

static int wait_child(pid_t pid, int *status)
{
	pid_t ret;

	do {
		ret = waitpid(pid, status, 0);
	} while (ret < 0 && errno == EINTR);

	return ret == pid ? 0 : -1;
}

static int wait_for_pollin(int fd, int timeout_ms)
{
	struct pollfd pfd = {
		.fd = fd,
		.events = POLLIN,
		.revents = 0,
	};
	int ret;

	do {
		ret = poll(&pfd, 1, timeout_ms);
	} while (ret < 0 && errno == EINTR);

	if (ret != 1 || (pfd.revents & POLLIN) == 0)
		return -1;
	return 0;
}

static int wait_for_sig_count(const volatile int *shared_sig_count,
			      int expected, int timeout_ms)
{
	int elapsed = 0;

	while (elapsed < timeout_ms) {
		if (__atomic_load_n(shared_sig_count, __ATOMIC_SEQ_CST) >= expected)
			return 0;
		sleep_ms(1);
		elapsed += 1;
	}
	return __atomic_load_n(shared_sig_count, __ATOMIC_SEQ_CST) >= expected ? 0 : -1;
}

static int send_fd(int sock, int fd)
{
	char dummy = 'F';
	struct iovec iov = {
		.iov_base = &dummy,
		.iov_len = 1,
	};
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;
	struct msghdr msg;
	struct cmsghdr *cmsg;

	memset(&u, 0, sizeof(u));
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = u.buf;
	msg.msg_controllen = sizeof(u.buf);

	cmsg = CMSG_FIRSTHDR(&msg);
	if (cmsg == NULL)
		return -1;
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

	return sendmsg(sock, &msg, 0) == 1 ? 0 : -1;
}

static int recv_fd(int sock)
{
	char dummy = 0;
	struct iovec iov = {
		.iov_base = &dummy,
		.iov_len = 1,
	};
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;
	struct msghdr msg;
	struct cmsghdr *cmsg;
	int fd = -1;

	memset(&u, 0, sizeof(u));
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = u.buf;
	msg.msg_controllen = sizeof(u.buf);

	if (recvmsg(sock, &msg, 0) != 1)
		return -1;

	cmsg = CMSG_FIRSTHDR(&msg);
	if (cmsg == NULL ||
	    cmsg->cmsg_level != SOL_SOCKET ||
	    cmsg->cmsg_type != SCM_RIGHTS ||
	    cmsg->cmsg_len != CMSG_LEN(sizeof(int)))
		return -1;

	memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
	return fd;
}

static int test_einval_without_new_listener(void)
{
	pid_t pid;
	int status = 0;

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: einval_without_new_listener: fork: %s\n",
			strerror(errno));
		return -1;
	}

	if (pid == 0) {
		struct sock_filter insns[] = {
			BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		};
		struct sock_fprog prog = {
			.len = 1,
			.filter = insns,
		};
		long ret;

		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
			fprintf(stderr, "FAIL: PR_SET_NO_NEW_PRIVS: %s\n",
				strerror(errno));
			_exit(1);
		}

		errno = 0;
		ret = do_seccomp(SECCOMP_SET_MODE_FILTER,
				 (unsigned int)SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV,
				 &prog);
		if (ret != -1 || errno != EINVAL) {
			fprintf(stderr,
				"FAIL: RESTART_BEFORE_RECV without NEW_LISTENER: ret=%ld errno=%d (expected -1/EINVAL)\n",
				ret, errno);
			_exit(1);
		}

		errno = 0;
		ret = do_seccomp(SECCOMP_SET_MODE_FILTER,
				 (unsigned int)(SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV |
						SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV),
				 &prog);
		if (ret != -1 || errno != EINVAL) {
			fprintf(stderr,
				"FAIL: RESTART_BEFORE_RECV|WAIT_KILLABLE_RECV without NEW_LISTENER: ret=%ld errno=%d (expected -1/EINVAL)\n",
				ret, errno);
			_exit(1);
		}

		_exit(0);
	}

	if (wait_child(pid, &status) != 0 ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: einval_without_new_listener child failed (status=0x%x)\n",
			status);
		return -1;
	}

	printf("PASS: SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV without NEW_LISTENER returns EINVAL\n");
	return 0;
}

static int run_unotify_scenario(const char *name, unsigned int flags,
				enum scenario_mode mode)
{
	void *mem;
	volatile int *shared_sig_count;
	int sv[2] = { -1, -1 };
	int listener_fd = -1;
	pid_t pid = -1;
	int status = 0;
	int reaped = 0;
	int rc = -1;
	struct seccomp_notif req;
	struct seccomp_notif_resp resp;

	mem = mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED) {
		fprintf(stderr, "FAIL: %s: mmap: %s\n", name, strerror(errno));
		return -1;
	}
	shared_sig_count = (volatile int *)mem;
	__atomic_store_n(shared_sig_count, 0, __ATOMIC_SEQ_CST);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		fprintf(stderr, "FAIL: %s: socketpair: %s\n", name, strerror(errno));
		munmap(mem, sizeof(int));
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: %s: fork: %s\n", name, strerror(errno));
		close(sv[0]);
		close(sv[1]);
		munmap(mem, sizeof(int));
		return -1;
	}

	if (pid == 0) {
		struct sigaction sa;
		struct sock_filter insns[] = {
			BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
				 (unsigned int)offsetof(struct seccomp_data, nr)),
			BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
			BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
			BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		};
		struct sock_fprog prog = {
			.len = (unsigned short)(sizeof(insns) / sizeof(insns[0])),
			.filter = insns,
		};
		int child_lfd;
		long ret;
		int saved_errno;
		int sigs;
		int child_ok = 0;

		close(sv[0]);
		g_shared_sig_count = shared_sig_count;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = sigusr1_handler;
		sigemptyset(&sa.sa_mask);
		sa.sa_flags = 0;
		if (sigaction(SIGUSR1, &sa, NULL) != 0) {
			fprintf(stderr, "FAIL: %s: sigaction: %s\n", name, strerror(errno));
			close(sv[1]);
			munmap(mem, sizeof(int));
			_exit(1);
		}

		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
			fprintf(stderr, "FAIL: %s: prctl: %s\n", name, strerror(errno));
			close(sv[1]);
			munmap(mem, sizeof(int));
			_exit(1);
		}

		child_lfd = (int)do_seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog);
		if (child_lfd < 0) {
			fprintf(stderr, "FAIL: %s: seccomp(flags=0x%x): %s\n",
				name, flags, strerror(errno));
			close(sv[1]);
			munmap(mem, sizeof(int));
			_exit(1);
		}

		if (send_fd(sv[1], child_lfd) != 0) {
			fprintf(stderr, "FAIL: %s: send_fd: %s\n", name, strerror(errno));
			close(child_lfd);
			close(sv[1]);
			munmap(mem, sizeof(int));
			_exit(1);
		}

		close(child_lfd);
		close(sv[1]);

		errno = 0;
		ret = syscall(__NR_getppid);
		saved_errno = errno;
		sigs = __atomic_load_n(shared_sig_count, __ATOMIC_SEQ_CST);

		switch (mode) {
		case MODE_BASELINE_EINTR:
		case MODE_POST_RECV_EINTR:
			if (ret == -1 && saved_errno == EINTR && sigs == 1)
				child_ok = 1;
			else
				fprintf(stderr,
					"FAIL: %s: child got ret=%ld errno=%d sigs=%d (expected -1/EINTR/1)\n",
					name, ret, saved_errno, sigs);
			break;
		case MODE_RESTART_PRE_RECV:
			if (ret == 4242 && sigs == 1)
				child_ok = 1;
			else
				fprintf(stderr,
					"FAIL: %s: child got ret=%ld errno=%d sigs=%d (expected 4242/0/1)\n",
					name, ret, saved_errno, sigs);
			break;
		case MODE_RESTART_AND_KILLABLE:
			if (ret == 5678 && sigs == 2)
				child_ok = 1;
			else
				fprintf(stderr,
					"FAIL: %s: child got ret=%ld errno=%d sigs=%d (expected 5678/0/2)\n",
					name, ret, saved_errno, sigs);
			break;
		}

		munmap(mem, sizeof(int));
		_exit(child_ok ? 0 : 1);
	}

	close(sv[1]);
	sv[1] = -1;

	listener_fd = recv_fd(sv[0]);
	close(sv[0]);
	sv[0] = -1;
	if (listener_fd < 0) {
		fprintf(stderr, "FAIL: %s: recv_fd failed\n", name);
		goto cleanup;
	}

	if (wait_for_pollin(listener_fd, 5000) != 0) {
		fprintf(stderr, "FAIL: %s: timeout waiting for initial notification\n", name);
		goto cleanup;
	}

	if (mode == MODE_BASELINE_EINTR) {
		struct pollfd pfd = { .fd = listener_fd, .events = POLLIN, .revents = 0 };

		if (kill(pid, SIGUSR1) != 0) {
			fprintf(stderr, "FAIL: %s: kill(SIGUSR1): %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (wait_for_sig_count(shared_sig_count, 1, 5000) != 0) {
			fprintf(stderr, "FAIL: %s: timeout waiting for SIGUSR1 delivery\n", name);
			goto cleanup;
		}
		if (wait_child(pid, &status) != 0) {
			fprintf(stderr, "FAIL: %s: waitpid failed\n", name);
			goto cleanup;
		}
		reaped = 1;
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "FAIL: %s: child exited with status 0x%x\n", name, status);
			goto cleanup;
		}
		if (poll(&pfd, 1, 0) >= 0 && (pfd.revents & POLLIN) != 0) {
			fprintf(stderr, "FAIL: %s: unexpected pending notification after EINTR\n", name);
			goto cleanup;
		}
	} else if (mode == MODE_RESTART_PRE_RECV) {
		if (kill(pid, SIGUSR1) != 0) {
			fprintf(stderr, "FAIL: %s: kill(SIGUSR1): %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (wait_for_sig_count(shared_sig_count, 1, 5000) != 0) {
			fprintf(stderr, "FAIL: %s: timeout waiting for SIGUSR1 delivery\n", name);
			goto cleanup;
		}
		if (wait_for_pollin(listener_fd, 5000) != 0) {
			fprintf(stderr, "FAIL: %s: restarted syscall did not generate notification\n", name);
			goto cleanup;
		}

		memset(&req, 0, sizeof(req));
		if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) != 0) {
			fprintf(stderr, "FAIL: %s: NOTIF_RECV: %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (req.data.nr != __NR_getppid) {
			fprintf(stderr, "FAIL: %s: unexpected syscall nr %d\n", name, req.data.nr);
			goto cleanup;
		}

		memset(&resp, 0, sizeof(resp));
		resp.id = req.id;
		resp.val = 4242;
		resp.error = 0;
		resp.flags = 0;
		if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) != 0) {
			fprintf(stderr, "FAIL: %s: NOTIF_SEND: %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (wait_child(pid, &status) != 0) {
			fprintf(stderr, "FAIL: %s: waitpid failed\n", name);
			goto cleanup;
		}
		reaped = 1;
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "FAIL: %s: child exited with status 0x%x\n", name, status);
			goto cleanup;
		}
	} else if (mode == MODE_POST_RECV_EINTR) {
		memset(&req, 0, sizeof(req));
		if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) != 0) {
			fprintf(stderr, "FAIL: %s: NOTIF_RECV: %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (req.data.nr != __NR_getppid) {
			fprintf(stderr, "FAIL: %s: unexpected syscall nr %d\n", name, req.data.nr);
			goto cleanup;
		}
		if (kill(pid, SIGUSR1) != 0) {
			fprintf(stderr, "FAIL: %s: kill(SIGUSR1): %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (wait_for_sig_count(shared_sig_count, 1, 5000) != 0) {
			fprintf(stderr, "FAIL: %s: timeout waiting for post-recv SIGUSR1\n", name);
			goto cleanup;
		}

		memset(&resp, 0, sizeof(resp));
		resp.id = req.id;
		resp.val = 9999;
		errno = 0;
		if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) != -1 ||
		    errno != ENOENT) {
			fprintf(stderr,
				"FAIL: %s: NOTIF_SEND after post-recv interrupt expected ENOENT, got errno=%d\n",
				name, errno);
			goto cleanup;
		}
		if (wait_child(pid, &status) != 0) {
			fprintf(stderr, "FAIL: %s: waitpid failed\n", name);
			goto cleanup;
		}
		reaped = 1;
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "FAIL: %s: child exited with status 0x%x\n", name, status);
			goto cleanup;
		}
	} else if (mode == MODE_RESTART_AND_KILLABLE) {
		if (kill(pid, SIGUSR1) != 0) {
			fprintf(stderr, "FAIL: %s: kill(SIGUSR1 #1): %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (wait_for_sig_count(shared_sig_count, 1, 5000) != 0) {
			fprintf(stderr, "FAIL: %s: timeout waiting for SIGUSR1 #1\n", name);
			goto cleanup;
		}
		if (wait_for_pollin(listener_fd, 5000) != 0) {
			fprintf(stderr, "FAIL: %s: restarted syscall did not generate notification\n", name);
			goto cleanup;
		}

		memset(&req, 0, sizeof(req));
		if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) != 0) {
			fprintf(stderr, "FAIL: %s: NOTIF_RECV: %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (req.data.nr != __NR_getppid) {
			fprintf(stderr, "FAIL: %s: unexpected syscall nr %d\n", name, req.data.nr);
			goto cleanup;
		}

		if (kill(pid, SIGUSR1) != 0) {
			fprintf(stderr, "FAIL: %s: kill(SIGUSR1 #2): %s\n", name, strerror(errno));
			goto cleanup;
		}
		sleep_ms(50);
		if (__atomic_load_n(shared_sig_count, __ATOMIC_SEQ_CST) != 1) {
			fprintf(stderr, "FAIL: %s: WAIT_KILLABLE_RECV did not defer post-recv SIGUSR1\n", name);
			goto cleanup;
		}
		if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req.id) != 0) {
			fprintf(stderr, "FAIL: %s: NOTIF_ID_VALID failed after post-recv SIGUSR1: %s\n",
				name, strerror(errno));
			goto cleanup;
		}

		memset(&resp, 0, sizeof(resp));
		resp.id = req.id;
		resp.val = 5678;
		resp.error = 0;
		resp.flags = 0;
		if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) != 0) {
			fprintf(stderr, "FAIL: %s: NOTIF_SEND: %s\n", name, strerror(errno));
			goto cleanup;
		}
		if (wait_child(pid, &status) != 0) {
			fprintf(stderr, "FAIL: %s: waitpid failed\n", name);
			goto cleanup;
		}
		reaped = 1;
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "FAIL: %s: child exited with status 0x%x\n", name, status);
			goto cleanup;
		}
	}

	printf("PASS: %s\n", name);
	rc = 0;

cleanup:
	if (listener_fd >= 0)
		close(listener_fd);
	if (sv[0] >= 0)
		close(sv[0]);
	if (sv[1] >= 0)
		close(sv[1]);
	if (pid > 0 && !reaped) {
		kill(pid, SIGKILL);
		(void)wait_child(pid, &status);
	}
	munmap(mem, sizeof(int));
	return rc;
}

int main(void)
{
	if (test_einval_without_new_listener() != 0)
		return 1;

	if (run_unotify_scenario(
			"baseline without RESTART_BEFORE_RECV returns EINTR on pre-receive signal",
			(unsigned int)SECCOMP_FILTER_FLAG_NEW_LISTENER,
			MODE_BASELINE_EINTR) != 0)
		return 1;

	if (run_unotify_scenario(
			"RESTART_BEFORE_RECV restarts syscall on pre-receive signal without SA_RESTART",
			(unsigned int)(SECCOMP_FILTER_FLAG_NEW_LISTENER |
				       SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV),
			MODE_RESTART_PRE_RECV) != 0)
		return 1;

	if (run_unotify_scenario(
			"RESTART_BEFORE_RECV does not restart after notification receipt",
			(unsigned int)(SECCOMP_FILTER_FLAG_NEW_LISTENER |
				       SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV),
			MODE_POST_RECV_EINTR) != 0)
		return 1;

	if (run_unotify_scenario(
			"RESTART_BEFORE_RECV combined with WAIT_KILLABLE_RECV restarts pre-receive and defers post-receive",
			(unsigned int)(SECCOMP_FILTER_FLAG_NEW_LISTENER |
				       SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV |
				       SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV),
			MODE_RESTART_AND_KILLABLE) != 0)
		return 1;

	printf("PASS: all SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV tests succeeded\n");
	return 0;
}
