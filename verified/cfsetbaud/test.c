// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <gnu/libc-version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static int check_cf_bauds(const struct termios *tio, baud_t exp_o, baud_t exp_i,
                          const char *label)
{
    baud_t got_o = cfgetobaud(tio);
    baud_t got_i = cfgetibaud(tio);

    if (got_o != exp_o || got_i != exp_i) {
        fprintf(stderr, "FAIL: %s: expected (out=%lu, in=%lu), got (out=%lu, in=%lu)\n",
                label,
                (unsigned long)exp_o, (unsigned long)exp_i,
                (unsigned long)got_o, (unsigned long)got_i);
        return -1;
    }
    return 0;
}

int main(void)
{
    struct termios tio;
    struct termios tio2;
    tcflag_t saved_cflag;
    int rc;

    printf("INFO: glibc version %s\n", gnu_get_libc_version());

    /* 1. In-memory termios manipulation */
    memset(&tio, 0, sizeof(tio));
    tio.c_cflag = CS8 | CREAD | CLOCAL;
    tio.c_iflag = IGNBRK;
    saved_cflag = tio.c_cflag;

    if (cfsetobaud(&tio, (baud_t)9600) != 0) {
        fprintf(stderr, "FAIL: cfsetobaud(9600) failed: %s\n", strerror(errno));
        return 1;
    }
    if (cfsetibaud(&tio, (baud_t)38400) != 0) {
        fprintf(stderr, "FAIL: cfsetibaud(38400) failed: %s\n", strerror(errno));
        return 1;
    }
    if (check_cf_bauds(&tio, (baud_t)9600, (baud_t)38400, "distinct initial bauds") != 0)
        return 1;

    if (cfsetbaud(&tio, (baud_t)115200) != 0) {
        fprintf(stderr, "FAIL: cfsetbaud(115200) failed: %s\n", strerror(errno));
        return 1;
    }
    if (check_cf_bauds(&tio, (baud_t)115200, (baud_t)115200, "cfsetbaud(115200)") != 0)
        return 1;
    if ((tio.c_cflag & saved_cflag) != saved_cflag || tio.c_iflag != (tcflag_t)IGNBRK) {
        fprintf(stderr, "FAIL: cfsetbaud(115200) clobbered unrelated termios flags\n");
        return 1;
    }
    printf("PASS: cfsetbaud(115200) sets both input and output baud rates and preserves flags\n");

    if (cfsetbaud(&tio, (baud_t)B0) != 0) {
        fprintf(stderr, "FAIL: cfsetbaud(B0) failed: %s\n", strerror(errno));
        return 1;
    }
    if (check_cf_bauds(&tio, (baud_t)B0, (baud_t)B0, "cfsetbaud(B0)") != 0)
        return 1;
    printf("PASS: cfsetbaud(B0) sets both input and output baud rates to 0\n");

    if (cfsetbaud(&tio, (baud_t)250000) != 0) {
        fprintf(stderr, "FAIL: cfsetbaud(250000) failed: %s\n", strerror(errno));
        return 1;
    }
    if (check_cf_bauds(&tio, (baud_t)250000, (baud_t)250000, "cfsetbaud(250000)") != 0)
        return 1;
    printf("PASS: cfsetbaud(250000) sets arbitrary non-standard baud rate\n");

    /* 2. Boundary / invalid baud value check */
    errno = 0;
    rc = cfsetbaud(&tio, (baud_t)-1);
    if (rc == -1) {
        if (errno != EINVAL) {
            fprintf(stderr, "FAIL: cfsetbaud((baud_t)-1) set errno=%d (%s), expected EINVAL\n",
                    errno, strerror(errno));
            return 1;
        }
        printf("PASS: cfsetbaud((baud_t)-1) failed with EINVAL\n");
    } else if (rc == 0) {
        if (check_cf_bauds(&tio, (baud_t)-1, (baud_t)-1, "cfsetbaud((baud_t)-1)") != 0)
            return 1;
        printf("PASS: cfsetbaud((baud_t)-1) accepted and round-tripped\n");
    } else {
        fprintf(stderr, "FAIL: cfsetbaud((baud_t)-1) returned unexpected %d\n", rc);
        return 1;
    }

    /* 3. Live PTY round-trip with tcgetattr/tcsetattr */
    int ptm = posix_openpt(O_RDWR | O_NOCTTY);
    if (ptm >= 0) {
        int tty_fd = ptm;
        int pts = -1;
        if (grantpt(ptm) == 0 && unlockpt(ptm) == 0) {
            const char *slavename = ptsname(ptm);
            if (slavename != NULL) {
                pts = open(slavename, O_RDWR | O_NOCTTY);
                if (pts >= 0)
                    tty_fd = pts;
            }
        }

        if (tcgetattr(tty_fd, &tio) != 0) {
            fprintf(stderr, "FAIL: tcgetattr on PTY failed: %s\n", strerror(errno));
            if (pts >= 0)
                close(pts);
            close(ptm);
            return 1;
        }

        baud_t orig_o = cfgetobaud(&tio);
        baud_t orig_i = cfgetibaud(&tio);

        if (cfsetbaud(&tio, (baud_t)115200) != 0 || tcsetattr(tty_fd, TCSANOW, &tio) != 0) {
            fprintf(stderr, "FAIL: cfsetbaud(115200)+tcsetattr on PTY failed: %s\n",
                    strerror(errno));
            if (pts >= 0)
                close(pts);
            close(ptm);
            return 1;
        }
        memset(&tio2, 0, sizeof(tio2));
        if (tcgetattr(tty_fd, &tio2) != 0 ||
            check_cf_bauds(&tio2, (baud_t)115200, (baud_t)115200, "PTY 115200") != 0) {
            if (pts >= 0)
                close(pts);
            close(ptm);
            return 1;
        }
        printf("PASS: PTY tcsetattr/tcgetattr round-trip for cfsetbaud(115200)\n");

        if (cfsetbaud(&tio, (baud_t)250000) != 0 || tcsetattr(tty_fd, TCSANOW, &tio) != 0) {
            fprintf(stderr, "FAIL: cfsetbaud(250000)+tcsetattr on PTY failed: %s\n",
                    strerror(errno));
            if (pts >= 0)
                close(pts);
            close(ptm);
            return 1;
        }
        memset(&tio2, 0, sizeof(tio2));
        if (tcgetattr(tty_fd, &tio2) != 0 ||
            check_cf_bauds(&tio2, (baud_t)250000, (baud_t)250000, "PTY 250000") != 0) {
            if (pts >= 0)
                close(pts);
            close(ptm);
            return 1;
        }
        printf("PASS: PTY tcsetattr/tcgetattr round-trip for cfsetbaud(250000)\n");

        if (cfsetobaud(&tio, orig_o) == 0 && cfsetibaud(&tio, orig_i) == 0) {
            if (tcsetattr(tty_fd, TCSANOW, &tio) != 0) {
                fprintf(stderr, "FAIL: restoring PTY termios failed: %s\n", strerror(errno));
                if (pts >= 0)
                    close(pts);
                close(ptm);
                return 1;
            }
        }

        if (pts >= 0)
            close(pts);
        close(ptm);
    } else {
        fprintf(stderr, "FAIL: posix_openpt failed (%s); devpts is required\n",
                strerror(errno));
        return 1;
    }

    printf("PASS: all cfsetbaud tests passed\n");
    return 0;
}
