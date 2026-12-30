// Copyright (c) 2026, William S. Strika <info@exultia.tech>, Exultia Technologies, PBC
// SPDX-License-Identifier: BSD-3-Clause
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <gnu/libc-version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int (*mseal_fn_t)(void *, size_t, unsigned long);

static const char *err_name(int e)
{
    switch (e) {
    case ENOSYS: return "ENOSYS";
    case EPERM:  return "EPERM";
    case EINVAL: return "EINVAL";
    case ENOMEM: return "ENOMEM";
    default:     return strerror(e);
    }
}

int main(void)
{
    const char *gv = gnu_get_libc_version();
    long ps = sysconf(_SC_PAGESIZE);
    size_t pagesz = (ps > 0) ? (size_t)ps : 4096;
    void *p = mmap(NULL, pagesz, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED) {
        printf("BASELINE=FAIL\nDETAIL=mmap failed: %s (%d)\n", err_name(errno), errno);
        return 0;
    }

    mseal_fn_t mseal_fn = NULL;
    void *sym = dlsym(RTLD_DEFAULT, "mseal");
    if (sym != NULL)
        memcpy(&mseal_fn, &sym, sizeof(mseal_fn));

    if (mseal_fn == NULL) {
        munmap(p, pagesz);
        printf("BASELINE=FAIL\nDETAIL=glibc %s did not export mseal()\n", gv);
        return 0;
    }
    printf("BASELINE=PASS\n");

    errno = 0;
    int rc = mseal_fn(p, pagesz, 0UL);
    if (rc != 0) {
        int e = errno;
        munmap(p, pagesz);
        printf("FEATURE=UNSUPPORTED\n");
        printf("ERRNO=%s\n", err_name(e));
        printf("DETAIL=glibc %s mseal() returned -1/%s (errno=%d); syscall introduced in Linux 6.10\n",
               gv, err_name(e), e);
        return 0;
    }

    errno = 0;
    int mrc = mprotect(p, pagesz, PROT_READ);
    int me = errno;
    if (mrc == -1 && me == EPERM) {
        printf("FEATURE=PASS\n");
        printf("ERRNO=NONE\n");
        printf("DETAIL=glibc %s mseal() sealed page; subsequent mprotect() blocked with EPERM\n", gv);
    } else {
        printf("FEATURE=FAIL\nERRNO=%s\nDETAIL=mprotect after mseal returned %d/%s (expected -1/EPERM)\n",
               err_name(me), mrc, err_name(me));
    }
    return 0;
}
