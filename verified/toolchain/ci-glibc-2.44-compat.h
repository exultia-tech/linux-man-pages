#ifndef EXULTIA_CI_GLIBC_244_COMPAT_H
#define EXULTIA_CI_GLIBC_244_COMPAT_H

/*
 * CI static-analysis compatibility declarations for glibc 2.42-2.44 APIs.
 * Guarded by __GLIBC_PREREQ so this header is a complete no-op on glibc >= 2.44.
 * Used strictly for syntax/SAST checks on older CI runners (e.g. Ubuntu 24.04 glibc 2.39).
 */
#include <features.h>
#include <stddef.h>
#include <sys/types.h>
#include <termios.h>

#ifdef __GLIBC_PREREQ

#if defined(__GLIBC__) && !__GLIBC_PREREQ(2, 42)
#ifdef __cplusplus
extern "C" {
#endif
typedef unsigned int baud_t;
baud_t cfgetobaud(const struct termios *termios_p);
baud_t cfgetibaud(const struct termios *termios_p);
int cfsetobaud(struct termios *termios_p, baud_t speed);
int cfsetibaud(struct termios *termios_p, baud_t speed);
int cfsetbaud(struct termios *termios_p, baud_t speed);
#ifdef __cplusplus
}
#endif
#endif

#if defined(__GLIBC__) && !__GLIBC_PREREQ(2, 43)
#ifdef __cplusplus
extern "C" {
#endif
void free_sized(void *ptr, size_t size);
void free_aligned_sized(void *ptr, size_t alignment, size_t size);
size_t memalignment(const void *p);
int mseal(void *addr, size_t len, unsigned long flags);
#ifdef __cplusplus
}
#endif
#endif

#endif /* __GLIBC_PREREQ */
#endif /* EXULTIA_CI_GLIBC_244_COMPAT_H */
