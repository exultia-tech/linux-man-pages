#!/usr/bin/env bash
set -euo pipefail

REF="${1:-v7.4}"
LABEL="${2:-${REF//\//-}}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LINUX_SRC="${ROOT}/repos/linux"
HDR_BUILD="${ROOT}/vm/build/hdr-${LABEL}"
HDR_OUT="${ROOT}/vm/uapi-headers/${LABEL}"
KBUILD="${ROOT}/vm/build/k-${LABEL}"
KOUT_DIR="${ROOT}/vm/kernels"
BZIMAGE_OUT="${KOUT_DIR}/bzImage-${LABEL}"

if [[ ! -d "${LINUX_SRC}/.git" ]]; then
    echo "ERROR: ${LINUX_SRC} not found. Sync upstream kernel mirror first." >&2
    exit 1
fi

CUR_HEAD="$(git -C "${LINUX_SRC}" rev-parse HEAD)"
TGT_HEAD="$(git -C "${LINUX_SRC}" rev-parse "${REF}^{commit}")"
if [[ "${CUR_HEAD}" != "${TGT_HEAD}" ]]; then
    echo "[build_kernel] Checking out ${REF} (${LABEL}) in ${LINUX_SRC}"
    git -C "${LINUX_SRC}" checkout -f "${REF}"
else
    echo "[build_kernel] ${LINUX_SRC} already at ${REF} (${LABEL}, ${CUR_HEAD:0:12})"
fi

mkdir -p "${HDR_BUILD}" "${HDR_OUT}" "${KBUILD}" "${KOUT_DIR}"

echo "[build_kernel] Exporting UAPI headers to ${HDR_OUT}"
make -C "${LINUX_SRC}" O="${HDR_BUILD}" INSTALL_HDR_PATH="${HDR_OUT}" -j"$(nproc)" headers_install

echo "[build_kernel] Configuring minimal KVM guest kernel for ${LABEL}"
make -C "${LINUX_SRC}" O="${KBUILD}" defconfig kvm_guest.config

"${LINUX_SRC}/scripts/config" --file "${KBUILD}/.config" \
    -e BLK_DEV_INITRD \
    -e DEVTMPFS \
    -e DEVTMPFS_MOUNT \
    -e TMPFS \
    -e PROC_FS \
    -e SYSFS \
    -e SERIAL_8250 \
    -e SERIAL_8250_CONSOLE \
    -e SECURITY \
    -e SECURITY_LANDLOCK \
    -e SECCOMP \
    -e SECCOMP_FILTER \
    -e USERFAULTFD \
    -e IO_URING \
    -e MEMFD_CREATE \
    -e NAMESPACES \
    -e PID_NS \
    -e USER_NS \
    -e FANOTIFY \
    -e FANOTIFY_ACCESS_PERMISSIONS \
    -e INOTIFY_USER \
    -e EPOLL \
    -e FUTEX \
    -e RSEQ \
    -e RSEQ_SLICE_EXTENSION \
    -e FTRACE \
    -e UPROBE_EVENTS \
    -e FHANDLE \
    -e BPF_SYSCALL \
    -e POSIX_MQUEUE \
    -e SYSVIPC \
    -e KEXEC_FILE \
    -e VIRTIO_CONSOLE \
    -e CGROUPS \
    -e CGROUP_PIDS \
    -e PID_IN_CONTEXTIDR \
    -e AUDIT \
    -e SCHED_CLASS_EXT \
    -e OVERLAY_FS \
    -e TMPFS_POSIX_ACL \
    -e TMPFS_XATTR \
    -e FS_VERITY \
    -e UNIX98_PTYS \
    -e DEVPTS_FS \
    -e TRACING \
    -e BTRFS_FS \
    -e XFS_FS \
    -e FUSE_FS \
    -d DEBUG_INFO \
    -d DEBUG_INFO_BTF \
    -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT \
    -d MODULES

if [[ "${ENABLE_KASAN:-0}" == "1" ]]; then
    "${LINUX_SRC}/scripts/config" --file "${KBUILD}/.config" \
        -e KASAN \
        -e UBSAN \
        -e PROVE_LOCKING \
        -e DEBUG_ATOMIC_SLEEP
fi

make -C "${LINUX_SRC}" O="${KBUILD}" olddefconfig

echo "[build_kernel] Compiling bzImage with -j$(nproc)"
make -C "${LINUX_SRC}" O="${KBUILD}" -j"$(nproc)" bzImage

cp -f "${KBUILD}/arch/x86/boot/bzImage" "${BZIMAGE_OUT}"
printf '%s\n' "${TGT_HEAD}" > "${KOUT_DIR}/.bzImage-${LABEL}.sha"
ls -lh "${BZIMAGE_OUT}"
echo "[build_kernel] Done: ${BZIMAGE_OUT} (${TGT_HEAD:0:12})"
