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

TREE_CLEAN="true"
DIRTY_SUFFIX=""
if ! git -C "${LINUX_SRC}" diff --quiet "${TGT_HEAD}" --; then
    TREE_CLEAN="false"
    DIRTY_SUFFIX="-dirty"
fi
LOCALVER="-g${TGT_HEAD:0:12}${DIRTY_SUFFIX}"

mkdir -p "${HDR_BUILD}" "${HDR_OUT}" "${KBUILD}" "${KOUT_DIR}"

echo "[build_kernel] Exporting UAPI headers to ${HDR_OUT}"
make -C "${LINUX_SRC}" O="${HDR_BUILD}" INSTALL_HDR_PATH="${HDR_OUT}" -j"$(nproc)" headers_install

echo "[build_kernel] Configuring minimal KVM guest kernel for ${LABEL}"
make -C "${LINUX_SRC}" O="${KBUILD}" defconfig kvm_guest.config

"${LINUX_SRC}/scripts/config" --file "${KBUILD}/.config" \
    -e BLK_DEV_INITRD \
    -e BLK_DEV_LOOP \
    -e BLK_DEV_INTEGRITY \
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
    -d LOCALVERSION_AUTO \
    -d WERROR \
    -d MODULES

if [[ "${ENABLE_KASAN:-0}" == "1" ]]; then
    "${LINUX_SRC}/scripts/config" --file "${KBUILD}/.config" \
        -e KASAN \
        -e UBSAN \
        -e PROVE_LOCKING \
        -e DEBUG_ATOMIC_SLEEP
fi

make -C "${LINUX_SRC}" O="${KBUILD}" LOCALVERSION="${LOCALVER}" olddefconfig

echo "[build_kernel] Compiling bzImage with LOCALVERSION=${LOCALVER} (-j$(nproc))"
make -C "${LINUX_SRC}" O="${KBUILD}" LOCALVERSION="${LOCALVER}" -j"$(nproc)" bzImage

cp -f "${KBUILD}/arch/x86/boot/bzImage" "${BZIMAGE_OUT}"
printf '%s\n' "${TGT_HEAD}" > "${KOUT_DIR}/.bzImage-${LABEL}.sha"
mkdir -p "${ROOT}/vm/configs"
cp -f "${KBUILD}/.config" "${ROOT}/vm/configs/kernel-${LABEL}.config"
BZ_SHA="$(sha256sum "${BZIMAGE_OUT}" | awk '{print $1}')"
CFG_SHA="$(sha256sum "${KBUILD}/.config" | awk '{print $1}')"
BZ_SIZE="$(stat -c '%s' "${BZIMAGE_OUT}")"
python3 - "${KOUT_DIR}/.bzImage-${LABEL}.meta.json" "${LABEL}" "${REF}" "${TGT_HEAD}" "${TREE_CLEAN}" "${LOCALVER}" "${BZ_SHA}" "${BZ_SIZE}" "${CFG_SHA}" <<'PY'
import json
import sys
from pathlib import Path

out_path, label, ref, sha, tree_clean_s, localver, bz_sha, bz_size, cfg_sha = sys.argv[1:]
doc = {
    "label": label,
    "ref": ref,
    "kernel_git_sha": sha,
    "kernel_git_short": sha[:12],
    "upstream_repo": "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
    "tree_clean": tree_clean_s == "true",
    "localversion": localver,
    "bzimage_sha256": bz_sha,
    "bzimage_size_bytes": int(bz_size),
    "kconfig_sha256": cfg_sha,
    "kconfig_rel_path": f"verified/toolchain/configs/kernel-{label}.config",
}
Path(out_path).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
ls -lh "${BZIMAGE_OUT}"
echo "[build_kernel] Done: ${BZIMAGE_OUT} (${TGT_HEAD:0:12}, localversion=${LOCALVER}, sha256=${BZ_SHA:0:12})"
