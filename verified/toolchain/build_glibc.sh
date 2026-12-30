#!/usr/bin/env bash
set -euo pipefail

VER="${1:-2.44}"
TAG="glibc-${VER}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GLIBC_REPO="${ROOT}/repos/glibc"
SRC_DIR="${ROOT}/vm/src/${TAG}"
BUILD_DIR="${ROOT}/vm/build/${TAG}"
SYSROOT_DIR="${ROOT}/vm/glibc-sysroot/${VER}"
UAPI_INC="${ROOT}/vm/uapi-headers/v7.4/include"

if [[ ! -d "${GLIBC_REPO}/.git" ]]; then
    echo "ERROR: ${GLIBC_REPO} not found. Clone sourceware glibc repository first." >&2
    exit 1
fi
if [[ ! -d "${UAPI_INC}" ]]; then
    echo "ERROR: ${UAPI_INC} not found. Run ./vm/build_kernel.sh v7.4 first." >&2
    exit 1
fi

mkdir -p "${ROOT}/vm/src" "${BUILD_DIR}" "${SYSROOT_DIR}"

if [[ ! -d "${SRC_DIR}" ]]; then
    echo "[build_glibc] Adding worktree ${SRC_DIR} at ${TAG}"
    git -C "${GLIBC_REPO}" worktree add --detach "${SRC_DIR}" "${TAG}"
else
    echo "[build_glibc] Worktree ${SRC_DIR} already exists"
fi

echo "[build_glibc] Configuring ${TAG} in ${BUILD_DIR}"
cd "${BUILD_DIR}"
if [[ ! -f config.status ]]; then
    "${SRC_DIR}/configure" \
        --prefix=/usr \
        --with-headers="${UAPI_INC}" \
        --disable-werror \
        --disable-nscd \
        --disable-profile \
        --without-selinux
fi

echo "[build_glibc] Building ${TAG} with -j$(nproc)"
make -j"$(nproc)"
echo "[build_glibc] Installing ${TAG} into ${SYSROOT_DIR}"
make install DESTDIR="${SYSROOT_DIR}"

echo "[build_glibc] Shared libraries:"
find "${SYSROOT_DIR}" -maxdepth 4 \( -name 'ld-linux-x86-64.so.2' -o -name 'libc.so.6' -o -name 'libm.so.6' -o -name 'librt.so.1' \) | sort

echo "[build_glibc] Verifying target declarations in ${SYSROOT_DIR}/usr/include:"
for sym in free_sized free_aligned_sized memalignment cfsetbaud mseal; do
    if grep -rnw "${sym}" "${SYSROOT_DIR}/usr/include" >/dev/null 2>&1; then
        echo "  OK: ${sym}"
    else
        echo "  MISSING: ${sym}"
    fi
done
echo "[build_glibc] Done: ${SYSROOT_DIR}"
