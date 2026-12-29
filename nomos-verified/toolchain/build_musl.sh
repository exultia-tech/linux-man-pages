#!/usr/bin/env bash
set -euo pipefail

VER="${1:-1.2.6}"
TAG="v${VER}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MUSL_REPO="${ROOT}/repos/musl"
SRC_DIR="${ROOT}/vm/src/musl-${VER}"
BUILD_DIR="${ROOT}/vm/build/musl-${VER}"
SYSROOT_DIR="${ROOT}/vm/musl-sysroot/${VER}"
MUSL_URL="https://git.musl-libc.org/git/musl"

mkdir -p "${ROOT}/repos" "${ROOT}/vm/src" "${BUILD_DIR}" "${SYSROOT_DIR}"

if [[ ! -d "${MUSL_REPO}/.git" ]]; then
    echo "[build_musl] Cloning ${MUSL_URL} into ${MUSL_REPO}"
    git clone --filter=blob:none --no-checkout "${MUSL_URL}" "${MUSL_REPO}"
else
    echo "[build_musl] Fetching tags in ${MUSL_REPO}"
    git -C "${MUSL_REPO}" fetch --tags origin
fi

if [[ ! -d "${SRC_DIR}" ]]; then
    echo "[build_musl] Adding worktree ${SRC_DIR} at ${TAG}"
    git -C "${MUSL_REPO}" worktree add --detach "${SRC_DIR}" "${TAG}"
else
    echo "[build_musl] Worktree ${SRC_DIR} already exists"
fi

echo "[build_musl] Configuring musl ${VER} in ${BUILD_DIR}"
cd "${BUILD_DIR}"
if [[ ! -f config.mak ]]; then
    "${SRC_DIR}/configure" \
        --prefix="${SYSROOT_DIR}" \
        --disable-shared
fi

echo "[build_musl] Building musl ${VER} with -j$(nproc)"
make -j"$(nproc)"
echo "[build_musl] Installing musl ${VER} into ${SYSROOT_DIR}"
make install

test -x "${SYSROOT_DIR}/bin/musl-gcc"
test -f "${SYSROOT_DIR}/lib/libc.a"
ls -lh "${SYSROOT_DIR}/bin/musl-gcc" "${SYSROOT_DIR}/lib/libc.a"
echo "[build_musl] Done: ${SYSROOT_DIR}"
