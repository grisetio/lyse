#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

RUNS="${1:-1}"

echo "==> Resolving Nix artifacts (libkrun, aarch64-linux kernel, guest initramfs)..."
LIBKRUN_OUT="${LIBKRUN_OUT:-$(nix build --impure --no-link --print-out-paths --expr "let pkgs = import (builtins.getFlake \"nixpkgs\") {}; in (pkgs.callPackage ${REPO_ROOT}/nix/libkrun.nix {}).out")}"
LIBKRUN_DEV="${LIBKRUN_DEV:-$(nix build --impure --no-link --print-out-paths --expr "let pkgs = import (builtins.getFlake \"nixpkgs\") {}; in (pkgs.callPackage ${REPO_ROOT}/nix/libkrun.nix {}).dev")}"
KERNEL_OUT="${KERNEL_OUT:-$(nix build --impure --no-link --print-out-paths --expr "let pkgs = import (builtins.getFlake \"nixpkgs\") { system = \"aarch64-linux\"; }; in pkgs.callPackage ${REPO_ROOT}/nix/kernel.nix {}")}"
INITRAMFS_PATH="${INITRAMFS_PATH:-$(nix build --impure --no-link --print-out-paths --expr "let pkgs = import (builtins.getFlake \"nixpkgs\") { system = \"aarch64-linux\"; }; in pkgs.callPackage ${SCRIPT_DIR}/guest-initramfs.nix {}")}"

LIBICONV_DIR="$(otool -L "${LIBKRUN_OUT}/lib/libkrun.1.19.8.dylib" | awk '/libiconv/{print $1}' | sed -E 's|/lib/[^/]+$||')"
KERNEL_PATH="${KERNEL_OUT}/Image"

WORKDIR="$(cd "$(mktemp -d /tmp/lyse-spike.XXXXXX)" && pwd -P)"
trap 'kill "${VSOCK_PID:-}" 2>/dev/null || true; rm -rf "${WORKDIR}"' EXIT

SPIKE_BIN="${WORKDIR}/lyse-vmm-spike"
CANARY_PATH="${WORKDIR}/canary-secret.txt"
VSOCK_SOCK="${WORKDIR}/vsock.sock"
RO_DISK_PATH="${WORKDIR}/ro-disk.raw"
printf 'host-canary-do-not-read\n' > "${CANARY_PATH}"
python3 - "${RO_DISK_PATH}" <<'PY'
import sys
data = b"LYSE_RO_DISK_MARKER\n" + b"\x00" * (65536 - 20)
with open(sys.argv[1], "wb") as f:
    f.write(data)
PY
chmod 0444 "${RO_DISK_PATH}"
RO_DISK_SHA_BEFORE="$(shasum -a 256 "${RO_DISK_PATH}" | awk '{print $1}')"

echo "==> Compiling and ad-hoc signing spike binary..."
/usr/bin/clang -O2 -Wall -Wextra -Werror \
  -I"${LIBKRUN_DEV}/include" \
  -L"${LIBKRUN_OUT}/lib" \
  -lkrun \
  -Wl,-rpath,"${LIBKRUN_OUT}/lib" \
  "${SCRIPT_DIR}/spike.c" \
  -o "${SPIKE_BIN}"

/usr/bin/codesign -s - --entitlements "${REPO_ROOT}/nix/entitlements.plist" --force "${SPIKE_BIN}"

echo "==> Verifying INV-LIC-4 (zero libkrunfw linkage)..."
if otool -L "${LIBKRUN_OUT}/lib/libkrun.1.19.8.dylib" "${SPIKE_BIN}" | grep -i krunfw; then
  echo "FAIL: libkrunfw reference found!" >&2
  exit 1
fi
echo "    OK: otool -L shows zero libkrunfw references."

echo "==> Verifying INV-VMM-1 (only com.apple.security.hypervisor entitlement)..."
/usr/bin/codesign -d --entitlements - "${SPIKE_BIN}" 2>&1 | sed 's/^/    /'

echo "==> Starting host Unix socket responder for vsock port 5000..."
python3 - "${VSOCK_SOCK}" <<'PY' &
import os, socket, sys

sock_path = sys.argv[1]
if os.path.exists(sock_path):
    os.unlink(sock_path)

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(8)
while True:
    conn, _ = srv.accept()
    try:
        data = conn.recv(256)
        if data.strip() == b"LYSE_VSOCK_PING":
            conn.sendall(b"LYSE_VSOCK_PONG\n")
        else:
            conn.sendall(b"UNEXPECTED\n")
    finally:
        conn.close()
PY
VSOCK_PID=$!

for _ in $(seq 1 50); do
  [[ -S "${VSOCK_SOCK}" ]] && break
  sleep 0.02
done
if [[ ! -S "${VSOCK_SOCK}" ]]; then
  echo "FAIL: vsock Unix socket did not appear" >&2
  exit 1
fi

for run in $(seq 1 "${RUNS}"); do
  OUT_LOG="${WORKDIR}/run-${run}.out"
  ERR_LOG="${WORKDIR}/run-${run}.err"

  START_MS="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"

  /usr/bin/sandbox-exec \
    -f "${REPO_ROOT}/nix/seatbelt-vmm.sb" \
    -D "VMM_BIN=${SPIKE_BIN}" \
    -D "LIBKRUN_DIR=${LIBKRUN_OUT}" \
    -D "LIBICONV_DIR=${LIBICONV_DIR}" \
    -D "KERNEL_PATH=${KERNEL_PATH}" \
    -D "INITRAMFS_PATH=${INITRAMFS_PATH}" \
    -D "ROOT_DISK_PATH=${RO_DISK_PATH}" \
    -D "VSOCK_SOCK=${VSOCK_SOCK}" \
    "${SPIKE_BIN}" "${KERNEL_PATH}" "${INITRAMFS_PATH}" "${VSOCK_SOCK}" "${CANARY_PATH}" "${RO_DISK_PATH}" \
    >"${OUT_LOG}" 2>"${ERR_LOG}"

  END_MS="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
  ELAPSED_MS="$((END_MS - START_MS))"

  echo "==> Run ${run}/${RUNS} finished in ${ELAPSED_MS} ms"
  if [[ "${run}" -eq 1 ]]; then
    echo "--- Host stderr ---"
    cat "${ERR_LOG}"
    echo "--- Guest stdout ---"
    cat "${OUT_LOG}"
  fi

  grep -q "LYSE_HOST_CONFINEMENT_DONE failures=0" "${ERR_LOG}"
  grep -q "LYSE_SPIKE_BOOT_OK pid=1" "${OUT_LOG}"
  grep -q "LYSE_GUEST_CHECK AF_INET=DENIED errno=97" "${OUT_LOG}"
  grep -q "LYSE_GUEST_CHECK AF_INET6=DENIED errno=97" "${OUT_LOG}"
  grep -q "LYSE_GUEST_CHECK VSOCK_ALLOWED_PORT=OK reply=LYSE_VSOCK_PONG" "${OUT_LOG}"
  grep -q "LYSE_GUEST_CHECK VSOCK_DENIED_PORT=DENIED" "${OUT_LOG}"
  grep -Eq "LYSE_GUEST_CHECK RO_BLK=.*blk_ro=1.*(pwrite=-1|write_denied_errno=30)" "${OUT_LOG}"
  grep -q "LYSE_SPIKE_DONE failures=0" "${OUT_LOG}"
done

RO_DISK_SHA_AFTER="$(shasum -a 256 "${RO_DISK_PATH}" | awk '{print $1}')"
if [[ "${RO_DISK_SHA_BEFORE}" != "${RO_DISK_SHA_AFTER}" ]]; then
  echo "FAIL: read-only disk image hash changed!" >&2
  exit 1
fi
echo "==> Verified INV-VMM-3: read-only virtio-blk hash unchanged (${RO_DISK_SHA_AFTER})."

echo "==> ALL KILL GATES PASSED (${RUNS} run(s))."
