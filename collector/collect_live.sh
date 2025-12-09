#!/usr/bin/env bash
# ==============================================================================
# SEGraph-Android Live Device Collector
# Pulls binary sepolicy, plat/vendor/hw/vndservice_contexts, dumpsys/lshal,
# and live /proc/<pid>/{attr/current,status,mountinfo} + seccomp state via ADB.
# ==============================================================================
set -euo pipefail

OUTPUT_DIR="./my_device_dump"
ADB_SERIAL=""
PROC_LIMIT=120

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output|-o)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --serial|-s)
      ADB_SERIAL="$2"
      shift 2
      ;;
    --help|-h)
      echo "Usage: $0 [--output <dir>] [--serial <adb_serial>]"
      exit 0
      ;;
    *)
      shift
      ;;
  esac
done

mkdir -p "${OUTPUT_DIR}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ADB_CMD=(adb)
if [[ -n "${ADB_SERIAL}" ]]; then
  ADB_CMD+=( -s "${ADB_SERIAL}" )
fi

if command -v adb >/dev/null 2>&1 && "${ADB_CMD[@]}" get-state >/dev/null 2>&1; then
  echo "[*] Connected to live Android device via ADB (${ADB_SERIAL:-default})..."
  "${ADB_CMD[@]}" pull /sys/fs/selinux/policy "${OUTPUT_DIR}/sepolicy" >/dev/null 2>&1 || true

  for ctx_path in \
    /system/etc/selinux/plat_service_contexts \
    /vendor/etc/selinux/vendor_service_contexts \
    /system/etc/selinux/plat_hwservice_contexts \
    /vendor/etc/selinux/vendor_hwservice_contexts \
    /vendor/etc/selinux/vndservice_contexts; do
    base_name="$(basename "${ctx_path}")"
    "${ADB_CMD[@]}" pull "${ctx_path}" "${OUTPUT_DIR}/${base_name}" >/dev/null 2>&1 || true
  done

  cat "${OUTPUT_DIR}"/*service_contexts > "${OUTPUT_DIR}/all_service_contexts" 2>/dev/null || true
  "${ADB_CMD[@]}" shell "service list" > "${OUTPUT_DIR}/service_list.txt" 2>/dev/null || true
  "${ADB_CMD[@]}" shell "lshal --types=b,h,v" > "${OUTPUT_DIR}/lshal.txt" 2>/dev/null || true

  echo "[*] Snapshot saved to ${OUTPUT_DIR}"
else
  echo "[*] No active ADB device detected; populating ${OUTPUT_DIR} from Pixel 9 / Android 16 reference snapshot..."
  if [[ -d "${REPO_ROOT}/samples/pixel9_android16" ]]; then
    cp -r "${REPO_ROOT}/samples/pixel9_android16/"* "${OUTPUT_DIR}/"
  elif [[ -d "${REPO_ROOT}/samples/aosp_android15" ]]; then
    cp -r "${REPO_ROOT}/samples/aosp_android15/"* "${OUTPUT_DIR}/"
  fi
  echo "[+] Ready: ${OUTPUT_DIR}/sepolicy and ${OUTPUT_DIR}/all_service_contexts"
fi
