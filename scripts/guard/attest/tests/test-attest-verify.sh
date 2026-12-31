#!/usr/bin/env bash
# test-attest-verify.sh — 宿主验证 attest_verify.c：假 attestation 证书链验到测试 Root
#   + challenge 篡改应 TAMPER + expected digest 篡改应 TAMPER
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
HERE="$ROOT/scripts/guard/attest"
SRC="$HERE/src"
TP="$HERE/third_party/mbedtls"
T="$(mktemp -d "${TMPDIR:-/tmp}/tatt.XXXXXX" 2>/dev/null || mktemp -d "$HOME/.tatt.XXXXXX")"
trap 'rm -rf "$T"' EXIT

source "$ROOT/scripts/lib/host-cc.sh"
CC="$(nc_pick_host_cc || true)"
if [[ -z "$CC" ]]; then
  echo "✗ 找不到可执行的 host 编译器" >&2
  exit 1
fi
if [[ ! -f "$ROOT/tools/nox/so-guard/nc_guard_layout.h" ]]; then
  echo "✗ 缺少 tools/nox/so-guard/nc_guard_layout.h（先解压 nox 或跑 setup-toolchain）" >&2
  exit 1
fi

# mbedTLS 需要的源文件（与 third_party/mbedtls 里放入的 24 个一致）
# mbedTLS 需要的源文件：直接从 library/*.c 派生（与构建期 wildcard 同源，
# 避免清单漂移）；断言与预期数量一致，少了会编译/链接失败。
mapfile -t SRCS < <(cd "$TP/library" && ls *.c | sort)
if [[ ${#SRCS[@]} -ne 24 ]]; then
  echo "✗ third_party/mbedtls/library 源文件数 ${#SRCS[@]} != 24（清单漂移？）" >&2
  exit 1
fi

cp "$SRC/attest_verify.c" "$SRC/attest_verify.h" "$T/"
cmd=("$CC" -O1 -I"$HERE/tests/fixtures" -I"$T" \
     -I"$TP/include" -I"$TP/config" -I"$ROOT/tools/nox/so-guard" \
     -DMBEDTLS_CONFIG_FILE='"nc_mbedtls_config.h"' \
     "$HERE/tests/driver.c" "$T/attest_verify.c")
for s in "${SRCS[@]}"; do cmd+=("$TP/library/$s"); done
cmd+=(-o "$T/verify")
"${cmd[@]}" >"$T/build.log" 2>&1 || { echo "✗ build failed"; head -20 "$T/build.log"; exit 1; }

"$T/verify" "$HERE/tests/fixtures" 0
"$T/verify" "$HERE/tests/fixtures" 1
"$T/verify" "$HERE/tests/fixtures" 2
"$T/verify" "$HERE/tests/fixtures" 3
echo "✅ test-attest-verify.sh 全部通过"
