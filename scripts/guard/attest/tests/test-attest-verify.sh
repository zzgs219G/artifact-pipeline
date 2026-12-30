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
CC="$(nc_pick_host_cc || echo clang)"
command -v "$CC" >/dev/null || { echo "skip: no host cc"; exit 0; }

# mbedTLS 需要的源文件（与 third_party/mbedtls 里放入的 24 个一致）
SRCS=(
  asn1parse.c asn1write.c oid.c bignum.c bignum_core.c rsa.c ecp.c ecp_curves.c
  ecdsa.c pk.c pk_wrap.c pkparse.c x509.c x509_crt.c sha256.c sha1.c md.c
  platform_util.c constant_time.c pk_ecc.c rsa_alt_helpers.c sha512.c base64.c pem.c
)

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
echo "✅ test-attest-verify.sh 全部通过"
