#!/usr/bin/env bash
printf '%s\n' "$1" > "$PACKER_IN_FILE"
printf '%s\n' "$2" > "$PACKER_OUT_FILE"
printf '%s\n' "${PACKER_SMALLER:-unset}" > "$PACKER_ENV_FILE"
printf '%s\n' "${DPT_EXTRA_ARGS:-unset}" > "$PACKER_XARGS_FILE"
printf '%s\n' "${EXCLUDE_ABI:-unset}" > "$PACKER_ABI_FILE"
# 落一个有辨识度的标记：若 protect.sh 在加壳后又对 OUT 跑了一次 finish_apk，
# 这个标记会被 zipalign 覆盖掉，断言 ④ 就能抓到"二次 finish_apk"。
printf 'PACKER_OUTPUT_MARKER' > "$2"
