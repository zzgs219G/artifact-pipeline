#!/usr/bin/env bash
# common.sh — 加固流水线公共库（被 pipeline/模块脚本 source，不直接执行）
#
# 设计目标（对应历次报错教训）：
#   1. 状态永不依赖 cwd：所有路径在入口处 normalize 成绝对路径（报错三/这次 R2 报错），
#      需要切换目录运行的工具一律放子 shell：module_cd_run <dir> <cmd...>
#   2. 前置条件 fail-fast：require_file / require_dir 在开工前把环境假设全部验掉
#      （apktool.jar 缺失、规则文件为空等）。
#   3. 重复逻辑只写一份：zipalign 输出、日志格式统一在这里。
#
# 约定：调用方 source 本文件后必须已设置 MODULE_TAG（日志前缀），例如 "sigcheck"。

# 防止直接执行（只能 source）
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "❌ common.sh 是公共库，请用 source 引入，不要直接执行" >&2
  exit 1
fi

MODULE_TAG="${MODULE_TAG:-pipeline}"

log()      { echo "━━━ [$MODULE_TAG] $* ━━━"; }
log_step() { echo "━━━ [$MODULE_TAG] $1/$2 $3 ━━━"; log_mark "STEP$1 $3"; }
log_info() { echo "ℹ️ [$MODULE_TAG] $*"; }
log_warn() { echo "⚠️ [$MODULE_TAG] $*"; }
log_err()  { echo "❌ [$MODULE_TAG] $*" >&2; }
log_done() { echo "✅ [$MODULE_TAG] $*"; }

# ── 分段耗时（2026-12-22）──────────────────────────────────────────────
# 为什么要它：一次出包 100+ 秒，里面 8 个 STEP 各花多少【日志完全看不出】——
#   log_step 只打标题、没有时间戳，想看耗时只能靠感觉（用户原话：
#   "很多个耗时的东西被弄到一个任务里……想看耗时详情就必须去看日志"）。
#   本函数组把「每段花了多久」变成两处可见：run 页面顶部的一张表
#   （$GITHUB_STEP_SUMMARY）+ 日志末尾一份表。
#
# 打点方式：log_step 自动打一个点 —— 所以 protect.sh 里那 8 处 log_step
#   就是【全部】锚点，无需手动埋点。想再细分某个 STEP 内部，多调一次
#   log_mark <段名> 即可（只进表，不多打一行日志）。
#   每段耗时 = 下一个点的时刻 − 本点时刻（最后一段算到 log_timing_summary）。
#
# ⚠️ 用 EPOCHREALTIME（bash 5 内建变量，微秒）而不是 `date +%s`：后者每次
#    fork 进程（实测 ~8ms），点多就是几十毫秒纯开销。
# ⚠️ 只在【同一个 shell】里累计：log_mark 在子 shell 里调不会回来（正常用法
#    都是主 shell 调，不存在这个问题）。
# ⚠️ 本函数组对调用方零约束：没调 log_timing_summary → 什么都不输出。
_TM_LABELS=(); _TM_US=(); _TM_PRINTED=0; _TM_NOW=0
# _tm_now — 把当前时刻（微秒）写进 $_TM_NOW（**不 fork**，所以能随便多点）
_tm_now() {
  local t="${EPOCHREALTIME:-}"
  if [[ -n "$t" ]]; then
    _TM_NOW=$(( ${t//[.,]/} ))   # 有些 locale 小数点是逗号
  else
    _TM_NOW=$(( $(date +%s) * 1000000 ))
  fi
  return 0
}
_tm_now; _TM_T0=$_TM_NOW
# log_mark <段名> — 记「这一段开始」
log_mark() {
  _tm_now
  _TM_LABELS[${#_TM_LABELS[@]}]="$1"
  _TM_US[${#_TM_US[@]}]=$_TM_NOW
  return 0
}
# _tm_us_to_s <微秒> → "12.34s"
_tm_us_to_s() { printf '%d.%02ds' $(( $1 / 1000000 )) $(( ($1 % 1000000) / 10000 )); }

# log_timing_summary — 把耗时分布打到日志 +（可选）$GITHUB_STEP_SUMMARY
#
# ⚠️ 永远 return 0：它是展示层，不能因为"打表失败"把一次成功的构建变红。
#    （protect.sh 开了 set -e，函数里任何非零返回都会杀流水线。）
#
# ⚠️⚠️ summary 只在 **NC_TIMING_SUMMARY=1** 时才写（默认不写）。
#    【为什么】（2026-12-22 云端看板实测）：`$GITHUB_STEP_SUMMARY` 是
#    **整个 job 共用的一份文件**，而 test job 里有一堆测试会各自跑一次
#    protect.sh（桩环境，0.3~0.4s）。只要 env 里带着 GITHUB_STEP_SUMMARY，
#    每次运行都会追加一份表 → 实测 run 50798511467 的看板上**同一张
#    「⏱️ 分段耗时」出现了 6 次**（每份还都只有 0.3s 的数据，看着像坏了）。
#    判据：「是不是出包那次」只有 workflow 知道（test job 不该写）→
#    所以用显式开关，由 protect job 的 env 置 1（见 protect-modules.yml）。
log_timing_summary() {
  [[ ${#_TM_LABELS[@]} -gt 0 && $_TM_PRINTED -eq 0 ]] || return 0
  _TM_PRINTED=1
  local n=${#_TM_LABELS[@]} now i end dur total_us head_us
  _tm_now; now=$_TM_NOW
  total_us=$(( now - _TM_T0 ))
  (( total_us > 0 )) || total_us=1
  # 首个打点之前的时间（source 到第一次 log_mark）。单独列一行 ——
  # 不列的话"合计"会大于各行之和，看起来像数错了。
  head_us=$(( _TM_US[0] - _TM_T0 ))
  local -a md=()
  md+=("" "## ⏱️ 分段耗时" "")
  md+=("| 段 | 耗时 | 占比 |" "|---|---:|---:|")
  echo ""
  echo "⏱️ 分段耗时（总计 $(_tm_us_to_s $total_us)）"
  if (( head_us >= 50000 )); then
    md+=("| （首个打点前） | $(_tm_us_to_s $head_us) | $(( head_us * 100 / total_us ))% |")
    echo "  $(_tm_us_to_s $head_us)  （首个打点前）"
  fi
  for (( i=0; i<n; i++ )); do
    if (( i+1 < n )); then end=${_TM_US[i+1]}; else end=$now; fi
    dur=$(( end - ${_TM_US[i]} ))
    if (( dur < 0 )); then dur=0; fi
    echo "  $(_tm_us_to_s $dur)  ${_TM_LABELS[i]}"
    md+=("| ${_TM_LABELS[i]} | $(_tm_us_to_s $dur) | $(( dur * 100 / total_us ))% |")
  done
  md+=("| **合计** | **$(_tm_us_to_s $total_us)** | 100% |")
  if [[ "${NC_TIMING_SUMMARY:-0}" == "1" && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    # ⚠️ 用 `{ ...; } 2>/dev/null` 包住：重定向失败时是 **bash 自己**先往
    #    stderr 报错（`2>/dev/null` 放在 printf 后面拦不住它），日志里会凭空
    #    多一行 "Is a directory"。外层 `|| true` 保 rc=0。
    { printf '%s\n' "${md[@]}" >> "$GITHUB_STEP_SUMMARY"; } 2>/dev/null || true
  fi
  return 0
}

# normalize_path <路径> → 绝对路径（stdout）
# 入口处统一调用；目录必须存在（mkdir_prepare 可先行建好父目录）
normalize_path() {
  local p="$1"
  if [[ -d "$p" ]]; then
    (cd "$p" && pwd)
  else
    local dir base abs
    dir="$(dirname "$p")"; base="$(basename "$p")"
    mkdir -p "$dir"
    abs="$(cd "$dir" && pwd)"
    echo "$abs/$base"
  fi
}

# require_file <文件> [描述] — 不存在即退出
require_file() {
  [[ -f "$1" ]] || { log_err "$2 缺失: $1"; exit 1; }
  # ⚠️ 2026-11-08 新增非空检查（真事故：CI run 42435473015 产出 0 字节 APK）
  #    dpt-shell 加壳时 "Zipalign failed!"，但仍写出一个 0 字节的
  #    *_unsign.apk；旧版 require_file 只查 [-f] 存在 → 通过 → 被 cp 成
  #    最终产物 → 上传 R2（content-length: 0）→ CI 仍 SUCCESS。
  #    这是「静默降级」的典型：用户拿到一个 0 字节包，但流水线说成功。
  #    AGENTS.md 3.3 的推论：拿不到就拒绝，且必须在产物侧断言。
  [[ -s "$1" ]] || { log_err "$2 是空文件（0 字节）: $1"; exit 1; }
}

# require_dir <目录> [描述] — 不存在即退出
require_dir() {
  [[ -d "$1" ]] || { log_err "$2 缺失: $1"; exit 1; }
}

# require_nonempty_file <文件> [描述] — 不存在或没有任何有效行（空行/纯空白/
# 以 # 开头的注释行不算）即退出
require_nonempty_file() {
  require_file "$1" "${2:-文件}"
  # 剥注释行再找非空行：'#注释' 是注释(整行 # 开头)，'foo#bar' 是有效内容
  if ! sed 's/^[[:space:]]*#.*//' "$1" | grep -q '[^[:space:]]'; then
    log_err "文件没有任何有效内容（只有空行/注释）: $1"; exit 1
  fi
}

# require_env <变量名> [描述] — 环境变量未设置/为空即退出
require_env() {
  local name="$1"
  [[ -n "${!name:-}" ]] || { log_err "环境变量 $name 未设置${2:+（$2）}"; exit 1; }
}

# ── dcc 已退役（2026-10-21）────────────────────────────────────────
# dcc.zip 及其解压产物 tools/dcc/ 已删除。原 ensure_dcc() 一并移除——
# 它的两个历史职责各有归宿：
#   · apktool.jar → tools/apktool.jar（git 跟踪的独立文件，见 lib-repack.sh）
#   · androguard  → dex2c.zip 携带（tools/Dex2C/androguard，语义逐字节相同，
#                   见各消费者文件的 _ensure_dcc_dir/ensure 逻辑）
# ensure_dex2c 保留（现役转译引擎）。

# ensure_dex2c [解压根目录，默认 "$ROOT/tools"] → 解压后 Dex2C 目录路径(stdout)
# 唯一转译引擎分发包(--dex2c)。真源 tools/dex2c.zip =
# 父目录 ../Dex2C/ 仓库 Release 资产 Dex2C-<tag>.zip 原样（顶层 Dex2C/），
# 下载后改名即分发包。zip 内顶层是 Dex2C/，解压到 tools/ 得单层 tools/Dex2C/；
# 解压产物不进版本库，由 .gitignore 的 /tools/Dex2C/ 忽略。
# 幂等:目标已存在(dcc.py 可见)则跳过解压,重复调用零开销。
# 换版纪律:删旧解压产物再跑（幂等靠"dcc.py 存在"判断，旧产物在会静默用旧版）。
DEX2C_ZIP="$ROOT/tools/dex2c.zip"  # dex2c 分发包(唯一真源,源码 ../Dex2C/)
ensure_dex2c() {
  local dest="${1:-$ROOT/tools}"
  if [[ -f "$dest/Dex2C/dcc.py" ]]; then
    echo "$dest/Dex2C"
    return 0
  fi
  require_file "$DEX2C_ZIP" "dex2c 分发包"
  mkdir -p "$dest"
  unzip -qo "$DEX2C_ZIP" -d "$dest"
  [[ -f "$dest/Dex2C/dcc.py" ]] || { log_err "dex2c.zip 解压后缺 Dex2C/dcc.py: $dest"; exit 1; }
  echo "$dest/Dex2C"
}

# ensure_nox [解压根目录，默认 "$ROOT/tools"] → 解压后 nox/so-guard 目录路径(stdout)
#
# so 段加密设施（nc_guard_*.c/h、so-section-lock.py、so_section_mark.py）由上游
# nox 仓库分发，本仓库【不再保存源码副本】——上游是唯一真相源，避免双源头漂移。
# 真源 tools/nox.zip = 上游 ../nox/ 的 dist/nox-<ver>.zip 原样（顶层 nox/，
# 不带版本号），解压到 tools/ 得单层 tools/nox/；解压产物不进版本库，
# 由 .gitignore 的 /tools/nox/ 忽略。
#
# ── 上游有两种分发形态，本函数都要认（2026-10-31 起）─────────────────
#   ① 源码形态：so-guard/*.c 存在
#      → protect.sh 把它们 cp 进 NDK 工程一起编译
#   ② 静态库形态：只有 so-guard/*.h + lib/<abi>/libnox.a
#      → protect.sh 只拷头文件，.a 由 lib-ndk.sh 用 --whole-archive 链接
# 判别用 nc_guard_layout.h（两种形态都必有）；具体走哪条路由调用方查
# nox_guard_has_src 决定。
#
# ⚠️ 幂等判据同样要用"两种形态都存在"的文件，否则切换形态后不重新解压。
# 换版纪律：删旧解压产物再跑（幂等靠文件存在判断，旧产物在会静默用旧版）。
NOX_ZIP="$ROOT/tools/nox.zip"           # 生产分发包（静态库形态，上游 ../nox/）

# nox_guard_has_src <guard目录> → 0=源码形态，1=静态库形态
nox_guard_has_src() {
  [[ -f "$1/nc_guard_boot.c" ]] && [[ -f "$1/nc_guard_probe.c" ]]
}

# _unzip_nox <zip文件> <解压根目录> → 解压后 nox/so-guard 路径(stdout)
_unzip_nox() {
  local zip="$1" dest="$2"
  require_file "$zip" "$(basename "$zip") 分发包"
  mkdir -p "$dest"
  unzip -qo "$zip" -d "$dest"
  [[ -f "$dest/nox/so-guard/nc_guard_layout.h" ]] || {
    log_err "$(basename "$zip") 解压后缺 nox/so-guard/nc_guard_layout.h: $dest"
    log_err "  该头文件是 so 加密契约的唯一真相源，两种分发形态都必须有"
    exit 1
  }
  # 版本标记（nox 0.4.1 起提供）：便于日志里定位"这次用的是哪版设施"。
  # 老包没有该文件时不报错——只是打一行提示，不阻断构建。
  # ⚠️ 必须重定向到 stderr：本函数的 stdout 是"so-guard 路径"，
  #    日志混进 stdout 会让调用方拿到多行脏值（实测踩过：
  #    GUARD_SRC 变成 "ℹ️ ...\n/path/so-guard"）。
  if [[ -f "$dest/nox/VERSION" ]]; then
    log_info "nox 分发包版本: $(cat "$dest/nox/VERSION")" >&2
  else
    log_warn "nox 分发包无 VERSION 文件（旧包？）" >&2
  fi
  echo "$dest/nox/so-guard"
}

# ensure_nox [解压根目录，默认 "$ROOT/tools"] → 生产设施路径(stdout)
#
# 生产用【静态库形态】（tools/nox.zip）：C 实现不外泄，
# 只给头文件 + Python 工具 + lib/<abi>/libnox.a。
# protect.sh 走这条：只拷头文件，.a 由 lib-ndk.sh 用 --whole-archive 链接。
#
# ⚠️ 若上游改发源码形态（tools/nox.zip 内含 .c），本函数同样工作：
#    调用方用 nox_guard_has_src 判断，源码形态就拷 .c 编。
ensure_nox() {
  local dest="${1:-$ROOT/tools}"
  local want="" have=""

  # ⚠️ 2026-12-12 加版本比对：只判「目录存不存在」是不够的。
  #
  #   旧实现只查 nc_guard_layout.h 在不在 —— 在就直接复用，**永不看 zip 版本**。
  #   于是换了 tools/nox.zip 后，只要 tools/nox/ 还有旧解压产物，构建就
  #   **静默用旧包**，改动完全体现不出来（实测踩过：换 v0.9.90 后真机日志
  #   里仍然没有新加的 U20 行，查了两轮才发现用的是 v0.9.89 的 .a）。
  #
  #   登记表 tools/工具包版本.md 里那句「换版必须删 tools/nox/」正是为这个，
  #   但「靠人记得」的纪律必然失效 —— 现在改成机器自己判。
  #
  #   判据：zip 内 nox/VERSION vs 已解压 nox/VERSION。
  #   注意 unzip -p 在旧包无 VERSION 时输出空串，两边都空 → 视为一致
  #   （老包没有版本文件，行为保持不变）。
  if [[ -f "$dest/nox/so-guard/nc_guard_layout.h" ]]; then
    want="$(unzip -p "$NOX_ZIP" nox/VERSION 2>/dev/null | tr -d '\r\n')"
    have="$(cat "$dest/nox/VERSION" 2>/dev/null | tr -d '\r\n')"
    if [[ "$want" == "$have" ]]; then
      echo "$dest/nox/so-guard"
      return 0
    fi
    log_warn "nox 解压产物版本($have)与 zip($want)不一致 → 重新解压" >&2
    rm -rf "$dest/nox"
  fi
  _unzip_nox "$NOX_ZIP" "$dest"
}

# ensure_nox_src → 源码形态设施路径(stdout)
#
# 【仅回归测试用】。test-so-lock.sh 的职责是"源码改对了没有"：
# T20 要解析 nc_guard_boot.c 的契约常量，T22/T23/T27/T28/T32 要真编译
# 那 5 个 .c —— 静态库形态做不了这些。
#
# 源码来源：只有本地 nox 仓库（../nox/scripts/so-guard）一处。
#   开发者机器上就有，零成本、永远是最新版，且改完 nox 立刻能验证。
#
# 【2026-11 删除 tools/nox-src.zip 兜底】
#   该源码包已在 b655f0a 删除（本仓库与 nox 都公开，把公开源码再打包存一份
#   不提供额外保护，只是多一处要同步的副本）。代码里留着 zip 分支就是
#   "文档/代码说有兜底、实际包不存在"的死路径 —— 比直接报错更难查。
#   代价（如实）：只克隆本仓库的人跑不了 test-so-lock.sh，必须先 clone nox。
#   这里刻意不缓存副本：验证"nox 源码改对了没有"必须读上游真身。
ensure_nox_src() {
  local local_repo="$ROOT/../nox/scripts/so-guard"
  local_repo="$(cd "$local_repo" 2>/dev/null && pwd)" || local_repo=""
  if [[ -n "$local_repo" ]] && nox_guard_has_src "$local_repo"; then
    echo "$local_repo"
    return 0
  fi

  log_err "找不到 nox 源码（回归测试需要）：$ROOT/../nox/scripts/so-guard"
  log_err "  这是本仓库唯一接受的设施源码来源（tools/nox.zip 是静态库形态，无 .c）。"
  log_err "  获取方式：git clone https://github.com/zzgs219G/nox 到本仓库同级目录"
  exit 1
}

# module_cd_run <目录> <命令...> — 在子 shell 里切目录执行，主进程 cwd 永不漂移
module_cd_run() {
  local dir="$1"; shift
  (cd "$dir" && "$@")
}

# finish_apk <中间产物.apk> <最终输出.apk> — zipalign（有则对齐，无则拷贝）
finish_apk() {
  local src="$1" dst="$2"
  if command -v zipalign >/dev/null 2>&1; then
    zipalign -f 4 "$src" "$dst"
  else
    cp "$src" "$dst"
    log_warn "未找到 zipalign，跳过对齐（apksigner 重签前建议自行 zipalign）"
  fi
}
