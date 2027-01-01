#!/usr/bin/env bash
# lib-ndk.sh — NDK 编译公共库（source 使用，不直接执行）
#
# 抽取自三个 pipeline 中重复的 "Application.mk 模板 + ndk-build" 逻辑。
# 依赖：MODULE_TAG 已由调用方设置；ANDROID_NDK_HOME 由 workflow 传入。

_lib_ndk_guard() {
  if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    echo "❌ lib-ndk.sh 是公共库，请用 source 引入" >&2
    exit 1
  fi
}
_lib_ndk_guard

# ndk_require — 校验 NDK 环境变量
ndk_require() {
  require_env ANDROID_NDK_HOME "指向 NDK 根目录，由 workflow 的 setup-ndk 提供"
}

# ndk_write_mk <jni目录> [模块名=nc] [静态库目录] [混淆规格] — 写入 Application.mk / Android.mk
# Android.mk wildcard 收 jni 目录下 *.cpp/*.c（sigcheck-only 原本自包含的 mk 逻辑）
#
# 第 3 参数 guard_lib_dir（可选）：so 加密设施的静态库形态（上游 nox 发 .a 时用）。
#   给定时不编设施源码，改为链接 <dir>/lib/<abi>/libnox.a。
#   不给时维持原行为（设施源码在 jni/ 下，由 wildcard 收进来编）。
#
# 第 4 参数 obf_spec（可选）：Amice 混淆规格，形如 "mba" / "mba,flatten" / ""。
#   非空时往 APP_CFLAGS 追加：
#     -DNC_AMICE_ANNOTATE             让 nox 的 NC_OBF 展开成 annotate(...)
#     -fpass-plugin=<AMICE_PLUGIN>    加载混淆插件
#   其中 AMICE_PLUGIN 由调用方（protect.sh）经环境变量提供；本函数只负责
#   把它写进 mk。**不在这里探测文件是否存在** —— 那是 protect.sh 的职责
#   （它才知道 bundle 解压到哪）。
#
#   ⚠️ 混淆是编译期 pass，不改 ELF 段结构，所以不影响 .ncx/.ncxh 等六段。
#      但它改变 .text 内容 → crc32(.text) 变化是【预期】的，锁箱期重算
#      code_len 即自洽（前提：.text 内零重定位，见 verify_text_crc_ready.py）。
ndk_write_mk() {
  local jni="$1" mod="${2:-nc}" guard_lib_dir="${3:-}" obf_spec="${4:-}"
  cat > "$jni/Application.mk" <<'EOF'
# ⚠️⚠️ 2026-11-12 实测否决：不要改成 c++_shared
#
# 曾试过 APP_STL := c++_shared 想把 libunwind（~110 KB）从 libnc.so 里挪走。
# libnc.so 确实从 496,184 降到 454,328，但 NDK 会把 libc++_shared.so
# **整个复制进 APK 的 lib/<abi>/**（1,794,776 B = 1.7 MB）——
# 因为不能假设设备上装着兼容版本。净效果 APK 反而大了 1.75 MB。
#
# 结论：只有"系统自带且版本匹配"时 c++_shared 才省，跨 NDK 版本不成立。
# 本项目要压 APK 体积 → 保持 c++_static，配合下面两条才有效：
#   ① nc_demangle_stub.c 顶掉 demangler（-100 KB）
#   ② -fno-exceptions -fno-rtti -fno-unwind-tables（-30~60 KB）
APP_STL := c++_static
# NC_GUARD_SECTIONED: 让判决核心（nc_verify_t1）与签名表进 .ncx 加密段。
# 为什么是显式宏而不是 __ANDROID__ 自动判断：宿主端任何一次"想验证段布局"
# 的编译都会因为"标了段却没人解锁"而读到密文 → 假红。见 nc_link.c 的注释。
# ⚠️ 2026-11-12 瘦身（照抄 dpt-shell 的已验证结论，见 docs/变更历史/ 2026-11-10 条）：
#   -fno-exceptions -fno-rtti -fno-unwind-tables
#   实测 dpt-shell 上这三项省 32,360 B（442,312 → 409,952 的那一步）。
#   libnc.so 此前没加，导致 libc++abi 的异常表和 RTTI 全被链进来。
# ⚠️ 代价：壳内不能再写 try/catch（现在没有）；dex2c 产物用 EX_LandingPad +
#    显式 goto 分发，不依赖 .eh_frame，所以安全。
# ⚠️ 2026-12-31：-fno-asynchronous-unwind-tables（C/C++ 都加）——即使开了
#    -fno-unwind-tables，C 编译单元在 aarch64 上默认仍生成 .eh_frame
#    （实测 libnc.so 的 .eh_frame 40KB + .eh_frame_hdr 11KB ≈ 51KB 元数据）。
# ⚠️ 2026-12-31 审查纠偏（AI审核 #2 P2-8）：此前注释称"完全不参与运行逻辑、
#    零风险"不准确——本工程源码虽 -fno-exceptions，但静态链接的预编译 libc++
#    在 OOM 分配失败时仍抛 std::bad_alloc；模块帧无 FDE 时无法 unwind 跨过
#    本模块帧，不会优雅降级而可能 terminate/abort（另生产 protect.sh
#    --strip-meta 本来就删 .eh_frame）。非 OOM 正常路径不参与运行逻辑。
APP_CPPFLAGS += -fvisibility=hidden -fno-ident -Oz -ffunction-sections -fdata-sections \
                -fno-exceptions -fno-rtti -fno-unwind-tables \
                -fno-asynchronous-unwind-tables
# ── Java→Native 心跳:默认关闭(2026-12-09) ─────────────────────────────
# 与 inject-javacheck.py 的 NC_ENABLE_HEARTBEAT 是同一个开关的两侧,
# 必须同时开关(只关一侧 = 协议失配)。
# 论证见 scripts/guard/src/env_check.c 顶部「Java→Native 心跳」段:
#   它堵不住"删 loadLibrary → so 不加载"这个目标场景(armed==0 直接放行),
#   却会造成后台冻结/doze/GC 停顿 > 8s 就 SIGABRT ——
#   唯一的「用一会后闪退」来源。
# 恢复方式:export NC_ENABLE_HEARTBEAT=1
# ⚠️ 用 shell 条件展开而非 make 函数:mk 里没有等价手段,
#    且这里必须"不定义就不输出任何东西",避免给产物留指纹。
# ⚠️ 2026-10-21 加固 flag 补齐（白嫖清单）：
#   · -fstack-protector-strong：NDK 默认弱版（只护含 char 数组的函数），
#     strong 版把取用栈地址的函数全护上——密钥处理函数全是 uint8_t[]
#     栈缓冲，恰是溢出靶面。
#   · -mbranch-protection=standard（arm64 专用，见下方 TARGET 条件）：
#     ARM64 PAC/BTI 硬件防御（armv8.3+/Android 12+）。PAC=返回地址签名
#     （ROP 直接崩），BTI=分支目标认证（跳函数中间=SIGILL）。
#     实测编入 54 条 paciasp/bti 指令，解锁链全通过。
APP_CFLAGS   := -fvisibility=hidden -fno-ident -Oz -ffunction-sections -fdata-sections \
                -fstack-protector-strong \
                -fno-asynchronous-unwind-tables -fno-unwind-tables \
                -DNC_GUARD_SECTIONED -DNCG_PATH_STRICT \
                -DMBEDTLS_CONFIG_FILE=\"nc_mbedtls_config.h\"
# ⚠️ -mbranch-protection=standard 必须走 Android.mk 按 TARGET_ARCH_ABI 加
# LOCAL_CFLAGS/LOCAL_CPPFLAGS：ndk-build 不读 APP_CFLAGS.arm64（曾是死变量）。
APP_PLATFORM := android-21
APP_ABI := __NC_APP_ABI__
EOF

  # ── ABI 列表可覆盖（2026-11-22）─────────────────────────────────
  # 默认双 ABI（生产/云端必须走这个）。本地迭代时设 NC_APP_ABI=arm64-v8a
  # 只编一半，构建快约 20s。
  #
  # ⚠️ 为什么保留默认双 ABI：v7a 是本项目历史上最容易出问题的一侧
  #    （2026-11-02 的 v7a SIGILL 漏了几个月），而它**没有真机可验**
  #    （只有 arm64 设备，v7a 只能靠离线 ELF 解析验证）。所以云端出包
  #    必须双编，至少保证"能编出来且 ELF32 结构正确"。
  #    单 ABI 是【本地快速迭代】专用，产物不可发布。
  #
  # 为什么用 heredoc 占位 + 事后替换，而不是直接展开变量：
  #   Application.mk 正文里有大量 $ 字面量（LOCAL_CFLAGS 等），
  #   去掉 heredoc 引号会让 shell 提前展开它们 → mk 语法被破坏。
  local abis="${NC_APP_ABI:-armeabi-v7a arm64-v8a}"
  sed -i "s|^APP_ABI := __NC_APP_ABI__$|APP_ABI := ${abis}|" "$jni/Application.mk"

  if [[ "$abis" != "armeabi-v7a arm64-v8a" ]]; then
    echo "  [abi] ⚠️ 单 ABI 构建（NC_APP_ABI=$abis）—— 产物不完整，不可发布" >&2
  fi

  # ── 自检报告（2026-11-24：无条件编入，原 DEBUG_REPORT=1 开关废止）──
  # 2026-11-19 曾把 nc_guard_report.c 的 ncg_debug_log_path() 整段
  # 包在 #ifdef NCGUARD_DEBUG_REPORT 里（release 编译掉，0 信息逆向
  # 报告标 ★★★ 的弱点）—— 代价是排障必须重打包，线上问题没法查。
  # 2026-11-24 用户决策：开源阶段可维护性优先 —— 报告无条件编入，
  # 哨兵/env/日志路径在 nox 侧走 nc_guard_paths 密文表（.rodata 零明文，
  # strings 扫不到）。运行期开关：touch /storage/emulated/0/xixin_debug。
  # （DEBUG_REPORT=1 / --debug-report 参数保留但已无作用，传不传一样。）
  # ── Amice 混淆（2026-11-05）──────────────────────────────────────
  # 为什么追加而不是改上面的 heredoc：上面的 APP_CFLAGS 是 'EOF' 单引号
  # heredoc（不展开变量），而这里要用 $obf_spec 做条件判断，混在一起会让
  # 已收敛的模板可读性变差，也容易被后续改动误伤。
  # 用 >> 追加，行序不影响 make 语义（同名单赋值后者覆盖，+= 累积）。
  if [[ -n "$obf_spec" ]]; then
    local _obf_flags="-DNC_AMICE_ANNOTATE"
    [[ -n "${AMICE_PLUGIN:-}" ]] || {
      echo "❌ 开了混淆但 AMICE_PLUGIN 未设置 —— 插件路径未知，无法加载 pass" >&2
      return 1
    }
    _obf_flags="$_obf_flags -fpass-plugin=$AMICE_PLUGIN"
    # ── VMP 宏（2026-11-11）────────────────────────────────────────
    # NC_AMICE_VMP 让 sig_check.c 的 SIG_SEC_MARKED 展开成
    #   __attribute__((section(".ncx"), noinline, annotate("+vm_virtualize")))
    #
    # 为什么需要这个宏而不是无条件加 annotate：
    #   · 没装插件时 annotate 是无害的未知属性，但会平白多一张
    #     llvm.global.annotations 表，让"到底开没开 VMP"无法从产物推断；
    #   · 更要紧的是：加了 annotate 后 clang【不再内联】这些 static 函数
    #     （annotate 视为有副作用）。实测：不定义该宏时 sig_check.c 的
    #     find_apk_path / extract_cert_der / derive_expected 三个函数
    #     被 -Oz 内联进 sig_verify → 它们在 .ncx 里【根本不存在独立函数】，
    #     也就无从 VMP。定义后 4 个函数全部保留。
    #     这一点此前一直被忽略：以为"标了 SIG_SEC_MARKED 就是 4 个函数"，
    #     实测只有 sig_verify 一个。
    if [[ "$obf_spec" == *vmp* ]]; then
      _obf_flags="$_obf_flags -DNC_AMICE_VMP"
    fi
    # AMICE_* 是运行时环境变量（编译期被插件读取），不是 CFLAGS。
    # 但 ndk-build 的子进程能继承，所以写成 APP_CFLAGS 里的注释说明来源，
    # 真正的开关由 protect.sh 在调用 ndk_build 时 export。
    cat >> "$jni/Application.mk" <<OBFEOF

# ── Amice 混淆/VMP（规格: $obf_spec）─────────────────────────────
# NC_AMICE_ANNOTATE 让 nc_guard_boot.c 的 NC_OBF 展开成
#   __attribute__((noinline, annotate("+mba")))
# NC_AMICE_VMP      让 sig_check.c 的 SIG_SEC_MARKED 追加
#   annotate("+vm_virtualize")（同时阻止 -Oz 把 static 函数内联掉）
# -fpass-plugin 加载插件本体（需 LD_LIBRARY_PATH 指向 amice/llvm-lib）
APP_CFLAGS  += $_obf_flags
APP_CPPFLAGS += $_obf_flags
OBFEOF
    echo "  [mk] Amice 混淆: $obf_spec（plugin=$AMICE_PLUGIN）"
  fi

  # ── 字符串解密耗时统计（仅 NC_STRDEC_PROFILE=1，调试包专用）────────
  # AGENTS §2.6：调试开关一律编译期。统计 calls/decrypt/key 三项，
  # 每 500 次解密打一条 logcat（tag=sd）。产物不可发布。
  if [[ "${NC_STRDEC_PROFILE:-0}" == "1" ]]; then
    cat >> "$jni/Application.mk" <<'PROFEOF'
APP_CFLAGS   += -DNC_STRDEC_PROFILE
APP_CPPFLAGS += -DNC_STRDEC_PROFILE
PROFEOF
    echo "  [mk] ⚠️ NC_STRDEC_PROFILE=1：编入解密耗时统计（产物不可发布）"
  fi

  # ── Key Attestation 调试日志（仅验证包，产物不可发布）──────────────
  # NC_ATTEST_DEBUG 默认关闭（release 无 NCATTEST 日志、无 FUSE 文件写入）。
  # 验证归因时设 NC_ATTEST_DEBUG=1（本地 ndk-build），或走 --strdec-profile
  # 调试档（已声明「产物不可发布」）自动带 -DNC_ATTEST_DEBUG，可看到
  # `verify vr=0` / `verify vr=-1` + `TAMPER -> kill`。
  if [[ "${NC_ATTEST_DEBUG:-0}" == "1" || "${NC_STRDEC_PROFILE:-0}" == "1" ]]; then
    cat >> "$jni/Application.mk" <<'ATTESTDBGEOF'
APP_CFLAGS   += -DNC_ATTEST_DEBUG
APP_CPPFLAGS += -DNC_ATTEST_DEBUG
ATTESTDBGEOF
    echo "  [mk] ⚠️ NC_ATTEST_DEBUG=1：编入 attest 调试日志（产物不可发布）"
  fi

  cat > "$jni/Android.mk" <<EOF
LOCAL_PATH := \$(call my-dir)

include \$(CLEAR_VARS)
LOCAL_MODULE    := $mod
LOCAL_LDLIBS    := -llog -ldl

# 必须同时收根目录与 nc/ 子目录(报错十三):联合方案里 dcc 产出的
# Dex2C.cpp / well_known_classes.cpp / 各方法 .cpp 与 sig_check.c 全在
# jni/nc/ 下,sigcheck-only 的源文件在 jni/ 根下 —— 两级都要 wildcard,
# 只写一级必然产出"空壳 so" → 运行时 UnsatisfiedLinkError
SOURCES := \$(wildcard \$(LOCAL_PATH)/*.cpp) \$(wildcard \$(LOCAL_PATH)/*.c) \
           \$(wildcard \$(LOCAL_PATH)/nc/*.cpp) \$(wildcard \$(LOCAL_PATH)/nc/*.c) \
           \$(wildcard \$(LOCAL_PATH)/mbedtls/library/*.c) \
           \$(wildcard \$(LOCAL_PATH)/attest_aidl/*.cpp)
LOCAL_C_INCLUDES := \$(LOCAL_PATH) \$(LOCAL_PATH)/nc \
                    \$(LOCAL_PATH)/mbedtls/include \$(LOCAL_PATH)/mbedtls/config \
                    \$(LOCAL_PATH)/attest_aidl

LOCAL_SRC_FILES := \$(SOURCES:\$(LOCAL_PATH)/%=%)

# ARM64 PAC/BTI 硬件防御（armv8.3+ / Android 12+）。按 ABI 精确挂到本模块
# C/C++ 编译，不再写 ndk-build 不读取的 APP_CFLAGS.arm64 死变量。
LOCAL_CFLAGS :=
LOCAL_CPPFLAGS :=
ifeq (\$(TARGET_ARCH_ABI),arm64-v8a)
LOCAL_CFLAGS += -mbranch-protection=standard
LOCAL_CPPFLAGS += -mbranch-protection=standard
endif
EOF
  # so 加固:链接期丢弃未引用段(-ffunction/data-sections 配套),并 strip 符号表
  #
  # ⚠️⚠️ 2026-10-20：--strip-all 是【本次才真正加上的】。
  #   本注释与下方 mk 注释一直都写着"strip 符号表"，但 LOCAL_LDFLAGS 里
  #   从来没有对应参数——注释承诺了一件没做的事。后果（已实测复现）：
  #     产物 .symtab 24KB / 957 个符号，`ncg_frag_a/b/c/d`（XOR_KEY 四碎片）
  #     与 `NCG_XOR_FRAG`（重组查表）的名字都在里面。
  #     攻击者 `nm` 一条命令即知"哪个是碎片、哪个是表"，15 行 Python 就能
  #     静态重组出完整 XOR_KEY（7e31a50dc8924bf6），进而
  #       slot[8:24] ^ XOR_KEY → k_stub → 解 .ncxh → unlock 本体 → 解 .ncx
  #     全程不需要运行、不需要真机、不需要证书。
  #   也就是说：碎片化确实把连续 8 字节密钥从 .rodata 里消掉了，但每个
  #   碎片都贴着名字，"提高重组成本"这一点并未兑现。
  #
  # 为什么可以放心 strip：锁箱器（so-section-lock.py 的 lock/lock_head）
  # 全程只用 section header table 的 sh_addr/sh_size，不碰 .symtab
  # （见该文件 853-859 行注释）。strip 只删 .symtab/.strtab，
  # 段名表 .shstrtab 与段表本身不动，锁箱/开箱契约不受影响。
  #
  # 反向纪律：绝不能为了"保留符号方便排查"而去掉 --strip-all ——
  # 那会把 frida_port_probe / xposed_maps_probe 等探针名暴露进符号表，
  # 等于免费送检测意图清单（protect.sh:519 与历史教训同向）。
  cat >> "$jni/Android.mk" <<EOF

# so 加固(lib-ndk.sh 2026-10):丢弃未引用段 + 去符号表
LOCAL_LDFLAGS := -Wl,--gc-sections -Wl,--build-id=none \\
                 -Wl,--strip-all \
                 -Wl,-z,separate-code
EOF

  # ── JNI 符号隐藏（2026-10-21 重建，修「从未生效」的静默失效）────────
  #
  # ⚠️⚠️ 本节此前的形态是一个【永不成立的 guard】：
  #     if [ -f "$jni/nc_jni_gen.c" ]; then ... 整段 version script 全在它里面，
  #   而 nc_jni_gen.c 的生成器 gen-jni-register.py 已在 a7d9cbc 删除
  #   （动态注册真机会崩，回退短名绑定），protect.sh 里也再无任何生成点。
  #   后果：version script 自 a7d9cbc 起从未生效过，.dynsym 一直导出全部
  #   Java_* 业务符号。--strip-all 只删 .symtab/.strtab，删不掉 .dynsym，
  #   所以补不上这个洞。外部实测报告据此给符号表打 0.0 分。
  #
  # ── 白名单为什么是 Java_* 而不是 Java_com_nc_* ──────────────────
  #   这里曾有一轮误判（e0e6bb2）：它断言「dex2c 产物本来就是动态注册的，
  #   所以可以只保留 Java_com_nc_*」，实测证明【不成立】：
  #     · protect.sh 调 dcc.py 时【不传】-d/--dynamic-register
  #       （grep dynamic-register protect.sh = 0 命中）
  #     · dcc.py 的 dynamic_register 默认 False（argparse default=False）
  #     · writer.py:106 的 if/else → 走 else 分支，产出
  #       `extern "C" JNIEXPORT ... JNICALL Java_xxx`（短名绑定！）
  #   即 dex2c 产物靠 ART dlsym 按名查找，只保留 Java_com_nc_* 会让
  #   全部业务方法 UnsatisfiedLinkError。实测对照（本机 clang + lld）：
  #     hide.map  (Java_com_nc_*) → 只剩 NcLink_selftest，MainActivity_k 消失
  #     hide2.map (Java_*)        → 两者都保留
  #
  # ── 必须带 --undefined-version ─────────────────────────────────
  #   version script 声明了 JNI_OnLoad，但并非每个组合都定义它
  #   （纯 guard/envcheck 组合没有 dex2c 的 Dex2C.cpp；测试工程也没有）。
  #   lld 对这种「声明了却不存在」的符号是【硬错误】而不是忽略：
  #       ld.lld: error: version script assignment of 'global' to symbol
  #               'JNI_OnLoad' failed: symbol not defined
  #   实测：不加该 flag，无 JNI_OnLoad 的工程直接链接失败（CI 会红）。
  #   加上后行为：存在的就按规则处理，不存在的不报错。
  #
  # ── 语义变化（如实记录）──────────────────────────────────────
  #   Java_* 导出是 JNI 短名绑定的【硬要求】，隐藏它 = ULE。
  #   所以本 map 的实际收益只有一条：把非 JNI 的内部符号（ncg_* /
  #   dex2c 辅助函数 / nc_jni_*）挡在 .dynsym 外。这已是当前架构下
  #   能做到的上限——想藏业务方法名只有动态注册，而动态注册在 so
  #   加载时机（Application 初始化中）会崩（a7d9cbc 真机实证）。
  #   「隐藏 JNI 符号」与「短名绑定」二者不可兼得，此处选了先能跑。
  echo "  [mk] JNI 符号隐藏已启用（version-script：Java_* 导出，其余 local）"
  # ── 排除 dex2c 引擎的僵尸符号（2026-10-22，修逆向报告 v2 §8 F-13）────
  # Java_amimo_dcc_DccApplication_init__ 是 dex2c 引擎自带的一个空函数：
  #
  #     extern "C" { JNIEXPORT void JNICALL
  #     Java_amimo_dcc_DccApplication_init__(JNIEnv *env, jobject thiz) { } }
  #
  # 实测确认它在产物里是【纯僵尸】：
  #   · dcc.py:997 的 loader 注入（把 DccApplication.smali 塞进 APK）只在
  #     `if is_apk(apkfile) and outapk:` 分支里跑；
  #   · 而 protect.sh 传的是 --no-build，outapk 为空 → 该分支不执行；
  #   · 实测 APK 的 6 个 dex 里【没有】amimo/dcc/DccApplication 这个类。
  # 所以 ART 永远不会按名 dlsym 它，导出它只是白送情报：
  # 逆向报告 v2 F-13 原文："泄露『这库是从别处复用』的痕迹，且无功能价值"。
  #
  # 处置：不动 tools/Dex2C/（那是引擎分发版，改了下游 dex2c.zip 就对不上），
  # 用【编译期改名】把它改成非 Java_ 前缀的符号 —— 于是不匹配 version script
  # 的 `Java_*` 白名单，被 `local: *` 收走，不再出现在 .dynsym。
  #
  # ⚠️ 为什么不用 version script 的 local 精确匹配：实测无效。
  #   `global: Java_*; local: Java_amimo_dcc_*; *;` 里具体的 local 条目
  #   【不会】优先于 global 的通配（ld 的匹配规则是同段内先匹配者胜，
  #   跨段时 global 段先被扫描）。三种写法实测均仍导出该符号。
  #   而改用精确白名单 `global: Java_com_nc_link_*` 会连带隐藏 dex2c 的
  #   业务方法 —— 那正是 e0e6bb2 踩过的坑（业务方法走短名绑定，隐藏即 ULE）。
  #   编译期改名是唯一既能摘掉僵尸符号、又不影响业务符号的办法。
  #
  # 若将来真启用 loader 注入（去掉 --no-build），删掉下面那行 -D 即可恢复。
  # ── JNI_OnLoad 只在【真有实现】时才写进 global 段 ────────────────────
  # 为什么（2026-10-27 CI 实测）：version script 的 global 段里声明一个
  # 不存在的符号，lld 报
  #   ld.lld: error: version script assignment of 'global' to symbol
  #           'JNI_OnLoad' failed: symbol not defined
  # 并【直接链接失败】。此前的对策是 -Wl,--undefined-version，注释里也写了
  # "实测不加该 flag 无 JNI_OnLoad 的工程会红" —— 但 NDK r27d 的 lld 对
  # global 段的未定义符号仍然报错，该 flag 并没有豁免这一情形
  # （run 40458773062 实证：sigcheck+packer 组合，无 dex2c 产物 → 无
  #  JNI_OnLoad → 链接失败）。
  # 之前一直没暴露，是因为跑通的组合要么不含 sigcheck（不生成 map），
  # 要么含 dex2c（Dex2C.cpp 提供 JNI_OnLoad）。
  #
  # 做法：扫描待编译源码，有 JNI_OnLoad 才声明。两条都保留 --undefined-version，
  # 让「声明了但被 gc-sections 回收」这类边界情况不至于变红。
  # ⚠️ 探测必须匹配【函数定义】，不能匹配"出现过的字符串"。
  # 第一版写成 grep -l 'JNI_OnLoad'，结果命中 sig_check.c 里三处注释
  # （"早于 JNI_OnLoad 执行"、"dcc 工具链的 libnc.so 已占用 JNI_OnLoad"、
  # "dlopen 后最先执行的入口（早于 JNI_OnLoad…"）→ 误判为"有定义" →
  # map 里仍声明 JNI_OnLoad → 链接照样失败（run 40462798236 实证）。
  # 这里要求同一行既有 JNI_OnLoad 又有函数定义的左括号，且行首不是注释符。
  _has_jni_onload=0
  if grep -rhE '^[[:space:]]*[^[:space:]/#*].*JNI_OnLoad[[:space:]]*\(' \
       "$jni" --include='*.c' --include='*.cc' --include='*.cpp' 2>/dev/null \
       | grep -qv '^[[:space:]]*//'; then
    _has_jni_onload=1
  fi

  if [ "$_has_jni_onload" = "1" ]; then
    cat > "$jni/nc_hide.map" <<'MAPEOF'
{
  global:
    JNI_OnLoad;
    Java_*;
  local:
    *;
};
MAPEOF
    echo "  [mk] version-script: JNI_OnLoad + Java_* 导出（工程内有 JNI_OnLoad）"
  else
    cat > "$jni/nc_hide.map" <<'MAPEOF'
{
  global:
    Java_*;
  local:
    *;
};
MAPEOF
    echo "  [mk] version-script: 仅 Java_* 导出（工程内无 JNI_OnLoad，不声明）"
  fi
  cat >> "$jni/Android.mk" <<'EOF'
LOCAL_CFLAGS   += -DJava_amimo_dcc_DccApplication_init__=ncg_zombie_dcc_init
LOCAL_CPPFLAGS += -DJava_amimo_dcc_DccApplication_init__=ncg_zombie_dcc_init
EOF
  cat >> "$jni/Android.mk" <<EOF
LOCAL_LDFLAGS += -Wl,--version-script=\$(LOCAL_PATH)/nc_hide.map
LOCAL_LDFLAGS += -Wl,--undefined-version
EOF

  # ── so 加密设施：静态库形态（上游 nox 只发 .a 时启用）─────────────
  # 触发条件：调用方传了 guard_lib_dir（protect.sh 检测到包里没有 .c 时传）。
  #
  # ⚠️⚠️ 必须 --whole-archive，这是本方案唯一的硬约束：
  #    ncg_boot_init 是 __attribute__((constructor(50)))，运行时由 .init_array
  #    自动调用，**没有任何代码显式引用它**。静态库默认按需拉取成员 →
  #    链接器判定"没人要"→ 整个 nc_guard_boot.o 被丢弃 →
  #    .ncxh/.ncxhr/.nck/.ncks 四段连段一起消失 → 锁箱报"段不存在"。
  #    实测（上游 nox 与本次改造记录一致）：不加时加密段 5 个塌成 1 个，
  #    连 ncguard_unlock 都找不到。
  #    --no-whole-archive 必须紧跟其后收尾，否则 libc/liblog 也会被全量拉入，
  #    so 体积暴涨。
  #
  # ⚠️ NDK 的 $(TARGET_ARCH_ABI) 是 ndk-build 内置变量（arm64-v8a /
  #    armeabi-v7a），天然按 ABI 选对库，不需要在 mk 里写分支。
  if [[ -n "$guard_lib_dir" ]]; then
    cat >> "$jni/Android.mk" <<EOF

# so 加密设施（静态库形态）：按 ABI 链接预编译 libnox.a
# 必须 --whole-archive：设施入口是 constructor，无人显式引用会被丢弃
NOX_LIB := $guard_lib_dir/\$(TARGET_ARCH_ABI)/libnox.a
ifeq (\$(wildcard \$(NOX_LIB)),)
  \$(error 缺少静态库 \$(NOX_LIB) —— nox.zip 未含该 ABI 的 libnox.a，或解压不完整)
endif
LOCAL_LDFLAGS += -Wl,--whole-archive \$(NOX_LIB) -Wl,--no-whole-archive
EOF
    echo "  [mk] so 加密设施: 静态库形态 (按 ABI 选 libnox.a)"
  fi

  # ── Key Attestation 预编译静态库（2027-01-01）─────────────────────
  # 只覆盖与每包参数无关的 57/65 个编译单元（mbedtls 24 + aidl_gen 27 +
  # 固定 attest 6），由 scripts/guard/attest/build-prebuilt.sh 提前编译；
  # 每包变的 attest_entry.c（attest_expected.h）与 guard 源仍现场编译。
  # 仅普通构建（未开混淆/VMP）使用；protect.sh 通过 prebuilt_hash.py 校验
  # 源码/标志指纹后才导出 ATTEST_PREBUILT_DIR，过期/混淆构建自动回落源码。
  if [[ -n "${ATTEST_PREBUILT_DIR:-}" ]]; then
    cat >> "$jni/Android.mk" <<EOF

# Key Attestation 预编译静态库（按 ABI 选 libnc_attest_pre.a）
ATTEST_PRE_LIB := $ATTEST_PREBUILT_DIR/\$(TARGET_ARCH_ABI)/libnc_attest_pre.a
ifeq (\$(wildcard \$(ATTEST_PRE_LIB)),)
  \$(error 缺少预编译静态库 \$(ATTEST_PRE_LIB) —— 请跑 scripts/guard/attest/build-prebuilt.sh)
endif
LOCAL_LDFLAGS += -Wl,--whole-archive \$(ATTEST_PRE_LIB) -Wl,--no-whole-archive
EOF
    echo "  [mk] Key Attestation 预编译静态库: 按 ABI 选 libnc_attest_pre.a"
  fi

  # ⚠️ include $(BUILD_SHARED_LIBRARY) 必须放在【所有 LOCAL_* 赋值之后】。
  # 2026-10-19 CI 实证：此前 include 写在中间，后面追加的
  # LOCAL_CFLAGS/LOCAL_CPPFLAGS 全部无效 —— 因为 ndk-build 在 include
  # 那一刻就把 LOCAL_* 读走了，之后再改不回写。
  # 症状极具迷惑性：编译正常、链接报 `undefined symbol: nc_jni_*`
  # （因为 -DNC_JNI_DYNAMIC_REG 没生效，走的是旧的短名分支）。
  cat >> "$jni/Android.mk" <<'EOF'

# 必须最后 include：ndk-build 在此刻快照 LOCAL_* 变量
include $(BUILD_SHARED_LIBRARY)
EOF
}

# ndk_build <工程根目录> — 执行 ndk-build，产物在 <工程根>/libs/<abi>/
# ndk_build <工程目录>
#
# 混淆模式（AMICE_PLUGIN 非空时）需要额外两步，缺一即插件加载失败：
#   ① LD_LIBRARY_PATH 指向 bundle 的 amice/llvm-lib —— 插件依赖 host
#      libLLVM.so，而官方 NDK 不带它（实测 find $NDK -name libLLVM* 为空）。
#      缺了报 "unable to load plugin: libLLVM.so: cannot open shared object file"。
#   ② AMICE_* 环境变量是【编译期被插件读取】的开关，必须 export 到
#      ndk-build 的子进程环境里（写成 CFLAGS 无效 —— 它们不是编译器参数）。
# 这两点由本函数统一处理，调用方只需确认 AMICE_PLUGIN 已指向插件本体。
ndk_build() {
  local project="$1"

  if [[ -n "${AMICE_PLUGIN:-}" ]]; then
    # ── 混淆模式：必须用 bundle 自带的 NDK ──────────────────────────
    # ⚠️⚠️ 2026-11-05 实测（CI run 42055440429）：
    #   用 NDK r27d 的 clang 18 加载 r29 bundle 的插件 → exit code 139
    #   （SIGSEGV，clang frontend crashed，附带 crash stack）。
    #   根因：Amice 插件按 LLVM 主版本编译，与 NDK clang 严格绑定：
    #     r27d → clang 18.x  → 需 libamice-android-ndk-r27d-*.so
    #     r29  → clang 21.x  → 需 libamice-android-ndk-r29-*.so
    #   版本错配不是"报个错"，是段错误 —— 因为插件走 LLVM 的 C++ ABI，
    #   ABI 不兼容时是未定义行为，不是链接期能拦住的。
    #
    #   所以混淆模式统一改用 bundle 里的 android-ndk-rXX：
    #   bundle 的 NDK 与插件是配套发布、配套验证过的，不存在错配。
    #   非混淆模式仍走 $ANDROID_NDK_HOME（预装 r27d，零下载）。
    if [[ -z "${AMICE_LLVM_LIB:-}" || ! -d "${AMICE_LLVM_LIB:-}" ]]; then
      echo "❌ 开了混淆但 AMICE_LLVM_LIB 未指向 bundle 的 amice/llvm-lib" >&2
      echo "   该目录提供插件依赖的 host libLLVM.so（官方 NDK 不含）" >&2
      return 1
    fi
    local bundle_ndk="${AMICE_NDK_HOME:-}"
    if [[ -z "$bundle_ndk" || ! -x "$bundle_ndk/ndk-build" ]]; then
      echo "❌ 开了混淆但 AMICE_NDK_HOME 未指向 bundle 自带的 NDK" >&2
      echo "   期望 <bundle>/android-ndk-rXX/ndk-build 可执行" >&2
      echo "   为什么必须用它：插件按 LLVM 主版本编译，与 NDK clang 绑定。" >&2
      echo "   用 r27d 的 clang 18 加载 r29 插件 = SIGSEGV（实测 exit 139）。" >&2
      return 1
    fi
    echo "  [ndk] 混淆模式: NDK=$bundle_ndk"
    echo "  [ndk] LD_LIBRARY_PATH=$AMICE_LLVM_LIB"
    PATH="$bundle_ndk:$PATH" \
      LD_LIBRARY_PATH="$AMICE_LLVM_LIB:${LD_LIBRARY_PATH:-}" \
      AMICE_MBA="${AMICE_MBA:-false}" \
      AMICE_FLATTEN="${AMICE_FLATTEN:-false}" \
      AMICE_BOGUS_CONTROL_FLOW="${AMICE_BOGUS_CONTROL_FLOW:-false}" \
      AMICE_PARAM_AGGREGATE="${AMICE_PARAM_AGGREGATE:-false}" \
      AMICE_INDIRECT_CALL="${AMICE_INDIRECT_CALL:-false}" \
      AMICE_INDIRECT_BRANCH="${AMICE_INDIRECT_BRANCH:-false}" \
      AMICE_VM_FLATTEN="${AMICE_VM_FLATTEN:-false}" \
      AMICE_OBF_SKIP_SECTIONS="${AMICE_OBF_SKIP_SECTIONS-.ncx}" \
      "$bundle_ndk/ndk-build" -j"$(nproc)" -C "$project"
    return $?
  fi

  ndk_require
  PATH="$ANDROID_NDK_HOME:$PATH" ndk-build -j"$(nproc)" -C "$project"
}
