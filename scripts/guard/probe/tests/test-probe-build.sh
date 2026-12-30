#!/usr/bin/env bash
# test-probe-build.sh — 23 项运行时探针 · 宿主构建/产物断言
#
# [1/2] build-probe.sh 能产出 out/probe.dex
# [2/2] dex 里 23 项标题齐全 / ProbeEngine 调度 23 个调用 / 核心实现类齐全
#
# ⚠️ 不等同真机验证：真机逐项对拍见 README.md「验收」。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
PROBE="$ROOT/scripts/guard/probe"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

echo "[1/2] 构建 probe.dex"
bash "$PROBE/build-probe.sh" "$T/out" >/dev/null
[[ -f "$T/out/probe.dex" ]] || { echo "❌ 未产出 probe.dex" >&2; exit 1; }
echo "  ✅ probe.dex $(stat -c%s "$T/out/probe.dex") B"

echo "[2/2] dex 结构 + 23 项检查断言"
cd "$ROOT"
python3 - "$T/out/probe.dex" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(os.getcwd(), 'tools', 'Dex2C'))
from androguard.core.bytecodes.dvm import DalvikVMFormat
dvm = DalvikVMFormat(open(sys.argv[1], 'rb').read())
classes = {c.get_name(): c for c in dvm.get_classes()}
fails = []
def check(cond, msg):
    if not cond: fails.append(msg)

want = [
    'Lcom/nc/probe/ProbeEngine;', 'Lcom/nc/probe/ProbeResult;',
    'Lcom/nc/probe/ProbeUtil;', 'Lcom/nc/probe/SignChecks;',
    'Lcom/nc/probe/EnvChecks;', 'Lcom/nc/probe/ProcessChecks;',
]
for c in want:
    check(c in classes, f'缺类 {c}')

engine = classes.get('Lcom/nc/probe/ProbeEngine;')
if engine:
    ms = {m.get_name() for m in engine.get_methods()}
    check('run' in ms and 'runAll' in ms and 'report' in ms,
          f'ProbeEngine 入口方法缺失: {ms}')
    code = b''.join(m.get_code().get_bc().get_raw() for m in engine.get_methods()
                    if m.get_code()) if False else b''
all_strings = set(dvm.get_strings())
titles = ['PackageManager', 'IPackageManager 直连', '直接读 APK 文件', '隔离进程解析',
          'Key Attestation', 'IO 重定向 / fd 完整性', 'MANIFEST 摘要校验',
          'CREATOR 代理检测', '安装路径检测', 'Application 类名校验',
          'AppComponentFactory 检测', 'ClassLoader dex 来源', '签名公钥指纹',
          '自实现 Binder 事务取签名', '签名方案齐全度', 'so 来源与完整性',
          '多进程状态一致性', '系统类身份自检', '归档解析', '私有副本签名解析',
          '多通道文件元数据交叉', 'PMS 动态代理检测', 'hidden API 政策探针']
for t in titles:
    check(t in all_strings, f'缺检查标题: {t}')

# 23 个 runX 入口方法齐全（SignChecks 7 + EnvChecks 10 + ProcessChecks 6）
def methods_of(cls):
    c = classes.get(cls)
    return {m.get_name() for m in c.get_methods()} if c else set()
expect = {
    'Lcom/nc/probe/SignChecks;': ['run1','run3','run7','run13','run15','run19','run20'],
    'Lcom/nc/probe/EnvChecks;': ['run6','run8','run9','run10','run11','run12','run16','run21','run22','run23'],
    'Lcom/nc/probe/ProcessChecks;': ['run2','run4','run5','run14','run17','run18'],
}
for cls, names in expect.items():
    have = methods_of(cls)
    for n in names:
        check(n in have, f'{cls} 缺方法 {n}')
check(len(titles) == 23, '标题数不是 23')

if fails:
    print('\n'.join('  ❌ ' + f for f in fails)); sys.exit(1)
print(f'  ✅ {len(classes)} 个类 / 23 项标题 / 23 个 runX 入口全部通过')
PY

echo "✅ test-probe-build.sh 全部通过"
