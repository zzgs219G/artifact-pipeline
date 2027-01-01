#!/usr/bin/env python3
"""run.py — 一键去签名校验（端到端：APK 进 → 未签名 APK 出）

CLI 契约（与 AGENTS.md §4「模块 = 独立脚本 + <输入> <输出> [参数]」一致）:
  run.py <输入.apk> <输出.apk> [--keep-work DIR] [--api N]

U3（2027-01-01）后的纯 dex/zip 装配流程（与 jian_box UncheckPipeline 对齐）：
  1. 纯 Python 读 ZIP：Manifest 字节、dex 清单、原包条目
  2. 提原证书（scripts/lib/apk-signing.py，v1 兜底）
  3. axml_edit 改写 Manifest（android:name=SigFixApp + 按需 extractNativeLibs=true）
  4. 投放静态载荷：新建 classes{N+1}.dex = payload/boot.dex；
     assets/nc_sigfix/{payload.dex, sigfix.json, origin.apk}；
     lib/<abi>/libusign.so（按原包 ABI）
  5. 原包全部条目保持字节不变（仅 Manifest 替换），zipalign 对齐
  → 输出未签名 APK，由使用者自行 apksigner 签

不再依赖 apktool / smali / VerifySmali / inject.py：
  - 原路径需要 apktool 解包 + smali 注入调用点 + dexlib2 汇编 + dex 版本头还原；
  - SigFixApp 兼容性修好后（2027-01-01），Manifest 挂 Application 即可在
    Provider/Application/Activity 之前装上 hook，无需改原 dex 字节；
  - 原包 dex 逐字节保留（U3 起），不再 smali 重编/插调用点；
  - ⚠️ dpt --packer 加壳包（F-P1-7）不支持：ACF 先加载 libxixin.so（证书绑定，
    换签即崩）、业务 dex 方法体抽空进 assets/xixin_data 由壳恢复、壳保存的
    Application 名会绕过 SigFixApp。入口会显式拒绝并列出证据，不产出坏包。

⚠️ 产物未签名。装上之前必须自己签（本模块不碰 keystore）。
"""
import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from scripts.lib import loader as _LL   # noqa: E402
from scripts.lib import apk_signing as _signing   # noqa: E402
from scripts.lib import dex as _libdex   # noqa: E402

SIGFIX_APP = 'com.nc.uncheck.SigFixApp'
SIG_BLOCK_MAGIC = b'APK Sig Block 42'


def next_dex_name(names):
    """下一可用 dex 文件名（复用 scripts/lib/lib-dex.py 的 max+1 单一真相）。"""
    return _libdex.next_dex_name(names)


def detect_dpt_packer(src_names, app_class, app_acf):
    """识别 dpt --packer 加壳包（F-P1-7），返回命中的证据列表（空 = 不是）。

    为什么 U3 的「原 dex 逐字节保留」还不够：
      · dpt 默认 AppComponentFactory=ProxyComponentFactory 在系统创建
        SigFixApp 之前先加载 libxixin.so，其 init_array 用当前 APK 签名证书
        派生 .bitcode 密钥——换签则直接 abort；壳保存的 Application 名还会
        让 ProxyComponentFactory 忽略传入的 className（SigFixApp 永不执行）。
      · 业务 dex 的方法体被抽空进 assets/xixin_data，由 libxixin.so 运行时
        恢复；外层只保留尾部 xixin_dexes.zip 无法直接运行。
      · 完整支持 = 在去校验里实现 dpt 脱壳（解密 xixin_config/xixin_data、
        还原所有方法体、剥离壳与 ACF），风险与维护面过大，故入口显式拒绝。
    判据（任一命中即拒绝）：
      · dpt 固定资产名：assets/xixin_config、assets/xixin_data、
        assets/xixin_dexes.zip、assets/xixin/xixin_config、*/libxixin.so；
      · Manifest Application/ACF 为 dpt 壳类：<shellPkg>.ProxyApplication /
        <shellPkg>.ProxyComponentFactory（默认 com.luoyesiqiu.shell 或
        自动 <包名>.shell）。
    """
    evidence = []

    def add(item):
        if item and item not in evidence:
            evidence.append(item)

    def norm_java(value):
        v = (value or '').strip()
        if v.startswith('L') and v.endswith(';'):
            v = v[1:-1].replace('/', '.')
        return v

    app_norm = norm_java(app_class)
    acf_norm = norm_java(app_acf)
    app_is_dpt = app_norm.endswith('.ProxyApplication')
    acf_is_dpt = acf_norm.endswith('.ProxyComponentFactory')
    app_strong = (app_norm == 'com.luoyesiqiu.shell.ProxyApplication'
                  or app_norm.endswith('.shell.ProxyApplication'))
    acf_strong = (acf_norm == 'com.luoyesiqiu.shell.ProxyComponentFactory'
                  or acf_norm.endswith('.shell.ProxyComponentFactory'))
    if (app_is_dpt and acf_is_dpt) or app_strong:
        add(f'Manifest android:name={app_norm}')
    if (app_is_dpt and acf_is_dpt) or acf_strong:
        add(f'Manifest android:appComponentFactory={acf_norm}')

    exact_assets = {
        'assets/xixin_config', 'assets/xixin_data', 'assets/xixin_dexes.zip',
        'assets/xixin/xixin_config', 'assets/xixin/xixin_data',
    }
    for n in src_names:
        if n in exact_assets:
            add(n)
        elif n == 'libxixin.so' or n.endswith('/libxixin.so'):
            add(n)
    return evidence


# ───────────────────────── zip 组装 ─────────────────────────

# libusign.so 支持投放的 ABI（与 payload/lib 下产物一致）
_LIBUSIGN_SOS = (('arm64-v8a', 'libusign_arm64.so'),
                 ('armeabi-v7a', 'libusign_armv7.so'))


def pick_libusign_abis(names):
    """根据原包条目名决定投放哪些 ABI 的 libusign.so。

    为什么不能无条件塞双 ABI（2026-12-31 审查 P0）：
      纯 32 位 App（仅 lib/armeabi-v7a/*.so）被硬塞 lib/arm64-v8a/libusign.so 后，
      系统安装时选 64 位为主 ABI，业务 .so 在 arm64 目录下不存在 →
      启动即 UnsatisfiedLinkError 崩。
    规则：
      · 原包已有 native .so → 只向已有 ABI 投放（原包支持哪个投哪个，
        既有 ABI 里没有我们不支持的 x86 时则不投，保持原 ABI 集合不变）；
      · 原包完全没有 native .so（纯 Java/Kotlin 包）→ 双 ABI 都投，
        没有业务 .so 可冲突，32/64 位设备都能加载。
    返回 [(abi, so_name), ...]。
    """
    present = set()
    for n in names:
        if not n.startswith('lib/') or not n.endswith('.so'):
            continue
        parts = n.split('/')
        if len(parts) >= 3 and parts[1]:
            present.add(parts[1])
    if not present:
        return list(_LIBUSIGN_SOS)
    return [(abi, so) for abi, so in _LIBUSIGN_SOS if abi in present]


def _extract_sig_block(apk_path):
    """取出 APK 的 APK Signing Block（v2/v3 签名块）原始字节。

    返回 (block_bytes, block_offset) 或 (None, None)。test-keep-sig-block.py
    会直接 import 本函数做跨模块逐字节对拍，务保留同名同语义。
    """
    with open(apk_path, 'rb') as f:
        data = f.read()
    eocd = data.rfind(b'PK\x05\x06')
    if eocd < 0:
        return None, None
    cd_off = struct.unpack_from('<I', data, eocd + 16)[0]
    if cd_off < 32 or cd_off > len(data):
        return None, None
    if data[cd_off - 16:cd_off] != SIG_BLOCK_MAGIC:
        return None, None
    size_total = struct.unpack_from('<Q', data, cd_off - 24)[0]
    if size_total + 8 > cd_off:
        return None, None
    start = cd_off - 8 - size_total
    return data[start:cd_off], start


def rebuild_apk(src_apk, dst_apk, replace_entries):
    """按原包条目顺序重打包，替换/新增指定条目。

    replace_entries: {entry_name: bytes}

    保留原条目的压缩方式（STORED/DEFLATED）、时间戳与 extra（含原有对齐/
    扩展字段；漏拷会让 extractNativeLibs=false 包里 STORED .so 的页对齐信息
    丢失）。原 dex 内容逐字节保留，仅统一为 DEFLATED 压缩（ART 支持，与
    jian_box 对齐）。
    """
    with zipfile.ZipFile(src_apk) as zin:
        infos = zin.infolist()
        names = {i.filename for i in infos}
        with zipfile.ZipFile(dst_apk, 'w') as zout:
            for info in infos:
                data = zin.read(info.filename)
                if info.filename in replace_entries:
                    data = replace_entries[info.filename]
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.compress_type = (zipfile.ZIP_DEFLATED if info.filename.endswith('.dex')
                                    else info.compress_type)
                zi.external_attr = info.external_attr
                zi.internal_attr = info.internal_attr
                zi.create_system = info.create_system
                zi.extra = info.extra
                zout.writestr(zi, data)
            for name, data in replace_entries.items():
                if name in names:
                    continue
                zi = zipfile.ZipInfo(name)
                if name.endswith('.apk'):
                    zi.compress_type = zipfile.ZIP_STORED
                else:
                    zi.compress_type = zipfile.ZIP_DEFLATED
                zout.writestr(zi, data)


def inject_sig_block(dst_apk, src_apk):
    """从 src_apk 取 Signing Block 并注入 dst_apk（必须在 zipalign 之后调用）。"""
    sig_block, _ = _extract_sig_block(src_apk)
    if not sig_block:
        return False
    _inject_sig_block(dst_apk, sig_block)
    return True


def _inject_sig_block(apk_path, sig_block):
    with open(apk_path, 'rb') as f:
        data = f.read()
    eocd = data.rfind(b'PK\x05\x06')
    if eocd < 0:
        raise RuntimeError(f'{apk_path}: 找不到 EOCD')
    cd_off = struct.unpack_from('<I', data, eocd + 16)[0]
    if data[cd_off - 16:cd_off] == SIG_BLOCK_MAGIC:
        return
    new_cd_off = cd_off + len(sig_block)
    if new_cd_off > 0xFFFFFFFF:
        raise RuntimeError('注入签名块后 CD offset 超出 32 位，暂不支持 >4GB 包')
    out = bytearray()
    out += data[:cd_off]
    out += sig_block
    out += data[cd_off:eocd]
    new_eocd = bytearray(data[eocd:])
    struct.pack_into('<I', new_eocd, 16, new_cd_off)
    out += new_eocd
    with open(apk_path, 'wb') as f:
        f.write(out)


def zipalign(src, dst):
    """对齐。找不到 zipalign 就原样拷并返回 None（由调用方决定是否报错）。"""
    for cand in (os.environ.get('SIGFIX_ZIPALIGN'),
                 shutil.which('zipalign'),
                 os.path.expanduser('~/逆向工具/bin/zipalign'),
                 os.path.expanduser('~/逆向工具/android-tools/zipalign')):
        if cand and os.path.isfile(cand):
            # -p：把未压缩（STORED）的 .so 按 4096 页对齐（F-P1-6）。
            r = subprocess.run([cand, '-f', '-p', '4', src, dst], capture_output=True, text=True)
            if r.returncode == 0:
                return cand
            raise RuntimeError(f'zipalign 失败:\n{r.stdout}\n{r.stderr}')
    shutil.copyfile(src, dst)
    return None


# ───────────────────────── 主流程 ─────────────────────────

def run(in_apk, out_apk, keep_work=None, api=30):
    if not os.path.isfile(in_apk):
        raise RuntimeError(f'输入 APK 不存在: {in_apk}')
    work = keep_work or tempfile.mkdtemp(prefix='uncheck-')
    os.makedirs(work, exist_ok=True)
    try:
        print('==> 读取输入 APK')
        with zipfile.ZipFile(in_apk) as z:
            src_names = z.namelist()
            orig_dexes = [n for n in src_names
                          if n.startswith('classes') and n.endswith('.dex')]
            if not orig_dexes:
                raise RuntimeError('原包里没有任何 classes*.dex，不是可处理的 APK')
            if 'AndroidManifest.xml' not in src_names:
                raise RuntimeError('原包里没有 AndroidManifest.xml')
            manifest_bytes = z.read('AndroidManifest.xml')
        if manifest_bytes[:2] != b'\x03\x00':
            raise RuntimeError('AndroidManifest.xml 不是二进制 AXML')
        if 'assets/nc_sigfix/origin.apk' in src_names:
            raise RuntimeError(
                '输入 APK 已经是去校验产物（含 assets/nc_sigfix/origin.apk），'
                '拒绝二次去校验（origin 会套娃丢失原签名块）')

        # Manifest 解析提前到提证书之前：dpt --packer 加壳包必须在任何改写/提取前
        # fail-fast（F-P1-7），不能产出看似成功但一启动就被壳拒绝的坏包。
        axml_edit = _LL.import_by_relpath(
            'axml_edit', ('scripts', 'uncheck', 'axml_edit.py'), repo_root=_ROOT)
        mf = os.path.join(work, 'AndroidManifest.xml')
        with open(mf, 'wb') as f:
            f.write(manifest_bytes)
        manifest = axml_edit.parse_manifest(mf)
        app_acf = axml_edit.get_app_component_factory(mf)
        dpt_evidence = detect_dpt_packer(src_names, manifest.get('app_class'), app_acf)
        if dpt_evidence:
            raise RuntimeError(
                '输入 APK 是 dpt --packer 加壳包，去校验不支持直接处理（F-P1-7）。\n'
                '  检测证据:\n' +
                ''.join(f'    - {e}\n' for e in dpt_evidence) +
                '  原因: dpt 的 AppComponentFactory 在 SigFixApp 之前加载 libxixin.so'
                '（.bitcode 密钥绑定原签名证书，换签后壳初始化直接失败）；业务 dex 方法体'
                '被抽空进 assets/xixin_data 由壳运行时恢复；壳保存的 Application 名会绕过'
                ' SigFixApp 实例化。U3 保留原 dex 字节只解决尾部 zip，不解决上述结构冲突。\n'
                '  建议: 使用未勾选 --packer 的加固包，或先人工脱壳还原成普通 APK 再去校验。')
        if manifest.get('app_class') == 'Lcom/nc/uncheck/SigFixApp;':
            raise RuntimeError(
                '输入 APK 的 Application 已经是 com.nc.uncheck.SigFixApp，'
                '拒绝二次去校验（原 Application 名会丢失）')

        new_dex = next_dex_name(src_names)
        print(f'   原 dex: {", ".join(sorted(orig_dexes))} → 新增引导 dex: {new_dex}')

        # 1) 原证书（v1 兜底，支持 v1-only 旧包）
        print('==> 提取原证书')
        try:
            cert_der = _signing.extract_apk_cert(in_apk, v1_fallback=True)
        except Exception as e:
            raise RuntimeError(f'提取原证书失败: {e}')
        cert_b64 = base64.b64encode(cert_der).decode('ascii')
        print(f'   原证书 DER: {len(cert_der)} 字节 → Base64 {len(cert_b64)} 字符')

        # 2) Manifest 信息（改写在第 4 步）
        original_app_java = None
        if manifest.get('app_class'):
            d = manifest['app_class']
            if d.startswith('L') and d.endswith(';'):
                original_app_java = d[1:-1].replace('/', '.')
        print(f"   包名: {manifest.get('package')}")
        print(f"   Application: {original_app_java or '(无自定义)'}")
        if app_acf:
            print(f"   AppComponentFactory: {app_acf}")

        # 3) native 层 libusign.so 按原包 ABI 投放（决定是否改 extractNativeLibs）
        lib_dir = os.path.join(_HERE, 'payload', 'lib')
        native_so_added = False
        target_abis = pick_libusign_abis(src_names)
        replaced = {}
        if os.environ.get('USIGN_NO_NATIVE') == '1':
            print('==> USIGN_NO_NATIVE=1：跳过 libusign.so 投放（诊断用）')
        elif not target_abis:
            print('==> 原包无 arm64-v8a / armeabi-v7a native ABI，跳过 libusign.so 投放')
        else:
            if target_abis != list(_LIBUSIGN_SOS):
                print(f'==> 按原包 ABI 投放 libusign.so: '
                      f'{[abi for abi, _ in target_abis]}（不塞原包没有的 ABI）')
            for abi, so_name in target_abis:
                so_path = os.path.join(lib_dir, so_name)
                if os.path.isfile(so_path):
                    with open(so_path, 'rb') as f:
                        replaced[f'lib/{abi}/libusign.so'] = f.read()
                    native_so_added = True
                    print(f'==> 投放 lib/{abi}/libusign.so（{os.path.getsize(so_path)} B）')
                else:
                    print(f'⚠️ 缺 {so_path}，native 层不覆盖')

        # 4) 改写 Manifest：android:name → SigFixApp；必要时 extractNativeLibs → true
        print('==> 改写 AndroidManifest.xml')
        axml_edit.set_app_name(mf, SIGFIX_APP)
        now = axml_edit.get_app_name(mf)
        if now != SIGFIX_APP:
            raise RuntimeError(
                f'AndroidManifest 改写后回读不一致：期望 {SIGFIX_APP}，实际 {now}')
        print(f'   android:name → {SIGFIX_APP}')
        if native_so_added:
            import subprocess as _sp
            _r = _sp.run(
                [sys.executable,
                 os.path.join(_ROOT, 'scripts/repack/patch-extractnativelibs.py'),
                 mf],
                capture_output=True, text=True)
            _out = (_r.stdout + _r.stderr).strip()
            if _r.returncode != 0:
                raise RuntimeError(
                    'extractNativeLibs 改写失败（native 层将无法加载，'
                    '请勿忽略）：\n' + _out)
            print(f'   extractNativeLibs: {_out or "已是 true"}')
        with open(mf, 'rb') as f:
            mf_bytes = f.read()
        if os.environ.get('USIGN_NO_MANIFEST') == '1':
            raise RuntimeError(
                'USIGN_NO_MANIFEST=1 已废弃：U3 纯 dex/zip 路线下 Manifest 是唯一入口，'
                '不写回 Manifest 会让 SigFixApp 永不执行（静默失效）')
        replaced['AndroidManifest.xml'] = mf_bytes

        # 5) 引导 dex = 现成 boot.dex（追加为 classesN.dex；原 dex 逐字节不动）
        boot_path = os.path.join(_HERE, 'payload', 'boot.dex')
        if not os.path.isfile(boot_path):
            raise RuntimeError(
                f'缺引导器 dex: {boot_path}\n'
                f'  先跑 bash scripts/uncheck/payload/build.sh')
        with open(boot_path, 'rb') as f:
            boot_bytes = f.read()
        if boot_bytes[:4] != b'dex\n':
            raise RuntimeError('payload/boot.dex magic 非法')
        replaced[new_dex] = boot_bytes
        print(f'==> 投放引导 dex {new_dex}（boot.dex {len(boot_bytes)} B，原 dex 不改）')

        # 6) assets：payload.dex / sigfix.json / origin.apk
        assets_dex = os.path.join(_HERE, 'payload', 'payload.dex')
        if not os.path.isfile(assets_dex):
            raise RuntimeError(
                f'缺 payload.dex: {assets_dex}\n'
                f'  先跑 bash scripts/uncheck/payload/build.sh')
        with open(assets_dex, 'rb') as f:
            payload_bytes = f.read()
        if payload_bytes[:4] != b'dex\n':
            raise RuntimeError('payload.dex magic 非法')
        replaced['assets/nc_sigfix/payload.dex'] = payload_bytes
        print(f'==> 投放 assets/nc_sigfix/payload.dex（{len(payload_bytes)} B）')

        with open(in_apk, 'rb') as f:
            _orig_bytes = f.read()
        replaced['assets/nc_sigfix/origin.apk'] = _orig_bytes
        print(f'==> 投放 assets/nc_sigfix/origin.apk（原始 APK 完整副本 {len(_orig_bytes)} B）')

        cfg = {
            'cert': cert_b64,
            'originalApp': original_app_java or '',
            'hookLevel': int(os.environ.get('USIGN_HOOK_LEVEL', '6')),
        }
        if os.environ.get('USIGN_NO_SIGFIX') == '1':
            cfg['cert'] = ''
        cfg_bytes = json.dumps(cfg, ensure_ascii=False).encode('utf-8')
        replaced['assets/nc_sigfix/sigfix.json'] = cfg_bytes
        print(f'==> 投放 assets/nc_sigfix/sigfix.json'
              f'（cert {len(cert_b64)} 字符，originalApp='
              f'{original_app_java or "(无)"}，hookLevel={cfg["hookLevel"]}）')

        # 7) 组装 + 对齐
        print('==> 组装 APK')
        tmp_apk = os.path.join(work, 'assembled.apk')
        rebuild_apk(in_apk, tmp_apk, replaced)
        for name in sorted(replaced):
            kind = '替换' if name in src_names else '新增'
            print(f'    {kind} {name}（{len(replaced[name])} B）')

        aligned_in = os.path.join(work, 'aligned.apk')
        used = zipalign(tmp_apk, aligned_in)
        if used:
            print(f'==> zipalign: {used}')
            tmp_apk = aligned_in
        else:
            raise RuntimeError(
                '找不到 zipalign —— 无法保证 resources.arsc 的 4 字节对齐。\n'
                '  Android R+ 装机要求：resources.arsc 必须 STORED 且 4 字节对齐。\n'
                '  修复：安装 Android build-tools 并确保 zipalign 在 PATH，\n'
                '        或用 SIGFIX_ZIPALIGN=<path> 指定。')

        shutil.copyfile(tmp_apk, out_apk)
        print(f'\n✅ 完成: {out_apk} ({os.path.getsize(out_apk)} B)')
        print('   产物未签名 —— 请用你自己的 keystore 签:')
        print(f'   apksigner sign --ks <你的.jks> --out <最终.apk> {out_apk}')
        return out_apk
    finally:
        if keep_work is None:
            shutil.rmtree(work, ignore_errors=True)


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    in_apk, out_apk = argv[1], argv[2]
    keep = None
    api = 30
    i = 3
    while i < len(argv):
        if argv[i] == '--keep-work' and i + 1 < len(argv):
            keep = argv[i + 1]
            i += 2
        elif argv[i] == '--api' and i + 1 < len(argv):
            api = int(argv[i + 1])
            i += 2
        else:
            print(f'未知参数: {argv[i]}', file=sys.stderr)
            return 2
    try:
        run(in_apk, out_apk, keep, api)
    except (RuntimeError, ValueError) as e:
        print(f'❌ {e}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
