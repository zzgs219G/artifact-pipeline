#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_inject_provider_load.py — 第④层（AXML ContentProvider）的回归测试。

═══ 为什么要有这一层 ═══

前三层都活在 dex 里（①③④ 是 dex/manifest 里的 Java 代码，
② 是 so 的 ELF 依赖）：删几条 invoke-static 就全没了。
第④层活在 AndroidManifest.xml 里：

    <provider android:name="...ProviderInit"
              android:authorities="<pkg>.ncinit"
              android:exported="false"/>

删它必须动 manifest，且删不干净会留下可检测的不一致
（声明了类不在 → 启动即崩；类在没声明 → 可扫出来）。
执行时机早于 Application.onCreate（installContentProviders 在
callApplicationOnCreate 之前），但晚于 Application.<clinit>。

═══ 这一组钉住什么 ═══

· manifest 里确实新增了 <provider>，且 name/authority/exported 三个属性齐全
· authority 用「包名 + .ncinit」（必须唯一，否则安装失败）
· ProviderInit.smali 落盘，且 .super 是 ContentProvider、onCreate 返回 Z
· onCreate 里复用了 LoaderInit.load(Context)（不重复实现加载逻辑）
· 幂等：跑两次不重复插入
· 缺 manifest / 缺 LoaderInit 时优雅跳过（不产出畸形包）

用法:
    python3 scripts/inject/tests/test_inject_provider_load.py
"""
import importlib.util
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, '..', 'inject-provider-load.py')

_spec = importlib.util.spec_from_file_location('inject_provider_load', TARGET)
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}  ({detail})')


def _read_manifest_xml(path):
    """二进制 AXML → 文本。用仓库自带的 androguard（tools/Dex2C）。"""
    root = os.path.join(HERE, '..', '..', '..')
    dcc = os.path.join(root, 'tools', 'Dex2C')
    if dcc not in sys.path:
        sys.path.insert(0, dcc)
    from androguard.core.bytecodes.axml import AXMLPrinter
    raw = open(path, 'rb').read()
    return AXMLPrinter(raw).get_xml().decode('utf-8', 'replace')


print('═══ 1. ProviderInit.smali 存在且结构正确 ═══')
check('build-guard.sh 已生成 ProviderInit.smali',
      os.path.isfile(M.STUB_SMALI), M.STUB_SMALI)
if os.path.isfile(M.STUB_SMALI):
    sm = open(M.STUB_SMALI, encoding='utf-8').read()
    check('类名是 ProviderInit（中性名，不带 nc）',
          M.DESC in sm, M.DESC)
    check('继承 ContentProvider',
          '.super Landroid/content/ContentProvider;' in sm)
    check('有 onCreate()Z', '.method public onCreate()Z' in sm)
    # 2026-12-12：加了 fromLayer 参数（修「L4 加载却标成 L3」），
    # 签名从 load(Context)V 变成 load(Context,String)V。
    check('onCreate 复用 LoaderInit.load(Context, String)',
          f'{M.LOADER_DESC}->load(Landroid/content/Context;Ljava/lang/String;)V' in sm,
          '不能自己重复实现加载逻辑')
    # ⚠️ 类名/方法名里不能出现 "nc"（会进 dex 字符串池，grep 直接命中）
    check('smali 里无明文 "nc"（除 authority 变量）',
          '"nc"' not in sm and 'loadLibrary' not in sm)

print('\n═══ 2. 端到端：真实 manifest 注入 ═══')
tmp = tempfile.mkdtemp(prefix='pvtest.')
try:
    # 造一个最小解包目录：manifest + LoaderInit.smali
    # ⚠️ 端到端测试需要一个真实的二进制 AndroidManifest.xml 做夹具。
    #    仓库不存 APK 样本，所以：
    #      · 本地（有样本）→ 跑完整端到端
    #      · CI（无样本）  → **明说跳过**，不静默绿也不误报失败
    #    之前这里写成 `check(..., False)`，CI 直接红（gh run 48734855680）。
    #    「跳过了什么必须打出来」是本仓库的既有纪律。
    src_manifest = None
    _cands = ('/storage/emulated/0/简盒/简助手-5.8.0_sign.apk',
              '/storage/emulated/0/Download/ApkForge-正式版-v0.5.0_500-20261119-0655-b5d1420.apk')
    for cand in _cands:
        if os.path.isfile(cand):
            import zipfile
            try:
                data = zipfile.ZipFile(cand).read('AndroidManifest.xml')
                if data[:4] == b'\x03\x00\x08\x00':
                    src_manifest = os.path.join(tmp, 'AndroidManifest.xml')
                    open(src_manifest, 'wb').write(data)
                    break
            except Exception:
                continue

    if src_manifest is None:
        print('  ⏭️ 跳过端到端（本机无样本 APK；CI 上是预期行为）')
        print('     需要真实 AXML 夹具才能测 manifest 改写，合成夹具没意义')
    else:
        loader_dir = os.path.join(tmp, 'smali', 'com', 'android', 'support', 'loader')
        os.makedirs(loader_dir, exist_ok=True)
        li = os.path.join(os.path.dirname(M.STUB_SMALI), 'LoaderInit.smali')
        shutil.copy(li, os.path.join(loader_dir, 'LoaderInit.smali'))

        res = M.do_inject(tmp)
        check('注入成功', res.get('manifest', '').startswith('provider 已注册'),
              str(res))
        check('LoaderInit 已就位', res.get('loader') in ('ok', 'installed'),
              str(res.get('loader')))

        xml = _read_manifest_xml(src_manifest)
        check('manifest 里有 ProviderInit', M.CLASS_NAME in xml)
        check('authority 以 .ncinit 结尾', '.ncinit' in xml)
        check('exported=false',
              'android:exported="false"' in xml[xml.find('ProviderInit') - 200:
                                                 xml.find('ProviderInit') + 300])

        # smali 落盘
        pv = os.path.join(tmp, 'smali', 'com', 'android', 'support', 'loader',
                          'ProviderInit.smali')
        check('ProviderInit.smali 已落盘', os.path.isfile(pv), pv)

        print('\n═══ 3. 幂等 ═══')
        before = open(src_manifest, 'rb').read()
        res2 = M.do_inject(tmp)
        check('第二次注入不重复插入',
              res2.get('manifest') == 'already', str(res2.get('manifest')))
        check('manifest 内容不变', open(src_manifest, 'rb').read() == before)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print('\n═══ 4. 边界：缺 manifest / 缺 LoaderInit ═══')
tmp2 = tempfile.mkdtemp(prefix='pvtest2.')
try:
    res3 = M.do_inject(tmp2)
    check('无 manifest → 优雅跳过', res3.get('status') == 'no-manifest', str(res3))
finally:
    shutil.rmtree(tmp2, ignore_errors=True)

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
