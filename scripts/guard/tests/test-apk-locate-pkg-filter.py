#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test-apk-locate-pkg-filter.py — 验证 sig_check.c 的「maps 定位 APK 必须校验包名」。

═══ 为什么必须有这个测试 ═══

2026-12-10 真机事故（囧次元 1.0.17）——同一份包，连续两次解锁，第二次读到别人的 APK：

    21:01:13  第1次解锁（App 启动）
              【成功】maps 直接定位到 APK (.../com.dskiow.cjsq.p1-.../base.apk)   ✅
    21:01:25  第2次解锁（快手 SDK 加载自己的 so，它带着 DT_NEEDED libnc.so）
              【成功】maps 直接定位到 APK (.../com.google.android.webview-.../base.apk) ❌
              【失败】可信路线(内联svc)也与基准不符,确认被重签
              【流程】【防线1·sig_check】延时退出线程启动: 随机延时后 abort

实测同一份包先后读到过 com.youdao.dict / com.google.android.webview /
com.azure.authenticator —— 都是第三方 SDK 映射进本进程的别人的 APK。

**这不只是兼容问题，是安全漏洞**：攻击者在自己进程里 mmap 任意一个用相同
证书签名的 APK，就能让校验读到「正确」的证书而放行。

═══ 判定规则 ═══

路径里必须出现 `/<自己的包名>-`。Android 安装目录命名固定：

    /data/app/~~<base64>/<包名>-<base64>/base.apk

⚠️ 不能裸 strstr(path, pkg)：包名可能互为前缀（com.p1 与 com.p10），
   必须同时要求左边 '/' 与右边 '-'。

═══ 本测试的性质（如实）═══

这是 C 侧 sig_apk_is_self 的 **Python 镜像**。能防「规则被改坏」，
不能防「C 实现写错」。真机判据 = 日志里 MAPS_OTHER 那行打出来的路径。
"""
import sys

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}  ({detail})')


def is_self(path, self_pkg):
    """复刻 sig_apk_is_self。1 = 是自己的/无法判定放行；0 = 别人的。"""
    if not self_pkg:
        return 1
    pl = len(self_pkg)
    q = 0
    while True:
        q = path.find(self_pkg, q)
        if q < 0:
            return 0
        # 左边必须是 '/'，右边必须是 '-'
        if q > 0 and path[q - 1] == '/' and q + pl < len(path) and path[q + pl] == '-':
            return 1
        q += 1


PKG = 'com.dskiow.cjsq.p1'
SELF = f'/data/app/~~_uOzcWA46ETAGkr9un7YiA==/{PKG}-PJWy6GE79jwEaLYZWR4XrA==/base.apk'
WEBVIEW = ('/data/app/~~zteL6l6c5d99UY5UcEyDdQ==/'
           'com.google.android.webview-i4ovHM9DoNzFiAZbFk96pQ==/base.apk')
YOUDAO = ('/data/app/~~J6zj7BAonmnSkp7ThXTrBA==/'
          'com.youdao.dict-NxY9MFQ_ZWXEylvx1YXy9g==/base.apk')
AZURE = ('/data/app/~~utBjp3POAJmOW2e9X6UpLg==/'
         'com.azure.authenticator-1HKFY6mdFn_jn_g7-psD1g==/base.apk')

print('═══ 1. 自己的 APK 必须放行 ═══')
check('自己的 base.apk', is_self(SELF, PKG) == 1, SELF)

print('\n═══ 2. 事故里实际读到的三个别人的 APK，必须全部拒绝 ═══')
for name, p in (('WebView', WEBVIEW), ('有道词典', YOUDAO), ('Azure', AZURE)):
    check(f'{name} 被拒绝', is_self(p, PKG) == 0, p)

print('\n═══ 3. 包名互为前缀不能误配 ═══')
p10 = f'/data/app/~~xx==/com.dskiow.cjsq.p10-abc==/base.apk'
check('p10 不被当成 p1', is_self(p10, PKG) == 0, p10)
check('反过来 p10 找 p10 能放行', is_self(p10, 'com.dskiow.cjsq.p10') == 1)
# 更短的包名是更长包名的前缀
short = 'com.demo'
longer = '/data/app/~~xx==/com.demo.plus-abc==/base.apk'
check('com.demo 不误配 com.demo.plus', is_self(longer, short) == 0, longer)

print('\n═══ 4. self_pkg 为空 → 退回旧行为（不过滤）═══')
check('空包名放行（宿主测试场景）', is_self(WEBVIEW, '') == 1)
check('None 包名放行', is_self(WEBVIEW, None) == 1)

print('\n═══ 5. 包名出现在路径中间但不是 <pkg>- 位置 ═══')
weird = f'/data/app/~~xx==/com.other-abc==/base.apk!classes/{PKG}.dex'
check('不在 <pkg>- 位置时不放行', is_self(weird, PKG) == 0, weird)

print('\n═══ 6. 真实 maps 快照：别人的行在前，必须跳过选自己的 ═══')
real_maps = [
    '7f00000000-7f00100000 r--p 00000000 fd:05 1 /system/fonts/NotoSansCJK.ttc',
    f'7c10000000-7c20000000 r--p 00000000 fd:05 2 {WEBVIEW}',
    '7f20000000-7f20100000 r--p 00000000 fd:05 3 /apex/com.android.art/lib64/libart.so',
    f'7c30000000-7c40000000 r--p 00000000 fd:05 4 {YOUDAO}',
    f'7c40000000-7c50000000 r--p 00000000 fd:05 5 {SELF}',
    '7f40000000-7f40100000 rw-p 00000000 00:00 0 [anon:dalvik-main space]',
]
picked = None
skipped = 0
for ln in real_maps:
    idx = ln.find('base.apk')
    if idx < 0:
        continue
    path = ln.split(' ')[-1]
    if not is_self(path, PKG):
        skipped += 1
        continue
    picked = path
    break
check('跳过了 2 个别人的 APK', skipped == 2, f'skipped={skipped}')
check('选中了自己的', picked == SELF, str(picked))

print('\n═══ 7. 只有别人的 APK（没有自己的）→ 一个都不选 ═══')
only_others = [
    f'7c10000000-7c20000000 r--p 00000000 fd:05 2 {WEBVIEW}',
    f'7c30000000-7c40000000 r--p 00000000 fd:05 4 {YOUDAO}',
]
got = None
for ln in only_others:
    path = ln.split(' ')[-1]
    if is_self(path, PKG):
        got = path
        break
check('没有自己的时候返回空（交给后续 so_dir 路）', got is None, str(got))

print('\n═══ 8. 第二道防线 sig_guard2 的 g2_locate_maps（独立实现，同款规则）═══')
# sig_guard2 是「零共享」的独立实现，包名来源是 dladdr 的 so 路径（不是 cmdline）。
# 反推规则与 sig_check 侧不同：从 so 路径反推，所以单独验一遍。

def g2_pkg_from_so_path(so_path):
    """复刻 g2_pkg_from_so_path：/data/app/~~x/<pkg>-<b64>/lib/abi/x.so → <pkg>。"""
    lib = so_path.find('/lib/')
    if lib <= 0:
        return None
    end = lib
    begin = end
    while begin > 0 and so_path[begin - 1] != '/':
        begin -= 1
    if begin == end:
        return None
    seg = so_path[begin:end]
    # 取【第一个】'-'：base64 段自身可能含 '-'
    dash = seg.find('-')
    if dash <= 0:
        return None
    return seg[:dash]


so_path = f'/data/app/~~nILoVqWzAhBWMKpUNwewoA==/{PKG}-phU5hA9vXvkYBC6fIWa63w==/lib/arm64/libnc.so'
p2 = g2_pkg_from_so_path(so_path)
check('从 so 路径反推出包名', p2 == PKG, str(p2))

# 两个 '-' 的真实路径（base64 内部含 '-'）
so2 = f'/data/app/~~NkkbnLrcrDpD3p5k--ss9A==/{PKG}-gp73njoN0DQBeCRr4vAVXg==/lib/arm64/libnc.so'
p3 = g2_pkg_from_so_path(so2)
check('两个 - 的路径也能正确反推', p3 == PKG, str(p3))

check('jar 内路径返回 None', g2_pkg_from_so_path('/x/dexJar.jar!/lib/arm64/libnc.so') is None)
check('无 /lib/ 返回 None', g2_pkg_from_so_path('/system/lib64/libc.so') is None)

# 反推出的包名用于过滤
check('g2 过滤拒绝 WebView', is_self(WEBVIEW, p2) == 0)
check('g2 过滤放行自己', is_self(SELF, p2) == 1)

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
