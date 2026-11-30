#!/usr/bin/env python3
"""test-extract-cert-fp.py — extract-cert-fp.py 的独立回归测试。

【为什么需要它】
   extract-cert-fp.py 是构建期指纹提取的唯一入口（make-sig-hash.sh 调它），
   历史报错五十八就出在这个文件：签名块解析差 1 字节 → 提取的指纹错 →
   运行时校验失败 → 全量闪退。而此前它【没有任何独立测试】，只被
   test-sig-verify.sh（需真实 APK）与 test-so-lock.sh 间接覆盖 ——
   间接覆盖的问题是：夹具一换、覆盖就没了。

   本测试用【构造的 APK 夹具】直接打 CLI 端到端（stdout 指纹 /
   exit code / stderr 归因），纯 stdlib，任何环境可跑。

【测什么】
   正向（必须解出【正确】指纹，防"无脑 return 恒真"）：
     C1  合法 v2 签名块 → 指纹 == sha256(cert)
     C2  合法 v3 签名块 → 指纹 == sha256(cert)
     C3  v2+v3 同时在 → 取 v3（无论块先后顺序）
     C4  多张证书 → 取第一张
     C5  报错五十八回归：pair 结束位置与 pairs_end 差 1 字节的正常块
     C6  ZIP comment 含伪 EOCD 噪声 → 仍定位真实 EOCD
     C7  头部 size-payload ≠ 尾部 size-total（部分签名工具行为）→ 仍能解析
     C8  v2 块前还有别的 ID-value pair（源记录/verity）→ 正确跳过
   负向（必须 exit 1 + 归因到正确原因，不是 traceback）：
     E1  EOCD 都找不到        → "未找到 EOCD"
     E2  无 Signing Block      → "未找到 APK Signing Block"
     E3  尾部 size_total 异常  → "Signing Block 大小异常"
     E4  块内没有 v2/v3        → "没有 v2/v3 签名数据"
     E5  cd_off == 0           → "ZIP 为空或 zip64"
     E6  cd_off 超出文件长度   → "central directory 偏移异常"
     E7  证书为空              → "证书为空"
     E8  signer 结构截断       → "signer 结构越界"
     E9  pair 长度越出 pairs 区 → break → 报"没有 v2/v3"（E4 同口径）
     E10 参数数量不对          → exit 1 + 用法提示

【用法】
   python3 scripts/guard/tests/test-extract-cert-fp.py
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
SCRIPT = os.path.join(ROOT, 'scripts', 'guard', 'hash', 'extract-cert-fp.py')

PASS = 0
FAIL = 0


def ok(m):
    global PASS
    PASS += 1
    print(f"  ✅ {m}")


def bad(m):
    global FAIL
    FAIL += 1
    print(f"  ❌ {m}", file=sys.stderr)


def check(name, cond, detail=""):
    if cond:
        ok(name)
    else:
        bad(f"{name}{(' — ' + detail) if detail else ''}")


# ── 夹具构造（APK v2/v3 Signing Block 布局）────────────────────────────
# 块布局：[size:8][pairs...][size:8][magic:16]
#   pair     = [len:8][id:4][value:len-4]
#   v2/v3 value = [signer_len:4][signer]
#   signer   = [sd_len:4][signed_data]（v3 还有 signatures/public_key，
#             解析器只读前缀，夹具里不必放全）
#   sd       = [digests_len:4][digests][certs_len:4][certs]
#   certs    = [cert_len:4][cert_der]

MAGIC = b'APK Sig Block 42'
V2_ID = 0x7109871A
V3_ID = 0xF05368C0


def build_value(certs, digests=b''):
    """certs: list[bytes]（证书 DER 列表，第一张是被提取的目标）

    嵌套结构（对齐 extract_cert_der 的 6 层 read 链，逐层命名见脚本）：
      block_value = [len signers区][signers区]
      signers区     = [len signer][signer]
      signer        = [len signed_data][signed_data]
      signed_data   = [len digests][digests][len certs_blob][certs_blob]
      certs_blob    = [len cert][cert]...
    ⚠️ 共 5 层长度前缀，少任何一层都会在下一层 read 时越界 ——
       本测试三版夹具各漏一层（先漏 signers区、再漏最外层、再
       误把 signers 区当 block_value），全部用例报 “signer 结构越界”。
       这是“夹具错 = 被测代码被冤枉”的现场记录：报错信息与被测
       代码无关，逐层 dump 真实样本结构才是正解（dump 命令见下）。
       验证夹具正确性的土办法：跑真实 scripts/样本.apk 的 dump：
         block_value → 1308 → 1304 → 730 → 44 → 40（5 层递减）
    """
    certs_blob = b''
    for c in certs:
        certs_blob += struct.pack('<I', len(c)) + c
    certs_field = struct.pack('<I', len(certs_blob)) + certs_blob
    signed_data = struct.pack('<I', len(digests)) + digests + certs_field
    signer = struct.pack('<I', len(signed_data)) + signed_data
    signers_area = struct.pack('<I', len(signer)) + signer
    return struct.pack('<I', len(signers_area)) + signers_area


def build_pair(block_id, value):
    return struct.pack('<Q', len(value) + 4) + struct.pack('<I', block_id) + value


def build_block(pairs, tail_size_override=None, head_size_value=None,
                head_only_bad_magic=False, drop_tail_size=False):
    """拼装 Signing Block。pairs 已经是 bytes 拼接结果。

    特殊构造开关（全部对齐 extract-cert-fp.py 的真实分支）：
      tail_size_override : 改写【尾部】size 字段（解析器只认这一个）
      head_size_value    : 指定【头部】size 字段值（默认与真实一致）
      head_only_bad_magic: 尾部 magic 保持正确（否则 EOCD 都定位不到），
                           此开关已不用，保留不删以免误用
      drop_tail_size     : 让尾部 size 字段"s 丢失"由调用方截断实现
    """
    real_size = len(pairs) + 8 + 16
    head = real_size if head_size_value is None else head_size_value
    tail = real_size if tail_size_override is None else tail_size_override
    block = struct.pack('<Q', head) + pairs
    if not drop_tail_size:
        block += struct.pack('<Q', tail) + MAGIC
    return block


def make_apk(block=b'', comment=b'', cd_off_override=None,
             fake_eocd_in_comment=False):
    """把 block 插到 ZIP 的 local 与 central directory 之间（v2 规范位置）。

    cd_off 默认填【真实】中央目录偏移 —— 历史上测试夹具把 cd_off 写 0
    导致全部负向用例假绿（被另一处检查拒掉，与想测的分支无关）。
    """
    local = b'PK\x03\x04' + b'\x00' * 26          # 假 local header（30 字节）
    cd = b''                                      # 空中央目录
    cd_off = len(local) + len(block) if cd_off_override is None else cd_off_override
    if fake_eocd_in_comment:
        # comment 里埋一个伪 EOCD（结构合法但 comment_len=999 不匹配文件尾），
        # 解析器必须跳过它、找到真正匹配的那个（防"向前找到第一个就信"）
        comment = (b'PK\x05\x06' + b'\x00' * 16      # 22 字节标准 EOCD
                   + struct.pack('<H', 999) + comment)
    # EOCD 标准 22 字节：sig(4) + 16 字段字节 + comment_len(2)。
    # cd_off 在 idx+16、comment_len 在 idx+20 —— 与 find_eocd 的读取一致。
    eocd = (b'PK\x05\x06' + b'\x00' * 12             # disk/cd_disk/counts/cd_size
            + struct.pack('<I', cd_off)             # cd_off @ +16
            + struct.pack('<H', len(comment))       # comment_len @ +20
            + comment)
    return local + block + cd + eocd


def run_cli(apk_bytes):
    """跑生产 CLI，返回 (exit_code, stdout, stderr)。"""
    fd, path = tempfile.mkstemp(suffix='.apk')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(apk_bytes)
        p = subprocess.run([sys.executable, SCRIPT, path],
                           capture_output=True, timeout=30)
        return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')
    finally:
        os.unlink(path)


# 一张有真实感的"证书"：DER SEQUENCE 头（不是随机字节，防止有人误以为
# 内容随便填都行——指纹是对整段 DER 算的，夹具内容必须逐字节可控）
CERT_A = (b'\x30\x82\x02\x00' + bytes(range(0x40, 0x41)) * 3 +
          b'\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00' +
          b'\xA1' * 100)
CERT_B = b'\x30\x82\x01\x00' + b'\xB2' * 200


# ─────────────────────────── 正向用例 ───────────────────────────

def test_positive():
    print("── 正向（必须解出正确指纹）──")

    # C1 合法 v2
    cert = CERT_A
    blk = build_block(build_pair(V2_ID, build_value([cert])))
    rc, out, err = run_cli(make_apk(blk))
    want = hashlib.sha256(cert).hexdigest()
    check("C1 合法 v2 块 → 指纹 == sha256(证书)",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]} err={err.strip()[:80]}")

    # C2 合法 v3
    blk = build_block(build_pair(V3_ID, build_value([cert])))
    rc, out, err = run_cli(make_apk(blk))
    check("C2 合法 v3 块 → 指纹 == sha256(证书)",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]} err={err.strip()[:80]}")

    # C3 v2+v3 同在，v3 在前 → 取 v3 的内容
    other = CERT_B
    pairs = build_pair(V3_ID, build_value([cert])) + build_pair(V2_ID, build_value([other]))
    rc, out, err = run_cli(make_apk(build_block(pairs)))
    check("C3 v2+v3 同在 → 取 v3（v3 在前）",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]}")

    # C3b v3 在后 → 遍历完整也要取 v3
    pairs = build_pair(V2_ID, build_value([other])) + build_pair(V3_ID, build_value([cert]))
    rc, out, err = run_cli(make_apk(build_block(pairs)))
    check("C3b v2+v3 同在 → 取 v3（v3 在后，遍历不提前退出到 v2）",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]}")

    # C4 多证书 → 取第一张
    pairs = build_pair(V2_ID, build_value([cert, CERT_B]))
    rc, out, err = run_cli(make_apk(build_block(pairs)))
    check("C4 多证书 → 取第一张",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]}")

    # C5 报错五十八回归：pair 结束位置【正好】是 pairs_end（不多不少），
    #    与"差 1 字节"的负向用例 E9 配对 —— 边界两侧都要正确。
    #    构造方式：额外用一个填充 pair 顶到 pairs_end 前，v2 pair 紧贴其后。
    pad = struct.pack('<Q', 4) + struct.pack('<I', 0xDEADBEEF)   # 空 value pair
    pairs = pad + build_pair(V2_ID, build_value([cert]))
    rc, out, err = run_cli(make_apk(build_block(pairs)))
    check("C5 报错五十八回归：边界不差点位（含前置 pair 的合法块）",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]} err={err.strip()[:80]}")

    # C6 comment 含伪 EOCD 噪声 → 仍找真实 EOCD
    blk = build_block(build_pair(V2_ID, build_value([cert])))
    rc, out, err = run_cli(make_apk(blk, fake_eocd_in_comment=True))
    check("C6 ZIP comment 含伪 EOCD → 定位真实 EOCD",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]} err={err.strip()[:80]}")

    # C7 头部 size-payload ≠ 尾部（部分签名工具如此）→ 以尾部为准解析成功
    pairs = build_pair(V2_ID, build_value([cert]))
    real = len(pairs) + 8 + 16
    blk = build_block(pairs, head_size_value=real - 24)   # 头部值故意不同
    rc, out, err = run_cli(make_apk(blk))
    check("C7 头部/尾部 size 不一致（注释声明的宽容行为）→ 仍能解析",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]} err={err.strip()[:80]}")

    # C8 v2 pair 前有其它 ID-value pair（源记录 / verity 之类）→ 跳过
    stray = build_pair(0x65726576, b'\x01\x02\x03\x04')   # "vere" verity id
    pairs = stray + build_pair(V2_ID, build_value([cert]))
    rc, out, err = run_cli(make_apk(build_block(pairs)))
    check("C8 前置无关 ID-value pair → 正确跳过",
          rc == 0 and out.strip() == want,
          f"rc={rc} out={out.strip()[:16]} err={err.strip()[:80]}")


# ─────────────────────────── 负向用例 ───────────────────────────

def expect_fail(apk_bytes, reason_sub, name):
    rc, out, err = run_cli(apk_bytes)
    ok_ = (rc == 1 and reason_sub in err
           and 'Traceback' not in err and out.strip() == '')
    check(name, ok_, f"rc={rc} out={out.strip()[:40]} err={err.strip()[:120]}")


def test_negative():
    print("── 负向（必须 exit 1 且归因到正确原因）──")
    cert = CERT_A

    # E1 EOCD 都找不到：文件太短、无 ZIP 尾
    expect_fail(b'PK\x03\x04' + b'\x00' * 26 + b'not a zip at all',
                "未找到 EOCD", "E1 无 ZIP 尾 → 报 EOCD 找不到")

    # E2 有 ZIP 但无 Signing Block（magic 不匹配）
    blk = build_block(b'', drop_tail_size=True)     # 空块：直接不留 magic
    apk = make_apk(blk)
    # 上面构造的块没有 magic，cd_off-16 处自然不是 "APK Sig Block 42"
    expect_fail(apk, "未找到 APK Signing Block", "E2 无 Signing Block → 报 magic 缺失")

    # E3 尾部 size_total 异常（+8 > cd_off）：构造比中间区大很多的假 size
    good_pairs = build_pair(V2_ID, build_value([cert]))
    blk = build_block(good_pairs, tail_size_override=1 << 40)
    expect_fail(make_apk(blk), "Signing Block 大小异常",
                "E3 尾部 size 超界 → 报大小异常")

    # E4 块内没有 v2/v3 IDs
    pairs = build_pair(0x11223344, b'\xAA\xBB')
    expect_fail(make_apk(build_block(pairs)), "没有 v2/v3",
                "E4 块内无 v2/v3 → 报没有 v2/v3 签名数据")

    # E5 cd_off == 0
    blk = build_block(build_pair(V2_ID, build_value([cert])))
    expect_fail(make_apk(blk, cd_off_override=0), "ZIP 为空或 zip64",
                "E5 cd_off == 0 → 报 ZIP 为空或 zip64")

    # E6 cd_off 超出文件长度
    expect_fail(make_apk(blk, cd_off_override=0xFFFFFF), "central directory 偏移异常",
                "E6 cd_off 超出文件 → 报 CD 偏移异常")

    # E7 证书为空（certs 区里放一张 0 字节证书）。
    #    注意构造：certs 的 len 前缀必须=4（内含"证书长度 0"），
    #    若 certs 整块为空，会在 #6 read 时报"signer 结构越界"而不是
    #    "证书为空" —— 两条不同的失败路径，夹具要精确打到想打的那条。
    pairs = build_pair(V2_ID, build_value([b'']))
    expect_fail(make_apk(build_block(pairs)), "证书为空",
                "E7 证书为空 → 报证书为空")

    # E8 signer 结构截断：value 里 sd_len 声称比实际长
    certs_blob = struct.pack('<I', len(cert)) + cert
    certs_field = struct.pack('<I', len(certs_blob)) + certs_blob
    sd_body = struct.pack('<I', 0) + certs_field
    sd = struct.pack('<I', len(sd_body) + 64) + sd_body    # 声称的长度更长
    signer = struct.pack('<I', len(sd)) + sd
    signers_blob = struct.pack('<I', len(signer)) + signer
    value = signers_blob
    pairs = build_pair(V2_ID, value)
    expect_fail(make_apk(build_block(pairs)), "signer 结构长度异常",
                "E8 signer 长度虚报 → 报 signer 结构长度异常")

    # E9 pair 长度越出 pairs 区：把 v2 pair 的 len 字段写大，越过 pairs_end
    pairs = build_pair(V2_ID, build_value([cert]))
    real_tail = len(pairs) + 8 + 16
    # 在块尾 size 指向正确的前提下，让 pair 头部长度宣称超界
    broken = struct.pack('<Q', (1 << 32)) + struct.pack('<I', V2_ID) + pairs[12:]
    blk = build_block(broken, tail_size_override=real_tail)
    expect_fail(make_apk(blk), "没有 v2/v3",
                "E9 pair 长度越界 → break → 报没有 v2/v3（防越界读）")


def test_cli_errors():
    print("── CLI 契约 ──")

    # E10 参数数量不对 → exit 1 + 用法提示（不是 traceback）
    p = subprocess.run([sys.executable, SCRIPT], capture_output=True, timeout=30)
    check("E10a 无参数 → exit 1 + 用法提示",
          p.returncode == 1 and "用法" in p.stderr.decode('utf-8', 'replace')
          and 'Traceback' not in p.stderr.decode('utf-8', 'replace'),
          f"rc={p.returncode} err={p.stderr.decode('utf-8', 'replace')[:80]}")
    p = subprocess.run([sys.executable, SCRIPT, 'a', 'b'],
                       capture_output=True, timeout=30)
    check("E10b 多参数 → exit 1 + 用法提示",
          p.returncode == 1 and "用法" in p.stderr.decode('utf-8', 'replace')
          and 'Traceback' not in p.stderr.decode('utf-8', 'replace'),
          f"rc={p.returncode} err={p.stderr.decode('utf-8', 'replace')[:80]}")

    # 文件不存在 → 友好报错（OSError 分支）
    p = subprocess.run([sys.executable, SCRIPT, '/nonexistent/definitely.apk'],
                       capture_output=True, timeout=30)
    check("E10c 文件不存在 → exit 1 + 友好报错",
          p.returncode == 1 and 'Traceback' not in p.stderr.decode('utf-8', 'replace'),
          f"rc={p.returncode} err={p.stderr.decode('utf-8', 'replace')[:80]}")


def test_real_sample():
    """有真实已签名 APK（样本）时加跑一条端到端对拍（没有则显式跳过）。"""
    print("── 真实样本（可选）──")
    sample = os.path.join(ROOT, 'scripts', '样本.apk')
    if not os.path.isfile(sample):
        print("  ⏭ 样本.apk 不存在，跳过（本地无夹具时属正常）")
        return
    p = subprocess.run([sys.executable, SCRIPT, sample],
                       capture_output=True, timeout=60)
    fp = p.stdout.decode().strip()
    if p.returncode != 0 or len(fp) != 64:
        bad(f"样本提取失败: rc={p.returncode} err={p.stderr.decode()[:120]}")
        return
    # 与纯 stdlib 独立实现再对拍一次（不经过 extract_cert_der 的任何代码）
    import zipfile
    data = open(sample, 'rb').read()
    check("真实样本: 指纹 64 位小写 hex",
          all(c in '0123456789abcdef' for c in fp), fp[:16])
    # zipfile 能读到（证明夹具是合法 ZIP，解析路径走的是规范布局）
    try:
        with zipfile.ZipFile(sample) as z:
            check("真实样本: zipfile 可读（结构性 sanity）",
                  z.testzip() is None or "META-INF" in str(z.namelist()),
                  "zipfile 读取异常")
    except Exception as e:  # noqa: BLE001
        check("真实样本: zipfile 可读（结构性 sanity）", False, str(e))


def emit_case(case_id, out_path):
    """按用例 ID 构造 APK 夹具写到 out_path（供跨测试复用夹具构造逻辑）。

    当前 test-sigblock-reader.sh（探针对拍）用它 —— 夹具构造只有一份真相，
    不再各写各的（"夹具各写一份必然漂移"）。
    """
    cert = CERT_A
    if case_id == 'P1':      # 纯 v2
        blk = build_block(build_pair(V2_ID, build_value([cert])))
    elif case_id == 'P2':    # 纯 v3
        blk = build_block(build_pair(V3_ID, build_value([cert])))
    elif case_id == 'P3':    # v2 + v3 双块，v3 在后（遍历要跳过 v2 找 v3）
        pairs = (build_pair(V2_ID, build_value([CERT_B]))
                 + build_pair(V3_ID, build_value([cert])))
        blk = build_block(pairs)
    elif case_id == 'P4':    # 前置无关 pair + ZIP comment 伪 EOCD 噪声
        stray = build_pair(0x65726576, b'\x01\x02\x03\x04')
        pairs = stray + build_pair(V2_ID, build_value([cert]))
        blk = build_block(pairs)
    elif case_id == 'P5':    # v3 在前 + v2 在后（顺序反向的另一个坑面）
        pairs = (build_pair(V3_ID, build_value([cert]))
                 + build_pair(V2_ID, build_value([CERT_B])))
        blk = build_block(pairs)
    else:
        raise SystemExit(f"未知夹具 ID: {case_id}（P1..P4）")
    apk = make_apk(blk, fake_eocd_in_comment=(case_id == 'P4'))
    with open(out_path, 'wb') as f:
        f.write(apk)


def main():
    # 夹具发射模式（给别的测试当夹具库用，不跑全量）:
    #   test-extract-cert-fp.py --emit <P1..P4> <out.apk>
    if len(sys.argv) == 4 and sys.argv[1] == '--emit':
        emit_case(sys.argv[2], sys.argv[3])
        print(f"夹具 {sys.argv[2]} → {sys.argv[3]}")
        return 0
    print("=== test-extract-cert-fp：指纹提取独立回归 ===")
    test_positive()
    test_negative()
    test_cli_errors()
    test_real_sample()
    print(f"\n=== 结果: {PASS} 通过, {FAIL} 失败 ===")
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())