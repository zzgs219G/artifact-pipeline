//! 端到端集成测试：真实最小 dex 夹具（476 B）+ 畸形输入不崩保证。
use antidiff::{process_dex, Opts};

const TINY: &[u8] = include_bytes!("fixtures/tiny.dex");

fn opts() -> Opts {
    Opts { seed: 0, max_cond_flip: 3, enable_f: true, enable_d: true, enable_c0: true, enable_e: true }
}

fn file_size(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[32], b[33], b[34], b[35]])
}

#[test]
fn tiny_dex_rewrite_valid_header_and_transforms() {
    let (out, st) = process_dex(TINY, &opts()).expect("tiny dex 应成功");
    assert_eq!(&out[0..8], b"dex\n035\0");
    assert_eq!(file_size(&out) as usize, out.len());
    assert!(out.len() >= 112);
    assert_eq!(st.errors, 0);
    assert!(st.classes >= 1 && st.methods >= 2);
    assert_eq!(st.f, 1, "shift 的 shl-int/lit8 应被 F 改写");
    assert!(st.c0 > 0, "C0 应生效");
    assert!(st.c > 0, "C+ 应生效");
    assert_ne!(out, TINY);
}

#[test]
fn no_d_no_e_is_idempotent() {
    let mut o = opts();
    o.enable_d = false;
    o.enable_e = false;
    let (a, st1) = process_dex(TINY, &o).expect("first pass");
    assert!(st1.f > 0 && st1.c0 > 0 && st1.c > 0);
    let (b, st2) = process_dex(&a, &o).expect("second pass");
    assert_eq!(st2.c0, 0);
    assert_eq!(st2.f, 0);
    assert_eq!(st2.c, 0);
    assert_eq!(a, b, "C0/F/C+ 应幂等（--no-d --no-e 第二次字节一致）");
}

#[test]
fn unsupported_dex_version_is_clean_error() {
    let mut v = TINY.to_vec();
    v[4..8].copy_from_slice(b"041\0");
    let e = process_dex(&v, &opts()).unwrap_err();
    assert!(e.message().contains("暂不支持") && e.message().contains("041"), "{e}");
}

#[test]
fn truncated_and_mutated_inputs_never_panic() {
    // 任意截断都必须是 Err（内部 panic 也会被 catch_unwind 转成 Err；绝不崩溃）
    for n in [0usize, 1, 4, 8, 16, 64, 111, 112, 200, 475] {
        let r = process_dex(&TINY[..n.min(TINY.len())], &opts());
        let e = r.expect_err("截断应拒绝");
        assert!(!e.message().contains("内部异常"), "截断 {n} B 不应靠 catch_unwind 兜底: {e}");
    }
    // 确定性伪随机改字节：不 panic；若碰巧仍能产出，则 header/file_size 必须自洽
    let mut state = 0x1234_5678u32;
    for _ in 0..200 {
        let mut v = TINY.to_vec();
        for _ in 0..3 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let idx = (state as usize) % v.len();
            v[idx] ^= (state >> 16) as u8;
        }
        if let Ok((out, _)) = process_dex(&v, &opts()) {
            assert_eq!(file_size(&out) as usize, out.len(), "若成功则 file_size 必须自洽");
            assert!(&out.starts_with(b"dex\n"));
        }
    }
}
