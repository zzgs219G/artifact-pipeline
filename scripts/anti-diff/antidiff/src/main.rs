//! CLI：`antidiff --dir <解包目录>` 或 `antidiff --in <dex> --out <dex>`。
#![forbid(unsafe_code)]

use antidiff::{process_dex, Opts, Stats};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

type DirItem = (PathBuf, PathBuf, Stats, usize, usize);
type DirResults = Mutex<Vec<Option<Result<DirItem, String>>>>;

enum Action {
    Dir(PathBuf),
    Single { input: PathBuf, output: PathBuf },
}

struct Cli {
    action: Action,
    opts: Opts,
}

fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mut dir: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut opts = Opts {
        seed: 0,
        max_cond_flip: 3,
        enable_f: true,
        enable_d: true,
        enable_c0: true,
        enable_e: true,
    };
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let need = |i: usize| -> Result<String, String> {
            args.get(i + 1).cloned().ok_or_else(|| format!("参数 {arg} 缺少取值"))
        };
        match arg {
            "--dir" => { i += 1; dir = Some(PathBuf::from(need(i - 1)?)); }
            "--in" => { i += 1; input = Some(PathBuf::from(need(i - 1)?)); }
            "--out" => { i += 1; output = Some(PathBuf::from(need(i - 1)?)); }
            "--seed" => {
                i += 1;
                opts.seed = need(i - 1)?.parse().map_err(|_| "--seed 需要非负整数")?;
            }
            "--max-cond-flip" => {
                i += 1;
                opts.max_cond_flip = need(i - 1)?.parse().map_err(|_| "--max-cond-flip 需要整数")?;
            }
            "--no-f" => opts.enable_f = false,
            "--no-d" => opts.enable_d = false,
            "--no-c0" => opts.enable_c0 = false,
            "--no-e" => opts.enable_e = false,
            other => return Err(format!("未知参数: {other}")),
        }
        i += 1;
    }
    let action = match (dir, input, output) {
        (Some(d), None, None) => Action::Dir(d),
        (None, Some(i), Some(o)) => Action::Single { input: i, output: o },
        _ => return Err("用法: --dir <目录> 或 --in <dex> --out <dex>".into()),
    };
    Ok(Cli { action, opts })
}

fn dex_index(name: &str) -> Option<u32> {
    let mid = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if mid.is_empty() {
        Some(1)
    } else if mid.len() > 1 && mid.starts_with('0') {
        None
    } else {
        mid.parse::<u32>().ok().filter(|&v| v >= 2)
    }
}

fn list_root_dex(dir: &Path) -> Result<Vec<(u32, PathBuf)>, String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("读取目录 {} 失败: {e}", dir.display()))?;
    let mut out = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|e| format!("遍历目录 {} 失败: {e}", dir.display()))?;
        let p = ent.path();
        if !p.is_file() { continue; }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue };
        if let Some(idx) = dex_index(name) { out.push((idx, p)); }
    }
    out.sort_by_key(|(i, _)| *i);
    Ok(out)
}

fn print_stats_line(name: &str, st: &Stats, raw: usize, out: usize) {
    println!(
        "  {name}: {} 类 / {} 方法 C0={} D={} F={} E={} C+={} ({} → {} B)",
        st.classes, st.methods, st.c0, st.d, st.f, st.e, st.c, raw, out
    );
}

fn run_single(input: &Path, output: &Path, opts: &Opts) -> Result<(), String> {
    let raw = fs::read(input).map_err(|e| format!("读取 {} 失败: {e}", input.display()))?;
    let (out, st) = process_dex(&raw, opts).map_err(|e| format!("{}: {e}", input.display()))?;
    fs::write(output, &out).map_err(|e| format!("写入 {} 失败: {e}", output.display()))?;
    println!(
        "✅ {} → {}: {} 类 / {} 方法 C0={} D={} F={} E={} C+={} errors={} ({} → {} B)",
        input.display(), output.display(), st.classes, st.methods,
        st.c0, st.d, st.f, st.e, st.c, st.errors, raw.len(), out.len()
    );
    Ok(())
}

fn run_dir(dir: &Path, opts: &Opts) -> Result<(), String> {
    let t0 = Instant::now();
    if !dir.is_dir() { return Err(format!("不是目录: {}", dir.display())); }
    let files = list_root_dex(dir)?;
    let n = files.len();
    // 每个 dex 独立；用 2–4 个线程并行处理（每个线程最多读一份 dex 进内存）。
    // 先全部写 .tmp；任一失败清理所有 tmp → 原文件一字未动，供上层回落 Java。
    let jobs = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(1)
        .clamp(1, 4)
        .min(n.max(1));
    let next = AtomicUsize::new(0);
    let results: DirResults = Mutex::new((0..n).map(|_| None).collect());
    if n > 0 {
        std::thread::scope(|scope| {
            for _ in 0..jobs {
                let files = &files;
                let next = &next;
                let results = &results;
                scope.spawn(move || loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= files.len() { break; }
                    let p = &files[i].1;
                    let r = (|| -> Result<DirItem, String> {
                        let raw = fs::read(p)
                            .map_err(|e| format!("读取 {} 失败: {e}", p.display()))?;
                        let (out, st) = process_dex(&raw, opts)
                            .map_err(|e| format!("{}: {e}", p.display()))?;
                        let tmp = p.with_extension("dex.antidiff.tmp");
                        if let Err(e) = fs::write(&tmp, &out) {
                            let _ = fs::remove_file(&tmp);
                            return Err(format!("写入 {} 失败: {e}", tmp.display()));
                        }
                        Ok((p.clone(), tmp, st, raw.len(), out.len()))
                    })();
                    results.lock().unwrap()[i] = Some(r);
                });
            }
        });
    }
    let mut pending: Vec<DirItem> = Vec::with_capacity(n);
    let mut first_err: Option<String> = None;
    for (i, item) in results.into_inner().unwrap().into_iter().enumerate() {
        match item {
            Some(Ok(v)) => pending.push(v),
            Some(Err(e)) => {
                if first_err.is_none() { first_err = Some(e); }
            }
            None => {
                if first_err.is_none() {
                    first_err = Some(format!("{}: 内部错误：任务未执行",
                                             files[i].1.display()));
                }
            }
        }
    }
    if let Some(e) = first_err {
        for (_, tmp, _, _, _) in &pending { let _ = fs::remove_file(tmp); }
        return Err(e);
    }
    let mut total = Stats::default();
    for (p, tmp, st, raw_len, out_len) in pending {
        fs::rename(&tmp, &p)
            .map_err(|e| format!("替换 {} 失败: {e}", p.display()))?;
        total.classes += st.classes; total.methods += st.methods;
        total.c0 += st.c0; total.d += st.d; total.f += st.f;
        total.e += st.e; total.c += st.c; total.errors += st.errors;
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("?");
        print_stats_line(name, &st, raw_len, out_len);
    }
    println!(
        "✅ anti-diff(rust) 完成: 处理 {} 类 / {} 方法, C0={} D={} F={} E={} C+={} errors={} ({}ms)",
        total.classes, total.methods, total.c0, total.d, total.f, total.e, total.c, total.errors,
        t0.elapsed().as_millis()
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => { eprintln!("{e}"); std::process::exit(2); }
    };
    let r = match cli.action {
        Action::Dir(d) => run_dir(&d, &cli.opts),
        Action::Single { input, output } => run_single(&input, &output, &cli.opts),
    };
    if let Err(e) = r {
        eprintln!("❌ {e}");
        std::process::exit(1);
    }
}
