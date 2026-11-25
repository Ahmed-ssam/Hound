//! hound-bench — run, evaluate and replay HOUND-Bench manifests.
//!
//!   cargo run -p hound-bench --release -- run research/manifests/<name>.json
//!   cargo run -p hound-bench --release -- evaluate research/runs/<run-dir>
//!   cargo run -p hound-bench --release -- replay research/runs/<run-dir>

use std::path::PathBuf;

use hound_bench::{load_manifest, replay, repo_root, results_diff, run};

fn usage() -> ! {
    eprintln!("usage: hound-bench run <manifest.json> [--out <dir>] | evaluate <run-dir> | replay <run-dir>");
    std::process::exit(2)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = repo_root();
    let mut log = |s: String| println!("{s}");
    let path = |i: usize| -> PathBuf {
        let p = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| usage()));
        if p.is_absolute() {
            p
        } else {
            std::env::current_dir().unwrap_or_default().join(p)
        }
    };
    match args.first().map(String::as_str) {
        Some("run") => {
            let m = load_manifest(&path(1)).unwrap_or_else(|e| {
                eprintln!("invalid manifest: {e}");
                std::process::exit(2)
            });
            let out = args
                .iter()
                .position(|a| a == "--out")
                .map(|i| path(i + 1))
                .unwrap_or_else(|| root.join("research/runs"));
            println!("{} — {} ({} repeat(s))", m.id, m.description, m.repeats);
            match run(&m, &root, &out, &mut log).await {
                Ok(dir) => println!("wrote {}", dir.display()),
                Err(e) => {
                    eprintln!("run failed: {e}");
                    std::process::exit(1)
                }
            }
        }
        Some("evaluate") => match results_diff(&path(1)) {
            Ok(d) if d.is_empty() => {
                println!("results.json matches the metrics recomputed from raw.json")
            }
            Ok(d) => {
                for l in d.iter().take(20) {
                    eprintln!("  {l}");
                }
                eprintln!("results.json does NOT match raw.json (edited by hand, or a different evaluator version)");
                std::process::exit(1)
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2)
            }
        },
        Some("replay") => {
            match replay(&path(1), &root, &mut log).await {
                Ok(r) => {
                    println!("deterministic arms: {}", r.deterministic_arms.join(", "));
                    for (arm, d) in &r.ai_deltas {
                        println!("AI arm {arm} (not expected to match exactly):");
                        for (k, (a, b)) in d {
                            println!("  {k:<24} stored {a:.3}  replayed {b:.3}");
                        }
                    }
                    if r.reproduced() {
                        println!("REPRODUCED: every deterministic arm matched its stored raw output exactly");
                    } else {
                        for m in &r.mismatches {
                            eprintln!("MISMATCH {m}");
                        }
                        std::process::exit(1)
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(2)
                }
            }
        }
        _ => usage(),
    }
}
