//! Deterministic seed corpus generator binary for CTQC `cargo-fuzz` targets.
//!
//! Usage:
//!   `cargo run --manifest-path fuzz/Cargo.toml --bin gen_seed_corpus [-- --out <DIR>]`

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use ctai_fuzz::seed_corpus::generate_all_seed_corpora;

fn parse_out_dir() -> Result<PathBuf, String> {
    let mut args = env::args().skip(1);
    let mut out_dir: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" | "-o" => {
                let val = args
                    .next()
                    .ok_or_else(|| String::from("missing path argument after --out"))?;
                out_dir = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: gen_seed_corpus [--out <CORPUS_ROOT>]\n\
                     Generates deterministic valid CTQC wire seeds under <CORPUS_ROOT>/<target>/.\n\
                     Defaults to <CARGO_MANIFEST_DIR>/corpus."
                );
                std::process::exit(0);
            }
            other => {
                return Err(format!("unrecognized argument: {other}"));
            }
        }
    }

    Ok(out_dir.unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus")))
}

fn main() -> ExitCode {
    let out_dir = match parse_out_dir() {
        Ok(dir) => dir,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    match generate_all_seed_corpora(&out_dir) {
        Ok(summary) => {
            println!("CTQC deterministic seed corpus written to {}", out_dir.display());
            println!("  total_files          = {}", summary.total_files);
            println!("  fuzz_envelope_parse  = {}", summary.envelope_parse_files);
            println!("  fuzz_keys_and_tlv    = {}", summary.keys_and_tlv_files);
            println!("  fuzz_session_channel = {}", summary.session_channel_files);
            println!("  fuzz_merkle_proof    = {}", summary.merkle_proof_files);
            println!("  fuzz_plan_and_mutate = {}", summary.plan_and_mutate_files);
            println!("  0x0102 StE 1KiB seed = {} B", summary.frodo_ste_1k_bytes);
            println!("  0x0201 StE 1KiB seed = {} B", summary.xwing_ste_1k_bytes);
            println!("  0x0102 receipt seed  = {} B", summary.frodo_receipt_bytes);
            println!("  0x0201 receipt seed  = {} B", summary.xwing_receipt_bytes);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("seed corpus generation failed: {err}");
            ExitCode::FAILURE
        }
    }
}
