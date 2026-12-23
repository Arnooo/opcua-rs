//! `cargo run -p opcua-rs-codegen`: regenerate `crates/opcua-rs-types/src/generated/`.
//!
//! `cargo run -p opcua-rs-codegen -- nodeset <file.xml> --out <dir> [--require <dep.xml>]...
//! [--search <dir>]... [--no-fmt]`: generate Rust types and NodeId constants for the DataTypes
//! of a UANodeSet file (and of the models it requires).

use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: opcua-rs-codegen\n       opcua-rs-codegen nodeset <file.xml> --out <dir> [--require <dep.xml>]... [--search <dir>]... [--no-fmt]"
    );
    ExitCode::FAILURE
}

fn nodeset(args: &[String]) -> ExitCode {
    let mut opts = opcua_rs_codegen::NodesetOptions::default();
    let mut out = None;
    let mut fmt = true;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out = it.next().map(PathBuf::from),
            "--require" => match it.next() {
                Some(p) => opts.requires.push(PathBuf::from(p)),
                None => return usage(),
            },
            "--search" => match it.next() {
                Some(p) => opts.search_dirs.push(PathBuf::from(p)),
                None => return usage(),
            },
            "--no-fmt" => fmt = false,
            f if !f.starts_with("--") && opts.file.as_os_str().is_empty() => opts.file = PathBuf::from(f),
            _ => return usage(),
        }
    }
    let Some(out) = out else { return usage() };
    if opts.file.as_os_str().is_empty() {
        return usage();
    }
    // the vendored companion nodesets are always searched
    let paths = opcua_rs_codegen::Paths::default();
    opts.search_dirs.push(paths.schemas.join("nodesets"));
    let rustfmt_dir = fmt.then_some(paths.rustfmt_config_dir);
    match opcua_rs_codegen::write_nodeset(&opts, &out, rustfmt_dir.as_deref()) {
        Ok(warnings) => {
            for w in &warnings {
                eprintln!("warning: {w}");
            }
            println!("generated {}", out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("opcua-rs-codegen: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {
            let paths = opcua_rs_codegen::Paths::default();
            match opcua_rs_codegen::write(&paths) {
                Ok(()) => {
                    println!("generated {}", paths.out_dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("opcua-rs-codegen: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("nodeset") => nodeset(args.get(1..).unwrap_or_default()),
        Some(_) => usage(),
    }
}
