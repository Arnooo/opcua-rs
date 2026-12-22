//! `cargo run -p opcua-rs-codegen`: regenerate `crates/opcua-rs-types/src/generated/`.

use std::process::ExitCode;

fn main() -> ExitCode {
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
