//! Binary entry point for `enablebanking-diagnose`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::io;
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    match enablebanking_diagnose::run_cli(&args, &mut stdout, &mut stderr).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = io::Write::write_all(&mut stderr, format!("error: {msg}\n").as_bytes());
            ExitCode::FAILURE
        }
    }
}
