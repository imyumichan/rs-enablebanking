//! Internal workspace maintenance and documentation automation CLI for `rs-enablebanking`.
//!
//! Run from the workspace root via the `.cargo/config.toml` alias:
//! `cargo xtask update-docs` / `cargo xtask check-docs`

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Task {
    UpdateDocs,
    CheckDocs,
    Help,
}

fn usage() -> &'static str {
    concat!(
        "Usage: cargo xtask <TASK>\n",
        "\n",
        "Tasks:\n",
        "  update-docs   Refresh all generated documentation sections from code\n",
        "  check-docs    Fail if any generated documentation section is out of date\n",
        "\n",
        "Options:\n",
        "  -h, --help    Show this help message",
    )
}

fn parse_task<I, S>(args: I) -> Result<Task, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let Some(cmd) = iter.next() else {
        return Err("missing task name".to_owned());
    };
    if let Some(extra) = iter.next() {
        return Err(format!("unexpected extra argument '{}'", extra.as_ref()));
    }

    match cmd.as_ref() {
        "update-docs" => Ok(Task::UpdateDocs),
        "check-docs" => Ok(Task::CheckDocs),
        "-h" | "--help" => Ok(Task::Help),
        other => Err(format!("unknown task '{other}'")),
    }
}

fn main() -> ExitCode {
    let task = match parse_task(std::env::args().skip(1)) {
        Ok(task) => task,
        Err(msg) => {
            eprintln!("error: {msg}\n\n{}", usage());
            return ExitCode::FAILURE;
        }
    };

    match task {
        Task::Help => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Task::UpdateDocs => {
            match xtask::workspace_root().and_then(|root| xtask::run_update_docs(&root)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Task::CheckDocs => {
            match xtask::workspace_root().and_then(|root| xtask::run_check_docs(&root)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_task_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_task(["update-docs"]), Ok(Task::UpdateDocs));
        assert_eq!(parse_task(["check-docs"]), Ok(Task::CheckDocs));
        assert_eq!(parse_task(["-h"]), Ok(Task::Help));
        assert_eq!(parse_task(["--help"]), Ok(Task::Help));

        assert!(parse_task(std::iter::empty::<&str>()).is_err());
        assert!(parse_task(["help"]).is_err());
        assert!(parse_task(["bogus"]).is_err());
        assert!(parse_task(["update-docs", "extra"]).is_err());
    }
}
