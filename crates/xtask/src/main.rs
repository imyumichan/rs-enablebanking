//! Internal workspace maintenance and documentation automation CLI for `rs-enablebanking`.
//!
//! Run from the workspace root via the `.cargo/config.toml` alias:
//! `cargo xtask update-docs` / `cargo xtask check-docs` / `cargo xtask ci`

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::process::ExitCode;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Task {
    Ci,
    UpdateDocs,
    CheckDocs,
    CheckDocImpact { base: String, allow_skip: bool },
    CheckCommitSubject(String),
    Help,
}

fn usage() -> &'static str {
    concat!(
        "Usage: cargo xtask <TASK> [OPTIONS]\n",
        "\n",
        "Tasks:\n",
        "  ci                                  Run the full local CI and documentation verification suite\n",
        "  update-docs                         Refresh all generated documentation sections from code\n",
        "  check-docs                          Fail if any generated documentation section is out of date\n",
        "  check-doc-impact --base <ref>       Check whether public API / CLI / feature diffs updated mapped docs\n",
        "                   [--allow-skip]     Skip impact failure (e.g. when PR has `docs-not-needed` label)\n",
        "  check-commit-subject <subject>      Validate a PR title or commit subject uses Conventional Commits\n",
        "\n",
        "Options:\n",
        "  -h, --help                          Show this help message",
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

    match cmd.as_ref() {
        "ci" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected extra argument '{}'", extra.as_ref()));
            }
            Ok(Task::Ci)
        }
        "update-docs" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected extra argument '{}'", extra.as_ref()));
            }
            Ok(Task::UpdateDocs)
        }
        "check-docs" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected extra argument '{}'", extra.as_ref()));
            }
            Ok(Task::CheckDocs)
        }
        "check-doc-impact" => {
            let mut base: Option<String> = None;
            let mut allow_skip = false;
            while let Some(arg) = iter.next() {
                match arg.as_ref() {
                    "--base" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "missing value for --base".to_owned())?;
                        base = Some(val.as_ref().to_owned());
                    }
                    "--allow-skip" => allow_skip = true,
                    other => {
                        return Err(format!("unknown option for check-doc-impact: '{other}'"));
                    }
                }
            }
            let base = base.ok_or_else(|| "check-doc-impact requires --base <ref>".to_owned())?;
            Ok(Task::CheckDocImpact { base, allow_skip })
        }
        "check-commit-subject" => {
            let subject = iter
                .next()
                .ok_or_else(|| "check-commit-subject requires <subject>".to_owned())?;
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected extra argument '{}'", extra.as_ref()));
            }
            Ok(Task::CheckCommitSubject(subject.as_ref().to_owned()))
        }
        "-h" | "--help" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected extra argument '{}'", extra.as_ref()));
            }
            Ok(Task::Help)
        }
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
        Task::Ci => match xtask::workspace_root().and_then(|root| xtask::run_ci(&root)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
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
        Task::CheckDocImpact { base, allow_skip } => {
            match xtask::workspace_root()
                .and_then(|root| xtask::run_check_doc_impact(&root, &base, allow_skip))
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Task::CheckCommitSubject(subject) => {
            match xtask::validate_conventional_commit_subject(&subject) {
                Ok(()) => {
                    println!("valid Conventional Commit subject");
                    ExitCode::SUCCESS
                }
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
        assert_eq!(parse_task(["ci"]), Ok(Task::Ci));
        assert_eq!(parse_task(["update-docs"]), Ok(Task::UpdateDocs));
        assert_eq!(parse_task(["check-docs"]), Ok(Task::CheckDocs));
        assert_eq!(
            parse_task(["check-doc-impact", "--base", "origin/main"]),
            Ok(Task::CheckDocImpact {
                base: "origin/main".to_owned(),
                allow_skip: false,
            })
        );
        assert_eq!(
            parse_task(["check-doc-impact", "--base", "main", "--allow-skip"]),
            Ok(Task::CheckDocImpact {
                base: "main".to_owned(),
                allow_skip: true,
            })
        );
        assert_eq!(
            parse_task(["check-commit-subject", "feat(xtask): add validator"]),
            Ok(Task::CheckCommitSubject(
                "feat(xtask): add validator".to_owned()
            ))
        );
        assert_eq!(parse_task(["-h"]), Ok(Task::Help));
        assert_eq!(parse_task(["--help"]), Ok(Task::Help));

        assert!(parse_task(std::iter::empty::<&str>()).is_err());
        assert!(parse_task(["help"]).is_err());
        assert!(parse_task(["bogus"]).is_err());
        assert!(parse_task(["ci", "extra"]).is_err());
        assert!(parse_task(["update-docs", "extra"]).is_err());
        assert!(parse_task(["check-doc-impact"]).is_err());
        assert!(parse_task(["check-doc-impact", "--base"]).is_err());
        assert!(parse_task(["check-commit-subject"]).is_err());
    }
}
