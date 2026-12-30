//! Workspace documentation synchronization and integrity checks (`doc_check_*`).

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    xtask::workspace_root().expect("workspace root must resolve")
}

fn collect_markdown_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![
        root.join("README.md"),
        root.join("CONTRIBUTING.md"),
        root.join("AGENTS.md"),
        root.join("CHANGELOG.md"),
    ];

    for dir in [root.join("docs"), root.join("crates")] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
                    files.push(path);
                } else if path.is_dir() {
                    let crate_readme = path.join("README.md");
                    if crate_readme.is_file() {
                        files.push(crate_readme);
                    }
                }
            }
        }
    }

    files.sort();
    files
}

fn extract_markdown_link_targets(content: &str) -> Vec<(usize, String)> {
    let mut targets = Vec::new();
    let mut in_fence = false;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let bytes = line.as_bytes();
        let mut i = 0;
        let mut in_code = false;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                in_code = !in_code;
                i += 1;
                continue;
            }
            if in_code {
                i += 1;
                continue;
            }
            if bytes[i] == b']' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                let start = i + 2;
                let mut depth = 1usize;
                let mut end = start;
                while end < bytes.len() && depth > 0 {
                    match bytes[end] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    if depth > 0 {
                        end += 1;
                    }
                }
                if depth == 0 && end > start {
                    let raw = line[start..end].trim();
                    let target = if let Some(inner) = raw.strip_prefix('<') {
                        inner.split('>').next().unwrap_or("")
                    } else {
                        raw.split_whitespace().next().unwrap_or("")
                    };
                    if !target.is_empty() {
                        targets.push((idx + 1, target.to_owned()));
                    }
                    i = end + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    targets
}

#[test]
fn doc_check_generated_sections_are_up_to_date() {
    let root = repo_root();
    let pending = xtask::compute_doc_updates(&root)
        .expect("computing generated documentation sections must succeed");
    let drifted: Vec<&str> = pending
        .iter()
        .filter_map(|item| item.updated.is_some().then_some(item.rel_path))
        .collect();

    assert!(
        drifted.is_empty(),
        "generated documentation sections drifted in: {drifted:?}\nRun `cargo xtask update-docs` to refresh."
    );
}

#[test]
fn doc_check_diagnose_readme_help_matches_cli() {
    let path = repo_root().join("crates/diagnose/README.md");
    let content = fs::read_to_string(&path)
        .expect("crates/diagnose/README.md must exist")
        .replace("\r\n", "\n");

    let (_, documented, _) = xtask::split_help_block(&content)
        .expect("crates/diagnose/README.md must contain a single generated help block");

    assert_eq!(
        documented,
        enablebanking_diagnose::usage_text(),
        "crates/diagnose/README.md Command Reference drifted; run `cargo xtask update-docs`"
    );
}

#[test]
fn doc_check_markdown_relative_links_resolve() {
    let root = repo_root();
    let files = collect_markdown_files(&root);
    assert!(
        files.len() >= 11,
        "expected at least 11 markdown files in workspace, found {}",
        files.len()
    );

    let mut broken = Vec::new();
    for md_path in files {
        let content = fs::read_to_string(&md_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", md_path.display()));
        let base_dir = md_path
            .parent()
            .expect("markdown file must have parent dir");

        for (line_no, target) in extract_markdown_link_targets(&content) {
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            let path_only = target.split('#').next().unwrap_or("");
            if path_only.is_empty() {
                continue;
            }
            let resolved = base_dir.join(path_only);
            if !resolved.exists() {
                broken.push(format!(
                    "{}:{line_no} -> '{target}' (missing {})",
                    md_path.display(),
                    resolved.display()
                ));
            }
        }
    }

    assert!(
        broken.is_empty(),
        "broken relative markdown links found:\n{}",
        broken.join("\n")
    );
}

#[test]
fn doc_check_all_public_modules_listed_in_lib_rs() {
    let path = repo_root().join("src/lib.rs");
    let content = fs::read_to_string(&path)
        .expect("src/lib.rs must exist")
        .replace("\r\n", "\n");

    let (_, module_map) = content
        .split_once("//! # Module Map")
        .expect("src/lib.rs crate docs must contain a `# Module Map` section");
    let module_map_block: String = module_map
        .lines()
        .take_while(|line| line.starts_with("//!") || line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    let mut missing = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub mod ")
            && let Some(mod_name) = rest.strip_suffix(';')
        {
            let needle = format!("[`{mod_name}`]");
            if !module_map_block.contains(&needle) {
                missing.push(mod_name.to_owned());
            }
        }
    }

    assert!(
        missing.is_empty(),
        "public modules missing from src/lib.rs `# Module Map`: {missing:?}"
    );
}

#[test]
fn doc_check_all_docs_guides_referenced_in_readme() {
    let root = repo_root();
    let readme = fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    let mut missing = Vec::new();

    for entry in fs::read_dir(root.join("docs")).expect("docs/ directory must exist") {
        let path = entry.expect("dir entry").path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("valid utf8 filename");
            let expected_link = format!("(docs/{file_name})");
            if !readme.contains(&expected_link) {
                missing.push(expected_link);
            }
        }
    }

    assert!(
        missing.is_empty(),
        "docs/ guides not linked in README.md: {missing:?}"
    );
}
