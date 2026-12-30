//! Workspace documentation synchronization, CLI snippet, anchor, and API symbol checks (`doc_check_*`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use rs_enablebanking::error::ErrorCode;

fn repo_root() -> PathBuf {
    xtask::workspace_root().expect("workspace root must resolve")
}

fn collect_markdown_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![
        root.join("README.md"),
        root.join("CONTRIBUTING.md"),
        root.join("AGENTS.md"),
        root.join("SECURITY.md"),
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

/// Compute GitHub-Flavored Markdown heading anchor slugs for `content`.
fn extract_heading_slugs(content: &str) -> BTreeSet<String> {
    let mut slugs = BTreeSet::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut in_fence = false;

    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !trimmed.starts_with('#') {
            continue;
        }
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if hashes == 0 || hashes > 6 {
            continue;
        }
        let rest = &trimmed[hashes..];
        if !rest.starts_with(' ') && !rest.starts_with('\t') {
            continue;
        }
        let heading = rest.trim().trim_end_matches('#').trim();
        let base = github_slugify(heading);
        if base.is_empty() {
            continue;
        }
        let seen = counts.entry(base.clone()).or_insert(0);
        let slug = if *seen == 0 {
            base
        } else {
            format!("{base}-{seen}")
        };
        *seen += 1;
        slugs.insert(slug);
    }

    slugs
}

fn github_slugify(heading: &str) -> String {
    let mut out = String::new();
    for ch in heading.chars() {
        if ch.is_alphanumeric() || ch == '-' || ch == '_' {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        } else if ch == ' ' {
            out.push('-');
        }
    }
    out
}

/// Minimal POSIX-like shell tokenizer for Markdown bash snippets.
fn split_shell_words(cmd: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\'
                && let Some(&next) = chars.peek()
                && matches!(next, '"' | '\\' | '$' | '`')
            {
                current.push(next);
                chars.next();
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '\'' => {
                    in_single = true;
                    has_token = true;
                }
                '"' => {
                    in_double = true;
                    has_token = true;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                        has_token = true;
                    }
                }
                c if c.is_whitespace() => {
                    if has_token {
                        words.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                }
                _ => {
                    current.push(ch);
                    has_token = true;
                }
            }
        }
    }

    if in_single || in_double {
        return Err(format!("unclosed quote in command: {cmd}"));
    }
    if has_token {
        words.push(current);
    }
    Ok(words)
}

/// Extract `enablebanking-diagnose` CLI invocations from `bash`/`sh` fenced code blocks.
fn extract_diagnose_cli_invocations(content: &str) -> Vec<(usize, Vec<String>)> {
    let mut results = Vec::new();
    let mut in_shell_fence = false;
    let mut continued = String::new();
    let mut cmd_start_line = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            let lang = trimmed.trim_start_matches('`').trim();
            if in_shell_fence {
                in_shell_fence = false;
                continued.clear();
            } else if matches!(lang, "bash" | "sh" | "shell" | "zsh") {
                in_shell_fence = true;
            }
            continue;
        }
        if !in_shell_fence {
            continue;
        }

        if continued.is_empty() {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            cmd_start_line = line_no;
        }

        if let Some(prefix) = trimmed.strip_suffix('\\') {
            continued.push_str(prefix.trim_end());
            continued.push(' ');
            continue;
        }

        continued.push_str(trimmed);
        let full_cmd = std::mem::take(&mut continued);

        if let Some(rest) = full_cmd
            .strip_prefix("cargo run -p enablebanking-diagnose -- ")
            .or_else(|| full_cmd.strip_prefix("./target/debug/enablebanking-diagnose "))
            .or_else(|| full_cmd.strip_prefix("enablebanking-diagnose "))
        {
            let words = split_shell_words(rest).unwrap_or_else(|e| {
                panic!("failed to tokenize CLI snippet at line {cmd_start_line}: {e}")
            });
            results.push((cmd_start_line, words));
        }
    }

    results
}

fn collect_rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rust_sources(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
}

/// Public Rust identifiers indexed across workspace `src/` trees so Markdown prose
/// `Type::member` references can be validated against real code.
struct WorkspacePublicSymbols {
    containers: BTreeSet<String>,
    members: BTreeSet<String>,
}

fn index_workspace_public_symbols(root: &Path) -> WorkspacePublicSymbols {
    let mut containers = BTreeSet::from([
        "rs_enablebanking".to_owned(),
        "mockserver".to_owned(),
        "enablebanking_diagnose".to_owned(),
        "xtask".to_owned(),
    ]);
    let mut members = BTreeSet::new();

    let mut rs_files = Vec::new();
    for src_dir in [
        root.join("src"),
        root.join("crates/mockserver/src"),
        root.join("crates/diagnose/src"),
        root.join("crates/xtask/src"),
    ] {
        collect_rust_sources(&src_dir, &mut rs_files);
    }

    for path in rs_files {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let mut in_pub_enum = false;
        let mut in_wire_enum = false;
        let mut brace_depth: usize = 0;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.starts_with("//") {
                continue;
            }

            if line.starts_with("define_wire_enum!") {
                in_wire_enum = true;
            }

            for kw in [
                "pub struct ",
                "pub enum ",
                "pub trait ",
                "pub mod ",
                "pub type ",
            ] {
                if let Some(rest) = line.strip_prefix(kw)
                    && let Some(ident) = leading_ident(rest)
                {
                    containers.insert(ident.to_owned());
                    members.insert(ident.to_owned());
                    if kw == "pub enum " {
                        in_pub_enum = true;
                        brace_depth = 0;
                    }
                }
            }

            for kw in [
                "pub fn ",
                "pub async fn ",
                "pub const fn ",
                "pub const ",
                "pub static ",
            ] {
                if let Some(rest) = line.strip_prefix(kw)
                    && let Some(ident) = leading_ident(rest)
                {
                    members.insert(ident.to_owned());
                }
            }

            if let Some(rest) = line.strip_prefix("pub ")
                && !rest.starts_with("fn ")
                && !rest.starts_with("async ")
                && !rest.starts_with("const ")
                && !rest.starts_with("static ")
                && !rest.starts_with("struct ")
                && !rest.starts_with("enum ")
                && !rest.starts_with("trait ")
                && !rest.starts_with("mod ")
                && !rest.starts_with("type ")
                && !rest.starts_with("use ")
                && !rest.starts_with('(')
                && let Some(ident) = leading_ident(rest)
                && rest[ident.len()..].trim_start().starts_with(':')
            {
                members.insert(ident.to_owned());
            }

            if in_pub_enum {
                let opens = line.chars().filter(|&c| c == '{').count();
                let closes = line.chars().filter(|&c| c == '}').count();
                if brace_depth == 1
                    && !line.starts_with('#')
                    && !line.starts_with('}')
                    && let Some(ident) = leading_ident(line)
                    && ident.chars().next().is_some_and(char::is_uppercase)
                {
                    members.insert(ident.to_owned());
                }
                brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
                if brace_depth == 0 && (opens > 0 || closes > 0) {
                    in_pub_enum = false;
                }
            }

            if in_wire_enum {
                if let Some(ident) = leading_ident(line)
                    && ident.chars().next().is_some_and(char::is_uppercase)
                    && line[ident.len()..].trim_start().starts_with("=>")
                {
                    members.insert(ident.to_owned());
                }
                if line == "}" && !in_pub_enum {
                    in_wire_enum = false;
                }
            }
        }
    }

    for synth in [
        "Unknown",
        "as_str",
        "ALL_KNOWN_WIRE_VALUES",
        "default",
        "clone",
        "from_str",
    ] {
        members.insert(synth.to_owned());
    }

    WorkspacePublicSymbols {
        containers,
        members,
    }
}

fn leading_ident(s: &str) -> Option<&str> {
    let end = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    (end > 0).then_some(&s[..end])
}

/// Extract backticked qualified Rust path chains (`A::B` or `a::b::C`) from prose outside fences.
fn extract_qualified_rust_paths(content: &str) -> Vec<(usize, Vec<String>)> {
    let mut found = Vec::new();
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

        let mut rest = line;
        while let Some((_, after_open)) = rest.split_once('`') {
            let Some((code_span, after_close)) = after_open.split_once('`') else {
                break;
            };
            rest = after_close;

            let bytes = code_span.as_bytes();
            let mut pos = 0;
            while pos < bytes.len() {
                if bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_' {
                    let mut segments = Vec::new();
                    let mut cur = pos;
                    loop {
                        let seg_start = cur;
                        while cur < bytes.len()
                            && (bytes[cur].is_ascii_alphanumeric() || bytes[cur] == b'_')
                        {
                            cur += 1;
                        }
                        if cur == seg_start {
                            break;
                        }
                        segments.push(code_span[seg_start..cur].to_owned());
                        if cur + 2 < bytes.len() && bytes[cur] == b':' && bytes[cur + 1] == b':' {
                            cur += 2;
                        } else {
                            break;
                        }
                    }
                    if segments.len() >= 2 {
                        found.push((idx + 1, segments));
                    }
                    pos = cur.max(pos + 1);
                } else {
                    pos += 1;
                }
            }
        }
    }

    found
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
fn doc_check_error_classification_table_matches_runtime() {
    let mut seen = BTreeSet::new();
    let mut tier_counts: BTreeMap<u8, usize> = BTreeMap::new();
    for &code in ErrorCode::ALL_KNOWN_WIRE_VALUES {
        assert!(
            seen.insert(code),
            "duplicate ErrorCode wire value '{code}' in ErrorCode::ALL_KNOWN_WIRE_VALUES"
        );
        let priority = xtask::classify_error_code_priority(code);
        assert!(
            (1..=10).contains(&priority),
            "priority out of range for {code}: {priority}"
        );
        *tier_counts.entry(priority).or_insert(0) += 1;
    }

    let troubleshooting = fs::read_to_string(repo_root().join("docs/troubleshooting.md"))
        .expect("docs/troubleshooting.md must exist");

    for &code in ErrorCode::ALL_KNOWN_WIRE_VALUES {
        let priority = xtask::classify_error_code_priority(code);
        if priority < 10 {
            let row_prefix = format!("| {priority} |");
            let row = troubleshooting
                .lines()
                .find(|l| l.starts_with(&row_prefix))
                .unwrap_or_else(|| panic!("missing priority {priority} row in troubleshooting.md"));
            assert!(
                row.contains(&format!("`{code}`")),
                "ErrorCode `{code}` (runtime priority {priority}) missing from troubleshooting.md row: {row}"
            );
        }
    }

    let tier10_count = tier_counts.get(&10).copied().unwrap_or(0);
    assert!(
        troubleshooting.contains(&format!("({tier10_count} remaining `ErrorCode` variants")),
        "tier 10 remaining ErrorCode count ({tier10_count}) out of sync in docs/troubleshooting.md"
    );
}

#[test]
fn doc_check_markdown_relative_links_and_anchors_resolve() {
    let root = repo_root();
    let files = collect_markdown_files(&root);
    assert!(
        files.len() >= 11,
        "expected at least 11 markdown files in workspace, found {}",
        files.len()
    );

    let mut slug_cache: HashMap<PathBuf, BTreeSet<String>> = HashMap::new();
    for md_path in &files {
        let content = fs::read_to_string(md_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", md_path.display()));
        if let Ok(canon) = md_path.canonicalize() {
            slug_cache.insert(canon, extract_heading_slugs(&content));
        }
    }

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
            {
                continue;
            }

            let (path_part, anchor_part) = match target.split_once('#') {
                Some((p, a)) => (p, Some(a)),
                None => (target.as_str(), None),
            };

            let resolved = if path_part.is_empty() {
                md_path.clone()
            } else {
                base_dir.join(path_part)
            };

            if !resolved.exists() {
                broken.push(format!(
                    "{}:{line_no} -> '{target}' (missing {})",
                    md_path.display(),
                    resolved.display()
                ));
                continue;
            }

            if let Some(anchor) = anchor_part
                && !anchor.is_empty()
                && resolved.extension().and_then(|e| e.to_str()) == Some("md")
            {
                let canon = resolved
                    .canonicalize()
                    .expect("existing markdown file must canonicalize");
                let slugs = slug_cache.entry(canon).or_insert_with(|| {
                    let target_content = fs::read_to_string(&resolved).unwrap_or_default();
                    extract_heading_slugs(&target_content)
                });
                if !slugs.contains(anchor) {
                    broken.push(format!(
                        "{}:{line_no} -> '{target}' (missing heading anchor '#{anchor}' in {})",
                        md_path.display(),
                        resolved.display()
                    ));
                }
            }
        }
    }

    assert!(
        broken.is_empty(),
        "broken relative markdown links or heading anchors found:\n{}",
        broken.join("\n")
    );
}

#[test]
fn doc_check_cli_examples_parse_against_real_cli() {
    let root = repo_root();
    let files = collect_markdown_files(&root);
    let mut validated_count = 0usize;
    let mut failures = Vec::new();

    for md_path in files {
        let content = fs::read_to_string(&md_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", md_path.display()));
        for (line_no, argv) in extract_diagnose_cli_invocations(&content) {
            validated_count += 1;
            if let Err(err) = enablebanking_diagnose::validate_cli_args(&argv) {
                failures.push(format!(
                    "{}:{line_no} -> argv={argv:?} failed validation: {err}",
                    md_path.display()
                ));
            }
        }
    }

    assert!(
        validated_count >= 10,
        "expected at least 10 documented CLI invocations to validate, found {validated_count}"
    );
    assert!(
        failures.is_empty(),
        "documented enablebanking-diagnose CLI snippets failed real argument validation:\n{}",
        failures.join("\n")
    );
}

#[test]
fn doc_check_markdown_rust_symbols_exist_in_public_api() {
    let root = repo_root();
    let symbols = index_workspace_public_symbols(&root);
    let external_prefixes = [
        "std",
        "core",
        "fmt",
        "serde",
        "rust_decimal",
        "jiff",
        "reqwest",
        "redirect",
        "clippy",
        "tokio",
        "url",
        "zeroize",
    ];

    let mut verified_count = 0usize;
    let mut stale = Vec::new();

    for md_path in collect_markdown_files(&root) {
        let content = fs::read_to_string(&md_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", md_path.display()));
        for (line_no, segments) in extract_qualified_rust_paths(&content) {
            let first = &segments[0];
            if external_prefixes.contains(&first.as_str()) {
                continue;
            }
            let looks_like_type = first.chars().next().is_some_and(char::is_uppercase);
            let is_known_container = symbols.containers.contains(first);
            if !looks_like_type && !is_known_container {
                continue;
            }

            let full = segments.join("::");
            verified_count += 1;
            for container in &segments[..segments.len() - 1] {
                if !symbols.containers.contains(container) {
                    stale.push(format!(
                        "{}:{line_no} -> `{full}` (unknown workspace type/module `{container}`)",
                        md_path.display()
                    ));
                }
            }
            let leaf = &segments[segments.len() - 1];
            if !symbols.members.contains(leaf) {
                stale.push(format!(
                    "{}:{line_no} -> `{full}` (unknown public member/variant `{leaf}`)",
                    md_path.display()
                ));
            }
        }
    }

    assert!(
        verified_count >= 30,
        "expected at least 30 qualified workspace Rust symbols in Markdown docs, found {verified_count}"
    );
    assert!(
        stale.is_empty(),
        "stale or misspelled Rust API symbols referenced in Markdown documentation:\n{}",
        stale.join("\n")
    );
}

#[test]
fn doc_check_msrv_consistent_across_docs() {
    let root = repo_root();
    let meta = xtask::parse_cargo_metadata(&root).expect("Cargo.toml must parse");
    let msrv = &meta.rust_version;

    let readme = fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    assert!(
        readme.contains(&format!("MSRV: {msrv}")) && readme.contains(&format!("MSRV-{msrv}")),
        "README.md MSRV badge must match Cargo.toml rust-version = \"{msrv}\""
    );

    let contributing =
        fs::read_to_string(root.join("CONTRIBUTING.md")).expect("CONTRIBUTING.md must exist");
    assert!(
        contributing.contains(&format!("Rust {msrv}+")),
        "CONTRIBUTING.md prerequisites must match Cargo.toml rust-version = \"{msrv}\""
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

fn extract_unresolved_rustdoc_links(content: &str) -> Vec<(usize, String)> {
    let mut ref_defs = BTreeSet::new();
    let mut in_fence = false;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence
            && trimmed.starts_with('[')
            && let Some((label, _)) = trimmed.split_once("]:")
        {
            ref_defs.insert(label[1..].trim().to_ascii_lowercase());
        }
    }

    let mut found = Vec::new();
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
        let mut code_delim: usize = 0;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                let run = i - start;
                if code_delim == 0 {
                    code_delim = run;
                } else if run == code_delim {
                    code_delim = 0;
                }
                continue;
            }
            if code_delim > 0 {
                i += 1;
                continue;
            }

            if bytes[i] == b'[' && i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                let inner_start = i + 2;
                if let Some(rel_end) = line[inner_start..].find("`]") {
                    let close_bracket = inner_start + rel_end + 1;
                    let after = close_bracket + 1;
                    let next_byte = bytes.get(after).copied();
                    let label = &line[i + 1..close_bracket];
                    let is_resolved_link = matches!(next_byte, Some(b'(' | b'[' | b':'))
                        || ref_defs.contains(&label.trim().to_ascii_lowercase());
                    if !is_resolved_link {
                        found.push((idx + 1, line[i..=close_bracket].to_owned()));
                    }
                    i = after;
                    continue;
                }
            }
            i += 1;
        }
    }

    found
}

#[test]
fn doc_check_no_unresolved_rustdoc_links_in_markdown() {
    let root = repo_root();
    let mut unresolved = Vec::new();

    for md_path in collect_markdown_files(&root) {
        let content = fs::read_to_string(&md_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", md_path.display()));
        for (line_no, snippet) in extract_unresolved_rustdoc_links(&content) {
            unresolved.push(format!("{}:{line_no} -> {snippet}", md_path.display()));
        }
    }

    assert!(
        unresolved.is_empty(),
        "unresolved rustdoc-style links found in standalone Markdown files (use plain backticks or explicit Markdown link targets):\n{}",
        unresolved.join("\n")
    );
}
