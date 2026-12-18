use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

fn manifest_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn take_ident(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn find_closing(s: &str, open: char, close: char, depth: &mut usize) -> Option<usize> {
    for (pos, ch) in s.char_indices() {
        if ch == open {
            *depth += 1;
        } else if ch == close {
            *depth -= 1;
            if *depth == 0 {
                return Some(pos);
            }
        }
    }
    None
}

fn try_consume_char_lit(source: &str, quote_pos: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if quote_pos + 1 >= bytes.len() || bytes[quote_pos] != b'\'' {
        return None;
    }
    let next = bytes[quote_pos + 1];
    if next == b'\\' {
        let mut j = quote_pos + 2;
        if j >= bytes.len() || bytes[j] == b'\n' {
            return None;
        }
        j += 1;
        while j < bytes.len() && bytes[j] != b'\n' {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        return None;
    }
    if next == b'\'' || next == b'\n' {
        return None;
    }
    let end = quote_pos + 1 + source[quote_pos + 1..].chars().next()?.len_utf8();
    (end < bytes.len() && bytes[end] == b'\'').then_some(end + 1)
}

fn strip_rust_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_ident_boundary = i == 0 || !is_ident_byte(bytes[i - 1]);

        // Raw string literals: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        if at_ident_boundary {
            let raw_start = if bytes[i] == b'r' {
                Some(i + 1)
            } else if i + 1 < bytes.len() && matches!(bytes[i], b'b' | b'c') && bytes[i + 1] == b'r'
            {
                Some(i + 2)
            } else {
                None
            };
            if let Some(mut j) = raw_start {
                let mut hashes = 0usize;
                while j < bytes.len() && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    j += 1;
                    while j < bytes.len() {
                        if bytes[j] == b'"'
                            && j + hashes < bytes.len()
                            && bytes[j + 1..=j + hashes].iter().all(|&b| b == b'#')
                        {
                            j += 1 + hashes;
                            break;
                        }
                        j += 1;
                    }
                    out.push_str("\"\"");
                    out.extend(source[i..j].bytes().filter(|&b| b == b'\n').map(|_| '\n'));
                    i = j;
                    continue;
                }
            }

            // Byte char literal: b'...'
            if bytes[i] == b'b'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'\''
                && let Some(end) = try_consume_char_lit(source, i + 1)
            {
                out.push_str("''");
                i = end;
                continue;
            }
        }

        // Char literal: '...' (distinguished from lifetimes like 'a)
        if bytes[i] == b'\''
            && let Some(end) = try_consume_char_lit(source, i)
        {
            out.push_str("''");
            i = end;
            continue;
        }

        // Normal string literals: "..." (blank interiors, preserve newlines)
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                i += 1;
                if bytes[i - 1] == b'"' {
                    break;
                }
            }
            out.push_str("\"\"");
            out.extend(
                source[start..i]
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .map(|_| '\n'),
            );
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
        } else {
            let ch = source[i..].chars().next().expect("valid utf8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn extract_prefix_refs(cleaned: &str, prefix: &str, out: &mut BTreeSet<String>) {
    let mut rest = cleaned;
    while let Some(idx) = rest.find(prefix) {
        let after = &rest[idx + prefix.len()..];
        let after_ws = after.trim_start();
        if let Some(braced) = after_ws.strip_prefix('{') {
            let mut depth = 1usize;
            let end = find_closing(braced, '{', '}', &mut depth).unwrap_or(braced.len());
            for part in braced[..end].split(',') {
                let ident = take_ident(part.trim());
                if !ident.is_empty() && ident != "self" {
                    out.insert(ident);
                }
            }
        } else {
            let ident = take_ident(after_ws);
            if !ident.is_empty() && ident != "self" {
                out.insert(ident);
            }
        }
        rest = after;
    }
}

fn extract_internal_module_refs(source: &str, is_submodule_file: bool) -> BTreeSet<String> {
    let cleaned = strip_rust_comments(source);
    let mut refs = BTreeSet::new();
    extract_prefix_refs(&cleaned, "crate::", &mut refs);
    extract_prefix_refs(
        &cleaned,
        if is_submodule_file {
            "super::super::"
        } else {
            "super::"
        },
        &mut refs,
    );
    refs
}

// Guards the strict one-way L0..L6 module DAG so lower layers never depend on upper layers.
#[test]
fn module_dag_is_strictly_one_way() {
    let src_dir = manifest_path("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

    let allowed: HashMap<&str, &[&str]> = HashMap::from([
        ("ir", &[][..]),
        ("store", &["ir"][..]),
        ("policy", &["ir", "store"][..]),
        ("ratchet", &["ir", "store"][..]),
        ("discover", &["ir", "policy", "store"][..]),
        ("parsers", &["ir", "parsers"][..]),
        ("osv", &["ir", "store"][..]),
        (
            "engine",
            &["ir", "policy", "ratchet", "discover", "parsers", "osv"][..],
        ),
        ("output", &["ir"][..]),
        ("cli", &["ir", "engine", "output"][..]),
    ]);

    for file in files {
        let rel = file.strip_prefix(&src_dir).expect("relative path");
        let comp_count = rel.components().count();
        let top = rel
            .components()
            .next()
            .expect("component")
            .as_os_str()
            .to_str()
            .expect("utf8")
            .trim_end_matches(".rs");
        if matches!(top, "lib" | "main") {
            continue;
        }
        let allowed_mods = allowed
            .get(top)
            .unwrap_or_else(|| panic!("unmapped module in DAG guard: {top}"));
        let content = fs::read_to_string(&file).expect("read source");
        for target in extract_internal_module_refs(&content, comp_count > 1) {
            assert!(
                allowed_mods.contains(&target.as_str()),
                "DAG violation: {} imports {target}, allowed: {allowed_mods:?}",
                rel.display()
            );
        }
    }
}

// Guards the private internal facade in src/lib.rs and enforces #![deny(dead_code, unused)].
#[test]
fn lib_rs_keeps_internal_modules_private() {
    let lib_rs = fs::read_to_string(manifest_path("src/lib.rs")).expect("read src/lib.rs");
    assert!(
        lib_rs.contains("#![deny(dead_code, unused)]"),
        "src/lib.rs must declare #![deny(dead_code, unused)]"
    );

    let mut pub_fns = BTreeSet::new();
    for (idx, line) in strip_rust_comments(&lib_rs).lines().enumerate() {
        let trimmed = line.trim();
        assert!(
            !trimmed.starts_with("pub mod ")
                && !trimmed.starts_with("pub(")
                && !trimmed.starts_with("pub use "),
            "src/lib.rs:{} must not expose or re-export internal modules: {trimmed}",
            idx + 1
        );
        if let Some(rest) = trimmed.strip_prefix("pub fn ") {
            pub_fns.insert(take_ident(rest));
        } else if trimmed.starts_with("pub ") {
            panic!(
                "src/lib.rs:{} has unauthorized public item: {trimmed}",
                idx + 1
            );
        }
    }

    let expected: BTreeSet<String> = ["active_rule_ids", "run"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(
        pub_fns, expected,
        "src/lib.rs must export only the minimal public facade functions"
    );
}

// Guards that zero inline #[cfg(test)] blocks exist inside src/.
#[test]
fn zero_inline_cfg_test_in_src() {
    let mut files = Vec::new();
    collect_rs_files(&manifest_path("src"), &mut files);
    for file in files {
        let content = fs::read_to_string(&file).expect("read source");
        assert!(
            !content.contains("#[cfg(test)]"),
            "inline #[cfg(test)] is forbidden in {}",
            file.display()
        );
    }
}

// Guards the 1:1 bijection between the Live Rule Table in docs/architecture.md and asept::active_rule_ids().
#[test]
fn live_rule_table_matches_active_rules_bijection() {
    let arch_md = fs::read_to_string(manifest_path("docs/architecture.md"))
        .expect("read docs/architecture.md");

    let mut in_table = false;
    let mut doc_rules = Vec::new();
    for line in arch_md.lines().map(str::trim) {
        if line == "## Live Rule Table" {
            in_table = true;
        } else if in_table && line.starts_with("## ") {
            break;
        } else if in_table
            && line.starts_with("| `D")
            && let Some(cell) = line.split('|').nth(1)
        {
            doc_rules.push(cell.trim().trim_matches('`').to_string());
        }
    }

    let code_rules: Vec<String> = asept::active_rule_ids()
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        doc_rules, code_rules,
        "docs/architecture.md Live Rule Table must match asept::active_rule_ids() 1:1"
    );
}

fn extract_fn_name(line: &str) -> Option<String> {
    let mut rest = line.trim_start();
    for kw in ["pub ", "async "] {
        if let Some(after) = rest.strip_prefix(kw) {
            rest = after.trim_start();
        }
    }
    let name = take_ident(rest.strip_prefix("fn ")?.trim_start());
    (!name.is_empty()).then_some(name)
}

fn extract_suite_tests(tests_dir: &Path) -> BTreeSet<String> {
    let mut files = Vec::new();
    collect_rs_files(tests_dir, &mut files);
    files.sort();

    let mut suite_tests = BTreeSet::new();
    for file in files {
        let content = fs::read_to_string(&file).expect("read test source");
        let mut pending_test = false;
        let mut pending_line = 0usize;
        let mut attr_bracket_depth = 0usize;

        for (idx, raw_line) in strip_rust_comments(&content).lines().enumerate() {
            let mut rest = raw_line.trim();
            if rest.is_empty() {
                continue;
            }
            if attr_bracket_depth > 0 {
                match find_closing(rest, '[', ']', &mut attr_bracket_depth) {
                    Some(end) => rest = rest[end + 1..].trim_start(),
                    None => continue,
                }
            }
            loop {
                rest = rest.trim_start();
                if rest.is_empty() {
                    break;
                }
                if let Some(after_hash) = rest.strip_prefix("#[") {
                    let mut depth = 1usize;
                    if let Some(close) = find_closing(after_hash, '[', ']', &mut depth) {
                        if after_hash[..close].trim() == "test" {
                            pending_test = true;
                            pending_line = idx + 1;
                        }
                        rest = &after_hash[close + 1..];
                        continue;
                    }
                    if after_hash.trim() == "test" {
                        pending_test = true;
                        pending_line = idx + 1;
                    }
                    attr_bracket_depth = depth;
                    break;
                }
                if pending_test {
                    let Some(name) = extract_fn_name(rest) else {
                        panic!(
                            "expected `fn <name>` after #[test] (line {pending_line}) at {}:{}: {rest}",
                            file.display(),
                            idx + 1
                        );
                    };
                    assert!(
                        suite_tests.insert(name.clone()),
                        "duplicate #[test] fn `{name}` at {}:{}",
                        file.display(),
                        idx + 1
                    );
                    pending_test = false;
                }
                break;
            }
        }
        assert!(
            !pending_test,
            "dangling #[test] attribute without following fn at {}:{}",
            file.display(),
            pending_line
        );
    }
    suite_tests
}

// Guards the 1:1 bijection between tests/testing.md and all #[test] functions across tests/**/*.rs.
#[test]
fn testing_md_matches_suite_tests_bijection() {
    let testing_md =
        fs::read_to_string(manifest_path("tests/testing.md")).expect("read tests/testing.md");

    let mut in_catalogue = false;
    let mut found_catalogue = false;
    let mut doc_tests = BTreeSet::new();
    for (idx, raw_line) in testing_md.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed == "## Test Catalogue" {
            in_catalogue = true;
            found_catalogue = true;
            continue;
        }
        if in_catalogue && trimmed.starts_with("## ") {
            break;
        }
        if !in_catalogue || !trimmed.starts_with('|') {
            continue;
        }
        let mut cells = trimmed.split('|').skip(1);
        let Some(first_cell) = cells.next() else {
            continue;
        };
        let second_cell = cells.next().map(str::trim).unwrap_or("");
        let cell = first_cell.trim();
        if cell == "Test" || (!cell.is_empty() && cell.chars().all(|c| matches!(c, '-' | ':'))) {
            continue;
        }
        let Some(name) = cell.strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            panic!(
                "non-backticked catalogue row in tests/testing.md:{}: {trimmed}",
                idx + 1
            );
        };
        assert!(
            !name.is_empty(),
            "empty backticked test name in tests/testing.md:{}",
            idx + 1
        );
        assert!(
            !second_cell.is_empty(),
            "empty proposition for `{name}` in tests/testing.md:{}",
            idx + 1
        );
        assert!(
            doc_tests.insert(name.to_string()),
            "duplicate test entry `{name}` in tests/testing.md:{}",
            idx + 1
        );
    }
    assert!(
        found_catalogue,
        "tests/testing.md must contain a `## Test Catalogue` section"
    );

    let suite_tests = extract_suite_tests(&manifest_path("tests"));
    let missing_from_testing_md: Vec<&String> = suite_tests.difference(&doc_tests).collect();
    let stale_in_testing_md: Vec<&String> = doc_tests.difference(&suite_tests).collect();
    assert!(
        missing_from_testing_md.is_empty() && stale_in_testing_md.is_empty(),
        "tests/testing.md must match #[test] functions in tests/**/*.rs 1:1\nmissing_from_testing_md: {missing_from_testing_md:?}\nstale_in_testing_md: {stale_in_testing_md:?}"
    );
}
