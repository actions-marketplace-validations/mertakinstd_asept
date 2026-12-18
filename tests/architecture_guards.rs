use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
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
    let ch = source[quote_pos + 1..].chars().next()?;
    let end = quote_pos + 1 + ch.len_utf8();
    if end < bytes.len() && bytes[end] == b'\'' {
        Some(end + 1)
    } else {
        None
    }
}

fn push_newlines(out: &mut String, slice: &str) {
    for b in slice.bytes() {
        if b == b'\n' {
            out.push('\n');
        }
    }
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
            } else if i + 1 < bytes.len()
                && (bytes[i] == b'b' || bytes[i] == b'c')
                && bytes[i + 1] == b'r'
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
                    push_newlines(&mut out, &source[i..j]);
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
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str("\"\"");
            push_newlines(&mut out, &source[start..i]);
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
            let mut end = braced.len();
            for (pos, ch) in braced.char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = pos;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            for part in braced[..end].split(',') {
                let ident: String = part
                    .trim()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty() && ident != "self" {
                    out.insert(ident);
                }
            }
        } else {
            let ident: String = after_ws
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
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
    if !is_submodule_file {
        // In top-level src/<mod>.rs, `super::foo` targets sibling top-level module `crate::foo`.
        extract_prefix_refs(&cleaned, "super::", &mut refs);
    } else {
        // In nested src/<mod>/<submod>.rs, `super::super::foo` escapes to `crate::foo`.
        extract_prefix_refs(&cleaned, "super::super::", &mut refs);
    }
    refs
}

// Guards the strict one-way L0..L6 module DAG so lower layers never depend on upper layers.
#[test]
fn module_dag_is_strictly_one_way() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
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
        if top == "lib" || top == "main" {
            continue;
        }
        let allowed_mods = allowed
            .get(top)
            .unwrap_or_else(|| panic!("unmapped module in DAG guard: {top}"));
        let content = fs::read_to_string(&file).expect("read source");
        for target in extract_internal_module_refs(&content, comp_count > 1) {
            assert!(
                allowed_mods.contains(&target.as_str()),
                "DAG violation: {} imports {target}, allowed: {:?}",
                rel.display(),
                allowed_mods
            );
        }
    }
}

// Guards the private internal facade in src/lib.rs and enforces #![deny(dead_code, unused)].
#[test]
fn lib_rs_keeps_internal_modules_private() {
    let lib_rs = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
        .expect("read src/lib.rs");

    assert!(
        lib_rs.contains("#![deny(dead_code, unused)]"),
        "src/lib.rs must declare #![deny(dead_code, unused)]"
    );

    let cleaned = strip_rust_comments(&lib_rs);
    let mut pub_fns = BTreeSet::new();

    for (idx, line) in cleaned.lines().enumerate() {
        let trimmed = line.trim();
        assert!(
            !trimmed.starts_with("pub mod ")
                && !trimmed.starts_with("pub(")
                && !trimmed.starts_with("pub use "),
            "src/lib.rs:{} must not expose or re-export internal modules: {trimmed}",
            idx + 1
        );
        if let Some(rest) = trimmed.strip_prefix("pub fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            pub_fns.insert(name);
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
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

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
    let arch_md =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/architecture.md"))
            .expect("read docs/architecture.md");

    let mut in_table = false;
    let mut doc_rules = Vec::new();
    for line in arch_md.lines() {
        let trimmed = line.trim();
        if trimmed == "## Live Rule Table" {
            in_table = true;
            continue;
        }
        if in_table && trimmed.starts_with("## ") {
            break;
        }
        if in_table && trimmed.starts_with("| `D") {
            let cells: Vec<&str> = trimmed.split('|').collect();
            if let Some(cell) = cells.get(1) {
                let id = cell.trim().trim_matches('`');
                doc_rules.push(id.to_string());
            }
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
    if let Some(after_pub) = rest.strip_prefix("pub ") {
        rest = after_pub.trim_start();
    }
    if let Some(after_async) = rest.strip_prefix("async ") {
        rest = after_async.trim_start();
    }
    let after_fn = rest.strip_prefix("fn ")?.trim_start();
    let name: String = after_fn
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

fn extract_suite_tests(tests_dir: &Path) -> BTreeSet<String> {
    let mut files = Vec::new();
    collect_rs_files(tests_dir, &mut files);
    files.sort();

    let mut suite_tests = BTreeSet::new();
    for file in files {
        let content = fs::read_to_string(&file).expect("read test source");
        let cleaned = strip_rust_comments(&content);
        let mut pending_test = false;
        let mut pending_line = 0usize;
        let mut attr_bracket_depth = 0usize;

        for (idx, raw_line) in cleaned.lines().enumerate() {
            let mut rest = raw_line.trim();
            if rest.is_empty() {
                continue;
            }

            if attr_bracket_depth > 0 {
                let mut consumed_end = None;
                for (pos, ch) in rest.char_indices() {
                    match ch {
                        '[' => attr_bracket_depth += 1,
                        ']' => {
                            attr_bracket_depth -= 1;
                            if attr_bracket_depth == 0 {
                                consumed_end = Some(pos + 1);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                match consumed_end {
                    Some(end) => rest = rest[end..].trim_start(),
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
                    let mut close_pos = None;
                    for (pos, ch) in after_hash.char_indices() {
                        match ch {
                            '[' => depth += 1,
                            ']' => {
                                depth -= 1;
                                if depth == 0 {
                                    close_pos = Some(pos);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(close) = close_pos {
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
                    if let Some(name) = extract_fn_name(rest) {
                        assert!(
                            suite_tests.insert(name.clone()),
                            "duplicate #[test] fn `{name}` at {}:{}",
                            file.display(),
                            idx + 1
                        );
                        pending_test = false;
                        break;
                    }
                    panic!(
                        "expected `fn <name>` after #[test] (line {pending_line}) at {}:{}: {rest}",
                        file.display(),
                        idx + 1
                    );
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
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let testing_md =
        fs::read_to_string(manifest_dir.join("tests/testing.md")).expect("read tests/testing.md");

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
        let mut cells = trimmed.split('|');
        let _leading = cells.next();
        let Some(first_cell) = cells.next() else {
            continue;
        };
        let second_cell = cells.next().map(str::trim).unwrap_or("");
        let cell = first_cell.trim();
        if cell == "Test" || (!cell.is_empty() && cell.chars().all(|c| c == '-' || c == ':')) {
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

    let suite_tests = extract_suite_tests(&manifest_dir.join("tests"));

    let missing_from_testing_md: Vec<&String> = suite_tests.difference(&doc_tests).collect();
    let stale_in_testing_md: Vec<&String> = doc_tests.difference(&suite_tests).collect();

    assert!(
        missing_from_testing_md.is_empty() && stale_in_testing_md.is_empty(),
        "tests/testing.md must match #[test] functions in tests/**/*.rs 1:1\nmissing_from_testing_md: {missing_from_testing_md:?}\nstale_in_testing_md: {stale_in_testing_md:?}"
    );
}
