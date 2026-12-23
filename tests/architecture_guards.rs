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

fn take_ident(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

/// Module names after `crate::` and `super::` outside comments. A braced or renamed crate import
/// yields an empty or unknown name, so it fails the guard instead of hiding a dependency.
fn extract_internal_module_refs(source: &str, is_submodule_file: bool) -> BTreeSet<String> {
    let parent = if is_submodule_file {
        "super::super::"
    } else {
        "super::"
    };
    source
        .replace("use crate as ", "crate::")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| ["crate::", parent].map(|p| line.split(p).skip(1).map(take_ident)))
        .flatten()
        .collect()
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
    for (idx, line) in lib_rs.lines().enumerate() {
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

/// Test names from `cargo fmt` output, where `fn` directly follows a lone `#[test]` line.
fn extract_suite_tests(tests_dir: &Path) -> BTreeSet<String> {
    let mut files = Vec::new();
    collect_rs_files(tests_dir, &mut files);
    let mut suite_tests = BTreeSet::new();
    for file in files {
        let content = fs::read_to_string(&file).expect("read test source");
        for after in content.split("#[test]\n").skip(1) {
            let line = after.lines().next().unwrap_or_default();
            let name = line.strip_prefix("fn ").map(take_ident).unwrap_or_else(|| {
                panic!("expected `fn` after #[test] in {}: {line}", file.display())
            });
            suite_tests.insert(name);
        }
    }
    suite_tests
}

// Guards the 1:1 bijection between tests/testing.md and all #[test] functions across tests/**/*.rs.
#[test]
fn testing_md_matches_suite_tests_bijection() {
    let testing_md =
        fs::read_to_string(manifest_path("tests/testing.md")).expect("read tests/testing.md");

    let mut doc_tests = BTreeSet::new();
    for row in testing_md.lines().filter(|line| line.starts_with("| `")) {
        let mut cells = row.split('|').skip(1).map(str::trim);
        let name = cells.next().unwrap_or_default().trim_matches('`');
        assert!(
            cells.next().is_some_and(|text| !text.is_empty()),
            "empty proposition for `{name}` in tests/testing.md"
        );
        assert!(
            doc_tests.insert(name.to_string()),
            "duplicate test entry `{name}` in tests/testing.md"
        );
    }

    let suite_tests = extract_suite_tests(&manifest_path("tests"));
    let missing_from_testing_md: Vec<&String> = suite_tests.difference(&doc_tests).collect();
    let stale_in_testing_md: Vec<&String> = doc_tests.difference(&suite_tests).collect();
    assert!(
        missing_from_testing_md.is_empty() && stale_in_testing_md.is_empty(),
        "tests/testing.md must match #[test] functions in tests/**/*.rs 1:1\nmissing_from_testing_md: {missing_from_testing_md:?}\nstale_in_testing_md: {stale_in_testing_md:?}"
    );
}
