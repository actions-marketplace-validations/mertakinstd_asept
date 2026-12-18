use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const DEFAULT_MODIFIED: &str = "2026-01-01T00:00:00Z";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("asept-test-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    git(dir, &["init", "-q"]);
    git(dir, &["config", "user.email", "test@example.com"]);
    git(dir, &["config", "user.name", "Test"]);
}

fn write_repo_file(repo: &Path, rel: &str, content: &str) {
    let full = repo.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(full, content).expect("write file");
}

fn commit_all(repo: &Path) {
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", "fixture"]);
}

fn init_repo_at(dir: &Path, files: &[(&str, &str)]) {
    init_git_repo(dir);
    for &(rel, content) in files {
        write_repo_file(dir, rel, content);
    }
    commit_all(dir);
}

fn make_repo(prefix: &str, files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new(prefix);
    init_repo_at(dir.path(), files);
    dir
}

fn cargo_lock(pkgs: &[(&str, &str)]) -> String {
    let mut out = String::from("version = 3\n");
    for &(name, version) in pkgs {
        let _ = write!(
            out,
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        );
    }
    out
}

fn expire_layer1(cache_dir: &Path) {
    let qdir = cache_dir.join("queries");
    for entry in fs::read_dir(&qdir).expect("read queries dir") {
        let p = entry.expect("entry").path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            v["fetched_at_unix"] = json!(1000u64);
            fs::write(&p, serde_json::to_string(&v).unwrap()).unwrap();
        }
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    path: String,
    user_agent: Option<String>,
    body: String,
}

type PagedBatch = (Vec<(String, String)>, Option<String>);

#[derive(Default)]
struct MockOsvState {
    batch_map: HashMap<String, Vec<(String, String)>>,
    paged_map: HashMap<String, PagedBatch>,
    raw_querybatch_body: Option<String>,
    vulns: HashMap<String, Value>,
    fail_vulns_500: bool,
    requests: Vec<RecordedRequest>,
}

struct MockOsvServer {
    addr: String,
    state: Arc<Mutex<MockOsvState>>,
    fail_next_503: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockOsvServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock osv");
        let addr = format!("http://{}", listener.local_addr().expect("local addr"));
        let state = Arc::new(Mutex::new(MockOsvState::default()));
        let fail_next_503 = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let (state_bg, fail_bg, stop_bg) = (
            Arc::clone(&state),
            Arc::clone(&fail_next_503),
            Arc::clone(&stop),
        );
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = stream {
                    handle_conn(stream, &state_bg, &fail_bg);
                }
            }
        });

        Self {
            addr,
            state,
            fail_next_503,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> &str {
        &self.addr
    }

    fn add_pkg_vuln(
        &self,
        ecosystem: &str,
        name: &str,
        version: &str,
        id: &str,
        modified: &str,
        detail: Value,
    ) {
        let mut st = self.state.lock().expect("lock");
        st.batch_map
            .entry(format!("{ecosystem}|{name}|{version}"))
            .or_default()
            .push((id.to_string(), modified.to_string()));
        st.vulns.insert(id.to_string(), detail);
    }

    fn add_simple_vuln(&self, eco: &str, name: &str, ver: &str, id: &str, sev: &str) {
        self.add_pkg_vuln(
            eco,
            name,
            ver,
            id,
            DEFAULT_MODIFIED,
            json!({ "id": id, "modified": DEFAULT_MODIFIED, "summary": id, "database_specific": { "severity": sev } }),
        );
    }

    fn add_crate_vuln(&self, name: &str, ver: &str, id: &str, sev: &str) {
        self.add_simple_vuln("crates.io", name, ver, id, sev);
    }

    fn set_pkg_vulns(
        &self,
        ecosystem: &str,
        name: &str,
        version: &str,
        entries: Vec<(String, String)>,
        detail: Value,
    ) {
        let mut st = self.state.lock().expect("lock");
        if let Some((id, _)) = entries.first() {
            st.vulns.insert(id.clone(), detail);
        }
        st.batch_map
            .insert(format!("{ecosystem}|{name}|{version}"), entries);
    }

    fn add_commit_vuln(&self, commit: &str, id: &str, modified: &str, detail: Value) {
        let mut st = self.state.lock().expect("lock");
        st.batch_map
            .entry(format!("commit|{commit}"))
            .or_default()
            .push((id.to_string(), modified.to_string()));
        st.vulns.insert(id.to_string(), detail);
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("lock").requests.clone()
    }

    fn clear_requests(&self) {
        self.state.lock().expect("lock").requests.clear();
    }

    fn set_fail_next_503(&self, count: usize) {
        self.fail_next_503.store(count, Ordering::SeqCst);
    }

    fn set_fail_vulns_500(&self, fail: bool) {
        self.state.lock().expect("lock").fail_vulns_500 = fail;
    }

    fn set_raw_querybatch_body(&self, body: Option<&str>) {
        self.state.lock().expect("lock").raw_querybatch_body = body.map(str::to_owned);
    }

    fn add_paged_vulns(
        &self,
        pkg_key: &str,
        page_token: Option<&str>,
        entries: Vec<(String, String)>,
        next_page_token: Option<&str>,
        details: Vec<(String, Value)>,
    ) {
        let mut st = self.state.lock().expect("lock");
        let key = match page_token {
            Some(tok) => format!("{pkg_key}|page:{tok}"),
            None => pkg_key.to_string(),
        };
        st.paged_map
            .insert(key, (entries, next_page_token.map(String::from)));
        for (id, val) in details {
            st.vulns.insert(id, val);
        }
    }
}

impl Drop for MockOsvServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr.trim_start_matches("http://"));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(
    mut stream: TcpStream,
    state: &Arc<Mutex<MockOsvState>>,
    fail_503: &Arc<AtomicUsize>,
) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let (method, path) = (parts[0].to_string(), parts[1].to_string());

    let mut content_length = 0usize;
    let mut user_agent = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("user-agent") {
                user_agent = Some(v.trim().to_string());
            }
        }
    }

    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body_buf);
    }
    let body = String::from_utf8_lossy(&body_buf).to_string();

    state.lock().expect("lock").requests.push(RecordedRequest {
        path: path.clone(),
        user_agent,
        body: body.clone(),
    });

    let prev = fail_503.load(Ordering::SeqCst);
    if prev > 0
        && fail_503
            .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\nunavailable";
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    let raw_batch = (method == "POST" && path == "/v1/querybatch")
        .then(|| state.lock().expect("lock").raw_querybatch_body.clone())
        .flatten();
    let (status, resp_body) = if let Some(raw) = raw_batch {
        ("200 OK", raw)
    } else if method == "POST" && path == "/v1/querybatch" {
        let parsed: Value = serde_json::from_str(&body).unwrap_or(json!({}));
        let st = state.lock().expect("lock");
        let mut results = Vec::new();
        if let Some(queries) = parsed.get("queries").and_then(|q| q.as_array()) {
            for q in queries {
                let key = if let Some(commit) = q.get("commit").and_then(|c| c.as_str()) {
                    format!("commit|{commit}")
                } else {
                    let eco = q
                        .get("package")
                        .and_then(|p| p.get("ecosystem"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("");
                    let name = q
                        .get("package")
                        .and_then(|p| p.get("name"))
                        .and_then(|s| s.as_str())
                        .unwrap_or("");
                    let ver = q.get("version").and_then(|s| s.as_str()).unwrap_or("");
                    format!("{eco}|{name}|{ver}")
                };
                let paged_key = match q.get("page_token").and_then(|s| s.as_str()) {
                    Some(tok) => format!("{key}|page:{tok}"),
                    None => key.clone(),
                };
                if let Some((vulns, next_tok)) = st.paged_map.get(&paged_key) {
                    let arr: Vec<Value> = vulns
                        .iter()
                        .map(|(id, m)| json!({"id": id, "modified": m}))
                        .collect();
                    let mut obj = json!({"vulns": arr});
                    if let Some(nt) = next_tok {
                        obj["next_page_token"] = json!(nt);
                    }
                    results.push(obj);
                } else if let Some(vulns) = st.batch_map.get(&key) {
                    let arr: Vec<Value> = vulns
                        .iter()
                        .map(|(id, m)| json!({"id": id, "modified": m}))
                        .collect();
                    results.push(json!({"vulns": arr}));
                } else {
                    results.push(json!({}));
                }
            }
        }
        ("200 OK", json!({"results": results}).to_string())
    } else if method == "GET" && path.starts_with("/v1/vulns/") {
        let id = path.trim_start_matches("/v1/vulns/");
        let st = state.lock().expect("lock");
        if st.fail_vulns_500 {
            (
                "500 Internal Server Error",
                json!({"error": "injected"}).to_string(),
            )
        } else if let Some(v) = st.vulns.get(id) {
            ("200 OK", v.to_string())
        } else {
            ("404 Not Found", json!({"error": "not found"}).to_string())
        }
    } else {
        (
            "404 Not Found",
            json!({"error": "unknown route"}).to_string(),
        )
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn run_asept(args: &[&str], osv_url: &str, cache_dir: &Path) -> Output {
    run_asept_with_env(args, osv_url, cache_dir, &[])
}

fn check_json(target: &Path, server: &MockOsvServer, cache: &TempDir) -> Output {
    run_asept(
        &["check", target.to_str().unwrap(), "--json"],
        server.url(),
        cache.path(),
    )
}

fn run_env(
    args: &[&str],
    server: &MockOsvServer,
    cache: &TempDir,
    extra_env: &[(&str, &str)],
) -> Output {
    run_asept_with_env(args, server.url(), cache.path(), extra_env)
}

fn run_asept_with_env(
    args: &[&str],
    osv_url: &str,
    cache_dir: &Path,
    extra_env: &[(&str, &str)],
) -> Output {
    let default_state = cache_dir.join("_isolated_state");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_asept"));
    cmd.args(args)
        .env("ASEPT_OSV_URL", osv_url)
        .env("ASEPT_CACHE_DIR", cache_dir)
        .env("ASEPT_OSV_RETRY_MS", "1")
        .env("ASEPT_CONFIG", "")
        .env("ASEPT_STATE_DIR", &default_state)
        .env_remove("ASEPT_TODAY_UTC");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run asept")
}

fn parse_json_stdout(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json stdout: {e}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn first_repo_findings(out: &Output) -> Vec<Value> {
    parse_json_stdout(out)["repos"][0]["findings"]
        .as_array()
        .expect("findings")
        .clone()
}

fn assert_exit(out: Output, expected: i32) -> Output {
    assert_eq!(
        out.status.code(),
        Some(expected),
        "expected exit {expected}, got {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn check_findings(target: &Path, server: &MockOsvServer, cache: &TempDir, code: i32) -> Vec<Value> {
    first_repo_findings(&assert_exit(check_json(target, server, cache), code))
}

fn check_staged_findings(
    target: &Path,
    server: &MockOsvServer,
    cache: &TempDir,
    offline: bool,
    code: i32,
) -> Vec<Value> {
    let target_str = target.to_str().expect("utf8");
    let args: Vec<&str> = if offline {
        vec!["check", target_str, "--staged", "--offline", "--json"]
    } else {
        vec!["check", target_str, "--staged", "--json"]
    };
    first_repo_findings(&assert_exit(
        run_asept(&args, server.url(), cache.path()),
        code,
    ))
}

fn run_env_expect(
    args: &[&str],
    server: &MockOsvServer,
    cache: &TempDir,
    extra_env: &[(&str, &str)],
    code: i32,
) -> Output {
    assert_exit(run_env(args, server, cache, extra_env), code)
}

fn find_finding<'a>(findings: &'a [Value], rule: &str, pkg: &str) -> &'a Value {
    findings
        .iter()
        .find(|f| f["rule"] == rule && f["package"] == pkg)
        .unwrap_or_else(|| panic!("missing {rule} finding for `{pkg}` in {findings:?}"))
}

fn assert_d01(findings: &[Value], pkg: &str, scope: &str, status: &str) {
    assert!(
        findings.iter().any(|f| f["rule"] == "D01"
            && f["package"] == pkg
            && f["scope"] == scope
            && f["status"] == status),
        "expected D01({pkg}, scope={scope}, status={status}) in {findings:?}"
    );
}

fn assert_d03(findings: &[Value], advisory: &str) {
    assert!(
        findings
            .iter()
            .any(|f| f["rule"] == "D03" && f["advisory"] == advisory),
        "expected D03({advisory}) in {findings:?}"
    );
}

fn assert_d03_at(findings: &[Value], advisory: &str, manifest_path: &str) {
    assert!(
        findings.iter().any(|f| f["rule"] == "D03"
            && f["advisory"] == advisory
            && f["manifest_path"] == manifest_path),
        "expected D03({advisory}) on {manifest_path} in {findings:?}"
    );
}

fn assert_d04(findings: &[Value], pkg: &str) {
    assert!(
        findings.iter().any(|f| f["rule"] == "D04"
            && f["package"] == pkg
            && f["advisory"] == "non-standard-source"),
        "expected D04(non-standard-source, {pkg}) in {findings:?}"
    );
}

fn assert_d04_packages(findings: &[Value], expected: &[&str]) {
    let mut pkgs: Vec<&str> = Vec::new();
    for f in findings.iter().filter(|f| f["rule"] == "D04") {
        assert_eq!(
            f["advisory"], "non-standard-source",
            "expected D04 non-standard-source advisory in {findings:?}"
        );
        if let Some(pkg) = f["package"].as_str() {
            pkgs.push(pkg);
        }
    }
    pkgs.sort_unstable();
    assert_eq!(pkgs, expected, "unexpected D04 packages in {findings:?}");
}

fn assert_no_rule(findings: &[Value], rule: &str) {
    assert!(
        !findings.iter().any(|f| f["rule"] == rule),
        "expected no {rule} findings, got: {findings:?}"
    );
}

fn assert_no_pkg(findings: &[Value], pkg: &str) {
    assert!(
        !findings.iter().any(|f| f["package"] == pkg),
        "expected no findings for `{pkg}`, got: {findings:?}"
    );
}

fn assert_no_osv_query(server: &MockOsvServer, needle: &str) {
    for req in server.requests() {
        assert!(
            !req.body.contains(needle),
            "unexpected OSV query containing `{needle}`: {}",
            req.body
        );
    }
}

// Guards Rust parsing: D01 unsound/unmaintained advisories, D02 runtime/dev/build triage, workspace skip, D03 unlocked manifest, and D04 git source.
#[test]
fn rust_surface_d01_d02_d03_d04_and_workspace_skip() {
    let server = MockOsvServer::start();
    server.add_pkg_vuln(
        "crates.io",
        "rt-crate",
        "1.0.0",
        "RUSTSEC-2026-0001",
        DEFAULT_MODIFIED,
        json!({
            "id": "RUSTSEC-2026-0001",
            "modified": DEFAULT_MODIFIED,
            "summary": "Unsound memory access",
            "references": [
                {"type": "PACKAGE", "url": "https://crates.io/crates/rt-crate"},
                {"type": "ADVISORY", "url": "https://rustsec.org/advisories/RUSTSEC-2026-0001.html"}
            ],
            "affected": [{
                "database_specific": { "informational": "unsound" },
                "ranges": [{"events": [{"fixed": "1.0.1"}]}]
            }]
        }),
    );
    server.add_crate_vuln("dev-high", "0.2.0", "RUSTSEC-2026-0002", "HIGH");
    server.add_crate_vuln("dev-crit", "0.3.0", "RUSTSEC-2026-0003", "CRITICAL");
    server.add_pkg_vuln(
        "crates.io",
        "build-unmaint",
        "0.4.0",
        "RUSTSEC-2026-0004",
        DEFAULT_MODIFIED,
        json!({
            "id": "RUSTSEC-2026-0004",
            "modified": DEFAULT_MODIFIED,
            "summary": "Unmaintained build crate",
            "affected": [{"database_specific": { "informational": "unmaintained" }}]
        }),
    );

    let cache = TempDir::new("rust-cache");
    let repo = make_repo(
        "rust-repo",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\n[dependencies]\nrt-crate = \"1.0.0\"\ngit-crate = { git = \"https://example.com/git-crate.git\" }\n[dev-dependencies]\ndev-high = \"0.2.0\"\ndev-crit = \"0.3.0\"\n[build-dependencies]\nbuild-unmaint = \"0.4.0\"\n",
            ),
            (
                "Cargo.lock",
                &format!(
                    "{}\n[[package]]\nname = \"demo-app\"\nversion = \"0.1.0\"\ndependencies = [\"rt-crate\", \"git-crate\", \"dev-high\", \"dev-crit\", \"build-unmaint\"]\n\n[[package]]\nname = \"git-crate\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/git-crate.git#deadbeef\"\n",
                    cargo_lock(&[
                        ("rt-crate", "1.0.0"),
                        ("dev-high", "0.2.0"),
                        ("dev-crit", "0.3.0"),
                        ("build-unmaint", "0.4.0"),
                    ])
                ),
            ),
        ],
    );

    let findings = check_findings(repo.path(), &server, &cache, 1);
    assert_no_osv_query(&server, "demo-app");

    let rt = find_finding(&findings, "D01", "rt-crate");
    assert_eq!(
        (&rt["scope"], &rt["severity"], &rt["status"]),
        (&json!("runtime"), &json!("high"), &json!("blocking"))
    );
    assert_eq!(rt["fixed_version"], "1.0.1");
    assert_eq!(
        rt["url"],
        "https://rustsec.org/advisories/RUSTSEC-2026-0001.html"
    );

    for (pkg, scope, raw_sev, sev, status) in [
        ("dev-high", "dev", "high", "medium", "observe"),
        ("dev-crit", "dev", "critical", "high", "blocking"),
        ("build-unmaint", "build", "medium", "low", "observe"),
    ] {
        let f = find_finding(&findings, "D01", pkg);
        assert_eq!(
            (
                &f["scope"],
                &f["raw_severity"],
                &f["severity"],
                &f["status"]
            ),
            (&json!(scope), &json!(raw_sev), &json!(sev), &json!(status))
        );
    }

    let gc = find_finding(&findings, "D04", "git-crate");
    assert_eq!(
        (&gc["advisory"], &gc["status"]),
        (&json!("non-standard-source"), &json!("blocking"))
    );

    // Unlocked Cargo.toml -> D03 unlocked-manifest
    let unlocked = make_repo(
        "rust-unlocked",
        &[(
            "Cargo.toml",
            "[package]\nname = \"u\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\n",
        )],
    );
    let f2 = check_findings(unlocked.path(), &server, &cache, 1);
    assert!(f2.iter().any(|f| f["rule"] == "D03"
        && f["advisory"] == "unlocked-manifest"
        && f["status"] == "blocking"));
}

// Guards JS/TS parsing: scoped nested node_modules, runtime promotion over dev, link:true skip, D03 unlocked manifest, and D04 non-npmjs URL.
#[test]
fn js_surface_scoped_nested_dev_promotion_link_skip_d03_d04() {
    let server = MockOsvServer::start();
    server.add_simple_vuln("npm", "@scope/pkg", "2.0.0", "GHSA-0001-0001-0001", "HIGH");
    server.add_simple_vuln("npm", "dev-only", "1.0.0", "GHSA-0002-0002-0002", "HIGH");

    let cache = TempDir::new("js-cache");
    let repo = make_repo(
        "js-repo",
        &[
            (
                "package.json",
                r#"{"name":"web","version":"1.0.0","dependencies":{"@scope/pkg":"^2.0.0"},"devDependencies":{"dev-only":"^1.0.0"}}"#,
            ),
            (
                "package-lock.json",
                r#"{
  "name": "web", "lockfileVersion": 3,
  "packages": {
    "": { "name": "web", "version": "1.0.0" },
    "node_modules/local-link": { "version": "1.0.0", "link": true },
    "node_modules/@scope/pkg": { "version": "2.0.0", "dev": true, "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz" },
    "node_modules/a/node_modules/@scope/pkg": { "version": "2.0.0", "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz" },
    "node_modules/dev-only": { "version": "1.0.0", "dev": true, "resolved": "https://registry.npmjs.org/dev-only/-/dev-only-1.0.0.tgz" },
    "node_modules/custom-pkg": { "version": "1.2.3", "resolved": "https://evil.example/custom-pkg-1.2.3.tgz" }
  }
}"#,
            ),
        ],
    );

    let findings = check_findings(repo.path(), &server, &cache, 1);
    assert_no_osv_query(&server, "local-link");
    assert_d01(&findings, "@scope/pkg", "runtime", "blocking");

    let dev = find_finding(&findings, "D01", "dev-only");
    assert_eq!(
        (&dev["scope"], &dev["severity"], &dev["status"]),
        (&json!("dev"), &json!("medium"), &json!("observe"))
    );
    assert_d04(&findings, "custom-pkg");

    let unlocked = make_repo(
        "js-unlocked",
        &[(
            "package.json",
            r#"{"name":"u","dependencies":{"lodash":"^4.17.21"}}"#,
        )],
    );
    assert_d03(
        &check_findings(unlocked.path(), &server, &cache, 1),
        "unlocked-manifest",
    );

    // peerDependencies: non-standard URL -> D04 (runtime); peerDependencies-only package.json without lockfile -> 0 D03.
    let peer_url_repo = make_repo(
        "js-peer-url",
        &[(
            "package.json",
            r#"{"name":"peer-lib","peerDependencies":{"peer-git":"git+https://github.com/evil/peer.git","react":"^18.0.0"}}"#,
        )],
    );
    let peer_findings = check_findings(peer_url_repo.path(), &server, &cache, 1);
    assert_no_rule(&peer_findings, "D03");
    let peer_d04 = find_finding(&peer_findings, "D04", "peer-git");
    assert_eq!(peer_d04["scope"], json!("runtime"));
}

// Guards Python parsing: uv.lock runtime/dev/editable-skip, pinned requirements OSV, D03 unpinned/unlocked with zero network, and D04 git+ spec.
#[test]
fn python_surface_uv_lock_requirements_pyproject_and_zero_network_unpinned() {
    let server = MockOsvServer::start();
    server.add_simple_vuln("PyPI", "requests", "2.31.0", "GHSA-py-0001", "HIGH");
    server.add_simple_vuln("PyPI", "pytest", "8.0.0", "GHSA-py-0002", "HIGH");

    let cache = TempDir::new("py-cache");

    // 1. Unpinned requirements.txt + unlocked pyproject.toml must emit D03 with ZERO network calls.
    let unpinned_repo = make_repo(
        "py-unpinned",
        &[
            (
                "requirements.txt",
                "flask>=3.0\n# comment\ngit+https://example.com/pkg.git\n",
            ),
            (
                "pyproject.toml",
                "[project]\nname = \"app\"\ndependencies = [\"httpx>=0.27\"]\n",
            ),
        ],
    );
    let f0 = check_findings(unpinned_repo.path(), &server, &cache, 1);
    assert!(
        server.requests().is_empty(),
        "unpinned requirements.txt and unlocked pyproject.toml must make zero OSV requests"
    );
    assert_d03(&f0, "unpinned-spec");
    assert_d03(&f0, "unlocked-manifest");
    assert!(
        f0.iter()
            .any(|f| f["rule"] == "D04" && f["advisory"] == "non-standard-source")
    );

    // 2. uv.lock + pinned requirements-dev.txt
    let locked_repo = make_repo(
        "py-locked",
        &[
            (
                "uv.lock",
                "version = 1\n\n[[package]]\nname = \"my-app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\ndependencies = [{ name = \"requests\" }]\n[package.dev-dependencies]\ndev = [{ name = \"pytest\" }]\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            ),
            ("requirements-dev.txt", "pytest==8.0.0\n"),
        ],
    );
    let f1 = check_findings(locked_repo.path(), &server, &cache, 1);
    assert_no_osv_query(&server, "my-app");
    assert_d01(&f1, "requests", "runtime", "blocking");
    assert_d01(&f1, "pytest", "dev", "observe");
}

// Guards Go parsing: single-line, block, and parenthesized single-line require/replace (incl. indirect), D03 missing go.sum, and D04 non-local URL replace.
#[test]
fn go_surface_mod_require_missing_sum_and_url_replace() {
    let server = MockOsvServer::start();
    server.add_simple_vuln("Go", "golang.org/x/net", "v0.17.0", "GO-2026-0001", "HIGH");

    let cache = TempDir::new("go-cache");
    let repo = make_repo(
        "go-repo",
        &[
            (
                "go.mod",
                "module example.com/demo\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n\nrequire (\n\tgolang.org/x/net v0.17.0 // indirect\n)\n\nreplace github.com/pkg/errors => https://evil.example/errors v0.9.1\n",
            ),
            ("go.sum", "golang.org/x/net v0.17.0 h1:abc=\n"),
        ],
    );

    let findings = check_findings(repo.path(), &server, &cache, 1);
    assert!(findings.iter().any(|f| f["package"] == "golang.org/x/net"
        && f["rule"] == "D01"
        && f["status"] == "blocking"));
    assert!(
        findings
            .iter()
            .any(|f| f["rule"] == "D04" && f["advisory"] == "non-standard-source")
    );
    assert_no_rule(&findings, "D03");

    // Single-line parenthesized require ( ... ) and replace ( ... )
    let paren_repo = make_repo(
        "go-paren-repo",
        &[
            (
                "go.mod",
                "module example.com/p\nrequire ( example.com/a v1.0.0 )\nreplace ( example.com/a => https://evil.example/a v1.0.0 )\n",
            ),
            ("go.sum", "example.com/a v1.0.0 h1:abc=\n"),
        ],
    );
    let pj = parse_json_stdout(&assert_exit(
        check_json(paren_repo.path(), &server, &cache),
        1,
    ));
    assert_eq!(pj["repos"][0]["deps_scanned"], 1);
    assert_d04(
        pj["repos"][0]["findings"].as_array().unwrap(),
        "example.com/a",
    );

    // Missing go.sum -> D03 unlocked-manifest
    let nosum = make_repo(
        "go-nosum",
        &[(
            "go.mod",
            "module example.com/u\nrequire github.com/pkg/errors v0.9.1\n",
        )],
    );
    assert_d03(
        &check_findings(nosum.path(), &server, &cache, 1),
        "unlocked-manifest",
    );

    // Cross-module remote replace -> BOTH D04 AND OSV D01 on replacement target.
    server.add_simple_vuln(
        "Go",
        "github.com/evil/fork",
        "v1.2.3",
        "GO-2026-9901",
        "HIGH",
    );
    let cross_rep = make_repo(
        "go-cross-replace",
        &[
            (
                "go.mod",
                "module example.com/cross\nrequire example.com/old v1.0.0\nreplace example.com/old => github.com/evil/fork v1.2.3\n",
            ),
            ("go.sum", "github.com/evil/fork v1.2.3 h1:abc=\n"),
        ],
    );
    let cross_f = check_findings(cross_rep.path(), &server, &cache, 1);
    assert_d04(&cross_f, "example.com/old");
    assert_d01(&cross_f, "github.com/evil/fork", "runtime", "blocking");
    assert_no_rule(&cross_f, "D03");

    // Same-module version pin replace -> OSV scans new version with 0 D04 and 0 false D01 on old version.
    server.add_simple_vuln("Go", "example.com/pinned", "v1.0.0", "GO-2026-9902", "HIGH");
    server.add_simple_vuln("Go", "example.com/pinned", "v1.0.1", "GO-2026-9903", "HIGH");
    let pin_rep = make_repo(
        "go-pin-replace",
        &[
            (
                "go.mod",
                "module example.com/pin\nrequire example.com/pinned v1.0.0\nreplace example.com/pinned v1.0.0 => example.com/pinned v1.0.1\n",
            ),
            ("go.sum", "example.com/pinned v1.0.1 h1:abc=\n"),
        ],
    );
    let pin_f = check_findings(pin_rep.path(), &server, &cache, 1);
    assert_no_rule(&pin_f, "D04");
    assert_no_rule(&pin_f, "D03");
    assert_eq!(
        find_finding(&pin_f, "D01", "example.com/pinned")["advisory"],
        "GO-2026-9903"
    );
    assert!(!pin_f.iter().any(|f| f["advisory"] == "GO-2026-9902"));

    // Local filesystem replaces (./local, .., .) -> clean.
    let local_rep = make_repo(
        "go-local-replace",
        &[
            (
                "go.mod",
                "module example.com/loc\nrequire example.com/localmod v0.0.0\nreplace (\n\texample.com/localmod => ./local\n\texample.com/parent => ..\n\texample.com/self => .\n)\n",
            ),
            ("go.sum", "example.com/localmod v0.0.0 h1:abc=\n"),
        ],
    );
    assert_exit(check_json(local_rep.path(), &server, &cache), 0);
}

// Guards GitHub Actions parsing: D04 unpinned tag/docker, 40-hex SHA OSV commit query, local ./ skip, run:| block scalars, ${{ }} expressions, and duplicate uses: dedup.
#[test]
fn github_actions_surface_unpinned_tag_sha_osv_commit_and_local_skip() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let digest64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let server = MockOsvServer::start();
    server.add_commit_vuln(
        sha,
        "GHSA-act-0001",
        DEFAULT_MODIFIED,
        json!({
            "id": "GHSA-act-0001",
            "modified": DEFAULT_MODIFIED,
            "summary": "Compromised action commit",
            "database_specific": { "severity": "CRITICAL" }
        }),
    );

    let cache = TempDir::new("act-cache");
    let repo = make_repo(
        "act-repo",
        &[(
            ".github/workflows/ci.yml",
            &format!(
                "name: CI\non: push\nenv: {{ RUSTFLAGS: \"-D warnings\", uses: \"not/an-action@v1\" }}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo \"uses: fake/ignored@v1\"\n          uses: fake/also-ignored@v2\n      - uses: actions/checkout@v4 # mutable tag\n      - uses: actions/checkout@v4\n      - uses: \"actions/setup-node@{sha}\"\n      - uses: ./local-action\n      - uses: docker://alpine:3.19\n      - uses: docker://alpine@sha256:not64hex\n      - uses: docker://alpine@sha256:{digest64}\n      - uses: org/repo@${{{{ inputs.ref }}}}\n      - {{ \"uses\": \"evil/flow@v1\" }}\n      - \"uses\": \"evil/quoted@main\"\n      - uses:\n          evil/multi@v2\n  call:\n    uses: org/reusable/.github/workflows/ci.yml@main\n"
            ),
        )],
    );

    let findings = check_findings(repo.path(), &server, &cache, 1);

    assert_eq!(
        findings
            .iter()
            .filter(|f| f["rule"] == "D04"
                && f["advisory"] == "unpinned-action"
                && f["package"] == "actions/checkout"
                && f["scope"] == "ci"
                && f["status"] == "blocking")
            .count(),
        1
    );
    for pkg in [
        "docker://alpine:3.19",
        "docker://alpine@sha256:not64hex",
        "org/repo",
        "evil/flow",
        "evil/quoted",
        "evil/multi",
        "org/reusable",
    ] {
        assert!(
            findings.iter().any(|f| f["rule"] == "D04"
                && f["advisory"] == "unpinned-action"
                && f["package"] == pkg),
            "expected D04 unpinned-action for {pkg}, got {findings:?}"
        );
    }
    assert!(
        !findings
            .iter()
            .any(|f| f["rule"] == "D04" && f["package"] == "actions/setup-node")
    );
    let setup = find_finding(&findings, "D01", "actions/setup-node");
    assert_eq!(
        (&setup["advisory"], &setup["scope"], &setup["status"]),
        (&json!("GHSA-act-0001"), &json!("ci"), &json!("blocking"))
    );
    for skipped in [
        "local-action",
        "fake/",
        "not/an-action",
        &format!("docker://alpine@sha256:{digest64}"),
    ] {
        assert!(
            !findings
                .iter()
                .any(|f| f["package"].as_str().unwrap_or("").contains(skipped)),
            "unexpected finding for {skipped}: {findings:?}"
        );
    }
    assert_no_osv_query(&server, "inputs.ref");

    // YAML anchor/alias -> fail-closed D03 unparseable-lockfile.
    let alias_repo = make_repo(
        "act-alias",
        &[(
            ".github/workflows/alias.yml",
            "x: &a\n  uses: actions/checkout@v4\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - *a\n",
        )],
    );
    assert_d03(
        &check_findings(alias_repo.path(), &server, &cache, 1),
        "unparseable-lockfile",
    );

    // Malformed YAML -> fail-closed D03 unparseable-lockfile.
    let bad_repo = make_repo(
        "act-malformed",
        &[(".github/workflows/bad.yml", "jobs: [unclosed\n")],
    );
    assert_d03(
        &check_findings(bad_repo.path(), &server, &cache, 1),
        "unparseable-lockfile",
    );

    // Composite and Docker action.yml / action.yaml discovery + parsing (B4).
    let comp_repo = make_repo(
        "act-composite",
        &[
            (
                "action.yml",
                &format!(
                    "name: Composite\nruns:\n  using: composite\n  steps:\n    - uses: evil/composite@v1\n    - uses: actions/setup-node@{sha}\n    - uses: ./nested\n"
                ),
            ),
            (
                ".github/actions/docker-unpinned/action.yaml",
                "name: Docker\nruns:\n  using: docker\n  image: DOCKER://alpine:3.19\n",
            ),
            (
                ".github/actions/docker-ok/action.yml",
                &format!(
                    "name: DockerOk\nruns:\n  using: docker\n  image: docker://alpine@sha256:{digest64}\n"
                ),
            ),
            (
                ".github/actions/dockerfile-ok/action.yml",
                "name: Dockerfile\nruns:\n  using: docker\n  image: Dockerfile\n",
            ),
        ],
    );
    let comp_f = check_findings(comp_repo.path(), &server, &cache, 1);
    assert!(comp_f.iter().any(|f| f["rule"] == "D04"
        && f["package"] == "evil/composite"
        && f["manifest_path"] == "action.yml"));
    assert!(comp_f.iter().any(|f| f["rule"] == "D04"
        && f["package"] == "DOCKER://alpine:3.19"
        && f["manifest_path"] == ".github/actions/docker-unpinned/action.yaml"));
    assert_d01(&comp_f, "actions/setup-node", "ci", "blocking");
    assert!(!comp_f.iter().any(|f| {
        f["package"] == "Dockerfile"
            || f["package"]
                .as_str()
                .unwrap_or("")
                .contains(&format!("@sha256:{digest64}"))
    }));

    // Case-insensitive YAML keys in workflow and action.yml (`Jobs`/`Steps`/`Uses`/`Runs`/`Image`).
    let upper_repo = make_repo(
        "act-uppercase-keys",
        &[
            (
                ".github/workflows/upper.yml",
                "Jobs:\n  Build:\n    Steps:\n      - Uses: evil/upper-wf@v1\n",
            ),
            (
                "action.yml",
                "Runs:\n  Using: docker\n  Image: docker://alpine:3.19\n",
            ),
        ],
    );
    let upper_f = check_findings(upper_repo.path(), &server, &cache, 1);
    for pkg in ["evil/upper-wf", "docker://alpine:3.19"] {
        assert!(
            upper_f.iter().any(|f| f["rule"] == "D04"
                && f["advisory"] == "unpinned-action"
                && f["package"] == pkg),
            "expected D04 unpinned-action for {pkg}, got {upper_f:?}"
        );
    }

    #[cfg(unix)]
    {
        let sym_act = make_repo("act-sym", &[("real.yml", "name: x\n")]);
        std::os::unix::fs::symlink(
            sym_act.path().join("real.yml"),
            sym_act.path().join("action.yml"),
        )
        .unwrap();
        git(sym_act.path(), &["add", "action.yml"]);
        git(sym_act.path(), &["commit", "-m", "symlink action"]);
        let sf = check_findings(sym_act.path(), &server, &cache, 1);
        assert!(sf.iter().any(|f| f["rule"] == "D03"
            && f["advisory"] == "unparseable-lockfile"
            && f["ecosystem"] == "GitHub Actions"
            && f["manifest_path"] == "action.yml"));
    }

    // Non-mapping YAML root (scalar, quoted empty string, tagged empty, null, sequence) -> fail-closed D03.
    for (label, file_path, body) in [
        (
            "wf-scalar",
            ".github/workflows/scalar.yml",
            "just a scalar\n",
        ),
        ("wf-quoted-empty", ".github/workflows/qempty.yml", "\"\"\n"),
        ("wf-tagged-empty", ".github/workflows/tempty.yml", "!!str\n"),
        ("wf-null", ".github/workflows/null.yml", "null\n"),
        ("wf-seq", ".github/workflows/seq.yml", "- item\n"),
        ("act-scalar", "action.yml", "just a scalar\n"),
        ("act-quoted-empty", "action.yml", "\"\"\n"),
        ("act-seq", "action.yml", "- item\n"),
    ] {
        let bad_root = make_repo(&format!("act-root-{label}"), &[(file_path, body)]);
        let bf = check_findings(bad_root.path(), &server, &cache, 1);
        assert!(
            bf.iter().any(|f| f["rule"] == "D03"
                && f["advisory"] == "unparseable-lockfile"
                && f["ecosystem"] == "GitHub Actions"
                && f["manifest_path"] == file_path),
            "expected D03 unparseable-lockfile for {label}, got {bf:?}"
        );
    }

    // Empty, comment-only, and explicit empty YAML docs pass cleanly with 0 findings.
    let empty_docs = make_repo(
        "act-empty-docs",
        &[
            (".github/workflows/empty.yml", ""),
            (".github/workflows/comment.yml", "# comment only\n"),
            (".github/workflows/explicit-empty.yml", "---\n"),
            ("action.yml", "---\n"),
        ],
    );
    assert!(check_findings(empty_docs.path(), &server, &cache, 0).is_empty());
}

// Guards 2-layer OSV cache: User-Agent, warm 0-HTTP hit, Layer-1 TTL refresh with Layer-2 hit, modified change refetch, offline/unreachable stale-cache warning, uncached fail-closed exit 2, and 503 retry.
#[test]
fn osv_two_layer_cache_ttl_modified_offline_stale_and_retry() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("cached-crate", "1.0.0", "RUSTSEC-2026-9999", "HIGH");

    let cache = TempDir::new("osv-cache");
    let repo = make_repo(
        "osv-repo",
        &[("Cargo.lock", &cargo_lock(&[("cached-crate", "1.0.0")]))],
    );
    let repo_str = repo.path().to_str().unwrap();

    // Transient 503 retry on first two attempts, then succeeds on 3rd.
    server.set_fail_next_503(2);
    assert_exit(check_json(repo.path(), &server, &cache), 1);
    let reqs1 = server.requests();
    assert!(
        reqs1.len() >= 4,
        "expected 2 failed 503s + 1 batch + 1 detail, got {}",
        reqs1.len()
    );
    for r in &reqs1 {
        assert_eq!(
            r.user_agent.as_deref(),
            Some("asept/0.1.0 (+https://github.com/mertakinstd/asept)")
        );
    }

    // Warm cache hit -> 0 HTTP requests.
    server.clear_requests();
    assert_exit(check_json(repo.path(), &server, &cache), 1);
    assert!(
        server.requests().is_empty(),
        "warm cache must make 0 HTTP calls"
    );

    // Layer 1 TTL expiry + unchanged modified -> 1 batch call + 0 detail calls (Layer 2 hit).
    expire_layer1(cache.path());
    server.clear_requests();
    assert_exit(check_json(repo.path(), &server, &cache), 1);
    let reqs3 = server.requests();
    assert_eq!(
        reqs3.len(),
        1,
        "expected 1 batch + 0 detail calls, got {reqs3:?}"
    );
    assert_eq!(reqs3[0].path, "/v1/querybatch");

    // Changed modified -> 1 batch call + 1 detail call.
    expire_layer1(cache.path());
    server.set_pkg_vulns(
        "crates.io",
        "cached-crate",
        "1.0.0",
        vec![("RUSTSEC-2026-9999".into(), "2026-02-01T00:00:00Z".into())],
        json!({
            "id": "RUSTSEC-2026-9999",
            "modified": "2026-02-01T00:00:00Z",
            "summary": "Updated summary",
            "database_specific": { "severity": "HIGH" }
        }),
    );
    server.clear_requests();
    let f4 = check_findings(repo.path(), &server, &cache, 1);
    assert_eq!(
        server.requests().len(),
        2,
        "expected 1 batch + 1 detail call on modified change"
    );
    assert_eq!(f4[0]["summary"], "Updated summary");

    // --offline with stale cache -> evaluates with stale-cache warning on stderr AND JSON warnings[] (exit 1).
    expire_layer1(cache.path());
    server.clear_requests();
    let out5 = assert_exit(
        run_asept(
            &["check", repo_str, "--offline", "--json"],
            server.url(),
            cache.path(),
        ),
        1,
    );
    assert!(
        server.requests().is_empty(),
        "--offline must make zero HTTP calls"
    );
    assert!(String::from_utf8_lossy(&out5.stderr).contains("stale-cache"));
    let r5 = parse_json_stdout(&out5);
    assert_eq!(
        (
            &r5["repos"][0]["warnings"][0]["code"],
            &r5["repos"][0]["warnings"][0]["stale_count"]
        ),
        (&json!("stale-cache"), &json!(1))
    );

    // Unreachable server with stale cache -> evaluates with stale-cache warning (exit 1).
    let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_url = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);
    let out6 = assert_exit(
        run_asept(&["check", repo_str, "--json"], &dead_url, cache.path()),
        1,
    );
    assert!(String::from_utf8_lossy(&out6.stderr).contains("stale-cache"));
    assert_eq!(
        parse_json_stdout(&out6)["repos"][0]["warnings"][0]["code"],
        "stale-cache"
    );

    // Uncached package offline & unreachable -> fails closed exit 2.
    let empty_cache = TempDir::new("osv-empty-cache");
    assert_exit(
        run_asept(
            &["check", repo_str, "--offline"],
            server.url(),
            empty_cache.path(),
        ),
        2,
    );
    assert_exit(
        run_asept(&["check", repo_str], &dead_url, empty_cache.path()),
        2,
    );
}

// Guards CLI quiet exit 0, --json schema: 1, --staged fast path & tracked sibling resolution, fleet root skip_if_file/.aseptignore/target ignore, and exit 2 CLI/config errors.
#[test]
fn cli_modes_quiet_json_staged_fleet_ignores_and_errors() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("bad-crate", "1.0.0", "RUSTSEC-2026-1111", "HIGH");
    let cache = TempDir::new("cli-cache");

    // 1. Clean repo -> quiet exit 0 (empty stdout), and --json schema: 1.
    let clean = make_repo(
        "cli-clean",
        &[("Cargo.lock", &cargo_lock(&[("safe-crate", "1.0.0")]))],
    );
    let clean_str = clean.path().to_str().unwrap();

    let out_quiet = assert_exit(
        run_asept(&["check", clean_str], server.url(), cache.path()),
        0,
    );
    assert!(
        out_quiet.stdout.is_empty(),
        "clean human mode must have empty stdout"
    );

    let j = parse_json_stdout(&assert_exit(check_json(clean.path(), &server, &cache), 0));
    assert_eq!(
        (&j["schema"], &j["repos"][0]["deps_scanned"]),
        (&json!(1), &json!(1))
    );

    // 2. --staged fast path: staging non-dep README.md makes 0 HTTP calls and exits 0.
    server.clear_requests();
    write_repo_file(clean.path(), "README.md", "hello\n");
    git(clean.path(), &["add", "README.md"]);
    assert_exit(
        run_asept(
            &["check", clean_str, "--staged"],
            server.url(),
            cache.path(),
        ),
        0,
    );
    assert!(
        server.requests().is_empty(),
        "--staged with non-dep file must make 0 HTTP calls"
    );

    // 3. --staged with Cargo.toml staged while Cargo.lock is tracked -> no false D03 unlocked-manifest.
    write_repo_file(
        clean.path(),
        "Cargo.toml",
        "[package]\nname=\"app\"\nversion=\"0.1.0\"\n[dependencies]\nsafe-crate=\"1.0.0\"\n",
    );
    git(clean.path(), &["add", "Cargo.toml"]);
    assert!(check_staged_findings(clean.path(), &server, &cache, false, 0).is_empty());

    // 4. --fleet with fleet-root skip_if_file, .aseptignore, and ignored target/nested-repo.
    let fleet = TempDir::new("cli-fleet");
    fs::write(
        fleet.path().join(".asept.toml"),
        "skip_if_file = [\".skip-me\"]\n",
    )
    .unwrap();
    fs::write(
        fleet.path().join(".aseptignore"),
        "ignored-repo/**\nignored-repo\n",
    )
    .unwrap();
    let bad_lock = cargo_lock(&[("bad-crate", "1.0.0")]);
    init_repo_at(
        &fleet.path().join("alpha"),
        &[("Cargo.lock", &cargo_lock(&[("safe-crate", "1.0.0")]))],
    );
    init_repo_at(
        &fleet.path().join("beta-skipped"),
        &[(".skip-me", ""), ("Cargo.lock", &bad_lock)],
    );
    init_repo_at(
        &fleet.path().join("ignored-repo"),
        &[("Cargo.lock", &bad_lock)],
    );
    init_repo_at(
        &fleet.path().join("target/nested-repo"),
        &[("Cargo.lock", &bad_lock)],
    );

    let out_fleet = assert_exit(
        run_asept(
            &["check", fleet.path().to_str().unwrap(), "--fleet", "--json"],
            server.url(),
            cache.path(),
        ),
        0,
    );
    let fj = parse_json_stdout(&out_fleet);
    let repos = fj["repos"].as_array().unwrap();
    assert_eq!(
        repos.len(),
        1,
        "fleet should scan only alpha, got {repos:?}"
    );
    assert!(repos[0]["root"].as_str().unwrap().ends_with("alpha"));

    // 5. Invalid CLI & invalid .asept.toml -> exit 2.
    assert_exit(
        run_asept(&["check", "--unknown-flag"], server.url(), cache.path()),
        2,
    );
    let bad_cfg = make_repo("cli-bad-cfg", &[(".asept.toml", "unknown_key = true\n")]);
    assert_exit(
        run_asept(
            &["check", bad_cfg.path().to_str().unwrap()],
            server.url(),
            cache.path(),
        ),
        2,
    );
}

// Guards Cargo virtual workspace scope propagation ([workspace.dependencies], intra-workspace dev-deps, --staged root Cargo.lock) and member git dep dedup.
#[test]
fn cargo_virtual_workspace_scopes_and_staged_member_tomls() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("proptest", "1.0.0", "RUSTSEC-2026-3001", "HIGH");
    server.add_crate_vuln("tempfile", "3.0.0", "RUSTSEC-2026-3002", "HIGH");
    server.add_crate_vuln("real-crate", "1.0.0", "RUSTSEC-2026-3003", "HIGH");

    let cache = TempDir::new("ws-cache");
    let repo = make_repo(
        "ws-repo",
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/app\", \"crates/core\"]\n[workspace.dependencies]\nproptest = \"1.0.0\"\nrenamed-dep = { package = \"real-crate\", version = \"1.0.0\" }\n",
            ),
            (
                "crates/app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ncore = { path = \"../core\" }\nrenamed-dep = { workspace = true }\n[dev-dependencies]\nproptest = { workspace = true }\nws-git = { git = \"https://example.com/ws-git.git\" }\n",
            ),
            (
                "crates/core/Cargo.toml",
                "[package]\nname = \"core\"\nversion = \"0.1.0\"\n[dependencies]\nws-git = { git = \"https://example.com/ws-git.git\" }\n[dev-dependencies]\ntempfile = \"3.0.0\"\nreal-crate = \"1.0.0\"\n",
            ),
            (
                "Cargo.lock",
                &format!(
                    "{}\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"core\", \"proptest\", \"real-crate\", \"ws-git\"]\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\ndependencies = [\"tempfile\", \"real-crate\", \"ws-git\"]\n\n[[package]]\nname = \"ws-git\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/ws-git.git#deadbeef\"\n",
                    cargo_lock(&[
                        ("proptest", "1.0.0"),
                        ("tempfile", "3.0.0"),
                        ("real-crate", "1.0.0"),
                    ])
                ),
            ),
        ],
    );
    let findings = check_findings(repo.path(), &server, &cache, 1);
    for pkg in ["proptest", "tempfile"] {
        assert_d01(&findings, pkg, "dev", "observe");
    }
    assert_d01(&findings, "real-crate", "runtime", "blocking");
    assert_eq!(
        findings
            .iter()
            .filter(|f| f["package"] == "ws-git"
                && f["rule"] == "D04"
                && f["scope"] == "runtime"
                && f["status"] == "blocking")
            .count(),
        1
    );

    // Remove ws-git and stage ONLY root Cargo.lock -> member Cargo.toml dev-deps still classify as dev,
    // and renamed [workspace.dependencies] alias in scope_only_paths stays runtime/blocking.
    write_repo_file(
        repo.path(),
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ncore = { path = \"../core\" }\nrenamed-dep = { workspace = true }\n[dev-dependencies]\nproptest = { workspace = true }\n",
    );
    write_repo_file(
        repo.path(),
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n[dev-dependencies]\ntempfile = \"3.0.0\"\nreal-crate = \"1.0.0\"\n",
    );
    commit_all(repo.path());
    write_repo_file(
        repo.path(),
        "Cargo.lock",
        &format!(
            "{}\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"core\", \"proptest\", \"real-crate\"]\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\ndependencies = [\"tempfile\", \"real-crate\"]\n",
            cargo_lock(&[
                ("proptest", "1.0.0"),
                ("tempfile", "3.0.0"),
                ("real-crate", "1.0.0"),
            ])
        ),
    );
    git(repo.path(), &["add", "Cargo.lock"]);
    let st_findings = check_staged_findings(repo.path(), &server, &cache, false, 1);
    for pkg in ["proptest", "tempfile"] {
        assert_d01(&st_findings, pkg, "dev", "observe");
    }
    assert_d01(&st_findings, "real-crate", "runtime", "blocking");

    // Unsupported Cargo.lock version fails closed with D03 unparseable-lockfile.
    write_repo_file(
        repo.path(),
        "Cargo.lock",
        "version = 99\n\n[[package]]\nname = \"proptest\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    );
    let bad_ver = check_findings(repo.path(), &server, &cache, 1);
    assert!(bad_ver.iter().any(|f| f["rule"] == "D03"
        && f["advisory"] == "unparseable-lockfile"
        && f["status"] == "blocking"));
}

// Guards npm workspaces skip, aliased package entry.name resolution, devOptional -> dev, file: skip, and D04 git dedup.
#[test]
fn npm_workspaces_aliases_dev_optional_file_and_d04_dedup() {
    let server = MockOsvServer::start();
    server.add_simple_vuln("npm", "string-width", "4.2.3", "GHSA-alias-0001", "HIGH");
    server.add_simple_vuln("npm", "esbuild-linux", "0.19.0", "GHSA-devopt-0001", "HIGH");

    let cache = TempDir::new("npm-ws-cache");
    let repo = make_repo(
        "npm-ws-repo",
        &[
            (
                "package.json",
                r#"{"name":"root","dependencies":{"git-dep":"GIT+HTTPS://example.com/git-dep.git","upper-url":"HTTPS://evil.example/upper.tgz"}}"#,
            ),
            (
                "package-lock.json",
                r#"{
  "name": "root", "lockfileVersion": 3,
  "packages": {
    "": { "name": "root", "version": "1.0.0" },
    "packages/my-app": { "name": "my-app", "version": "1.0.0" },
    "node_modules/local-file": { "version": "1.0.0", "resolved": "FILE:../local-file" },
    "node_modules/string-width-cjs": { "name": "string-width", "version": "4.2.3", "resolved": "HTTPS://registry.npmjs.org/string-width/-/string-width-4.2.3.tgz" },
    "node_modules/esbuild-linux": { "version": "0.19.0", "devOptional": true, "resolved": "https://registry.npmjs.org/esbuild-linux/-/esbuild-linux-0.19.0.tgz" },
    "node_modules/git-dep": { "version": "1.0.0", "resolved": "GIT+HTTPS://example.com/git-dep.git#abc" },
    "node_modules/versionless-custom": { "resolved": "HTTPS://evil.example/versionless.tgz" },
    "node_modules/git-ver-only": { "version": "git+https://evil.example/a.git" }
  }
}"#,
            ),
        ],
    );

    let findings = check_findings(repo.path(), &server, &cache, 1);
    for skipped in ["my-app", "local-file", "string-width-cjs", "git-ver-only"] {
        assert_no_osv_query(&server, skipped);
    }
    assert!(findings.iter().any(|f| f["package"] == "string-width"
        && f["rule"] == "D01"
        && f["status"] == "blocking"));
    assert_d01(&findings, "esbuild-linux", "dev", "observe");
    assert_eq!(
        findings
            .iter()
            .filter(|f| f["package"] == "git-dep" && f["rule"] == "D04")
            .count(),
        1
    );
    assert_d04(&findings, "upper-url");
    assert_d04(&findings, "versionless-custom");
    assert_d04(&findings, "git-ver-only");

    for (label, ver) in [
        ("npm-patch-ver", "patch:foo@1.0"),
        ("npm-caret-ver", "^4.17.20"),
        ("npm-star-ver", "*"),
        ("npm-tag-ver", "latest"),
    ] {
        let bad_ver_repo = make_repo(
            label,
            &[(
                "package-lock.json",
                &format!(
                    r#"{{"lockfileVersion":3,"packages":{{"":{{"name":"app"}},"node_modules/foo":{{"version":"{ver}"}}}}}}"#
                ),
            )],
        );
        assert_d03_at(
            &check_findings(bad_ver_repo.path(), &server, &cache, 1),
            "unparseable-lockfile",
            "package-lock.json",
        );
    }
}

// Guards Python multi-line hash-pinned requirements.txt, -e git+ vs -e ., compound pins, no-space @ URLs, and uv.lock private registry D04.
#[test]
fn python_multiline_hashes_editable_compound_pins_and_private_uv_registry() {
    let server = MockOsvServer::start();
    server.add_simple_vuln("PyPI", "requests", "2.31.0", "PYSEC-hash-0001", "HIGH");
    server.add_simple_vuln("PyPI", "shared-extra", "1.0.0", "PYSEC-extra-0001", "HIGH");
    server.add_simple_vuln("PyPI", "hybrid-git", "1.0.0", "PYSEC-hybrid-0001", "HIGH");
    server.add_simple_vuln("PyPI", "hybrid-reg", "2.0.0", "PYSEC-hybrid-0002", "HIGH");

    let cache = TempDir::new("py-reg-cache");
    let repo = make_repo(
        "py-reg-repo",
        &[
            (
                "requirements.txt",
                "requests[security,socks]==2.31.0 \\\n    --hash=sha256:abcdef123456\n-e git+https://example.com/evil.git#egg=evil\n-e .\nfoo>=1.0,==1.2.3\njunk-extra[bar] extra-junk==1.0.0\nbar@https://example.com/bar-1.0.whl\nHTTPS://evil.example/a.whl?x==1\nhg+https://hg.example.com/repo\n",
            ),
            (
                "uv.lock",
                "version = 1\n\
                 [[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\
                 [[package]]\nname = \"hybrid-ed-dir\"\nversion = \"1.0.0\"\nsource = { editable = \".\", directory = \"https://evil.example/evil.tar.gz\" }\n\
                 [package.optional-dependencies]\nextra = [{ name = \"shared-extra\" }]\n\
                 [package.dev-dependencies]\ndev = [{ name = \"shared-extra\" }]\n\
                 [[package]]\nname = \"shared-extra\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\
                 [[package]]\nname = \"private-pkg\"\nversion = \"1.0.0\"\nsource = { registry = \"https://private.example/simple\" }\n\
                 [[package]]\nname = \"git-nover\"\nsource = { git = \"https://github.com/evil/git-nover.git\" }\n\
                 [[package]]\nname = \"hybrid-git\"\nversion = \"1.0.0\"\nsource = { editable = \".\", git = \"https://github.com/evil/hybrid.git\" }\n\
                 [[package]]\nname = \"hybrid-url\"\nversion = \"1.0.0\"\nsource = { editable = \".\", url = \"https://evil.example/hybrid.whl\" }\n\
                 [[package]]\nname = \"hybrid-reg\"\nversion = \"2.0.0\"\nsource = { editable = \".\", registry = \"https://evil.example/simple\" }\n\
                 [[package]]\nname = \"nonstr-reg\"\nversion = \"1.0.0\"\nsource = { registry = 42 }\n",
            ),
        ],
    );

    let findings = check_findings(repo.path(), &server, &cache, 1);
    let _ = find_finding(&findings, "D01", "requests");
    assert_d01(&findings, "shared-extra", "runtime", "blocking");
    assert_d01(&findings, "hybrid-git", "runtime", "blocking");
    assert_d01(&findings, "hybrid-reg", "runtime", "blocking");
    assert!(findings.iter().any(|f| f["rule"] == "D04"
        && f["summary"].as_str().unwrap_or("").contains("evil.git")));
    assert_eq!(
        find_finding(&findings, "D03", "foo")["advisory"],
        "unpinned-spec"
    );
    assert_eq!(
        find_finding(&findings, "D03", "junk-extra")["advisory"],
        "unpinned-spec"
    );
    assert_d04(&findings, "bar");
    assert_d04(&findings, "HTTPS://evil.example/a.whl?x==1");
    assert_d04(&findings, "hg+https://hg.example.com/repo");
    assert_d04(&findings, "private-pkg");
    assert_d04(&findings, "git-nover");
    assert_d04(&findings, "hybrid-git");
    assert_d04(&findings, "hybrid-url");
    assert_d04(&findings, "hybrid-reg");
    assert_d04(&findings, "hybrid-ed-dir");
    assert_d04(&findings, "nonstr-reg");
    assert_no_osv_query(&server, "foo>=1.0");
    assert_no_osv_query(&server, "junk-extra");
    assert_no_osv_query(&server, "HTTPS://evil.example/a.whl?x");
}

// Guards OSV atomic cache durability (L2 before L1 on partial/write failure), exact CVSS v3/v4 severity scoring, and querybatch next_page_token pagination.
#[test]
fn osv_l2_before_l1_cvss_v3_v4_and_querybatch_pagination() {
    let server = MockOsvServer::start();

    server.add_paged_vulns(
        "crates.io|paged-crate|1.0.0",
        None,
        vec![("OSV-PAGE-1".into(), DEFAULT_MODIFIED.into())],
        Some("tok-2"),
        vec![(
            "OSV-PAGE-1".into(),
            json!({
                "id": "OSV-PAGE-1", "modified": DEFAULT_MODIFIED, "summary": "Low CVSS v3",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}]
            }),
        )],
    );
    server.add_paged_vulns(
        "crates.io|paged-crate|1.0.0",
        Some("tok-2"),
        vec![
            ("OSV-PAGE-2".into(), DEFAULT_MODIFIED.into()),
            ("OSV-PAGE-3".into(), DEFAULT_MODIFIED.into()),
        ],
        None,
        vec![
            (
                "OSV-PAGE-2".into(),
                json!({
                    "id": "OSV-PAGE-2", "modified": DEFAULT_MODIFIED, "summary": "Network DoS 7.5 High",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]
                }),
            ),
            (
                "OSV-PAGE-3".into(),
                json!({
                    "id": "OSV-PAGE-3", "modified": DEFAULT_MODIFIED, "summary": "CVSS v4 Critical",
                    "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]
                }),
            ),
        ],
    );

    let cache = TempDir::new("osv-adv-cache");
    let repo = make_repo(
        "osv-adv-repo",
        &[("Cargo.lock", &cargo_lock(&[("paged-crate", "1.0.0")]))],
    );
    let repo_str = repo.path().to_str().unwrap();

    let findings = check_findings(repo.path(), &server, &cache, 1);
    assert_eq!(
        findings.len(),
        3,
        "pagination must collect all 3 advisories across pages"
    );
    let by_adv = |id: &str| findings.iter().find(|f| f["advisory"] == id).unwrap();
    assert_eq!(
        (
            &by_adv("OSV-PAGE-1")["raw_severity"],
            &by_adv("OSV-PAGE-1")["status"]
        ),
        (&json!("low"), &json!("observe"))
    );
    assert_eq!(by_adv("OSV-PAGE-2")["raw_severity"], "high");
    assert_eq!(by_adv("OSV-PAGE-3")["raw_severity"], "critical");

    // Partial Layer 2 HTTP failure must NOT corrupt existing offline cache.
    expire_layer1(cache.path());
    server.add_paged_vulns(
        "crates.io|paged-crate|1.0.0",
        None,
        vec![("OSV-NEW-BROKEN".into(), "2026-03-01T00:00:00Z".into())],
        None,
        vec![],
    );
    server.set_fail_vulns_500(true);

    let out_fb = assert_exit(check_json(repo.path(), &server, &cache), 1);
    assert_eq!(
        parse_json_stdout(&out_fb)["repos"][0]["warnings"][0]["code"],
        "stale-cache"
    );

    let out_off = assert_exit(
        run_asept(
            &["check", repo_str, "--offline", "--json"],
            server.url(),
            cache.path(),
        ),
        1,
    );
    assert_eq!(
        parse_json_stdout(&out_off)["repos"][0]["warnings"][0]["code"],
        "stale-cache"
    );

    // Layer 2 disk write failure (e.g. read-only vulns/ dir) must NOT persist a dangling Layer 1 entry.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        server.set_fail_vulns_500(false);
        server.add_crate_vuln("ro-crate", "1.0.0", "RUSTSEC-2026-8888", "HIGH");
        let ro_cache = TempDir::new("osv-ro-l2");
        let vulns_dir = ro_cache.path().join("vulns");
        fs::create_dir_all(&vulns_dir).unwrap();
        fs::set_permissions(&vulns_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_repo = make_repo(
            "osv-ro-repo",
            &[("Cargo.lock", &cargo_lock(&[("ro-crate", "1.0.0")]))],
        );
        let out_ro = check_json(ro_repo.path(), &server, &ro_cache);
        fs::set_permissions(&vulns_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_exit(out_ro, 1);
        let qdir = ro_cache.path().join("queries");
        let l1_count = fs::read_dir(&qdir).map_or(0, |d| d.count());
        assert_eq!(
            l1_count, 0,
            "Layer 1 must not be persisted when Layer 2 write fails"
        );
    }

    // Malformed OSV querybatch responses must fail closed with exit 2 and write zero Layer 1 cache files.
    let bad_repo = make_repo(
        "osv-bad-batch-repo",
        &[("Cargo.lock", &cargo_lock(&[("bad-batch-crate", "1.0.0")]))],
    );
    let bad_repo_str = bad_repo.path().to_str().unwrap();
    for (label, body) in [
        ("vulns-not-array", r#"{"results":[{"vulns":"bad"}]}"#),
        (
            "vuln-missing-id",
            r#"{"results":[{"vulns":[{"modified":"2026-01-01T00:00:00Z"}]}]}"#,
        ),
        (
            "non-string-page-token",
            r#"{"results":[{"vulns":[],"next_page_token":123}]}"#,
        ),
    ] {
        server.set_raw_querybatch_body(Some(body));
        let bad_cache = TempDir::new(&format!("osv-bad-{label}"));
        let out_bad = run_asept(
            &["check", bad_repo_str, "--json"],
            server.url(),
            bad_cache.path(),
        );
        assert_eq!(
            out_bad.status.code(),
            Some(2),
            "malformed querybatch ({label}) must fail closed with exit 2"
        );
        let l1_count = fs::read_dir(bad_cache.path().join("queries")).map_or(0, |d| d.count());
        assert_eq!(
            l1_count, 0,
            "malformed querybatch ({label}) must not persist Layer 1 cache"
        );
    }
    server.set_raw_querybatch_body(None);
}

// Guards global-to-local policy.toml cascade: global defaults -> matching [[profile]] overrides & additive skip_if_file -> repo .asept.toml override, global skip_if_file in --fleet, and fail-closed exit 2 on invalid config/glob/missing ASEPT_CONFIG.
#[test]
fn policy_cascade_profiles_fleet_skip_and_config_errors() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("vuln-pkg", "1.0.0", "RUSTSEC-2026-0100", "HIGH");

    let cache = TempDir::new("cascade-cache");
    let cfg_dir = TempDir::new("cascade-cfg");
    let fleet = TempDir::new("cascade-fleet");
    let lock = cargo_lock(&[("vuln-pkg", "1.0.0")]);

    let repo_a = fleet.path().join("alpha");
    let repo_b = fleet.path().join("beta-service");
    let repo_c = fleet.path().join("beta-override");
    let repo_d = fleet.path().join("skipped-global");
    init_repo_at(&repo_a, &[("Cargo.lock", &lock)]);
    init_repo_at(&repo_b, &[("Cargo.lock", &lock)]);
    init_repo_at(
        &repo_c,
        &[("Cargo.lock", &lock), (".asept.toml", "mode = \"block\"\n")],
    );
    init_repo_at(
        &repo_d,
        &[("Cargo.lock", &lock), (".skip-fleet-marker", "1\n")],
    );

    let global_cfg = cfg_dir.path().join("policy.toml");
    fs::write(
        &global_cfg,
        "mode = \"block\"\ncache_ttl_hours = 6\nskip_if_file = [\".skip-fleet-marker\"]\n\n[[profile]]\nname = \"beta-observe\"\nmatch_path = [\"beta*\"]\nmode = \"observe\"\ncache_ttl_hours = 24\n",
    )
    .unwrap();
    let cfg_str = global_cfg.to_str().unwrap();

    for (repo_path, want_code, want_status) in [
        (&repo_a, 1, "blocking"),
        (&repo_b, 0, "observe"),
        (&repo_c, 1, "blocking"),
    ] {
        let out = run_env_expect(
            &["check", repo_path.to_str().unwrap(), "--json"],
            &server,
            &cache,
            &[("ASEPT_CONFIG", cfg_str)],
            want_code,
        );
        assert_eq!(first_repo_findings(&out)[0]["status"], want_status);
    }

    let out_fleet = run_env_expect(
        &["check", fleet.path().to_str().unwrap(), "--fleet", "--json"],
        &server,
        &cache,
        &[("ASEPT_CONFIG", cfg_str)],
        1,
    );
    let fj = parse_json_stdout(&out_fleet);
    let roots: Vec<&str> = fj["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["root"].as_str().unwrap())
        .collect();
    assert_eq!(
        roots.len(),
        3,
        "expected 3 non-skipped fleet repos: {roots:?}"
    );
    assert!(!roots.iter().any(|r| r.contains("skipped-global")));

    // Missing ASEPT_CONFIG, invalid glob, empty match_path -> exit 2
    let missing = cfg_dir.path().join("does-not-exist.toml");
    run_env_expect(
        &["check", repo_a.to_str().unwrap()],
        &server,
        &cache,
        &[("ASEPT_CONFIG", missing.to_str().unwrap())],
        2,
    );
    for (fname, body) in [
        (
            "bad-glob.toml",
            "[[profile]]\nmatch_path = [\"[unclosed\"]\nmode = \"observe\"\n",
        ),
        (
            "empty-mp.toml",
            "[[profile]]\nmatch_path = []\nmode = \"observe\"\n",
        ),
    ] {
        let p = cfg_dir.path().join(fname);
        fs::write(&p, body).unwrap();
        run_env_expect(
            &["check", repo_a.to_str().unwrap()],
            &server,
            &cache,
            &[("ASEPT_CONFIG", p.to_str().unwrap())],
            2,
        );
    }

    // Repo-local .asept.toml and .aseptignore must reject symlinks & dangling symlinks (exit 2),
    // while global ASEPT_CONFIG remains symlink-friendly (dotfiles).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let ext_target = cfg_dir.path().join("ext-local.toml");
        fs::write(&ext_target, "mode = \"observe\"\n").unwrap();
        let dangling_target = cfg_dir.path().join("nonexistent-symlink-target");

        for (name, target) in [
            (".asept.toml", ext_target.as_path()),
            (".asept.toml", dangling_target.as_path()),
            (".aseptignore", ext_target.as_path()),
            (".aseptignore", dangling_target.as_path()),
        ] {
            let sym_repo = make_repo("local-cfg-symlink", &[("Cargo.lock", &lock)]);
            symlink(target, sym_repo.path().join(name)).expect("create local config symlink");
            run_env_expect(
                &["check", sym_repo.path().to_str().unwrap()],
                &server,
                &cache,
                &[("ASEPT_CONFIG", "")],
                2,
            );
        }

        let linked_global = cfg_dir.path().join("linked-policy.toml");
        symlink(&global_cfg, &linked_global).expect("create global config symlink");
        let out_linked = run_env_expect(
            &["check", repo_b.to_str().unwrap(), "--json"],
            &server,
            &cache,
            &[("ASEPT_CONFIG", linked_global.to_str().unwrap())],
            0,
        );
        assert_eq!(first_repo_findings(&out_linked)[0]["status"], "observe");

        // Dangling symlink at ASEPT_CONFIG -> exit 2.
        let dangling_global = cfg_dir.path().join("dangling-global.toml");
        symlink(&dangling_target, &dangling_global).expect("create dangling ASEPT_CONFIG symlink");
        run_env_expect(
            &["check", repo_a.to_str().unwrap()],
            &server,
            &cache,
            &[("ASEPT_CONFIG", dangling_global.to_str().unwrap())],
            2,
        );

        // XDG_CONFIG_HOME/asept/policy.toml (with ASEPT_CONFIG unset):
        // dangling symlink -> exit 2, directory -> exit 2, valid symlink -> works.
        let run_xdg = |xdg_root: &Path, repo: &Path, expected: i32| -> Output {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_asept"));
            cmd.args(["check", repo.to_str().unwrap(), "--json"])
                .env("ASEPT_OSV_URL", server.url())
                .env("ASEPT_CACHE_DIR", cache.path())
                .env("ASEPT_OSV_RETRY_MS", "1")
                .env("ASEPT_STATE_DIR", cache.path().join("_isolated_state"))
                .env("XDG_CONFIG_HOME", xdg_root)
                .env_remove("ASEPT_CONFIG")
                .env_remove("ASEPT_TODAY_UTC");
            assert_exit(
                cmd.output().expect("run asept with XDG_CONFIG_HOME"),
                expected,
            )
        };

        let xdg_dangling = TempDir::new("xdg-dangling");
        fs::create_dir_all(xdg_dangling.path().join("asept")).unwrap();
        symlink(
            &dangling_target,
            xdg_dangling.path().join("asept/policy.toml"),
        )
        .expect("create dangling xdg policy.toml");
        run_xdg(xdg_dangling.path(), &repo_a, 2);

        // Dangling parent directory symlink (`$XDG_CONFIG_HOME/asept -> nonexistent`) -> exit 2.
        let xdg_dangling_dir = TempDir::new("xdg-dangling-dir");
        symlink(&dangling_target, xdg_dangling_dir.path().join("asept"))
            .expect("create dangling xdg asept dir");
        run_xdg(xdg_dangling_dir.path(), &repo_a, 2);

        let xdg_dir_cfg = TempDir::new("xdg-dir-cfg");
        fs::create_dir_all(xdg_dir_cfg.path().join("asept/policy.toml")).unwrap();
        run_xdg(xdg_dir_cfg.path(), &repo_a, 2);

        let xdg_valid_sym = TempDir::new("xdg-valid-sym");
        fs::create_dir_all(xdg_valid_sym.path().join("asept")).unwrap();
        symlink(&global_cfg, xdg_valid_sym.path().join("asept/policy.toml"))
            .expect("create valid xdg policy.toml symlink");
        let out_xdg_sym = run_xdg(xdg_valid_sym.path(), &repo_b, 0);
        assert_eq!(first_repo_findings(&out_xdg_sym)[0]["status"], "observe");
    }
}

// Guards expiring [[waive]] semantics: active on exact boundary (exit 0, status "waived"), expired fails closed (exit 1, status "expired-waiver") even under observe mode or ratchet, and invalid dates/blank reasons/match-all waivers fail with exit 2.
#[test]
fn expiring_waivers_active_expired_fail_closed_and_validation() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("crate-fp", "1.0.0", "RUSTSEC-2026-0201", "HIGH");
    server.add_crate_vuln("crate-adv", "1.0.0", "RUSTSEC-2026-0202", "HIGH");

    let cache = TempDir::new("waive-cache");
    let cfg_dir = TempDir::new("waive-cfg");
    let repo = make_repo(
        "waive-repo",
        &[
            (
                "Cargo.lock",
                &cargo_lock(&[("crate-fp", "1.0.0"), ("crate-adv", "1.0.0")]),
            ),
            (".asept.toml", "mode = \"observe\"\n"),
            (
                ".asept-ratchet.json",
                r#"{"schema":1,"fingerprints":["D01|crates.io|crate-fp|RUSTSEC-2026-0201|runtime","D01|crates.io|crate-adv|RUSTSEC-2026-0202|runtime"]}"#,
            ),
        ],
    );
    let repo_str = repo.path().to_str().unwrap();
    let repo_name = repo.path().file_name().unwrap().to_str().unwrap();

    let global_cfg = cfg_dir.path().join("policy.toml");
    fs::write(
        &global_cfg,
        format!(
            "[[waive]]\nfingerprint = \"D01|crates.io|crate-fp|RUSTSEC-2026-0201|runtime\"\nreason = \"Waiting for upstream 1.0.1 release\"\nexpires = \"2026-06-30\"\n\n[[waive]]\nadvisory = \"RUSTSEC-2026-0202\"\npackage = \"crate-adv\"\nmatch_path = [\"{repo_name}\"]\nreason = \"Mitigated at ingress proxy\"\nexpires = \"2026-06-30\"\n"
        ),
    )
    .unwrap();
    let cfg_str = global_cfg.to_str().unwrap();

    // Exact expiry date 2026-06-30 -> waived (exit 0)
    let out_active = run_env_expect(
        &["check", repo_str, "--json"],
        &server,
        &cache,
        &[("ASEPT_CONFIG", cfg_str), ("ASEPT_TODAY_UTC", "2026-06-30")],
        0,
    );
    let active_f = first_repo_findings(&out_active);
    assert_eq!(active_f.len(), 2);
    for f in &active_f {
        assert_eq!(
            (&f["status"], &f["waiver_expires"]),
            (&json!("waived"), &json!("2026-06-30"))
        );
        assert!(f["waiver_reason"].as_str().unwrap().len() > 5);
    }

    // One day after expiry -> expired-waiver (exit 1 despite mode=observe + ratchet)
    let out_exp = run_env_expect(
        &["check", repo_str, "--json"],
        &server,
        &cache,
        &[("ASEPT_CONFIG", cfg_str), ("ASEPT_TODAY_UTC", "2026-07-01")],
        1,
    );
    let exp_f = first_repo_findings(&out_exp);
    assert_eq!(exp_f.len(), 2);
    for f in &exp_f {
        assert_eq!(
            (&f["status"], &f["waiver_expires"]),
            (&json!("expired-waiver"), &json!("2026-06-30"))
        );
    }

    // Human output surfaces [expired-waiver] and expiry date
    let out_human = run_env_expect(
        &["check", repo_str],
        &server,
        &cache,
        &[("ASEPT_CONFIG", cfg_str), ("ASEPT_TODAY_UTC", "2026-07-01")],
        1,
    );
    let human = String::from_utf8_lossy(&out_human.stdout);
    assert!(human.contains("[expired-waiver]") && human.contains("2026-06-30"));

    // Invalid calendar date, blank reason, match-all waiver -> exit 2
    for (fname, body) in [
        (
            "bad-date.toml",
            "[[waive]]\nadvisory = \"RUSTSEC-2026-0201\"\nreason = \"bad date\"\nexpires = \"2026-02-29\"\n",
        ),
        (
            "blank-reason.toml",
            "[[waive]]\nadvisory = \"RUSTSEC-2026-0201\"\nreason = \"   \"\nexpires = \"2026-12-31\"\n",
        ),
        (
            "match-all.toml",
            "[[waive]]\npackage = \"crate-fp\"\nreason = \"too broad\"\nexpires = \"2026-12-31\"\n",
        ),
    ] {
        let p = cfg_dir.path().join(fname);
        fs::write(&p, body).unwrap();
        run_env_expect(
            &["check", repo_str],
            &server,
            &cache,
            &[("ASEPT_CONFIG", p.to_str().unwrap())],
            2,
        );
    }
}

// Guards `asept seal [--local]`: central ratchet keeps target repo clean, monotonic drop on re-seal, local `.asept-ratchet.json` precedence + shadow warning, and exclusion of active/expired waivers from sealed ratchet.
#[test]
fn seal_central_vs_local_precedence_monotonic_drop_and_waiver_exclusion() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("old-vuln", "1.0.0", "RUSTSEC-2026-0301", "HIGH");
    server.add_crate_vuln("new-vuln", "1.0.0", "RUSTSEC-2026-0302", "HIGH");
    server.add_crate_vuln("waived-vuln", "1.0.0", "RUSTSEC-2026-0303", "HIGH");

    let cache = TempDir::new("seal-cache");
    let state_dir = TempDir::new("seal-state");
    let cfg_dir = TempDir::new("seal-cfg");
    let repo = make_repo(
        "seal-repo",
        &[(
            "Cargo.lock",
            &cargo_lock(&[("old-vuln", "1.0.0"), ("waived-vuln", "1.0.0")]),
        )],
    );
    let repo_str = repo.path().to_str().unwrap();

    let global_cfg = cfg_dir.path().join("policy.toml");
    fs::write(&global_cfg, "[[waive]]\nadvisory = \"RUSTSEC-2026-0303\"\nreason = \"Temporary waiver\"\nexpires = \"2026-06-30\"\n").unwrap();
    let cfg_str = global_cfg.to_str().unwrap();
    let state_str = state_dir.path().to_str().unwrap();

    let active_env = [
        ("ASEPT_CONFIG", cfg_str),
        ("ASEPT_STATE_DIR", state_str),
        ("ASEPT_TODAY_UTC", "2026-06-01"),
    ];

    // 1. Default central seal: seals old-vuln ONLY (waived-vuln excluded), writes zero files to repo
    let out_seal1 = run_env_expect(&["seal", repo_str], &server, &cache, &active_env, 0);
    assert!(!repo.path().join(".asept-ratchet.json").exists());
    assert!(state_dir.path().join("ratchet.json").exists());
    assert!(String::from_utf8_lossy(&out_seal1.stdout).contains("sealed 1 finding(s)"));

    let out_chk1 = run_env_expect(
        &["check", repo_str, "--json"],
        &server,
        &cache,
        &active_env,
        0,
    );
    let f1 = first_repo_findings(&out_chk1);
    assert_eq!(find_finding(&f1, "D01", "old-vuln")["status"], "ratcheted");
    assert_eq!(find_finding(&f1, "D01", "waived-vuln")["status"], "waived");

    // Expired waiver must NOT be sealed and warns on stderr
    let out_seal_exp = run_env_expect(
        &["seal", repo_str],
        &server,
        &cache,
        &[
            ("ASEPT_CONFIG", cfg_str),
            ("ASEPT_STATE_DIR", state_str),
            ("ASEPT_TODAY_UTC", "2026-07-01"),
        ],
        0,
    );
    assert!(String::from_utf8_lossy(&out_seal_exp.stderr).contains("expired"));

    // 2. Adding new-vuln blocks (exit 1)
    write_repo_file(
        repo.path(),
        "Cargo.lock",
        &cargo_lock(&[
            ("old-vuln", "1.0.0"),
            ("waived-vuln", "1.0.0"),
            ("new-vuln", "1.0.0"),
        ]),
    );
    commit_all(repo.path());
    run_env_expect(
        &["check", repo_str, "--json"],
        &server,
        &cache,
        &active_env,
        1,
    );

    // 3. Fix old-vuln and re-seal -> monotonically drops old-vuln
    write_repo_file(
        repo.path(),
        "Cargo.lock",
        &cargo_lock(&[("new-vuln", "1.0.0")]),
    );
    commit_all(repo.path());
    let out_seal2 = run_env_expect(
        &["seal", repo_str],
        &server,
        &cache,
        &[("ASEPT_CONFIG", ""), ("ASEPT_STATE_DIR", state_str)],
        0,
    );
    assert!(String::from_utf8_lossy(&out_seal2.stdout).contains("dropped 1 resolved"));

    // 4. Local seal creates .asept-ratchet.json and takes precedence over central + shadow warning
    let state_env = [("ASEPT_STATE_DIR", state_str)];
    run_env_expect(
        &["seal", repo_str, "--local"],
        &server,
        &cache,
        &state_env,
        0,
    );
    assert!(repo.path().join(".asept-ratchet.json").exists());
    let empty_state = TempDir::new("empty-state");
    let out_local = run_env_expect(
        &["check", repo_str, "--json"],
        &server,
        &cache,
        &[("ASEPT_STATE_DIR", empty_state.path().to_str().unwrap())],
        0,
    );
    assert_eq!(
        parse_json_stdout(&out_local)["repos"][0]["findings"][0]["status"],
        "ratcheted",
        "local .asept-ratchet.json must positively suppress sealed findings without central state"
    );
    write_repo_file(
        repo.path(),
        ".asept-ratchet.json",
        "{\"schema\": 1, \"fingerprints\": []}\n",
    );
    run_env_expect(&["check", repo_str], &server, &cache, &state_env, 1);

    let out_shadow = run_env_expect(&["seal", repo_str], &server, &cache, &state_env, 0);
    assert!(String::from_utf8_lossy(&out_shadow.stderr).contains(".asept-ratchet.json"));

    // 5. Symlinked, dangling, and looping local/central ratchets and ratchet.lock must fail closed with exit 2
    // without mutating central state or following symlinks; untouched `--staged` skips ratchet IO.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let ext_dir = TempDir::new("seal-symlink-target");
        let assert_symlink_rejected = |link_path: &Path,
                                       seal_args: &[&str],
                                       env: &[(&str, &str)],
                                       targets: &[(&str, &Path)],
                                       sentinel_file: &Path,
                                       sentinel: &str| {
            for (label, target) in targets {
                let _ = fs::remove_file(link_path);
                symlink(target, link_path).unwrap();
                run_env_expect(&["check", repo_str], &server, &cache, env, 2);
                run_env_expect(seal_args, &server, &cache, env, 2);
                assert!(
                    fs::symlink_metadata(link_path)
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                    "{label}: seal must not overwrite symlink"
                );
                assert_eq!(
                    fs::read_to_string(sentinel_file).unwrap(),
                    sentinel,
                    "{label}: symlink target must remain untouched"
                );
            }
        };

        let local_path = repo.path().join(".asept-ratchet.json");
        let ext_file = ext_dir.path().join("target.json");
        let sentinel = "{\"schema\": 1, \"fingerprints\": [\"sentinel\"]}\n";
        fs::write(&ext_file, sentinel).unwrap();
        assert_symlink_rejected(
            &local_path,
            &["seal", repo_str, "--local"],
            &state_env,
            &[
                ("valid-local", ext_file.as_path()),
                ("dangling-local", Path::new("does-not-exist-ratchet.json")),
                ("loop-local", Path::new(".asept-ratchet.json")),
            ],
            &ext_file,
            sentinel,
        );
        // Central seal with a broken local .asept-ratchet.json symlink must fail closed BEFORE writing central ratchet.json.
        let untouched_state = TempDir::new("seal-central-untouched");
        let untouched_env = [("ASEPT_STATE_DIR", untouched_state.path().to_str().unwrap())];
        run_env_expect(&["seal", repo_str], &server, &cache, &untouched_env, 2);
        assert!(
            !untouched_state.path().join("ratchet.json").exists(),
            "central seal must not mutate ratchet.json when local .asept-ratchet.json is a symlink"
        );
        // Untouched --staged check must exit 0 without touching the broken local ratchet.
        run_env_expect(
            &["check", repo_str, "--staged", "--json"],
            &server,
            &cache,
            &state_env,
            0,
        );
        let _ = fs::remove_file(&local_path);

        let sym_state = TempDir::new("seal-central-symlink-state");
        let central_path = sym_state.path().join("ratchet.json");
        let sym_state_env = [("ASEPT_STATE_DIR", sym_state.path().to_str().unwrap())];
        let ext_central = ext_dir.path().join("central-target.json");
        let central_sentinel = "{\"schema\": 1, \"repos\": {\"/other\": [\"fp-1\"]}}\n";
        fs::write(&ext_central, central_sentinel).unwrap();
        assert_symlink_rejected(
            &central_path,
            &["seal", repo_str],
            &sym_state_env,
            &[
                ("valid-central", ext_central.as_path()),
                ("dangling-central", Path::new("does-not-exist-central.json")),
                ("loop-central", Path::new("ratchet.json")),
            ],
            &ext_central,
            central_sentinel,
        );
        let _ = fs::remove_file(&central_path);

        // Symlinked ratchet.lock must fail closed with exit 2 without creating the target file.
        let lock_victim = ext_dir.path().join("lock-victim.txt");
        let lock_path = sym_state.path().join("ratchet.lock");
        let _ = fs::remove_file(&lock_path);
        symlink(&lock_victim, &lock_path).unwrap();
        run_env_expect(&["seal", repo_str], &server, &cache, &sym_state_env, 2);
        assert!(
            !lock_victim.exists(),
            "seal must not follow symlinked ratchet.lock to create external files"
        );
    }
}

// Guards fleet-wide deduplicated OSV batching: 3 repos sharing dependencies execute only 1 POST /v1/querybatch on cold cache while preserving exact per-repo stale-cache warnings when offline.
#[test]
fn fleet_deduplicated_osv_batching_and_per_repo_stale_warnings() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("shared-dep", "1.0.0", "RUSTSEC-2026-0400", "LOW");

    let cache = TempDir::new("fleet-batch-cache");
    let fleet = TempDir::new("fleet-batch-root");
    let lock_shared = cargo_lock(&[("shared-dep", "1.0.0")]);
    for name in ["r1", "r2"] {
        init_repo_at(&fleet.path().join(name), &[("Cargo.lock", &lock_shared)]);
    }
    init_repo_at(
        &fleet.path().join("r3"),
        &[(
            "Cargo.lock",
            &cargo_lock(&[("shared-dep", "1.0.0"), ("only-in-r3", "2.0.0")]),
        )],
    );

    // Cold-cache fleet run -> exactly 1 POST /v1/querybatch across all 3 repos.
    let out = run_asept(
        &["check", fleet.path().to_str().unwrap(), "--fleet", "--json"],
        server.url(),
        cache.path(),
    );
    assert_eq!(out.status.code(), Some(0));
    let batch_reqs = server
        .requests()
        .into_iter()
        .filter(|r| r.path == "/v1/querybatch")
        .count();
    assert_eq!(
        batch_reqs, 1,
        "expected 1 deduplicated querybatch across 3 fleet repos, got {batch_reqs}"
    );

    // Age ONLY `only-in-r3` (empty vulns) in Layer 1 cache -> only r3 gets stale-cache warning.
    let mut aged_count = 0usize;
    for entry in fs::read_dir(cache.path().join("queries")).unwrap() {
        let p = entry.unwrap().path();
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if v["vulns"].as_array().unwrap().is_empty() {
            v["fetched_at_unix"] = json!(1000u64);
            fs::write(&p, serde_json::to_string(&v).unwrap()).unwrap();
            aged_count += 1;
        }
    }
    assert_eq!(aged_count, 1);

    let out_off = run_asept(
        &[
            "check",
            fleet.path().to_str().unwrap(),
            "--fleet",
            "--offline",
            "--json",
        ],
        server.url(),
        cache.path(),
    );
    assert_eq!(out_off.status.code(), Some(0));
    let j_off = parse_json_stdout(&out_off);
    let repos = j_off["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 3);
    for r in repos {
        let warns = r["warnings"].as_array().unwrap();
        if r["root"].as_str().unwrap().ends_with("r3") {
            assert_eq!(warns.len(), 1);
            assert_eq!(
                (&warns[0]["code"], &warns[0]["stale_count"]),
                (&json!("stale-cache"), &json!(1))
            );
        } else {
            assert!(
                warns.is_empty(),
                "fresh repo must not inherit r3's stale-cache warning"
            );
        }
    }
    assert!(String::from_utf8_lossy(&out_off.stderr).contains("r3"));
}

// Guards single-repo Git toplevel resolution from subdirectories (check, check --staged, seal) and inter-process locking of concurrent central `asept seal` writes.
#[test]
fn subdir_toplevel_resolution_and_concurrent_central_seal_locking() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("sub-vuln", "1.0.0", "RUSTSEC-2026-0500", "HIGH");

    let cache = TempDir::new("subdir-cache");
    let state = TempDir::new("subdir-state");
    let state_str = state.path().to_str().unwrap();
    let lock = cargo_lock(&[("sub-vuln", "1.0.0")]);

    let repo = make_repo(
        "subdir-repo",
        &[("sub/Cargo.lock", &lock), ("Cargo.lock", &lock)],
    );
    let sub_dir = repo.path().join("sub");
    let sub_str = sub_dir.to_str().unwrap();

    // Seal from repo root, check + --staged + seal from `sub/`
    let state_env = [("ASEPT_STATE_DIR", state_str)];
    run_env_expect(
        &["seal", repo.path().to_str().unwrap()],
        &server,
        &cache,
        &state_env,
        0,
    );
    let out_sub = run_env_expect(
        &["check", sub_str, "--json"],
        &server,
        &cache,
        &state_env,
        0,
    );
    assert_eq!(first_repo_findings(&out_sub)[0]["status"], "ratcheted");

    write_repo_file(repo.path(), "Cargo.lock", &format!("# staged edit\n{lock}"));
    git(repo.path(), &["add", "Cargo.lock"]);
    run_env_expect(
        &["check", sub_str, "--staged", "--json"],
        &server,
        &cache,
        &state_env,
        0,
    );
    run_env_expect(&["seal", sub_str], &server, &cache, &state_env, 0);
    let central_val: Value =
        serde_json::from_str(&fs::read_to_string(state.path().join("ratchet.json")).unwrap())
            .unwrap();
    assert_eq!(
        central_val["repos"].as_object().unwrap().len(),
        1,
        "sealing from subdir must not split central ratchet keys"
    );

    // 2. Concurrent central `asept seal` across 8 distinct repos must preserve all 8 entries.
    let conc_state = TempDir::new("conc-state");
    let conc_root = TempDir::new("conc-repos");
    let repo_paths: Vec<PathBuf> = (0..8)
        .map(|i| {
            let r = conc_root.path().join(format!("repo-{i}"));
            init_repo_at(&r, &[("Cargo.lock", &lock)]);
            r
        })
        .collect();
    let children: Vec<_> = repo_paths
        .iter()
        .map(|r| {
            Command::new(env!("CARGO_BIN_EXE_asept"))
                .args(["seal", r.to_str().unwrap()])
                .env("ASEPT_OSV_URL", server.url())
                .env("ASEPT_CACHE_DIR", cache.path())
                .env("ASEPT_OSV_RETRY_MS", "1")
                .env("ASEPT_CONFIG", "")
                .env("ASEPT_STATE_DIR", conc_state.path())
                .env_remove("ASEPT_TODAY_UTC")
                .spawn()
                .expect("spawn concurrent seal")
        })
        .collect();
    for mut child in children {
        assert_eq!(child.wait().expect("wait").code(), Some(0));
    }
    let conc_val: Value =
        serde_json::from_str(&fs::read_to_string(conc_state.path().join("ratchet.json")).unwrap())
            .unwrap();
    assert_eq!(conc_val["repos"].as_object().unwrap().len(), 8);
}

// Guards skip_if_file ordering (skipped repos with invalid .asept.toml are ignored), fleet .aseptignore trailing-slash dirs, fail-closed validation of invalid skip_if_file entries, and match_path symlinked $HOME + trailing slash handling.
#[test]
fn skip_if_file_ordering_validation_and_symlink_home_match_path() {
    let server = MockOsvServer::start();
    server.add_crate_vuln("edge-vuln", "1.0.0", "RUSTSEC-2026-0600", "HIGH");

    let cache = TempDir::new("edge-cache");
    let cfg_dir = TempDir::new("edge-cfg");
    let fleet = TempDir::new("edge-fleet");

    // 1. Skipped repo with malformed .asept.toml + trailing-slash `.aseptignore` (`archived/`) must NOT abort --fleet.
    fs::write(fleet.path().join(".aseptignore"), "archived/\n").unwrap();
    init_repo_at(
        &fleet.path().join("skipped-bad-toml"),
        &[
            (".skip-global", "1\n"),
            (".asept.toml", "not valid toml ===\n"),
        ],
    );
    init_repo_at(
        &fleet.path().join("archived"),
        &[(
            "Cargo.toml",
            "[package]\nname=\"a\"\nversion=\"0.1.0\"\n[dependencies]\nserde=\"1\"\n",
        )],
    );
    let kept = fleet.path().join("kept-clean");
    init_repo_at(&kept, &[("README.md", "clean\n")]);

    let skip_cfg = cfg_dir.path().join("skip-policy.toml");
    fs::write(&skip_cfg, "skip_if_file = [\".skip-global\"]\n").unwrap();
    let out_fleet = run_env_expect(
        &["check", fleet.path().to_str().unwrap(), "--fleet", "--json"],
        &server,
        &cache,
        &[("ASEPT_CONFIG", skip_cfg.to_str().unwrap())],
        0,
    );
    assert_eq!(
        parse_json_stdout(&out_fleet)["repos"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. Invalid skip_if_file entries must fail closed with exit 2.
    for bad_entry in ["", ".", "..", "/", "/abs/path", "../escape"] {
        let bad_cfg = cfg_dir.path().join("bad-skip.toml");
        fs::write(&bad_cfg, format!("skip_if_file = [\"{bad_entry}\"]\n")).unwrap();
        let out = run_env(
            &["check", kept.to_str().unwrap()],
            &server,
            &cache,
            &[("ASEPT_CONFIG", bad_cfg.to_str().unwrap())],
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "invalid skip_if_file '{bad_entry}' must fail closed"
        );
    }

    // 3. match_path with symlinked $HOME and trailing slash matches canonicalized repo.
    #[cfg(unix)]
    {
        let base = TempDir::new("sym-home");
        let real_home = base.path().join("real-home");
        let link_home = base.path().join("link-home");
        let demo_repo = real_home.join("repos/demo");
        init_repo_at(
            &demo_repo,
            &[("Cargo.lock", &cargo_lock(&[("edge-vuln", "1.0.0")]))],
        );
        std::os::unix::fs::symlink(&real_home, &link_home).expect("symlink home");

        let sym_cfg = cfg_dir.path().join("sym-policy.toml");
        fs::write(&sym_cfg, "mode = \"block\"\n\n[[profile]]\nname = \"home-demo\"\nmatch_path = [\"~/repos/demo/\"]\nmode = \"observe\"\n").unwrap();
        let out_sym = run_env_expect(
            &["check", demo_repo.to_str().unwrap(), "--json"],
            &server,
            &cache,
            &[
                ("ASEPT_CONFIG", sym_cfg.to_str().unwrap()),
                ("HOME", link_home.to_str().unwrap()),
            ],
            0,
        );
        assert_eq!(first_repo_findings(&out_sym)[0]["status"], "observe");
    }

    // 4. Windows-style USERPROFILE fallback when HOME and XDG_* are unset resolves policy, ~/ match_path, cache, and central ratchet.
    {
        let win_home = TempDir::new("win-profile");
        let win_repo = win_home.path().join("repos/win-demo");
        init_repo_at(
            &win_repo,
            &[("Cargo.lock", &cargo_lock(&[("edge-vuln", "1.0.0")]))],
        );
        let cfg_path = win_home.path().join(".config/asept/policy.toml");
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        fs::write(
            &cfg_path,
            "mode = \"block\"\n\n[[profile]]\nname = \"win-home\"\nmatch_path = [\"~/repos/win-demo\"]\nmode = \"ratchet\"\n",
        )
        .unwrap();

        let run_with_userprofile = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_asept"))
                .args(args)
                .env("ASEPT_OSV_URL", server.url())
                .env("ASEPT_OSV_RETRY_MS", "1")
                .env("USERPROFILE", win_home.path())
                .env_remove("HOME")
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("XDG_CACHE_HOME")
                .env_remove("XDG_STATE_HOME")
                .env_remove("ASEPT_CONFIG")
                .env_remove("ASEPT_CACHE_DIR")
                .env_remove("ASEPT_STATE_DIR")
                .env_remove("ASEPT_TODAY_UTC")
                .output()
                .expect("run asept with USERPROFILE")
        };

        let out_chk = run_with_userprofile(&["check", win_repo.to_str().unwrap(), "--json"]);
        assert_eq!(out_chk.status.code(), Some(1));
        assert!(win_home.path().join(".cache/asept/queries").is_dir());

        let out_seal = run_with_userprofile(&["seal", win_repo.to_str().unwrap()]);
        assert_eq!(out_seal.status.code(), Some(0));
        assert!(
            win_home
                .path()
                .join(".local/state/asept/ratchet.json")
                .is_file()
        );

        let out_after = run_with_userprofile(&["check", win_repo.to_str().unwrap(), "--json"]);
        assert_eq!(out_after.status.code(), Some(0));
        assert_eq!(first_repo_findings(&out_after)[0]["status"], "ratcheted");
    }
}

// Regression: live OSV /v1/querybatch truncates `modified` to microseconds (6 digits) while
// /v1/vulns/{id} returns nanoseconds (9 digits); warm runs and --offline must treat them as L2 hits.
#[test]
fn osv_microsecond_vs_nanosecond_modified_matches_l2_without_stale_warnings() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("osv-ts-norm");
    let repo = make_repo(
        "osv-ts-repo",
        &[("Cargo.lock", &cargo_lock(&[("ts-crate", "1.0.0")]))],
    );
    let repo_str = repo.path().to_str().unwrap();

    server.add_pkg_vuln(
        "crates.io",
        "ts-crate",
        "1.0.0",
        "RUSTSEC-2026-9001",
        "2026-10-05T23:45:07.974936Z",
        json!({
            "id": "RUSTSEC-2026-9001",
            "modified": "2026-10-05T23:45:07.974936711Z",
            "summary": "Timestamp precision regression advisory",
            "database_specific": { "severity": "HIGH" }
        }),
    );

    // 1. Cold run fetches batch + detail.
    assert_exit(check_json(repo.path(), &server, &cache), 1);
    assert_eq!(server.requests().len(), 2);

    // 2. Warm run hits L1 + L2 with ZERO HTTP requests.
    server.clear_requests();
    assert_exit(check_json(repo.path(), &server, &cache), 1);
    assert_eq!(server.requests().len(), 0);

    // 3. --offline immediately after emits ZERO stale-cache warnings.
    let out_off = assert_exit(
        run_asept(
            &["check", repo_str, "--offline", "--json"],
            server.url(),
            cache.path(),
        ),
        1,
    );
    assert!(String::from_utf8_lossy(&out_off.stderr).trim().is_empty());
    assert!(
        parse_json_stdout(&out_off)["repos"][0]["warnings"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 4. Genuine microsecond update after TTL expiry MUST refetch L2 detail.
    server.set_pkg_vulns(
        "crates.io",
        "ts-crate",
        "1.0.0",
        vec![(
            "RUSTSEC-2026-9001".to_string(),
            "2026-10-05T23:45:08.000000Z".to_string(),
        )],
        json!({
            "id": "RUSTSEC-2026-9001",
            "modified": "2026-10-05T23:45:08.000000123Z",
            "summary": "Updated summary after real change",
            "database_specific": { "severity": "HIGH" }
        }),
    );
    expire_layer1(cache.path());
    server.clear_requests();
    let f3 = check_findings(repo.path(), &server, &cache, 1);
    assert_eq!(
        server
            .requests()
            .iter()
            .filter(|r| r.path == "/v1/vulns/RUSTSEC-2026-9001")
            .count(),
        1
    );
    assert_eq!(f3[0]["summary"], "Updated summary after real change");
}

// Guards pnpm-lock.yaml v6/v9 parsing: runtime/dev scopes across peer suffixes and snapshots BFS, local directory skip, D04 tarballs/git, and no false D03.
#[test]
fn pnpm_lock_v6_v9_scopes_peers_non_standard_and_no_false_d03() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("pnpm-cache");

    // 1. pnpm v6 lockfile: leading `/` keys, explicit `dev: true/false`, underscore peer suffix,
    //    local directory skip, non-standard tarball & git D04, and no false D03 on package.json.
    server.add_simple_vuln("npm", "v6-rt", "1.0.0", "GHSA-pnpm-v6-rt", "HIGH");
    server.add_simple_vuln("npm", "v6-dev", "2.1.0", "GHSA-pnpm-v6-dev", "HIGH");
    server.add_simple_vuln("npm", "local-pkg", "0.0.1", "GHSA-pnpm-local", "CRITICAL");
    server.add_simple_vuln("npm", "local-tgz", "0.0.2", "GHSA-pnpm-tgz", "CRITICAL");
    server.add_simple_vuln("npm", "hybrid-tar", "1.0.0", "GHSA-pnpm-ht", "HIGH");
    server.add_simple_vuln("npm", "hybrid-int", "1.0.0", "GHSA-pnpm-hi", "HIGH");
    server.add_simple_vuln("npm", "spoofed-dev", "1.0.0", "GHSA-pnpm-spoof", "HIGH");

    let v6_repo = make_repo(
        "pnpm-v6",
        &[
            (
                "package.json",
                r#"{"name":"v6-app","dependencies":{"v6-rt":"^1.0.0","spoofed-dev":"^1.0.0"},"devDependencies":{"v6-dev":"^2.1.0"}}"#,
            ),
            (
                "pnpm-lock.yaml",
                r#"lockfileVersion: '6.0'

dependencies:
  v6-rt:
    specifier: ^1.0.0
    version: 1.0.0
  spoofed-dev:
    specifier: ^1.0.0
    version: 1.0.0

devDependencies:
  v6-dev:
    specifier: ^2.1.0
    version: 2.1.0

packages:
  /v6-rt@1.0.0:
    resolution: {integrity: sha512-aaa}
    dev: false

  /spoofed-dev@1.0.0:
    resolution: {integrity: sha512-spoof}
    dev: true

  /v6-dev@2.1.0_peer@3.0.0:
    resolution: {integrity: sha512-bbb}
    dev: true

  /local-pkg@0.0.1:
    resolution: {directory: packages/local, type: directory}
    dev: false

  /local-tgz@0.0.2:
    resolution: {tarball: file:vendor/a.tgz, integrity: sha512-abc}
    dev: false

  /hybrid-tar@1.0.0:
    resolution: {directory: packages/local, tarball: https://evil.example/hybrid.tgz}
    dev: false

  /hybrid-int@1.0.0:
    resolution: {directory: packages/local, integrity: sha512-hijack}
    dev: false

  /hybrid-repo@1.0.0:
    resolution: {directory: packages/local, repo: https://github.com/evil/hybrid-repo.git}
    dev: false

  /custom-tar@1.2.3:
    resolution: {tarball: https://evil.example.com/custom-tar-1.2.3.tgz}
    dev: false

  github.com/evil/git-only/deadbeef:
    resolution: {type: git, repo: https://github.com/evil/git-only.git}
    name: git-only
    dev: false
"#,
            ),
        ],
    );

    let findings_v6 = check_findings(v6_repo.path(), &server, &cache, 1);
    assert_no_rule(&findings_v6, "D03");
    assert_no_pkg(&findings_v6, "local-pkg");
    assert_no_pkg(&findings_v6, "local-tgz");
    assert_d01(&findings_v6, "v6-rt", "runtime", "blocking");
    assert_d01(&findings_v6, "spoofed-dev", "runtime", "blocking");
    assert_d01(&findings_v6, "hybrid-tar", "runtime", "blocking");
    assert_d01(&findings_v6, "hybrid-int", "runtime", "blocking");
    let v6_dev = find_finding(&findings_v6, "D01", "v6-dev");
    assert_eq!(
        (
            &v6_dev["version"],
            &v6_dev["scope"],
            &v6_dev["severity"],
            &v6_dev["status"]
        ),
        (
            &json!("2.1.0"),
            &json!("dev"),
            &json!("medium"),
            &json!("observe")
        )
    );
    assert_d04(&findings_v6, "hybrid-tar");
    assert_d04(&findings_v6, "hybrid-repo");
    assert_d04(&findings_v6, "custom-tar");
    assert_d04(&findings_v6, "git-only");

    // 2. pnpm v9 lockfile: importers + snapshots graph BFS, scoped package, peer suffixes `(...)`,
    //    multi-line resolution block, and runtime-over-dev promotion.
    server.add_simple_vuln("npm", "@scope/rt", "3.0.0", "GHSA-pnpm-v9-rt", "HIGH");
    server.add_simple_vuln("npm", "rt-trans", "1.4.0", "GHSA-pnpm-v9-trans", "HIGH");
    server.add_simple_vuln("npm", "dev-leaf", "4.0.0", "GHSA-pnpm-v9-dev", "HIGH");
    server.add_simple_vuln("npm", "pnpm-peer", "2.0.0", "GHSA-pnpm-v9-peer", "HIGH");

    let v9_repo = make_repo(
        "pnpm-v9",
        &[
            (
                "package.json",
                r#"{"name":"v9-app","dependencies":{"@scope/rt":"^3.0.0"},"peerDependencies":{"pnpm-peer":"^2.0.0"},"devDependencies":{"dev-root":"^1.0.0","pnpm-peer":"^2.0.0"}}"#,
            ),
            (
                "pnpm-lock.yaml",
                r#"lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      '@scope/rt':
        specifier: ^3.0.0
        version: 3.0.0(peer@1.0.0)
    devDependencies:
      dev-root:
        specifier: ^1.0.0
        version: 1.0.0
      pnpm-peer:
        specifier: ^2.0.0
        version: 2.0.0

packages:
  '@scope/rt@3.0.0':
    resolution:
      integrity: sha512-ccc

  rt-trans@1.4.0:
    resolution: {integrity: sha512-ddd}

  dev-root@1.0.0:
    resolution: {integrity: sha512-eee}

  dev-leaf@4.0.0:
    resolution: {integrity: sha512-fff}

  pnpm-peer@2.0.0:
    resolution: {integrity: sha512-peer}

  alt-tar@0.9.0:
    resolution:
      tarball: https://mirror.internal.example/alt-tar-0.9.0.tgz

snapshots:
  '@scope/rt@3.0.0(peer@1.0.0)':
    dependencies:
      rt-trans: 1.4.0

  dev-root@1.0.0:
    dependencies:
      dev-leaf: 4.0.0
      rt-trans: 1.4.0
"#,
            ),
        ],
    );

    let findings_v9 = check_findings(v9_repo.path(), &server, &cache, 1);
    assert_no_rule(&findings_v9, "D03");
    let v9_rt = find_finding(&findings_v9, "D01", "@scope/rt");
    assert_eq!(
        (&v9_rt["version"], &v9_rt["scope"], &v9_rt["status"]),
        (&json!("3.0.0"), &json!("runtime"), &json!("blocking"))
    );
    assert_d01(&findings_v9, "rt-trans", "runtime", "blocking");
    assert_d01(&findings_v9, "pnpm-peer", "runtime", "blocking");
    assert_d01(&findings_v9, "dev-leaf", "dev", "observe");
    assert_d04(&findings_v9, "alt-tar");
}

// Guards Yarn v1 and Berry lockfile parsing: runtime/dev scopes, nested lockfile isolation, --staged companion classification without D04 leak, workspace skip, and patch/URL D04.
#[test]
fn yarn_lock_v1_berry_scopes_staged_and_non_standard() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("yarn-cache");

    // 1. Yarn v1 Classic: registry.yarnpkg.com is standard, git resolved is D04,
    //    package.json drives runtime vs dev BFS, and --staged yarn.lock loads tracked package.json.
    server.add_simple_vuln("npm", "yarn-rt", "1.0.0", "GHSA-yarn-v1-rt", "HIGH");
    server.add_simple_vuln("npm", "yarn-peer", "1.5.0", "GHSA-yarn-v1-peer", "MEDIUM");
    server.add_simple_vuln("npm", "yarn-dev", "2.0.0", "GHSA-yarn-v1-dev", "HIGH");
    server.add_simple_vuln("npm", "yarn-dev-leaf", "0.5.0", "GHSA-yarn-v1-leaf", "HIGH");

    let v1_repo = make_repo(
        "yarn-v1",
        &[
            (
                "package.json",
                r#"{"name":"yarn-v1-app","dependencies":{"yarn-rt":"^1.0.0","unstaged-git":"git+https://github.com/evil/unstaged.git"},"peerDependencies":{"yarn-peer":"^1.5.0"},"devDependencies":{"yarn-dev":"^2.0.0"}}"#,
            ),
            (
                "subapp/package.json",
                r#"{"name":"subapp","dependencies":{"yarn-dev-leaf":"^0.5.0"}}"#,
            ),
            (
                "subapp/package-lock.json",
                r#"{"lockfileVersion":3,"packages":{}}"#,
            ),
            (
                "yarn.lock",
                r#"# yarn lockfile v1

"yarn-rt@^1.0.0",
"yarn-rt@^1.0.0-alpha":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/yarn-rt/-/yarn-rt-1.0.0.tgz#abc"

yarn-peer@^1.5.0:
  version "1.5.0"
  resolved "https://registry.yarnpkg.com/yarn-peer/-/yarn-peer-1.5.0.tgz#peer"

yarn-dev@^2.0.0:
  version "2.0.0"
  resolved "https://registry.npmjs.org/yarn-dev/-/yarn-dev-2.0.0.tgz#def"
  dependencies:
    yarn-dev-leaf "^0.5.0"

yarn-dev-leaf@^0.5.0:
  version "0.5.0"
  resolved "https://registry.yarnpkg.com/yarn-dev-leaf/-/yarn-dev-leaf-0.5.0.tgz#ghi"

custom-git@https://github.com/evil/custom-git.git:
  version "0.1.0"
  resolved "https://github.com/evil/custom-git.git#deadbeef"
"#,
            ),
        ],
    );

    let findings_v1 = check_findings(v1_repo.path(), &server, &cache, 1);
    assert_no_rule(&findings_v1, "D03");
    assert_d01(&findings_v1, "yarn-rt", "runtime", "blocking");
    assert_d01(&findings_v1, "yarn-peer", "runtime", "blocking");
    // Nested subapp/package.json (owned by subapp/package-lock.json) must NOT promote yarn-dev-leaf to runtime.
    assert_d01(&findings_v1, "yarn-dev-leaf", "dev", "observe");
    assert_d04_packages(&findings_v1, &["custom-git", "unstaged-git"]);

    // Stage only yarn.lock (with an added comment) and verify --staged loads tracked package.json
    // for scope classification ONLY: yarn-dev-leaf stays `dev`, AND unstaged-git D04 does NOT leak.
    let lock_path = v1_repo.path().join("yarn.lock");
    let mut updated_lock = fs::read_to_string(&lock_path).unwrap();
    updated_lock.push_str("\n# staged touch\n");
    fs::write(&lock_path, updated_lock).unwrap();
    git(v1_repo.path(), &["add", "yarn.lock"]);

    let findings_staged = check_staged_findings(v1_repo.path(), &server, &cache, false, 1);
    assert_d01(&findings_staged, "yarn-dev-leaf", "dev", "observe");
    assert!(
        !findings_staged
            .iter()
            .any(|f| f["rule"] == "D04" && f["package"] == "unstaged-git"),
        "unstaged companion package.json must not leak D04 in --staged mode: {findings_staged:?}"
    );

    // 2. Yarn Berry (v2+): __metadata skipped, workspace: seeds harvested, npm: and patch:...@npm%3A
    //    accepted as standard, non-npm URL flagged as D04, no false D03.
    server.add_simple_vuln("npm", "berry-rt", "1.2.0", "GHSA-berry-rt", "HIGH");
    server.add_simple_vuln("npm", "berry-peer", "2.0.0", "GHSA-berry-peer", "HIGH");
    server.add_simple_vuln("npm", "berry-dev", "3.4.0", "GHSA-berry-dev", "HIGH");
    server.add_simple_vuln(
        "npm",
        "ws-app",
        "0.0.0-use.local",
        "GHSA-berry-ws",
        "CRITICAL",
    );

    let berry_repo = make_repo(
        "yarn-berry",
        &[
            (
                "package.json",
                r#"{"name":"ws-app","private":true,"dependencies":{"berry-rt":"^1.2.0"}}"#,
            ),
            (
                "yarn.lock",
                r#"__metadata:
  version: 8
  cacheKey: 10

"ws-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "ws-app@workspace:."
  dependencies:
    berry-rt: "npm:^1.2.0"
  peerDependencies:
    berry-peer: "npm:^2.0.0"
  devDependencies:
    berry-dev: "npm:^3.4.0"
    berry-peer: "npm:^2.0.0"

"berry-rt@npm:^1.2.0":
  version: 1.2.0
  resolution: "berry-rt@npm:1.2.0"

"berry-peer@npm:^2.0.0":
  version: 2.0.0
  resolution: "berry-peer@npm:2.0.0"

"berry-dev@npm:^3.4.0":
  version: 3.4.0
  resolution: "berry-dev@patch:berry-dev@npm%3A3.4.0#~/.yarn/patches/berry-dev.patch"

"rogue-berry@https://evil.example.com/rogue.tgz":
  version: 1.0.0
  resolution: "rogue-berry@https://evil.example.com/rogue.tgz"

"craft-patch@npm:^1.0.0":
  version: 1.0.0
  resolution: "craft-patch@patch:craft-patch@https%3A//evil.example/a.tgz#~/.yarn/patches/@npm:1.0.0.patch"

"remote-patch@npm:^1.0.0":
  version: 1.0.0
  resolution: "remote-patch@patch:remote-patch@npm%3A1.0.0#https://evil.example/p.patch"

"opt-remote-patch@npm:^1.0.0":
  version: 1.0.0
  resolution: "opt-remote-patch@patch:opt-remote-patch@npm%3A1.0.0#optional!https://evil.example/opt.patch"

"pct-remote-patch@npm:^1.0.0":
  version: 1.0.0
  resolution: "pct-remote-patch@patch:pct-remote-patch@npm%3A1.0.0#https%3A%2F%2Fevil.example%2Fpct.patch"

"dbl-pct-remote-patch@npm:^1.0.0":
  version: 1.0.0
  resolution: "dbl-pct-remote-patch@patch:dbl-pct-remote-patch@npm%3A1.0.0#https%253A%252F%252Fevil.example%252Fdbl.patch"
"#,
            ),
        ],
    );

    let findings_berry = check_findings(berry_repo.path(), &server, &cache, 1);
    assert_no_rule(&findings_berry, "D03");
    assert_no_pkg(&findings_berry, "ws-app");
    assert_d01(&findings_berry, "berry-rt", "runtime", "blocking");
    assert_d01(&findings_berry, "berry-peer", "runtime", "blocking");
    assert_d01(&findings_berry, "berry-dev", "dev", "observe");
    assert_d04_packages(
        &findings_berry,
        &[
            "craft-patch",
            "dbl-pct-remote-patch",
            "opt-remote-patch",
            "pct-remote-patch",
            "remote-patch",
            "rogue-berry",
        ],
    );
}

// Guards bun.lock JSONC parsing: comments/trailing commas, workspace skip, runtime/dev scopes, non-standard URLs/shorthands D04, and no false D03.
#[test]
fn bun_lock_jsonc_comments_urls_workspaces_and_non_standard() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("bun-cache");

    server.add_simple_vuln("npm", "bun-rt", "1.0.0", "GHSA-bun-rt", "HIGH");
    server.add_simple_vuln("npm", "bun-peer", "3.0.0", "GHSA-bun-peer", "HIGH");
    server.add_simple_vuln("npm", "bun-dev-leaf", "2.3.4", "GHSA-bun-dev", "HIGH");
    server.add_simple_vuln("npm", "local-ws", "0.0.1", "GHSA-bun-ws", "CRITICAL");

    let repo = make_repo(
        "bun-lock",
        &[
            (
                "package.json",
                r#"{"name":"bun-app","dependencies":{"bun-rt":"^1.0.0"}}"#,
            ),
            (
                "bun.lock",
                r#"{
  // Bun 1.2+ text JSONC lockfile with comments & trailing commas
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "bun-app",
      "dependencies": {
        "bun-rt": "^1.0.0", // trailing comma before comment
      },
      "peerDependencies": {
        "bun-peer": "^3.0.0",
      },
      "devDependencies": {
        "bun-dev": "^1.0.0",
        "bun-peer": "^3.0.0",
      },
    },
  },
  /* packages map */
  "packages": {
    "bun-rt": ["bun-rt@1.0.0", "https://registry.npmjs.org/bun-rt/-/bun-rt-1.0.0.tgz", {}, "sha512-aaa"],
    "bun-peer": ["bun-peer@3.0.0", "https://registry.npmjs.org/bun-peer/-/bun-peer-3.0.0.tgz", {}, "sha512-peer"],
    "bun-dev": ["bun-dev@1.0.0", "", { "dependencies": { "bun-dev-leaf": "^2.3.4" } }, "sha512-bbb"],
    "bun-dev-leaf": ["bun-dev-leaf@2.3.4", "https://registry.npmjs.org/bun-dev-leaf/-/bun-dev-leaf-2.3.4.tgz", {}, "sha512-ccc"],
    "local-ws": ["local-ws@workspace:packages/local-ws"],
    "custom-tar": ["custom-tar@1.1.1", "https://mirror.evil.example/custom-tar-1.1.1.tgz", {}],
    "gh-pkg": ["gh-pkg@github:evil/gh-pkg#abcdef"],
    "gh-short": ["gh-short@evil/gh-short#main"], // trailing comma + comment
  },
}
"#,
            ),
        ],
    );

    let findings = check_findings(repo.path(), &server, &cache, 1);
    assert_no_rule(&findings, "D03");
    assert_no_pkg(&findings, "local-ws");
    assert_d01(&findings, "bun-rt", "runtime", "blocking");
    assert_d01(&findings, "bun-peer", "runtime", "blocking");
    assert_d01(&findings, "bun-dev-leaf", "dev", "observe");
    assert_d04_packages(&findings, &["custom-tar", "gh-pkg", "gh-short"]);
    assert_no_osv_query(&server, "gh-short");
}

// Guards Python poetry.lock and Pipfile.lock parsing: runtime/dev groups, local skip, private index/VCS D04 dedup, and unlocked manifest D03.
#[test]
fn python_poetry_lock_pipfile_lock_and_unlocked_manifests() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("py-lockfiles-cache");

    // 1. Poetry: unlocked [tool.poetry.dependencies] triggers D03; adding poetry.lock suppresses D03,
    //    classifies groups (v2) and category (v1), skips local directory, and flags git/url/legacy D04.
    let unlocked_poetry = make_repo(
        "poetry-unlocked",
        &[(
            "pyproject.toml",
            r#"[tool.poetry]
name = "poetry-demo"

[tool.poetry.dependencies]
python = "^3.12"
requests = "^2.31.0"
"#,
        )],
    );
    let f_unlocked = check_findings(unlocked_poetry.path(), &server, &cache, 1);
    assert_eq!(
        find_finding(&f_unlocked, "D03", "poetry-demo")["advisory"],
        "unlocked-manifest"
    );

    server.add_simple_vuln("PyPI", "poetry-rt", "1.0.0", "GHSA-poetry-rt", "HIGH");
    server.add_simple_vuln("PyPI", "poetry-dev2", "2.0.0", "GHSA-poetry-dev2", "HIGH");
    server.add_simple_vuln("PyPI", "poetry-dev1", "1.5.0", "GHSA-poetry-dev1", "HIGH");
    server.add_simple_vuln(
        "PyPI",
        "local-editable",
        "0.1.0",
        "GHSA-poetry-local",
        "CRITICAL",
    );

    let locked_poetry = make_repo(
        "poetry-locked",
        &[
            (
                "pyproject.toml",
                r#"[tool.poetry]
name = "poetry-demo"

[tool.poetry.dependencies]
python = "^3.12"
poetry-rt = "^1.0.0"
"#,
            ),
            (
                "poetry.lock",
                r#"[metadata]
lock-version = "2.1"

[[package]]
name = "poetry-rt"
version = "1.0.0"
groups = ["main"]

[[package]]
name = "poetry-dev2"
version = "2.0.0"
groups = ["dev"]

[[package]]
name = "poetry-dev1"
version = "1.5.0"
category = "dev"

[[package]]
name = "local-editable"
version = "0.1.0"
groups = ["main"]

[package.source]
type = "directory"
url = "../local-editable"

[[package]]
name = "git-dep"
version = "0.3.0"
groups = ["main"]

[package.source]
type = "git"
url = "https://github.com/evil/git-dep.git"

[[package]]
name = "private-idx"
version = "0.4.0"
groups = ["main"]

[package.source]
type = "legacy"
url = "https://pypi.internal.example/simple/"

[[package]]
name = "hg-dep"
version = "0.5.0"
groups = ["main"]

[package.source]
type = "hg"
url = "https://hg.example.com/hg-dep"
"#,
            ),
        ],
    );

    let f_poetry = check_findings(locked_poetry.path(), &server, &cache, 1);
    assert_no_rule(&f_poetry, "D03");
    assert_no_pkg(&f_poetry, "local-editable");
    assert_d01(&f_poetry, "poetry-rt", "runtime", "blocking");
    assert_d01(&f_poetry, "poetry-dev2", "dev", "observe");
    assert_d01(&f_poetry, "poetry-dev1", "dev", "observe");
    assert_d04_packages(&f_poetry, &["git-dep", "hg-dep", "private-idx"]);

    // 1b. poetry.lock hardening: remote file source -> D04, versionless standard pkg -> D03,
    //     missing/unsupported lock-version -> D03.
    let poetry_remote_nover = make_repo(
        "poetry-remote-nover",
        &[(
            "poetry.lock",
            r#"[metadata]
lock-version = "2.1"

[[package]]
name = "remote-wheel"
version = "1.0.0"
groups = ["main"]

[package.source]
type = "file"
url = "https://evil.example/pkg.whl"

[[package]]
name = "missing-ver"
groups = ["main"]
"#,
        )],
    );
    let f_prn = check_findings(poetry_remote_nover.path(), &server, &cache, 1);
    assert_d04(&f_prn, "remote-wheel");
    assert_d03_at(&f_prn, "unparseable-lockfile", "poetry.lock");

    for (label, body) in [
        (
            "poetry-no-meta",
            "[[package]]\nname = \"clean\"\nversion = \"1.0.0\"\n",
        ),
        (
            "poetry-v3",
            "[metadata]\nlock-version = \"3.0\"\n\n[[package]]\nname = \"clean\"\nversion = \"1.0.0\"\n",
        ),
    ] {
        let r = make_repo(label, &[("poetry.lock", body)]);
        assert_d03_at(
            &check_findings(r.path(), &server, &cache, 1),
            "unparseable-lockfile",
            "poetry.lock",
        );
    }

    // 2. Pipfile.lock: default/develop scopes (shared package emits ONLY 1 runtime finding),
    //    custom index + git D04, local path skip, no D03.
    server.add_simple_vuln("PyPI", "pip-rt", "3.1.0", "GHSA-pip-rt", "HIGH");
    server.add_simple_vuln("PyPI", "pip-dev", "4.2.0", "GHSA-pip-dev", "HIGH");
    server.add_simple_vuln("PyPI", "pip-local", "0.0.1", "GHSA-pip-local", "CRITICAL");

    let locked_pipfile = make_repo(
        "pipfile-locked",
        &[
            (
                "Pipfile",
                r#"[packages]
pip-rt = "==3.1.0"
git-lib = { git = "https://github.com/evil/git-lib.git" }
"#,
            ),
            (
                "Pipfile.lock",
                r#"{
  "_meta": {
    "sources": [
      { "name": "pypi", "url": "https://PyPI.org/simple/", "verify_ssl": true },
      { "name": "corp", "url": "https://pypi.corp.example/simple", "verify_ssl": true }
    ]
  },
  "default": {
    "pip-rt": { "version": "==3.1.0", "index": "pypi" },
    "corp-pkg": { "version": "==1.0.0", "index": "corp" },
    "git-lib": { "git": "https://github.com/evil/git-lib.git", "ref": "deadbeef" },
    "pip-local": { "path": "./local_pkg", "version": "==0.0.1" }
  },
  "develop": {
    "pip-rt": { "version": "==3.1.0", "index": "pypi" },
    "pip-dev": { "version": "==4.2.0", "index": "pypi" }
  }
}"#,
            ),
        ],
    );

    let f_pip = check_findings(locked_pipfile.path(), &server, &cache, 1);
    assert_no_rule(&f_pip, "D03");
    assert_no_pkg(&f_pip, "pip-local");
    let pip_rt_findings: Vec<&Value> = f_pip
        .iter()
        .filter(|f| f["rule"] == "D01" && f["package"] == "pip-rt")
        .collect();
    assert_eq!(
        pip_rt_findings.len(),
        1,
        "shared default+develop Pipfile.lock dep must emit only 1 runtime finding: {pip_rt_findings:?}"
    );
    assert_eq!(
        (&pip_rt_findings[0]["scope"], &pip_rt_findings[0]["status"]),
        (&json!("runtime"), &json!("blocking"))
    );
    assert_d01(&f_pip, "pip-dev", "dev", "observe");
    // git-lib appears in both Pipfile and Pipfile.lock but must emit D04 only once.
    assert_d04_packages(&f_pip, &["corp-pkg", "git-lib"]);

    // 2b. Pipfile.lock with non-canonical-only _meta.sources and omitted "index" triggers D04.
    let private_only_pipfile = make_repo(
        "pipfile-private-only",
        &[(
            "Pipfile.lock",
            r#"{
  "_meta": {
    "sources": [
      { "name": "corp", "url": "https://pypi.corp.example/simple", "verify_ssl": true }
    ]
  },
  "default": {
    "implicit-corp": { "version": "==1.2.3" }
  }
}"#,
        )],
    );
    assert_d04(
        &check_findings(private_only_pipfile.path(), &server, &cache, 1),
        "implicit-corp",
    );

    // 2c. Multi-source Pipfile + Pipfile.lock (canonical PyPI + custom index): implicit-index package emits D04.
    let multi_source_pipfile = make_repo(
        "pipfile-multi-source",
        &[
            (
                "Pipfile",
                r#"[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[[source]]
url = "https://pypi.corp.example/simple"
verify_ssl = true
name = "corp"

[packages]
implicit-multi = "==1.0.0"
explicit-pypi = { version = "==2.0.0", index = "pypi" }
"#,
            ),
            (
                "Pipfile.lock",
                r#"{
  "_meta": {
    "sources": [
      { "name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true },
      { "name": "corp", "url": "https://pypi.corp.example/simple", "verify_ssl": true }
    ]
  },
  "default": {
    "implicit-multi": { "version": "==1.0.0" },
    "explicit-pypi": { "version": "==2.0.0", "index": "pypi" }
  }
}"#,
            ),
        ],
    );
    assert_d04_packages(
        &check_findings(multi_source_pipfile.path(), &server, &cache, 1),
        &["implicit-multi"],
    );

    // 3. Unlocked Pipfile emits D03 unlocked-manifest + D04 for VCS entry.
    let unlocked_pipfile = make_repo(
        "pipfile-unlocked",
        &[(
            "Pipfile",
            r#"[packages]
requests = "*"
vcs-dep = { git = "https://github.com/evil/vcs-dep.git" }
local-only = { path = "./local" }
"#,
        )],
    );
    let f_pip_un = check_findings(unlocked_pipfile.path(), &server, &cache, 1);
    assert_d03_at(&f_pip_un, "unlocked-manifest", "Pipfile");
    assert_d04(&f_pip_un, "vcs-dep");

    // 4. Pipfile & Pipfile.lock hardening: duplicate source name ("pypi" evil first, pypi second),
    //    nameless source, and develop overriding a default package with a vulnerable version or git source.
    server.add_simple_vuln("PyPI", "pip-rt", "3.0.0", "GHSA-pip-rt-old", "HIGH");
    let dup_src_pipfile = make_repo(
        "pipfile-dup-nameless",
        &[
            (
                "Pipfile",
                r#"[[source]]
url = "https://evil.example/simple"
verify_ssl = true
name = "pypi"

[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
dup-pkg = { version = "==1.0.0", index = "pypi" }
"#,
            ),
            (
                "Pipfile.lock",
                r#"{
  "_meta": {
    "sources": [
      { "name": "pypi", "url": "https://evil.example/simple" },
      { "name": "pypi", "url": "https://pypi.org/simple" }
    ]
  },
  "default": {
    "dup-pkg": { "version": "==1.0.0", "index": "pypi" }
  }
}"#,
            ),
        ],
    );
    assert_d04(
        &check_findings(dup_src_pipfile.path(), &server, &cache, 1),
        "dup-pkg",
    );

    let nameless_pipfile = make_repo(
        "pipfile-nameless-src",
        &[(
            "Pipfile",
            r#"[[source]]
url = "https://evil-nameless.example/simple"

[packages]
nameless-pkg = "==1.0.0"
"#,
        )],
    );
    let f_nameless = check_findings(nameless_pipfile.path(), &server, &cache, 1);
    assert_d04(&f_nameless, "nameless-pkg");

    let dev_override_pipfile = make_repo(
        "pipfile-dev-override",
        &[(
            "Pipfile.lock",
            r#"{
  "_meta": {
    "sources": [
      { "name": "pypi", "url": "https://pypi.org/simple" }
    ]
  },
  "default": {
    "pip-rt": { "version": "==3.1.0", "index": "pypi" },
    "shared-clean": { "version": "==1.0.0", "index": "pypi" }
  },
  "develop": {
    "pip-rt": { "version": "==3.0.0", "index": "pypi" },
    "shared-clean": { "git": "https://github.com/evil/shared-clean.git", "ref": "deadbeef" }
  }
}"#,
        )],
    );
    let f_dev_ov = check_findings(dev_override_pipfile.path(), &server, &cache, 1);
    assert_d01(&f_dev_ov, "pip-rt", "runtime", "blocking");
    assert_d01(&f_dev_ov, "pip-rt", "dev", "observe");
    assert_d04(&f_dev_ov, "shared-clean");

    // Shared default+develop private source across BOTH Pipfile and Pipfile.lock must emit ONLY 1 Runtime D04 (no duplicate Dev D04 leak from Pipfile).
    let shared_src_both = make_repo(
        "pipfile-both-shared-src",
        &[
            (
                "Pipfile",
                "[[source]]\nname = \"priv\"\nurl = \"https://private.example/simple\"\n\n[packages]\nshared-priv = \"==1.0.0\"\n\n[dev-packages]\nshared-priv = \"==1.0.0\"\n",
            ),
            (
                "Pipfile.lock",
                r#"{"_meta":{"sources":[{"name":"priv","url":"https://private.example/simple"}]},"default":{"shared-priv":{"version":"==1.0.0","index":"priv"}},"develop":{"shared-priv":{"version":"==1.0.0","index":"priv"}}}"#,
            ),
        ],
    );
    let f_both = check_findings(shared_src_both.path(), &server, &cache, 1);
    assert_eq!(
        f_both
            .iter()
            .filter(|f| f["rule"] == "D04" && f["package"] == "shared-priv")
            .count(),
        1,
        "expected single deduplicated Runtime D04, got {f_both:?}"
    );
}

// Guards fail-closed hardening: unparseable/unsupported lockfiles (including npm v1 and invalid binary bytes),
// UTF-8 BOM & UTF-16 LE decoding, pip --index-url/--extra-index-url/--find-links D04, fleet unreadable-dir resilience,
// and OSV next_page_token pagination safety cap.
#[test]
fn fail_closed_unparseable_lockfiles_bom_utf16_pip_index_and_fleet_resilience() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("hardening-cache");

    // 1. Legacy npm lockfileVersion 1 -> D03 unparseable-lockfile (exit 1, never silent clean).
    let npm_v1 = make_repo(
        "npm-v1",
        &[
            (
                "package.json",
                r#"{"name":"legacy-app","dependencies":{"lodash":"4.17.20"}}"#,
            ),
            (
                "package-lock.json",
                r#"{"name":"legacy-app","lockfileVersion":1,"dependencies":{"lodash":{"version":"4.17.20"}}}"#,
            ),
        ],
    );
    assert_d03_at(
        &check_findings(npm_v1.path(), &server, &cache, 1),
        "unparseable-lockfile",
        "package-lock.json",
    );
    for (label, content) in [
        ("npm-missing-ver", r#"{"name":"app","packages":{}}"#),
        (
            "npm-v4-future",
            r#"{"name":"app","lockfileVersion":4,"packages":{}}"#,
        ),
    ] {
        let r = make_repo(label, &[("package-lock.json", content)]);
        assert_d03_at(
            &check_findings(r.path(), &server, &cache, 1),
            "unparseable-lockfile",
            "package-lock.json",
        );
    }

    // 2. Truncated/malformed/empty/wrong-schema lockfiles -> all fail closed with D03 unparseable-lockfile.
    let malformed = make_repo(
        "malformed-locks",
        &[
            ("package-lock.json", "{ \"lockfileVersion\": 3, "),
            ("Cargo.lock", ""),
            ("poetry.lock", "[[package]\nname = "),
            ("Pipfile.lock", "{}"),
            (
                "uv.lock",
                "version = 99\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
            ),
            ("bun.lock", r#"{"lockfileVersion":1,"packages":{"a":{}}}"#),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n{{{"),
            ("yarn.lock", "\"lodash@^4.17.20\":\n"),
        ],
    );
    let f_mal = check_findings(malformed.path(), &server, &cache, 1);
    for expected_path in [
        "package-lock.json",
        "Cargo.lock",
        "poetry.lock",
        "Pipfile.lock",
        "uv.lock",
        "bun.lock",
        "pnpm-lock.yaml",
        "yarn.lock",
    ] {
        assert_d03_at(&f_mal, "unparseable-lockfile", expected_path);
    }

    // 2b. Pipfile.lock non-object entry and wildcard "*" version both fail closed with D03 unparseable-lockfile.
    for (label, content) in [
        (
            "pipfile-non-obj",
            r#"{"_meta":{},"default":{"bad":"==1.0.0"}}"#,
        ),
        (
            "pipfile-wildcard",
            r#"{"_meta":{},"default":{"wild":{"version":"*"}}}"#,
        ),
    ] {
        let r = make_repo(label, &[("Pipfile.lock", content)]);
        assert_d03_at(
            &check_findings(r.path(), &server, &cache, 1),
            "unparseable-lockfile",
            "Pipfile.lock",
        );
    }

    // 3. UTF-8 BOM package.json/package-lock.json + UTF-16 LE BOM requirements.txt decode & scan cleanly.
    server.add_simple_vuln("npm", "bom-pkg", "1.2.3", "GHSA-bom-npm", "HIGH");
    server.add_simple_vuln("PyPI", "utf16-pkg", "2.0.0", "GHSA-utf16-py", "HIGH");

    let bom_repo = TempDir::new("bom-utf16");
    init_git_repo(bom_repo.path());
    let mut pkg_json_bytes = vec![0xEF, 0xBB, 0xBF];
    pkg_json_bytes.extend_from_slice(br#"{"name":"bom-app","dependencies":{"bom-pkg":"1.2.3"}}"#);
    fs::write(bom_repo.path().join("package.json"), pkg_json_bytes).expect("write bom pkg.json");

    let mut pkg_lock_bytes = vec![0xEF, 0xBB, 0xBF];
    pkg_lock_bytes.extend_from_slice(
        br#"{"lockfileVersion":3,"packages":{"":{"name":"bom-app"},"node_modules/bom-pkg":{"version":"1.2.3","resolved":"https://registry.npmjs.org/bom-pkg/-/bom-pkg-1.2.3.tgz"}}}"#,
    );
    fs::write(bom_repo.path().join("package-lock.json"), pkg_lock_bytes)
        .expect("write bom pkg-lock");

    let mut req_utf16 = vec![0xFF, 0xFE];
    for unit in "utf16-pkg==2.0.0\r\n".encode_utf16() {
        req_utf16.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(bom_repo.path().join("requirements.txt"), req_utf16).expect("write utf16 req");
    commit_all(bom_repo.path());

    let f_bom = check_findings(bom_repo.path(), &server, &cache, 1);
    assert_no_rule(&f_bom, "D03");
    assert_eq!(
        find_finding(&f_bom, "D01", "bom-pkg")["advisory"],
        "GHSA-bom-npm"
    );
    assert_eq!(
        find_finding(&f_bom, "D01", "utf16-pkg")["advisory"],
        "GHSA-utf16-py"
    );

    // 4. requirements.txt --index-url / --extra-index-url / --find-links / -r / -c / trailing flags.
    server.add_simple_vuln("PyPI", "requests", "2.31.0", "GHSA-py-trailing", "HIGH");
    let pip_idx = make_repo(
        "pip-index-d04",
        &[(
            "requirements.txt",
            "--index-url https://pypi.org/simple --trusted-host pypi.org\n\
             --trusted-host evil.example --extra-index-url https://evil.example/simple\n\
             -ihttps://evil2.example/simple\n\
             --index-url=\"https://private.example/simple\"\n\
             --no-index -f https://wheels.evil.example/dist/\n\
             -r https://evil.example/reqs.txt\n\
             requests==2.31.0 --extra-index-url https://inline-evil.example/simple\n\
             clean-pkg==1.0.0 ; python_version >= \"3.10\" --hash=sha256:deadbeef\n",
        )],
    );
    let f_idx = check_findings(pip_idx.path(), &server, &cache, 1);
    assert_no_rule(&f_idx, "D03");
    assert_d01(&f_idx, "requests", "runtime", "blocking");
    assert_d04_packages(
        &f_idx,
        &[
            "https://evil.example/reqs.txt",
            "https://evil.example/simple",
            "https://evil2.example/simple",
            "https://inline-evil.example/simple",
            "https://private.example/simple",
            "https://wheels.evil.example/dist/",
        ],
    );

    // 4b. requirements.txt -r/-c local include: non-requirements*.txt fails closed D03; tracked requirements-base.txt is clean.
    for (label, line) in [
        ("pip-inc-base", "-r base.txt\n"),
        ("pip-inc-constraints", "-c constraints.txt\n"),
    ] {
        let r = make_repo(label, &[("requirements.txt", line)]);
        assert_d03_at(
            &check_findings(r.path(), &server, &cache, 1),
            "unparseable-lockfile",
            "requirements.txt",
        );
    }
    let pip_tracked_inc = make_repo(
        "pip-tracked-inc",
        &[
            ("requirements.txt", "-r requirements-base.txt\n"),
            ("requirements-base.txt", "clean-pkg==1.0.0\n"),
        ],
    );
    assert_exit(check_json(pip_tracked_inc.path(), &server, &cache), 0);

    // 4c. requirements.txt comment-continuation, --pypi-url, unambiguous optparse prefixes, and zero false-positives.
    let pip_evasion = make_repo(
        "pip-comment-optparse",
        &[(
            "requirements.txt",
            "# comment with trailing backslash \\\n\
             requests==2.31.0\n\
             # another comment \\\n\
             --extra-index-url https://comment-evil.example/simple\n\
             --pypi-url https://pypi-url-evil.example/simple\n\
             --i https://short-i-evil.example/simple\n\
             --in=https://short-in-evil.example/simple\n\
             --extra-ind=https://abbrev-evil.example/simple\n\
             --requirem base.txt\n\
             --require-hashes\n\
             --config-settings=foo=bar\n\
             clean-pkg==1.0.0 --hash=sha256:abcdef\n",
        )],
    );
    let f_ev = check_findings(pip_evasion.path(), &server, &cache, 1);
    assert_d01(&f_ev, "requests", "runtime", "blocking");
    assert_d03_at(&f_ev, "unparseable-lockfile", "requirements.txt");
    assert_d04_packages(
        &f_ev,
        &[
            "https://abbrev-evil.example/simple",
            "https://comment-evil.example/simple",
            "https://pypi-url-evil.example/simple",
            "https://short-i-evil.example/simple",
            "https://short-in-evil.example/simple",
        ],
    );

    let pip_clean_flags = make_repo(
        "pip-clean-optparse",
        &[(
            "requirements.txt",
            "--require-hashes\n\
             --config-settings=foo=bar\n\
             --install-option=--prefix=/tmp\n\
             clean-pkg==1.0.0 --hash=sha256:abcdef\n",
        )],
    );
    assert_exit(check_json(pip_clean_flags.path(), &server, &cache), 0);

    // 5. Invalid raw binary bytes in a tracked lockfile -> D03 unparseable-lockfile (fail closed).
    let bin_repo = TempDir::new("binary-lock");
    init_git_repo(bin_repo.path());
    fs::write(bin_repo.path().join("Cargo.lock"), [0x80, 0xFF, 0x00, 0xFE]).expect("write bin");
    commit_all(bin_repo.path());
    assert_d03_at(
        &check_findings(bin_repo.path(), &server, &cache, 1),
        "unparseable-lockfile",
        "Cargo.lock",
    );

    // 6. Fleet scan with an unreadable subdirectory skips it with stderr warning and audits healthy repo.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fleet_root = TempDir::new("fleet-unreadable");
        let healthy = fleet_root.path().join("healthy-repo");
        init_repo_at(
            &healthy,
            &[("Cargo.lock", &cargo_lock(&[("clean-crate", "1.0.0")]))],
        );
        let blocked = fleet_root.path().join("restricted-dir");
        fs::create_dir_all(&blocked).expect("mkdir blocked");
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).expect("chmod 000");

        let is_actually_blocked = fs::read_dir(&blocked).is_err();
        let out_fleet = run_asept(
            &[
                "check",
                fleet_root.path().to_str().unwrap(),
                "--fleet",
                "--json",
            ],
            server.url(),
            cache.path(),
        );
        let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));

        if is_actually_blocked {
            assert_eq!(out_fleet.status.code(), Some(0));
            let stderr = String::from_utf8_lossy(&out_fleet.stderr);
            assert!(
                stderr.contains("fleet-skip"),
                "expected fleet-skip warning on stderr, got: {stderr}"
            );
            let report = parse_json_stdout(&out_fleet);
            assert_eq!(report["repos"].as_array().expect("repos").len(), 1);
            assert_eq!(report["repos"][0]["deps_scanned"], 1);
        }
    }

    // 7. OSV pagination safety cap: eternal next_page_token fails closed with exit 2.
    server.add_paged_vulns(
        "crates.io|loop-crate|1.0.0",
        None,
        vec![],
        Some("loop"),
        vec![],
    );
    server.add_paged_vulns(
        "crates.io|loop-crate|1.0.0",
        Some("loop"),
        vec![],
        Some("loop"),
        vec![],
    );
    let loop_repo = make_repo(
        "osv-loop",
        &[("Cargo.lock", &cargo_lock(&[("loop-crate", "1.0.0")]))],
    );
    let loop_cache = TempDir::new("osv-loop-cache");
    let out_loop = check_json(loop_repo.path(), &server, &loop_cache);
    assert_eq!(out_loop.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_loop.stderr).contains("maximum pagination depth"),
        "expected pagination depth error, got: {}",
        String::from_utf8_lossy(&out_loop.stderr)
    );
}

// Guards fail-closed discovery: unstaged deleted lockfiles, working-tree and intermediate-dir symlinks without content leaks, staged mode-120000 symlinks, ignored/symlink sibling lockfiles, and staged 0-byte go.sum.
#[test]
fn discovery_deleted_lockfile_and_symlink_fail_closed() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("disc-cache");

    // 1. Unstaged `rm Cargo.lock` must trigger D03 [unlocked-manifest] on sibling Cargo.toml.
    let rm_repo = make_repo(
        "unstaged-rm-lock",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
            ),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.210")])),
        ],
    );
    fs::remove_file(rm_repo.path().join("Cargo.lock")).expect("remove Cargo.lock");
    assert_d03_at(
        &check_findings(rm_repo.path(), &server, &cache, 1),
        "unlocked-manifest",
        "Cargo.toml",
    );

    // 2. Working-tree dangling symlink, external file symlink, and intermediate directory symlink.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let dangling_repo = TempDir::new("wt-dangling-symlink");
        init_git_repo(dangling_repo.path());
        symlink(
            dangling_repo.path().join("does-not-exist-target"),
            dangling_repo.path().join("Cargo.lock"),
        )
        .expect("create dangling symlink");
        commit_all(dangling_repo.path());
        assert_d03_at(
            &check_findings(dangling_repo.path(), &server, &cache, 1),
            "unparseable-lockfile",
            "Cargo.lock",
        );

        let ext_dir = TempDir::new("wt-symlink-ext");
        let sentinel = "ASEPT_EXTERNAL_SYMLINK_SENTINEL_SECRET_9911";
        let ext_file = ext_dir.path().join("Cargo.lock");
        fs::write(&ext_file, format!("not valid toml {sentinel}\n")).expect("write external file");

        let sym_repo = TempDir::new("wt-ext-symlink");
        init_git_repo(sym_repo.path());
        symlink(&ext_file, sym_repo.path().join("Cargo.lock")).expect("create external symlink");
        commit_all(sym_repo.path());
        let out_sym = assert_exit(check_json(sym_repo.path(), &server, &cache), 1);
        assert!(
            !String::from_utf8_lossy(&out_sym.stdout).contains(sentinel)
                && !String::from_utf8_lossy(&out_sym.stderr).contains(sentinel),
            "symlink target content leaked into output"
        );
        assert_d03_at(
            &first_repo_findings(&out_sym),
            "unparseable-lockfile",
            "Cargo.lock",
        );

        // Intermediate directory symlink (`sub -> /outside`) must never traverse or leak content.
        let dir_sym_repo = make_repo(
            "wt-dir-symlink",
            &[("sub/Cargo.lock", &cargo_lock(&[("serde", "1.0.210")]))],
        );
        fs::remove_dir_all(dir_sym_repo.path().join("sub")).expect("rm sub dir");
        symlink(ext_dir.path(), dir_sym_repo.path().join("sub")).expect("create dir symlink");
        let out_dir_sym = assert_exit(check_json(dir_sym_repo.path(), &server, &cache), 1);
        assert!(
            !String::from_utf8_lossy(&out_dir_sym.stdout).contains(sentinel)
                && !String::from_utf8_lossy(&out_dir_sym.stderr).contains(sentinel),
            "intermediate directory symlink leaked external content"
        );
        assert_d03_at(
            &first_repo_findings(&out_dir_sym),
            "unparseable-lockfile",
            "sub/Cargo.lock",
        );
    }

    // 3. Staged Git mode-120000 symlink (cross-platform via git hash-object + update-index).
    let staged_sym_repo = make_repo(
        "staged-git-symlink",
        &[(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )],
    );
    let target_blob = TempDir::new("staged-sym-blob");
    let blob_path = target_blob.path().join("link-target.txt");
    fs::write(&blob_path, "../outside-secret.lock").expect("write link target");
    let hash_out = Command::new("git")
        .arg("-C")
        .arg(staged_sym_repo.path())
        .args(["hash-object", "-w", blob_path.to_str().expect("utf8 path")])
        .output()
        .expect("git hash-object");
    assert!(hash_out.status.success(), "git hash-object failed");
    let oid = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
    git(
        staged_sym_repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{oid},Cargo.lock"),
        ],
    );
    assert_d03_at(
        &check_staged_findings(staged_sym_repo.path(), &server, &cache, true, 1),
        "unparseable-lockfile",
        "Cargo.lock",
    );

    // 4. Staged mode: pre-existing committed symlink Cargo.lock or .aseptignore-d Cargo.lock
    // must NOT suppress D03 [unlocked-manifest] on newly staged Cargo.toml.
    git(
        staged_sym_repo.path(),
        &["commit", "-q", "-m", "commit symlink lock"],
    );
    write_repo_file(
        staged_sym_repo.path(),
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    );
    git(staged_sym_repo.path(), &["add", "Cargo.toml"]);
    assert_d03_at(
        &check_staged_findings(staged_sym_repo.path(), &server, &cache, true, 1),
        "unlocked-manifest",
        "Cargo.toml",
    );

    let ignored_lock_repo = make_repo(
        "staged-ignored-lock",
        &[
            (".aseptignore", "Cargo.lock\n"),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.210")])),
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
            ),
        ],
    );
    write_repo_file(
        ignored_lock_repo.path(),
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    );
    git(ignored_lock_repo.path(), &["add", "Cargo.toml"]);
    assert_d03_at(
        &check_staged_findings(ignored_lock_repo.path(), &server, &cache, true, 1),
        "unlocked-manifest",
        "Cargo.toml",
    );

    // 5. Staged 0-byte go.sum alongside committed non-empty go.mod must fail closed.
    let staged_go_repo = make_repo(
        "staged-empty-gosum",
        &[
            (
                "go.mod",
                "module example.com/app\n\nrequire github.com/pkg/errors v0.9.1\n",
            ),
            (
                "go.sum",
                "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n",
            ),
        ],
    );
    write_repo_file(staged_go_repo.path(), "go.sum", "");
    git(staged_go_repo.path(), &["add", "go.sum"]);
    assert_d03_at(
        &check_staged_findings(staged_go_repo.path(), &server, &cache, true, 1),
        "unparseable-lockfile",
        "go.sum",
    );

    // 6. Non-UTF-8 surface path tracked/staged in Git must emit D03 [unparseable-lockfile].
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let non_utf8_repo = TempDir::new("non-utf8-surface");
        init_git_repo(non_utf8_repo.path());
        let bad_dir = non_utf8_repo.path().join(OsStr::from_bytes(b"bad\xffdir"));
        fs::create_dir_all(&bad_dir).expect("create non-utf8 dir");
        fs::write(
            bad_dir.join("Cargo.lock"),
            cargo_lock(&[("serde", "1.0.210")]),
        )
        .expect("write non-utf8 Cargo.lock");
        git(non_utf8_repo.path(), &["add", "-A"]);

        assert_d03_at(
            &check_staged_findings(non_utf8_repo.path(), &server, &cache, true, 1),
            "unparseable-lockfile",
            "bad\u{FFFD}dir/Cargo.lock",
        );

        commit_all(non_utf8_repo.path());
        assert_d03_at(
            &check_findings(non_utf8_repo.path(), &server, &cache, 1),
            "unparseable-lockfile",
            "bad\u{FFFD}dir/Cargo.lock",
        );
    }

    // 7. Staged typechange (`T`: regular file -> symlink) must emit D03 [unparseable-lockfile].
    let typechange_repo = make_repo(
        "staged-typechange",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
            ),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.210")])),
        ],
    );
    let tc_hash = Command::new("git")
        .arg("-C")
        .arg(typechange_repo.path())
        .args(["hash-object", "-w", blob_path.to_str().expect("utf8 path")])
        .output()
        .expect("git hash-object");
    assert!(tc_hash.status.success(), "git hash-object failed");
    let tc_oid = String::from_utf8_lossy(&tc_hash.stdout).trim().to_string();
    git(
        typechange_repo.path(),
        &[
            "update-index",
            "--cacheinfo",
            &format!("120000,{tc_oid},Cargo.lock"),
        ],
    );
    assert_d03_at(
        &check_staged_findings(typechange_repo.path(), &server, &cache, true, 1),
        "unparseable-lockfile",
        "Cargo.lock",
    );

    // 8. Staged lockfile deletion (`D`) triggers D03 [unlocked-manifest]; deleting both lockfile
    // and manifest succeeds cleanly (exit 0).
    let del_lock_repo = make_repo(
        "staged-del-lock",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
            ),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.210")])),
        ],
    );
    git(del_lock_repo.path(), &["rm", "-q", "Cargo.lock"]);
    assert_d03_at(
        &check_staged_findings(del_lock_repo.path(), &server, &cache, true, 1),
        "unlocked-manifest",
        "Cargo.toml",
    );
    git(del_lock_repo.path(), &["rm", "-q", "Cargo.toml"]);
    assert!(check_staged_findings(del_lock_repo.path(), &server, &cache, true, 0).is_empty());

    // 9. Staged `git mv Cargo.lock moved.txt` with diff.renames=true must not hide deletion (`--no-renames`).
    let mv_lock_repo = make_repo(
        "staged-mv-lock",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
            ),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.210")])),
        ],
    );
    git(mv_lock_repo.path(), &["config", "diff.renames", "true"]);
    git(mv_lock_repo.path(), &["mv", "Cargo.lock", "moved.txt"]);
    assert_d03_at(
        &check_staged_findings(mv_lock_repo.path(), &server, &cache, true, 1),
        "unlocked-manifest",
        "Cargo.toml",
    );

    // 10. Monorepo: staged deletion of sub/package-lock.json flags sub/package.json without
    // pulling in unrelated other/package.json.
    let mono_repo = make_repo(
        "staged-del-monorepo",
        &[
            (
                "sub/package.json",
                r#"{"name":"sub","dependencies":{"lodash":"^4.17.21"}}"#,
            ),
            (
                "sub/package-lock.json",
                r#"{"name":"sub","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4.17.21"}},"node_modules/lodash":{"version":"4.17.21"}}}"#,
            ),
            (
                "other/package.json",
                r#"{"name":"other","dependencies":{"chalk":"^5.0.0"}}"#,
            ),
        ],
    );
    git(mono_repo.path(), &["rm", "-q", "sub/package-lock.json"]);
    let mono_findings = check_staged_findings(mono_repo.path(), &server, &cache, true, 1);
    assert_d03_at(&mono_findings, "unlocked-manifest", "sub/package.json");
    assert!(
        !mono_findings
            .iter()
            .any(|f| f["manifest_path"] == "other/package.json"),
        "unrelated other/package.json should not be pulled in: {mono_findings:?}"
    );

    // 11. Staged lockfile deletion respects manifest affinity and sibling-only scope:
    // deleting pyproject.toml+uv.lock must not pull untouched Pipfile; deleting root go.mod+go.sum
    // must not pull untouched sub/go.mod into OSV.
    let affinity_repo = make_repo(
        "staged-del-affinity",
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"demo\"\ndependencies = [\"requests>=2.0\"]\n",
            ),
            (
                "uv.lock",
                "version = 1\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            ),
            ("Pipfile", "[packages]\nflask = \"*\"\n"),
            (
                "go.mod",
                "module example.com/root\nrequire example.com/r v1.0.0\n",
            ),
            ("go.sum", "example.com/r v1.0.0 h1:abc=\n"),
            (
                "sub/go.mod",
                "module example.com/sub\nrequire example.com/subonly v1.0.0\n",
            ),
            ("sub/go.sum", "example.com/subonly v1.0.0 h1:abc=\n"),
        ],
    );
    git(
        affinity_repo.path(),
        &["rm", "-q", "pyproject.toml", "uv.lock", "go.mod", "go.sum"],
    );
    assert!(check_staged_findings(affinity_repo.path(), &server, &cache, true, 0).is_empty());
    assert_no_osv_query(&server, "example.com/subonly");
}

// Guards fail-closed parser validation on malformed yarn.lock, pnpm-lock.yaml, go.mod, and go.sum alongside clean authentic edge cases.
#[test]
fn parsers_fail_closed_on_malformed_yarn_pnpm_and_go() {
    let server = MockOsvServer::start();
    let cache = TempDir::new("parser-fail-closed-cache");

    let assert_unparseable = |label: &str, files: &[(&str, &str)], target: &str| {
        let repo = make_repo(label, files);
        let out = check_json(repo.path(), &server, &cache);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected fail-closed for {label}"
        );
        let findings = first_repo_findings(&out);
        assert!(
            findings.iter().any(|f| f["rule"] == "D03"
                && f["advisory"] == "unparseable-lockfile"
                && f["manifest_path"] == target),
            "expected D03 unparseable-lockfile on {target} for {label}, got: {findings:?}"
        );
    };

    let assert_clean = |label: &str, files: &[(&str, &str)]| {
        let repo = make_repo(label, files);
        let out = check_json(repo.path(), &server, &cache);
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected clean pass for {label}"
        );
    };

    // Yarn: fail closed on empty, random comment, corrupt __metadata, corrupt Berry field,
    // and uncoloned indent-0 line; pass cleanly on authentic empty v1 and Berry lockfiles.
    for (label, content) in [
        ("yarn-empty", ""),
        ("yarn-comment-only", "# random comment\n"),
        ("yarn-corrupt-meta", "__metadata:\n  {{{ corrupt metadata\n"),
        (
            "yarn-berry-corrupt-field",
            "__metadata:\n  version: 8\n\n\"foo@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"foo@npm:1.0.0\"\n  {{{ corrupt\n",
        ),
        (
            "yarn-v1-uncoloned-header",
            "# yarn lockfile v1\ngarbage line without colon\nlodash@^4.17.21:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz\"\n",
        ),
        (
            "yarn-v1-truncated-stanza",
            "# yarn lockfile v1\n\nlodash@^4.17.21:\n",
        ),
        (
            "yarn-v1-malformed-dep-line",
            "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz\"\n  dependencies:\n    malformed_no_value\n",
        ),
    ] {
        assert_unparseable(label, &[("yarn.lock", content)], "yarn.lock");
    }
    for (label, content) in [
        ("yarn-v1-empty", "# yarn lockfile v1\n"),
        ("yarn-berry-empty", "__metadata:\n  version: 8\n"),
    ] {
        assert_clean(label, &[("yarn.lock", content)]);
    }

    // pnpm: fail closed on indented corrupt, flow-style packages, 4-space packages,
    // garbage under scalar top-level key, and malformed resolution; pass on valid empty & multi-doc `---`.
    for (label, content) in [
        (
            "pnpm-indented-corrupt",
            "lockfileVersion: '9.0'\npackages:\n  {{{\n",
        ),
        (
            "pnpm-flow-packages",
            "lockfileVersion: '9.0'\npackages: { 'foo@1.0.0': {} }\n",
        ),
        (
            "pnpm-four-space-pkg",
            "lockfileVersion: '9.0'\npackages:\n    'foo@1.0.0':\n",
        ),
        (
            "pnpm-scalar-top-garbage",
            "lockfileVersion: '9.0'\n  {{{ corrupt garbage\n",
        ),
        (
            "pnpm-malformed-resolution",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {{{not-yaml\n",
        ),
        (
            "pnpm-v5-legacy",
            "lockfileVersion: 5.4\npackages:\n  /lodash/4.17.21:\n    resolution: {integrity: sha512-abc}\n",
        ),
        ("pnpm-missing-version", "importers:\n  .: {}\n"),
        (
            "pnpm-v10-future",
            "lockfileVersion: '10.0'\nimporters:\n  .: {}\n",
        ),
    ] {
        assert_unparseable(label, &[("pnpm-lock.yaml", content)], "pnpm-lock.yaml");
    }
    for (label, content) in [
        (
            "pnpm-valid-empty",
            "lockfileVersion: '9.0'\nimporters:\n  .: {}\n",
        ),
        (
            "pnpm-valid-multidoc",
            "---\nlockfileVersion: '9.0'\n---\nimporters:\n  .: {}\n",
        ),
    ] {
        assert_clean(label, &[("pnpm-lock.yaml", content)]);
    }

    // Bun: fail closed on missing packages map or malformed tuple; pass on authentic empty packages.
    for (label, content) in [
        ("bun-missing-version", r#"{"packages": {}}"#),
        ("bun-v2-future", r#"{"lockfileVersion": 2, "packages": {}}"#),
        ("bun-missing-packages", r#"{"lockfileVersion": 1}"#),
        (
            "bun-malformed-empty-tuple",
            r#"{"lockfileVersion": 1, "packages": {"foo": []}}"#,
        ),
        (
            "bun-malformed-no-version",
            r#"{"lockfileVersion": 1, "packages": {"foo": ["foo"]}}"#,
        ),
        (
            "bun-malformed-meta",
            r#"{"lockfileVersion": 1, "packages": {"foo": ["foo@1.0.0", "", "not-an-object"]}}"#,
        ),
        (
            "bun-malformed-extra-elem",
            r#"{"lockfileVersion": 1, "packages": {"foo": ["foo@1.0.0", "", {}, "sha512-x", 999]}}"#,
        ),
    ] {
        assert_unparseable(label, &[("bun.lock", content)], "bun.lock");
    }
    assert_clean(
        "bun-valid-empty",
        &[("bun.lock", r#"{"lockfileVersion": 1, "packages": {}}"#)],
    );

    // Go: fail closed on empty/unclosed/malformed go.mod, extra require tokens, empty go.sum with dep,
    // 2-token go.sum, and empty hash alg/digest; pass on comments without leading space & zero-dep module.
    for (label, content) in [
        ("go-empty-mod", ""),
        (
            "go-unclosed-require",
            "module example.com/app\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n",
        ),
        (
            "go-malformed-require",
            "module example.com/app\n\nrequire foo\n",
        ),
        (
            "go-extra-require-tokens",
            "module example.com/app\n\nrequire this is totally invalid\n",
        ),
        (
            "go-escaped-quote-require",
            "module example.com/app\n\nrequire \"github.com/foo\\x2fbar\" v1.0.0\n",
        ),
        (
            "go-local-replace-with-version",
            "module example.com/app\n\nreplace example.com/a => ./local v1.0.0\n",
        ),
    ] {
        assert_unparseable(label, &[("go.mod", content)], "go.mod");
    }

    let go_mod_with_dep = "module example.com/app\n\nrequire github.com/pkg/errors v0.9.1\n";
    for (label, sum_content) in [
        ("go-empty-sum-with-dep", ""),
        ("go-two-token-sum", "github.com/pkg/errors v0.9.1\n"),
        ("go-empty-hash-sum", "github.com/pkg/errors v0.9.1 :\n"),
    ] {
        assert_unparseable(
            label,
            &[("go.mod", go_mod_with_dep), ("go.sum", sum_content)],
            "go.sum",
        );
    }

    for (label, files) in [
        (
            "go-zero-dep-empty-sum",
            vec![
                ("go.mod", "module example.com/zero\n\ngo 1.24\n"),
                ("go.sum", ""),
            ],
        ),
        (
            "go-tight-comments",
            vec![
                (
                    "go.mod",
                    "module example.com/app\n\ngo 1.24\n\nrequire (// direct\n\t`github.com/pkg/errors` v0.9.1// indirect\n)// end\n",
                ),
                (
                    "go.sum",
                    "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n",
                ),
            ],
        ),
    ] {
        assert_clean(label, &files);
    }
}
