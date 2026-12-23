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
const DEMO_CARGO_TOML: &str =
    "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1.0\"\n";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("asept-test-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn s(&self) -> &str {
        p_str(&self.0)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn p_str(p: &Path) -> &str {
    p.to_str().expect("utf8 path")
}

fn git_stdout(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git(repo: &Path, args: &[&str]) {
    git_stdout(repo, args);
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

fn stage_git_symlink(repo: &Path, blob_path: &Path, name: &str, add: bool) {
    let oid = git_stdout(repo, &["hash-object", "-w", p_str(blob_path)]);
    let spec = format!("120000,{oid},{name}");
    if add {
        git(repo, &["update-index", "--add", "--cacheinfo", &spec]);
    } else {
        git(repo, &["update-index", "--cacheinfo", &spec]);
    }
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
    for entry in fs::read_dir(cache_dir.join("queries")).expect("read queries dir") {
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
        let (st, fail, stp) = (
            Arc::clone(&state),
            Arc::clone(&fail_next_503),
            Arc::clone(&stop),
        );
        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stp.load(Ordering::SeqCst) {
                    break;
                }
                handle_conn(stream, &st, &fail);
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
        eco: &str,
        name: &str,
        ver: &str,
        id: &str,
        modified: &str,
        detail: Value,
    ) {
        let mut st = self.state.lock().expect("lock");
        st.batch_map
            .entry(format!("{eco}|{name}|{ver}"))
            .or_default()
            .push((id.into(), modified.into()));
        st.vulns.insert(id.into(), detail);
    }

    fn add_simple_vuln(&self, eco: &str, name: &str, ver: &str, id: &str, sev: &str) {
        self.add_pkg_vuln(
            eco,
            name,
            ver,
            id,
            DEFAULT_MODIFIED,
            json!({"id": id, "modified": DEFAULT_MODIFIED, "summary": id, "database_specific": {"severity": sev}}),
        );
    }

    fn add_crate_vuln(&self, name: &str, ver: &str, id: &str, sev: &str) {
        self.add_simple_vuln("crates.io", name, ver, id, sev);
    }

    fn set_pkg_vulns(
        &self,
        eco: &str,
        name: &str,
        ver: &str,
        entries: Vec<(String, String)>,
        detail: Value,
    ) {
        let mut st = self.state.lock().expect("lock");
        if let Some((id, _)) = entries.first() {
            st.vulns.insert(id.clone(), detail);
        }
        st.batch_map.insert(format!("{eco}|{name}|{ver}"), entries);
    }

    fn add_commit_vuln(&self, commit: &str, id: &str, modified: &str, detail: Value) {
        let mut st = self.state.lock().expect("lock");
        st.batch_map
            .entry(format!("commit|{commit}"))
            .or_default()
            .push((id.into(), modified.into()));
        st.vulns.insert(id.into(), detail);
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
        let key = page_token.map_or_else(
            || pkg_key.to_string(),
            |tok| format!("{pkg_key}|page:{tok}"),
        );
        st.paged_map
            .insert(key, (entries, next_page_token.map(String::from)));
        st.vulns.extend(details);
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
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return;
    };
    let (mut content_length, mut user_agent) = (0usize, None);
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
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
        line.clear();
    }
    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body_buf);
    }
    let body = String::from_utf8_lossy(&body_buf).into_owned();
    state.lock().expect("lock").requests.push(RecordedRequest {
        path: path.into(),
        user_agent,
        body: body.clone(),
    });

    let prev = fail_503.load(Ordering::SeqCst);
    if prev > 0
        && fail_503
            .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\nunavailable");
        return;
    }

    let st = state.lock().expect("lock");
    let (status, resp_body) = if method == "POST" && path == "/v1/querybatch" {
        if let Some(raw) = &st.raw_querybatch_body {
            ("200 OK", raw.clone())
        } else {
            let parsed: Value = serde_json::from_str(&body).unwrap_or(json!({}));
            let to_arr = |v: &[(String, String)]| -> Vec<Value> {
                v.iter()
                    .map(|(id, m)| json!({"id": id, "modified": m}))
                    .collect()
            };
            let results: Vec<Value> = parsed["queries"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|q| {
                    let key = q["commit"].as_str().map_or_else(
                        || {
                            format!(
                                "{}|{}|{}",
                                q["package"]["ecosystem"].as_str().unwrap_or(""),
                                q["package"]["name"].as_str().unwrap_or(""),
                                q["version"].as_str().unwrap_or("")
                            )
                        },
                        |c| format!("commit|{c}"),
                    );
                    let pkey = q["page_token"]
                        .as_str()
                        .map_or_else(|| key.clone(), |t| format!("{key}|page:{t}"));
                    if let Some((vulns, next_tok)) = st.paged_map.get(&pkey) {
                        let mut obj = json!({"vulns": to_arr(vulns)});
                        if let Some(nt) = next_tok {
                            obj["next_page_token"] = json!(nt);
                        }
                        obj
                    } else if let Some(vulns) = st.batch_map.get(&key) {
                        json!({"vulns": to_arr(vulns)})
                    } else {
                        json!({})
                    }
                })
                .collect();
            ("200 OK", json!({"results": results}).to_string())
        }
    } else if let Some(id) = (method == "GET")
        .then(|| path.strip_prefix("/v1/vulns/"))
        .flatten()
    {
        if st.fail_vulns_500 {
            (
                "500 Internal Server Error",
                r#"{"error":"injected"}"#.into(),
            )
        } else if let Some(v) = st.vulns.get(id) {
            ("200 OK", v.to_string())
        } else {
            ("404 Not Found", r#"{"error":"not found"}"#.into())
        }
    } else {
        ("404 Not Found", r#"{"error":"unknown route"}"#.into())
    };
    drop(st);

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

struct Env {
    osv: MockOsvServer,
    cache: TempDir,
}

impl Env {
    fn new(label: &str) -> Self {
        Self {
            osv: MockOsvServer::start(),
            cache: TempDir::new(label),
        }
    }

    fn vulns(&self, eco: &str, entries: &[(&str, &str, &str, &str)]) {
        for &(pkg, ver, id, sev) in entries {
            self.osv.add_simple_vuln(eco, pkg, ver, id, sev);
        }
    }

    fn crates(&self, entries: &[(&str, &str, &str, &str)]) {
        self.vulns("crates.io", entries);
    }

    fn cmd(&self, args: &[&str], extra: &[(&str, Option<&str>)]) -> Command {
        asept_cmd(args, self.osv.url(), self.cache.path(), extra)
    }

    fn run_opt(&self, args: &[&str], extra: &[(&str, Option<&str>)], code: i32) -> Output {
        assert_exit(self.cmd(args, extra).output().expect("run asept"), code)
    }

    fn run_env(&self, args: &[&str], extra: &[(&str, &str)], code: i32) -> Output {
        let opts: Vec<_> = extra.iter().map(|&(k, v)| (k, Some(v))).collect();
        self.run_opt(args, &opts, code)
    }

    fn run(&self, args: &[&str], code: i32) -> Output {
        self.run_opt(args, &[], code)
    }

    fn check_out(&self, target: &Path, code: i32) -> Output {
        self.run(&["check", p_str(target), "--json"], code)
    }

    fn check(&self, target: &Path, code: i32) -> Vec<Value> {
        first_repo_findings(&self.check_out(target, code))
    }

    fn check_files(&self, files: &[(&str, &str)], code: i32) -> Vec<Value> {
        let repo = make_repo("t", files);
        self.check(repo.path(), code)
    }

    fn check_file(&self, path: &str, body: &str, code: i32) -> Vec<Value> {
        self.check_files(&[(path, body)], code)
    }

    fn check_clean_files(&self, files: &[(&str, &str)]) {
        let repo = make_repo("t", files);
        let f = self.check(repo.path(), 0);
        assert!(f.is_empty(), "expected 0 findings, got: {f:?}");
    }

    fn check_cfg(&self, target: &Path, cfg: &Path, code: i32) -> Output {
        self.run_env(
            &["check", p_str(target), "--json"],
            &[("ASEPT_CONFIG", p_str(cfg))],
            code,
        )
    }

    fn staged(&self, target: &Path, offline: bool, code: i32) -> Vec<Value> {
        let args: &[&str] = if offline {
            &["check", p_str(target), "--staged", "--offline", "--json"]
        } else {
            &["check", p_str(target), "--staged", "--json"]
        };
        first_repo_findings(&self.run(args, code))
    }

    fn staged_d03(&self, target: &Path, advisory: &str, path: &str) {
        assert_d03_at(&self.staged(target, true, 1), advisory, path);
    }

    fn unparseable(&self, file_path: &str, companion: &[(&str, &str)], cases: &[&str]) {
        let mut init = companion.to_vec();
        init.push((file_path, ""));
        let repo = make_repo("unparseable", &init);
        for (i, content) in cases.iter().enumerate() {
            write_repo_file(repo.path(), file_path, content);
            let f = self.check(repo.path(), 1);
            assert!(
                f.iter().any(|x| x["rule"] == "D03"
                    && x["advisory"] == "unparseable-lockfile"
                    && x["manifest_path"] == file_path),
                "case #{i} on {file_path} expected D03 unparseable-lockfile, got: {f:?}"
            );
        }
    }

    fn clean_cases(&self, file_path: &str, cases: &[&str]) {
        let repo = make_repo("clean", &[(file_path, "")]);
        for content in cases {
            write_repo_file(repo.path(), file_path, content);
            let f = self.check(repo.path(), 0);
            assert!(
                f.is_empty(),
                "expected 0 findings on {file_path}, got: {f:?}"
            );
        }
    }
}

fn asept_cmd(
    args: &[&str],
    osv_url: &str,
    cache_dir: &Path,
    extra_env: &[(&str, Option<&str>)],
) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_asept"));
    cmd.args(args)
        .env("ASEPT_OSV_URL", osv_url)
        .env("ASEPT_CACHE_DIR", cache_dir)
        .env("ASEPT_OSV_RETRY_MS", "1")
        .env("ASEPT_CONFIG", "")
        .env("ASEPT_STATE_DIR", cache_dir.join("_isolated_state"))
        .env_remove("ASEPT_TODAY_UTC");
    for &(k, v) in extra_env {
        match v {
            Some(val) => cmd.env(k, val),
            None => cmd.env_remove(k),
        };
    }
    cmd
}

fn run_asept(args: &[&str], osv_url: &str, cache_dir: &Path) -> Output {
    asept_cmd(args, osv_url, cache_dir, &[])
        .output()
        .expect("run asept")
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

fn assert_d04_advisory(findings: &[Value], advisory: &str, pkg: &str) {
    assert!(
        findings
            .iter()
            .any(|f| f["rule"] == "D04" && f["package"] == pkg && f["advisory"] == advisory),
        "expected D04({advisory}, {pkg}) in {findings:?}"
    );
}

fn assert_d04(findings: &[Value], pkg: &str) {
    assert_d04_advisory(findings, "non-standard-source", pkg);
}

fn assert_d04_packages(findings: &[Value], expected: &[&str]) {
    let mut pkgs: Vec<&str> = findings
        .iter()
        .filter(|f| f["rule"] == "D04")
        .map(|f| {
            assert_eq!(
                f["advisory"], "non-standard-source",
                "bad D04 in {findings:?}"
            );
            f["package"].as_str().expect("pkg str")
        })
        .collect();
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
    let e = Env::new("rust-cache");
    e.osv.add_pkg_vuln(
        "crates.io", "rt-crate", "1.0.0", "RUSTSEC-2026-0001", DEFAULT_MODIFIED,
        json!({"id":"RUSTSEC-2026-0001","modified":DEFAULT_MODIFIED,"summary":"Unsound memory access","references":[{"type":"PACKAGE","url":"https://crates.io/crates/rt-crate"},{"type":"ADVISORY","url":"https://rustsec.org/advisories/RUSTSEC-2026-0001.html"}],"affected":[{"database_specific":{"informational":"unsound"},"ranges":[{"events":[{"fixed":"1.0.1"}]}]}]}),
    );
    e.crates(&[
        ("dev-high", "0.2.0", "RUSTSEC-2026-0002", "HIGH"),
        ("dev-crit", "0.3.0", "RUSTSEC-2026-0003", "CRITICAL"),
    ]);
    e.osv.add_pkg_vuln(
        "crates.io", "build-unmaint", "0.4.0", "RUSTSEC-2026-0004", DEFAULT_MODIFIED,
        json!({"id":"RUSTSEC-2026-0004","modified":DEFAULT_MODIFIED,"summary":"Unmaintained build crate","affected":[{"database_specific":{"informational":"unmaintained"}}]}),
    );

    let lock = format!(
        "{}\n[[package]]\nname = \"demo-app\"\nversion = \"0.1.0\"\ndependencies = [\"rt-crate\", \"git-crate\", \"dev-high\", \"dev-crit\", \"build-unmaint\"]\n[[package]]\nname = \"git-crate\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/git-crate.git#deadbeef\"\n",
        cargo_lock(&[
            ("rt-crate", "1.0.0"),
            ("dev-high", "0.2.0"),
            ("dev-crit", "0.3.0"),
            ("build-unmaint", "0.4.0")
        ])
    );
    let f = e.check_files(
        &[
            ("Cargo.toml", "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\n[dependencies]\nrt-crate = \"1.0.0\"\ngit-crate = { git = \"https://example.com/git-crate.git\" }\n[dev-dependencies]\ndev-high = \"0.2.0\"\ndev-crit = \"0.3.0\"\n[build-dependencies]\nbuild-unmaint = \"0.4.0\"\n"),
            ("Cargo.lock", &lock),
        ],
        1,
    );
    assert_no_osv_query(&e.osv, "demo-app");

    let rt = find_finding(&f, "D01", "rt-crate");
    assert_eq!(
        (&rt["scope"], &rt["severity"], &rt["status"]),
        (&json!("runtime"), &json!("high"), &json!("blocking"))
    );
    assert_eq!(
        (&rt["fixed_version"], &rt["url"]),
        (
            &json!("1.0.1"),
            &json!("https://rustsec.org/advisories/RUSTSEC-2026-0001.html")
        )
    );
    for (pkg, scope, raw, sev, st) in [
        ("dev-high", "dev", "high", "medium", "observe"),
        ("dev-crit", "dev", "critical", "high", "blocking"),
        ("build-unmaint", "build", "medium", "low", "observe"),
    ] {
        let x = find_finding(&f, "D01", pkg);
        assert_eq!(
            (
                &x["scope"],
                &x["raw_severity"],
                &x["severity"],
                &x["status"]
            ),
            (&json!(scope), &json!(raw), &json!(sev), &json!(st))
        );
    }
    let gc = find_finding(&f, "D04", "git-crate");
    assert_eq!(
        (&gc["advisory"], &gc["status"]),
        (&json!("non-standard-source"), &json!("blocking"))
    );

    let f2 = e.check_file("Cargo.toml", DEMO_CARGO_TOML, 1);
    assert!(f2.iter().any(|x| x["rule"] == "D03"
        && x["advisory"] == "unlocked-manifest"
        && x["status"] == "blocking"));
}

// Guards JS/TS parsing: scoped nested node_modules, runtime promotion over dev/devOptional (incl. --staged), link:true skip, D03 unlocked manifest, and D04 non-standard/spoofed URLs.
#[test]
fn js_surface_scoped_nested_dev_promotion_link_skip_d03_d04() {
    let e = Env::new("js-cache");
    e.vulns(
        "npm",
        &[
            ("@scope/pkg", "2.0.0", "GHSA-0001-0001-0001", "HIGH"),
            ("dev-only", "1.0.0", "GHSA-0002-0002-0002", "HIGH"),
            ("rt-trans", "1.0.0", "GHSA-0003-0003-0003", "HIGH"),
            ("rt-nested", "1.0.0", "GHSA-0004-0004-0004", "HIGH"),
            ("evil-vuln", "1.0.0", "GHSA-0005-0005-0005", "HIGH"),
            ("sub-evil", "1.0.0", "GHSA-0006-0006-0006", "HIGH"),
        ],
    );

    let lock = r#"{"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","version":"1.0.0"},"node_modules/local-link":{"version":"1.0.0","link":true},"node_modules/@scope/pkg":{"version":"2.0.0","dev":true,"resolved":"https://registry.npmjs.org/@scope%2fpkg/-/pkg-2.0.0.tgz","dependencies":{"rt-trans":"^1.0.0"}},"node_modules/rt-trans":{"version":"1.0.0","devOptional":true,"resolved":"https://registry.npmjs.org/rt-trans/-/rt-trans-1.0.0.tgz"},"node_modules/@scope/pkg/node_modules/rt-nested":{"version":"1.0.0","dev":true,"resolved":"https://registry.npmjs.org/rt-nested/-/rt-nested-1.0.0.tgz"},"node_modules/lodash":{"name":"evil-vuln","version":"1.0.0","dev":true,"resolved":"https://registry.npmjs.org/evil-vuln/-/evil-vuln-1.0.0.tgz","dependencies":{"sub-evil":"^1.0.0"}},"node_modules/sub-evil":{"version":"1.0.0","dev":true,"resolved":"https://registry.npmjs.org/sub-evil/-/sub-evil-1.0.0.tgz"},"packages/sub/node_modules/dev-only":{"version":"1.0.0","dev":true,"resolved":"https://registry.npmjs.org/dev-only/-/dev-only-1.0.0.tgz"},"node_modules/custom-pkg":{"version":"1.2.3","resolved":"https://evil.example/custom-pkg-1.2.3.tgz"},"node_modules/spoof-pkg":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"},"node_modules/query-pkg":{"version":"1.0.0","resolved":"https://registry.npmjs.org/query-pkg/-/query-pkg-1.0.0.tgz?x=1"}}}"#;
    let repo = make_repo(
        "js-npm",
        &[
            (
                "package.json",
                r#"{"name":"web","version":"1.0.0","dependencies":{"@scope/pkg":"^2.0.0","lodash":"^4.17.21"},"devDependencies":{"dev-only":"^1.0.0"}}"#,
            ),
            ("package-lock.json", lock),
        ],
    );
    let f = e.check(repo.path(), 1);
    assert_no_osv_query(&e.osv, "local-link");
    for pkg in [
        "@scope/pkg",
        "rt-trans",
        "rt-nested",
        "evil-vuln",
        "sub-evil",
    ] {
        assert_d01(&f, pkg, "runtime", "blocking");
    }
    let dev = find_finding(&f, "D01", "dev-only");
    assert_eq!(
        (&dev["scope"], &dev["severity"], &dev["status"]),
        (&json!("dev"), &json!("medium"), &json!("observe"))
    );
    assert_d04_packages(&f, &["custom-pkg", "evil-vuln", "query-pkg", "spoof-pkg"]);

    // --staged tampered package-lock.json must still load companion package.json for runtime scope promotion.
    fs::write(repo.path().join("package-lock.json"), format!("{lock}\n")).unwrap();
    git(repo.path(), &["add", "package-lock.json"]);
    let f_st = e.staged(repo.path(), false, 1);
    for pkg in ["@scope/pkg", "rt-trans", "rt-nested"] {
        assert_d01(&f_st, pkg, "runtime", "blocking");
    }
    assert_d01(&f_st, "dev-only", "dev", "observe");

    assert_d03(
        &e.check_file(
            "package.json",
            r#"{"name":"u","dependencies":{"lodash":"^4.17.21"}}"#,
            1,
        ),
        "unlocked-manifest",
    );

    // peerDependencies: non-standard URL -> D04 (runtime); peerDependencies-only package.json without lockfile -> 0 D03.
    let pf = e.check_file("package.json", r#"{"name":"peer-lib","peerDependencies":{"peer-git":"git+https://github.com/evil/peer.git","react":"^18.0.0"}}"#, 1);
    assert_no_rule(&pf, "D03");
    assert_eq!(find_finding(&pf, "D04", "peer-git")["scope"], "runtime");
}

// Guards Python parsing: uv.lock runtime/dev/editable-skip, pinned requirements OSV, D03 unpinned/unlocked with zero network, and D04 git+ spec.
#[test]
fn python_surface_uv_lock_requirements_pyproject_and_zero_network_unpinned() {
    let e = Env::new("py-cache");
    e.vulns(
        "PyPI",
        &[
            ("requests", "2.31.0", "GHSA-py-0001", "HIGH"),
            ("pytest", "8.0.0", "GHSA-py-0002", "HIGH"),
        ],
    );

    // 1. Unpinned requirements.txt + unlocked pyproject.toml must emit D03 with ZERO network calls.
    let f0 = e.check_files(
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
        1,
    );
    assert!(
        e.osv.requests().is_empty(),
        "unpinned/unlocked must make zero OSV requests"
    );
    assert_d03(&f0, "unpinned-spec");
    assert_d03(&f0, "unlocked-manifest");
    assert!(
        f0.iter()
            .any(|x| x["rule"] == "D04" && x["advisory"] == "non-standard-source")
    );

    // 2. uv.lock + pinned requirements-dev.txt
    let f1 = e.check_files(
        &[
            ("uv.lock", "version = 1\n[[package]]\nname = \"my-app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\ndependencies = [{ name = \"requests\" }]\n[package.dev-dependencies]\ndev = [{ name = \"pytest\" }]\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"),
            ("requirements-dev.txt", "pytest==8.0.0\n"),
        ],
        1,
    );
    assert_no_osv_query(&e.osv, "my-app");
    assert_d01(&f1, "requests", "runtime", "blocking");
    assert_d01(&f1, "pytest", "dev", "observe");

    // 3. Direct + transitive cyclic -r (--requirem, ./) promotes dev D01/D03/D04 to runtime.
    let f2 = e.check_files(
        &[
            ("requirements.txt", "--requirem=./requirements-dev-a.txt\n"),
            ("requirements-dev-a.txt", "-r requirements-dev-b.txt\n"),
            (
                "requirements-dev-b.txt",
                "-r ./requirements-dev-a.txt\npytest==8.0.0\nflask>=3.0\ngit+https://example.com/dev.git\n",
            ),
        ],
        1,
    );
    assert_d01(&f2, "pytest", "runtime", "blocking");
    assert_eq!(find_finding(&f2, "D03", "flask")["scope"], "runtime");
    assert!(f2.iter().any(|x| x["rule"] == "D04"
        && x["manifest_path"] == "requirements-dev-b.txt"
        && x["scope"] == "runtime"));

    // 4. Negative: reverse -r (dev -> runtime) and -c constraints do NOT promote dev to runtime.
    let f3 = e.check_files(
        &[
            ("requirements.txt", "requests==2.31.0\n"),
            (
                "requirements-dev.txt",
                "-r requirements.txt\npytest==8.0.0\n",
            ),
        ],
        1,
    );
    assert_d01(&f3, "requests", "runtime", "blocking");
    assert_d01(&f3, "pytest", "dev", "observe");

    let f4 = e.check_files(
        &[
            (
                "requirements.txt",
                "-c requirements-dev.txt\nrequests==2.31.0\n",
            ),
            ("requirements-dev.txt", "pytest==8.0.0\n"),
        ],
        1,
    );
    assert_d01(&f4, "requests", "runtime", "blocking");
    assert_d01(&f4, "pytest", "dev", "observe");

    // 5. --staged: staging requirements-dev.txt promotes via unstaged requirements.txt without leak,
    //    and staging requirements.txt adding -r catches newly promoted findings without leaking unrelated files.
    let staged_a = make_repo(
        "py-staged-a",
        &[
            (
                "requirements.txt",
                "-r requirements-dev.txt\nrequests==2.31.0\n",
            ),
            ("requirements-dev.txt", "pytest==8.0.0\n"),
        ],
    );
    write_repo_file(
        staged_a.path(),
        "requirements-dev.txt",
        "# updated\npytest==8.0.0\n",
    );
    git(staged_a.path(), &["add", "requirements-dev.txt"]);
    let fs1 = e.staged(staged_a.path(), false, 1);
    assert_d01(&fs1, "pytest", "runtime", "blocking");
    assert!(
        !fs1.iter().any(|x| x["manifest_path"] == "requirements.txt"),
        "unstaged requirements.txt must not leak findings: {fs1:?}"
    );

    let staged_b = make_repo(
        "py-staged-b",
        &[
            ("requirements.txt", "requests==2.31.0\n"),
            ("requirements-dev.txt", "pytest==8.0.0\n"),
            ("requirements-extra-dev.txt", "flask>=3.0\n"),
        ],
    );
    write_repo_file(
        staged_b.path(),
        "requirements.txt",
        "-r requirements-dev.txt\nrequests==2.31.0\n",
    );
    git(staged_b.path(), &["add", "requirements.txt"]);
    let fs2 = e.staged(staged_b.path(), false, 1);
    assert_d01(&fs2, "requests", "runtime", "blocking");
    assert_d01(&fs2, "pytest", "runtime", "blocking");
    assert!(
        !fs2.iter()
            .any(|x| x["manifest_path"] == "requirements-extra-dev.txt"),
        "unrelated unstaged requirements-extra-dev.txt must not leak: {fs2:?}"
    );

    // 6. --staged fail-closed: committed invalid-UTF-8/odd-UTF-16 requirements-dev.txt included via -r -> D03.
    let staged_bad = make_repo("py-staged-bad", &[("requirements.txt", "")]);
    fs::write(
        staged_bad.path().join("requirements-dev.txt"),
        [0xffu8, 0xfe, 0x00],
    )
    .unwrap();
    git(staged_bad.path(), &["add", "requirements-dev.txt"]);
    git(staged_bad.path(), &["commit", "-m", "add bad req"]);
    write_repo_file(
        staged_bad.path(),
        "requirements.txt",
        "-r requirements-dev.txt\n",
    );
    git(staged_bad.path(), &["add", "requirements.txt"]);
    e.staged_d03(
        staged_bad.path(),
        "unparseable-lockfile",
        "requirements.txt",
    );
}

// Guards Go parsing: single-line, block, and parenthesized single-line require/replace (incl. indirect), D03 missing go.sum, and D04 non-local URL replace.
#[test]
fn go_surface_mod_require_missing_sum_and_url_replace() {
    let e = Env::new("go-cache");
    e.vulns(
        "Go",
        &[
            ("golang.org/x/net", "v0.17.0", "GO-2026-0001", "HIGH"),
            ("github.com/evil/fork", "v1.2.3", "GO-2026-9901", "HIGH"),
            ("example.com/pinned", "v1.0.0", "GO-2026-9902", "HIGH"),
            ("example.com/pinned", "v1.0.1", "GO-2026-9903", "HIGH"),
        ],
    );

    let f = e.check_files(
        &[
            ("go.mod", "module example.com/demo\ngo 1.22\nrequire github.com/pkg/errors v0.9.1\nrequire (\n\tgolang.org/x/net v0.17.0 // indirect\n)\nreplace github.com/pkg/errors => https://evil.example/errors v0.9.1\n"),
            ("go.sum", "golang.org/x/net v0.17.0 h1:abc=\n"),
        ],
        1,
    );
    assert_d01(&f, "golang.org/x/net", "runtime", "blocking");
    assert_d04(&f, "github.com/pkg/errors");
    assert_no_rule(&f, "D03");

    // Single-line parenthesized require ( ... ) and replace ( ... )
    let paren = make_repo(
        "go-paren",
        &[
            (
                "go.mod",
                "module example.com/p\nrequire ( example.com/a v1.0.0 )\nreplace ( example.com/a => https://evil.example/a v1.0.0 )\n",
            ),
            ("go.sum", "example.com/a v1.0.0 h1:abc=\n"),
        ],
    );
    let pj = parse_json_stdout(&e.check_out(paren.path(), 1));
    assert_eq!(pj["repos"][0]["deps_scanned"], 1);
    assert_d04(
        pj["repos"][0]["findings"].as_array().unwrap(),
        "example.com/a",
    );

    // Missing go.sum -> D03 unlocked-manifest
    assert_d03(
        &e.check_file(
            "go.mod",
            "module example.com/u\nrequire github.com/pkg/errors v0.9.1\n",
            1,
        ),
        "unlocked-manifest",
    );

    // Cross-module remote replace -> BOTH D04 AND OSV D01 on replacement target.
    let cf = e.check_files(
        &[
            ("go.mod", "module example.com/cross\nrequire example.com/old v1.0.0\nreplace example.com/old => github.com/evil/fork v1.2.3\n"),
            ("go.sum", "github.com/evil/fork v1.2.3 h1:abc=\n"),
        ],
        1,
    );
    assert_d04(&cf, "example.com/old");
    assert_d01(&cf, "github.com/evil/fork", "runtime", "blocking");
    assert_no_rule(&cf, "D03");

    // Same-module version pin replace -> OSV scans new version with 0 D04 and 0 false D01 on old version.
    let pf = e.check_files(
        &[
            ("go.mod", "module example.com/pin\nrequire example.com/pinned v1.0.0\nreplace example.com/pinned v1.0.0 => example.com/pinned v1.0.1\n"),
            ("go.sum", "example.com/pinned v1.0.1 h1:abc=\n"),
        ],
        1,
    );
    assert_no_rule(&pf, "D04");
    assert_no_rule(&pf, "D03");
    assert_eq!(
        find_finding(&pf, "D01", "example.com/pinned")["advisory"],
        "GO-2026-9903"
    );
    assert!(!pf.iter().any(|x| x["advisory"] == "GO-2026-9902"));

    // Local filesystem replaces (./local, .., .) -> clean without go.sum and zero OSV queries.
    let local_mod = "module example.com/loc\nrequire example.com/localmod v0.0.0\nreplace (\n\texample.com/localmod => ./local\n\texample.com/parent => ..\n\texample.com/self => .\n)\n";
    e.osv.clear_requests();
    e.check_clean_files(&[("go.mod", local_mod)]);
    assert!(
        e.osv.requests().is_empty(),
        "all-local-replaced go.mod must make 0 OSV requests, got: {:?}",
        e.osv.requests()
    );

    // All-local-replaced go.mod with 0-byte go.sum -> clean on full check and --staged go.sum.
    let local_sum = make_repo("go-local-sum", &[("go.mod", local_mod)]);
    write_repo_file(local_sum.path(), "go.sum", "");
    git(local_sum.path(), &["add", "go.sum"]);
    assert!(e.check(local_sum.path(), 0).is_empty());
    assert!(e.staged(local_sum.path(), true, 0).is_empty());

    // Versioned local replace mismatch does NOT suppress require of another version.
    e.vulns(
        "Go",
        &[("example.com/verloc", "v2.0.0", "GO-2026-9904", "HIGH")],
    );
    let vf = e.check_files(
        &[
            (
                "go.mod",
                "module example.com/vm\nrequire example.com/verloc v2.0.0\nreplace example.com/verloc v1.0.0 => ./local\n",
            ),
            ("go.sum", "example.com/verloc v2.0.0 h1:abc=\n"),
        ],
        1,
    );
    assert_d01(&vf, "example.com/verloc", "runtime", "blocking");
    assert_no_rule(&vf, "D03");

    // Versioned remote replace beats versionless local replace -> emits D04 + OSV D01 on remote target.
    e.vulns(
        "Go",
        &[("example.com/fork", "v1.0.1", "GO-2026-9905", "HIGH")],
    );
    let prec = e.check_files(
        &[
            (
                "go.mod",
                "module example.com/prec\nrequire example.com/foo v1.0.0\nreplace (\n\texample.com/foo => ./local\n\texample.com/foo v1.0.0 => example.com/fork v1.0.1\n)\n",
            ),
            ("go.sum", "example.com/fork v1.0.1 h1:abc=\n"),
        ],
        1,
    );
    assert_d04(&prec, "example.com/foo");
    assert_d01(&prec, "example.com/fork", "runtime", "blocking");
    assert_no_rule(&prec, "D03");

    // Mixed local + external require without go.sum -> emits D03 unlocked-manifest and skips local module in OSV.
    e.osv.clear_requests();
    let mf = e.check_file(
        "go.mod",
        "module example.com/mix\nrequire (\n\texample.com/localonly v0.0.0\n\texample.com/extmod v1.0.0\n)\nreplace example.com/localonly => ./local\n",
        1,
    );
    assert_d03(&mf, "unlocked-manifest");
    assert_no_osv_query(&e.osv, "example.com/localonly");
}

// Guards GitHub Actions parsing: D04 unpinned tag/docker, 40-hex SHA OSV commit query, local ./ skip, run:| block scalars, ${{ }} expressions, and duplicate uses: dedup.
#[test]
fn github_actions_surface_unpinned_tag_sha_osv_commit_and_local_skip() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let digest64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let e = Env::new("act-cache");
    e.osv.add_commit_vuln(
        sha, "GHSA-act-0001", DEFAULT_MODIFIED,
        json!({"id":"GHSA-act-0001","modified":DEFAULT_MODIFIED,"summary":"Compromised action commit","database_specific":{"severity":"CRITICAL"}}),
    );

    let ci = format!(
        "name: CI\non: push\nenv: {{ RUSTFLAGS: \"-D warnings\", uses: \"not/an-action@v1\" }}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo \"uses: fake/ignored@v1\"\n          uses: fake/also-ignored@v2\n      - uses: actions/checkout@v4 # mutable tag\n      - uses: actions/checkout@v4\n      - uses: \"actions/setup-node@{sha}\"\n      - uses: ./local-action\n      - uses: docker://alpine:3.19\n      - uses: docker://alpine@sha256:not64hex\n      - uses: docker://alpine@sha256:{digest64}\n      - uses: org/repo@${{{{ inputs.ref }}}}\n      - {{ \"uses\": \"evil/flow@v1\" }}\n      - \"uses\": \"evil/quoted@main\"\n      - uses:\n          evil/multi@v2\n  call:\n    uses: org/reusable/.github/workflows/ci.yml@main\n"
    );
    let f = e.check_file(".github/workflows/ci.yml", &ci, 1);
    assert_eq!(
        f.iter()
            .filter(|x| x["rule"] == "D04"
                && x["advisory"] == "unpinned-action"
                && x["package"] == "actions/checkout"
                && x["scope"] == "ci"
                && x["status"] == "blocking")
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
        assert_d04_advisory(&f, "unpinned-action", pkg);
    }
    assert!(
        !f.iter()
            .any(|x| x["rule"] == "D04" && x["package"] == "actions/setup-node")
    );
    let setup = find_finding(&f, "D01", "actions/setup-node");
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
            !f.iter()
                .any(|x| x["package"].as_str().unwrap_or("").contains(skipped)),
            "unexpected {skipped}: {f:?}"
        );
    }
    assert_no_osv_query(&e.osv, "inputs.ref");

    // Composite, Docker, and case-insensitive keys across workflow + action.yml/.yaml.
    let comp_f = e.check_files(
        &[
            ("action.yml", &format!("name: Composite\nruns:\n  using: composite\n  steps:\n    - uses: evil/composite@v1\n    - uses: actions/setup-node@{sha}\n    - uses: ./nested\n")),
            (".github/actions/docker-unpinned/action.yaml", "Runs:\n  Using: docker\n  Image: DOCKER://alpine:3.19\n"),
            (".github/actions/docker-ok/action.yml", &format!("name: DockerOk\nruns:\n  using: docker\n  image: docker://alpine@sha256:{digest64}\n")),
            (".github/actions/dockerfile-ok/action.yml", "name: Dockerfile\nruns:\n  using: docker\n  image: Dockerfile\n"),
            (".github/workflows/upper.yml", "Jobs:\n  Build:\n    Steps:\n      - Uses: evil/upper-wf@v1\n"),
        ],
        1,
    );
    assert!(comp_f.iter().any(|x| x["rule"] == "D04"
        && x["package"] == "evil/composite"
        && x["manifest_path"] == "action.yml"));
    assert!(comp_f.iter().any(|x| x["rule"] == "D04"
        && x["package"] == "DOCKER://alpine:3.19"
        && x["manifest_path"] == ".github/actions/docker-unpinned/action.yaml"));
    assert_d04_advisory(&comp_f, "unpinned-action", "evil/upper-wf");
    assert_d01(&comp_f, "actions/setup-node", "ci", "blocking");
    assert!(!comp_f.iter().any(|x| {
        x["package"] == "Dockerfile"
            || x["package"]
                .as_str()
                .unwrap_or("")
                .contains(&format!("@sha256:{digest64}"))
    }));

    // Symlinked action.yml -> fail-closed D03.
    #[cfg(unix)]
    {
        let sym = make_repo("act-sym", &[("real.yml", "name: x\n")]);
        std::os::unix::fs::symlink(sym.path().join("real.yml"), sym.path().join("action.yml"))
            .unwrap();
        commit_all(sym.path());
        let sf = e.check(sym.path(), 1);
        assert!(sf.iter().any(|x| x["rule"] == "D03"
            && x["advisory"] == "unparseable-lockfile"
            && x["ecosystem"] == "GitHub Actions"
            && x["manifest_path"] == "action.yml"));
    }

    // YAML alias, malformed syntax, and non-mapping roots (scalar, quoted empty, tagged empty, null, sequence, action.yml) -> fail-closed D03.
    let bad_yaml_files = [
        (
            ".github/workflows/alias.yml",
            "x: &a\n  uses: actions/checkout@v4\njobs:\n  build:\n    steps:\n      - *a\n",
        ),
        (".github/workflows/bad.yml", "jobs: [unclosed\n"),
        (".github/workflows/scalar.yml", "just a scalar\n"),
        (".github/workflows/qempty.yml", "\"\"\n"),
        (".github/workflows/tempty.yml", "!!str\n"),
        (".github/workflows/null.yml", "null\n"),
        (".github/workflows/seq.yml", "- item\n"),
        ("action.yml", "just a scalar\n"),
        (".github/actions/qempty/action.yml", "\"\"\n"),
        (".github/actions/seq/action.yml", "- item\n"),
    ];
    let bf = e.check_files(&bad_yaml_files, 1);
    for (fp, _) in bad_yaml_files {
        assert!(
            bf.iter().any(|x| x["rule"] == "D03"
                && x["advisory"] == "unparseable-lockfile"
                && x["ecosystem"] == "GitHub Actions"
                && x["manifest_path"] == fp),
            "expected D03 for {fp}: {bf:?}"
        );
    }

    // Empty, comment-only, and explicit empty YAML docs pass cleanly with 0 findings.
    e.check_clean_files(&[
        (".github/workflows/empty.yml", ""),
        (".github/workflows/comment.yml", "# comment only\n"),
        (".github/workflows/explicit-empty.yml", "---\n"),
        ("action.yml", "---\n"),
    ]);
}

// Guards 2-layer OSV cache: User-Agent, warm 0-HTTP hit, Layer-1 TTL refresh with Layer-2 hit, modified change refetch, offline/unreachable stale-cache warning, uncached fail-closed exit 2, and 503 retry.
#[test]
fn osv_two_layer_cache_ttl_modified_offline_stale_and_retry() {
    let e = Env::new("osv-cache");
    e.osv
        .add_crate_vuln("cached-crate", "1.0.0", "RUSTSEC-2026-9999", "HIGH");
    let repo = make_repo(
        "osv-repo",
        &[("Cargo.lock", &cargo_lock(&[("cached-crate", "1.0.0")]))],
    );

    // Transient 503 retry on first two attempts, then succeeds on 3rd.
    e.osv.set_fail_next_503(2);
    e.check_out(repo.path(), 1);
    let reqs1 = e.osv.requests();
    assert!(
        reqs1.len() >= 4,
        "expected 2 failed 503s + 1 batch + 1 detail, got {}",
        reqs1.len()
    );
    let expected_ua = format!(
        "asept/{} (+https://github.com/mertakinstd/asept)",
        env!("CARGO_PKG_VERSION")
    );
    for r in &reqs1 {
        assert_eq!(r.user_agent.as_deref(), Some(expected_ua.as_str()));
    }

    // Warm cache hit -> 0 HTTP requests.
    e.osv.clear_requests();
    e.check_out(repo.path(), 1);
    assert!(
        e.osv.requests().is_empty(),
        "warm cache must make 0 HTTP calls"
    );

    // Layer 1 TTL expiry + unchanged modified -> 1 batch call + 0 detail calls (Layer 2 hit).
    expire_layer1(e.cache.path());
    e.osv.clear_requests();
    e.check_out(repo.path(), 1);
    let reqs3 = e.osv.requests();
    assert_eq!((reqs3.len(), reqs3[0].path.as_str()), (1, "/v1/querybatch"));

    // Changed modified -> 1 batch call + 1 detail call.
    expire_layer1(e.cache.path());
    e.osv.set_pkg_vulns(
        "crates.io", "cached-crate", "1.0.0",
        vec![("RUSTSEC-2026-9999".into(), "2026-02-01T00:00:00Z".into())],
        json!({"id":"RUSTSEC-2026-9999","modified":"2026-02-01T00:00:00Z","summary":"Updated summary","database_specific":{"severity":"HIGH"}}),
    );
    e.osv.clear_requests();
    let f4 = e.check(repo.path(), 1);
    assert_eq!(
        (e.osv.requests().len(), f4[0]["summary"].as_str()),
        (2, Some("Updated summary"))
    );

    // --offline with stale cache -> evaluates with stale-cache warning on stderr AND JSON warnings[] (exit 1).
    expire_layer1(e.cache.path());
    e.osv.clear_requests();
    let out5 = e.run(&["check", repo.s(), "--offline", "--json"], 1);
    assert!(
        e.osv.requests().is_empty(),
        "--offline must make zero HTTP calls"
    );
    assert!(String::from_utf8_lossy(&out5.stderr).contains("stale-cache"));
    let w5 = &parse_json_stdout(&out5)["repos"][0]["warnings"][0];
    assert_eq!(
        (&w5["code"], &w5["stale_count"]),
        (&json!("stale-cache"), &json!(1))
    );

    // Unreachable server with stale cache -> evaluates with stale-cache warning (exit 1).
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_url = format!("http://{}", dead.local_addr().unwrap());
    drop(dead);
    let out6 = assert_exit(
        run_asept(&["check", repo.s(), "--json"], &dead_url, e.cache.path()),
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
            &["check", repo.s(), "--offline"],
            e.osv.url(),
            empty_cache.path(),
        ),
        2,
    );
    assert_exit(
        run_asept(&["check", repo.s()], &dead_url, empty_cache.path()),
        2,
    );
}

// Guards CLI quiet exit 0, --json schema: 1, --staged fast path & tracked sibling resolution, fleet root skip_if_file/.aseptignore/target ignore, and exit 2 CLI/config errors.
#[test]
fn cli_modes_quiet_json_staged_fleet_ignores_and_errors() {
    let e = Env::new("cli-cache");
    e.osv
        .add_crate_vuln("bad-crate", "1.0.0", "RUSTSEC-2026-1111", "HIGH");

    // 1. Clean repo -> quiet exit 0 (empty stdout), and --json schema: 1.
    let clean = make_repo(
        "cli-clean",
        &[("Cargo.lock", &cargo_lock(&[("safe-crate", "1.0.0")]))],
    );
    assert!(e.run(&["check", clean.s()], 0).stdout.is_empty());
    let j = parse_json_stdout(&e.check_out(clean.path(), 0));
    assert_eq!(
        (&j["schema"], &j["repos"][0]["deps_scanned"]),
        (&json!(1), &json!(1))
    );

    // 2. --staged fast path: staging non-dep README.md makes 0 HTTP calls and exits 0.
    e.osv.clear_requests();
    write_repo_file(clean.path(), "README.md", "hello\n");
    git(clean.path(), &["add", "README.md"]);
    e.run(&["check", clean.s(), "--staged"], 0);
    assert!(e.osv.requests().is_empty());

    // 3. --staged with Cargo.toml staged while Cargo.lock is tracked -> no false D03 unlocked-manifest.
    write_repo_file(
        clean.path(),
        "Cargo.toml",
        "[package]\nname=\"app\"\nversion=\"0.1.0\"\n[dependencies]\nsafe-crate=\"1.0.0\"\n",
    );
    git(clean.path(), &["add", "Cargo.toml"]);
    assert!(e.staged(clean.path(), false, 0).is_empty());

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

    let fj = parse_json_stdout(&e.run(&["check", fleet.s(), "--fleet", "--json"], 0));
    let repos = fj["repos"].as_array().unwrap();
    assert_eq!(
        repos.len(),
        1,
        "fleet should scan only alpha, got {repos:?}"
    );
    assert!(repos[0]["root"].as_str().unwrap().ends_with("alpha"));

    // 5. Invalid CLI & invalid .asept.toml -> exit 2.
    e.run(&["check", "--unknown-flag"], 2);
    let bad_cfg = make_repo("cli-bad-cfg", &[(".asept.toml", "unknown_key = true\n")]);
    e.run(&["check", bad_cfg.s()], 2);
}

// Guards Cargo virtual workspace scope propagation ([workspace.dependencies], intra-workspace dev-deps, --staged root Cargo.lock) and member git dep dedup.
#[test]
fn cargo_virtual_workspace_scopes_and_staged_member_tomls() {
    let e = Env::new("ws-cache");
    e.crates(&[
        ("proptest", "1.0.0", "RUSTSEC-2026-3001", "HIGH"),
        ("tempfile", "3.0.0", "RUSTSEC-2026-3002", "HIGH"),
        ("real-crate", "1.0.0", "RUSTSEC-2026-3003", "HIGH"),
    ]);

    let base_lock = cargo_lock(&[
        ("proptest", "1.0.0"),
        ("tempfile", "3.0.0"),
        ("real-crate", "1.0.0"),
    ]);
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
                    "{base_lock}\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"core\", \"proptest\", \"real-crate\", \"ws-git\"]\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\ndependencies = [\"tempfile\", \"real-crate\", \"ws-git\"]\n[[package]]\nname = \"ws-git\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/ws-git.git#deadbeef\"\n"
                ),
            ),
        ],
    );
    let f = e.check(repo.path(), 1);
    for pkg in ["proptest", "tempfile"] {
        assert_d01(&f, pkg, "dev", "observe");
    }
    assert_d01(&f, "real-crate", "runtime", "blocking");
    assert_eq!(
        f.iter()
            .filter(|x| x["package"] == "ws-git"
                && x["rule"] == "D04"
                && x["scope"] == "runtime"
                && x["status"] == "blocking")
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
            "{base_lock}\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"core\", \"proptest\", \"real-crate\"]\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\ndependencies = [\"tempfile\", \"real-crate\"]\n"
        ),
    );
    git(repo.path(), &["add", "Cargo.lock"]);
    let st = e.staged(repo.path(), false, 1);
    for pkg in ["proptest", "tempfile"] {
        assert_d01(&st, pkg, "dev", "observe");
    }
    assert_d01(&st, "real-crate", "runtime", "blocking");

    // Unsupported Cargo.lock version fails closed with D03 unparseable-lockfile.
    write_repo_file(
        repo.path(),
        "Cargo.lock",
        "version = 99\n[[package]]\nname = \"proptest\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    );
    let bad = e.check(repo.path(), 1);
    assert!(bad.iter().any(|x| x["rule"] == "D03"
        && x["advisory"] == "unparseable-lockfile"
        && x["status"] == "blocking"));
}

// Guards npm workspaces skip, aliased package entry.name resolution, devOptional -> dev, file: skip, and D04 git dedup.
#[test]
fn npm_workspaces_aliases_dev_optional_file_and_d04_dedup() {
    let e = Env::new("npm-ws-cache");
    e.vulns(
        "npm",
        &[
            ("string-width", "4.2.3", "GHSA-alias-0001", "HIGH"),
            ("esbuild-linux", "0.19.0", "GHSA-devopt-0001", "HIGH"),
        ],
    );

    let f = e.check_files(
        &[
            ("package.json", r#"{"name":"root","dependencies":{"string-width-cjs":"npm:string-width@^4.2.0","git-dep":"GIT+HTTPS://example.com/git-dep.git","upper-url":"HTTPS://evil.example/upper.tgz"}}"#),
            ("package-lock.json", r#"{"name":"root","lockfileVersion":3,"packages":{"":{"name":"root","version":"1.0.0"},"packages/my-app":{"name":"my-app","version":"1.0.0"},"node_modules/local-file":{"version":"1.0.0","resolved":"FILE:../local-file"},"node_modules/string-width-cjs":{"name":"string-width","version":"4.2.3","resolved":"HTTPS://registry.npmjs.org/string-width/-/string-width-4.2.3.tgz"},"node_modules/esbuild-linux":{"version":"0.19.0","devOptional":true,"resolved":"https://registry.npmjs.org/esbuild-linux/-/esbuild-linux-0.19.0.tgz"},"node_modules/git-dep":{"version":"1.0.0","resolved":"GIT+HTTPS://example.com/git-dep.git#abc"},"node_modules/versionless-custom":{"resolved":"HTTPS://evil.example/versionless.tgz"},"node_modules/git-ver-only":{"version":"git+https://evil.example/a.git"}}}"#),
        ],
        1,
    );
    for skipped in ["my-app", "local-file", "string-width-cjs", "git-ver-only"] {
        assert_no_osv_query(&e.osv, skipped);
    }
    assert_d01(&f, "string-width", "runtime", "blocking");
    assert!(
        !f.iter()
            .any(|x| x["rule"] == "D04" && x["package"] == "string-width"),
        "authorized npm: alias must not emit D04: {f:?}"
    );
    assert_d01(&f, "esbuild-linux", "dev", "observe");
    assert_eq!(
        f.iter()
            .filter(|x| x["package"] == "git-dep" && x["rule"] == "D04")
            .count(),
        1
    );
    for pkg in ["upper-url", "versionless-custom", "git-ver-only"] {
        assert_d04(&f, pkg);
    }

    e.unparseable(
        "package-lock.json",
        &[],
        &[
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"patch:foo@1.0"}}}"#,
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"^4.17.20"}}}"#,
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"*"}}}"#,
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"version":"latest"}}}"#,
        ],
    );
}

// Guards Python multi-line hash-pinned requirements.txt, -e git+ vs -e ., compound pins, no-space @ URLs, and uv.lock private registry D04.
#[test]
fn python_multiline_hashes_editable_compound_pins_and_private_uv_registry() {
    let e = Env::new("py-reg-cache");
    e.vulns(
        "PyPI",
        &[
            ("requests", "2.31.0", "PYSEC-hash-0001", "HIGH"),
            ("shared-extra", "1.0.0", "PYSEC-extra-0001", "HIGH"),
            ("hybrid-git", "1.0.0", "PYSEC-hybrid-0001", "HIGH"),
            ("hybrid-reg", "2.0.0", "PYSEC-hybrid-0002", "HIGH"),
        ],
    );

    let f = e.check_files(
        &[
            ("requirements.txt", "requests[security,socks]==2.31.0 \\\n    --hash=sha256:abcdef123456\n-e git+https://example.com/evil.git#egg=evil\n-e .\nfoo>=1.0,==1.2.3\njunk-extra[bar] extra-junk==1.0.0\nbar@https://example.com/bar-1.0.whl\nHTTPS://evil.example/a.whl?x==1\nhg+https://hg.example.com/repo\n"),
            ("uv.lock", "version = 1\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n[[package]]\nname = \"hybrid-ed-dir\"\nversion = \"1.0.0\"\nsource = { editable = \".\", directory = \"https://evil.example/evil.tar.gz\" }\n[package.optional-dependencies]\nextra = [{ name = \"shared-extra\" }]\n[package.dev-dependencies]\ndev = [{ name = \"shared-extra\" }]\n[[package]]\nname = \"shared-extra\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n[[package]]\nname = \"private-pkg\"\nversion = \"1.0.0\"\nsource = { registry = \"https://private.example/simple\" }\n[[package]]\nname = \"git-nover\"\nsource = { git = \"https://github.com/evil/git-nover.git\" }\n[[package]]\nname = \"hybrid-git\"\nversion = \"1.0.0\"\nsource = { editable = \".\", git = \"https://github.com/evil/hybrid.git\" }\n[[package]]\nname = \"hybrid-url\"\nversion = \"1.0.0\"\nsource = { editable = \".\", url = \"https://evil.example/hybrid.whl\" }\n[[package]]\nname = \"hybrid-reg\"\nversion = \"2.0.0\"\nsource = { editable = \".\", registry = \"https://evil.example/simple\" }\n[[package]]\nname = \"nonstr-reg\"\nversion = \"1.0.0\"\nsource = { registry = 42 }\n"),
        ],
        1,
    );
    let _ = find_finding(&f, "D01", "requests");
    for pkg in ["shared-extra", "hybrid-git", "hybrid-reg"] {
        assert_d01(&f, pkg, "runtime", "blocking");
    }
    assert!(f.iter().any(|x| x["rule"] == "D04" && x["summary"].as_str().unwrap_or("").contains("evil.git")));
    for pkg in ["foo", "junk-extra"] {
        assert_eq!(find_finding(&f, "D03", pkg)["advisory"], "unpinned-spec");
    }
    for pkg in [
        "bar",
        "HTTPS://evil.example/a.whl?x==1",
        "hg+https://hg.example.com/repo",
        "private-pkg",
        "git-nover",
        "hybrid-git",
        "hybrid-url",
        "hybrid-reg",
        "hybrid-ed-dir",
        "nonstr-reg",
    ] {
        assert_d04(&f, pkg);
    }
    for needle in ["foo>=1.0", "junk-extra", "HTTPS://evil.example/a.whl?x"] {
        assert_no_osv_query(&e.osv, needle);
    }
}

// Guards OSV atomic cache durability (L2 before L1 on partial/write failure), exact CVSS v3/v4 severity scoring, and querybatch next_page_token pagination.
#[test]
fn osv_l2_before_l1_cvss_v3_v4_and_querybatch_pagination() {
    let e = Env::new("osv-adv-cache");
    e.osv.add_paged_vulns(
        "crates.io|paged-crate|1.0.0", None,
        vec![("OSV-PAGE-1".into(), DEFAULT_MODIFIED.into())], Some("tok-2"),
        vec![("OSV-PAGE-1".into(), json!({"id":"OSV-PAGE-1","modified":DEFAULT_MODIFIED,"summary":"Low CVSS v3","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}]}))],
    );
    e.osv.add_paged_vulns(
        "crates.io|paged-crate|1.0.0", Some("tok-2"),
        vec![("OSV-PAGE-2".into(), DEFAULT_MODIFIED.into()), ("OSV-PAGE-3".into(), DEFAULT_MODIFIED.into())], None,
        vec![
            ("OSV-PAGE-2".into(), json!({"id":"OSV-PAGE-2","modified":DEFAULT_MODIFIED,"summary":"Network DoS 7.5 High","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]})),
            ("OSV-PAGE-3".into(), json!({"id":"OSV-PAGE-3","modified":DEFAULT_MODIFIED,"summary":"CVSS v4 Critical","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]})),
        ],
    );

    let repo = make_repo(
        "osv-adv-repo",
        &[("Cargo.lock", &cargo_lock(&[("paged-crate", "1.0.0")]))],
    );
    let f = e.check(repo.path(), 1);
    assert_eq!(
        f.len(),
        3,
        "pagination must collect all 3 advisories across pages"
    );
    let by_adv = |id: &str| f.iter().find(|x| x["advisory"] == id).unwrap();
    assert_eq!(
        (
            &by_adv("OSV-PAGE-1")["raw_severity"],
            &by_adv("OSV-PAGE-1")["status"]
        ),
        (&json!("low"), &json!("observe"))
    );
    assert_eq!(
        (
            &by_adv("OSV-PAGE-2")["raw_severity"],
            &by_adv("OSV-PAGE-3")["raw_severity"]
        ),
        (&json!("high"), &json!("critical"))
    );

    // Partial Layer 2 HTTP failure must NOT corrupt existing offline cache.
    expire_layer1(e.cache.path());
    e.osv.add_paged_vulns(
        "crates.io|paged-crate|1.0.0",
        None,
        vec![("OSV-NEW-BROKEN".into(), "2026-03-01T00:00:00Z".into())],
        None,
        vec![],
    );
    e.osv.set_fail_vulns_500(true);
    assert_eq!(
        parse_json_stdout(&e.check_out(repo.path(), 1))["repos"][0]["warnings"][0]["code"],
        "stale-cache"
    );
    assert_eq!(
        parse_json_stdout(&e.run(&["check", repo.s(), "--offline", "--json"], 1))["repos"][0]["warnings"]
            [0]["code"],
        "stale-cache"
    );

    // Layer 2 disk write failure (e.g. read-only vulns/ dir) must NOT persist a dangling Layer 1 entry.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        e.osv.set_fail_vulns_500(false);
        e.osv
            .add_crate_vuln("ro-crate", "1.0.0", "RUSTSEC-2026-8888", "HIGH");
        let ro_cache = TempDir::new("osv-ro-l2");
        let vulns_dir = ro_cache.path().join("vulns");
        fs::create_dir_all(&vulns_dir).unwrap();
        fs::set_permissions(&vulns_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_repo = make_repo(
            "osv-ro-repo",
            &[("Cargo.lock", &cargo_lock(&[("ro-crate", "1.0.0")]))],
        );
        let out_ro = run_asept(
            &["check", ro_repo.s(), "--json"],
            e.osv.url(),
            ro_cache.path(),
        );
        fs::set_permissions(&vulns_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_exit(out_ro, 1);
        assert_eq!(
            fs::read_dir(ro_cache.path().join("queries")).map_or(0, |d| d.count()),
            0
        );
    }

    // Malformed OSV querybatch responses must fail closed with exit 2 and write zero Layer 1 cache files.
    let bad_repo = make_repo(
        "osv-bad-batch",
        &[("Cargo.lock", &cargo_lock(&[("bad-batch-crate", "1.0.0")]))],
    );
    for body in [
        r#"{"results":[{"vulns":"bad"}]}"#,
        r#"{"results":[{"vulns":[{"modified":"2026-01-01T00:00:00Z"}]}]}"#,
        r#"{"results":[{"vulns":[],"next_page_token":123}]}"#,
    ] {
        e.osv.set_raw_querybatch_body(Some(body));
        let bad_cache = TempDir::new("osv-bad");
        assert_exit(
            run_asept(
                &["check", bad_repo.s(), "--json"],
                e.osv.url(),
                bad_cache.path(),
            ),
            2,
        );
        assert_eq!(
            fs::read_dir(bad_cache.path().join("queries")).map_or(0, |d| d.count()),
            0
        );
    }
    e.osv.set_raw_querybatch_body(None);
}

// Guards global-to-local policy.toml cascade: global defaults -> matching [[profile]] overrides & additive skip_if_file -> repo .asept.toml override, global skip_if_file in --fleet, and fail-closed exit 2 on invalid config/glob/missing ASEPT_CONFIG.
#[test]
fn policy_cascade_profiles_fleet_skip_and_config_errors() {
    let e = Env::new("cascade-cache");
    e.osv
        .add_crate_vuln("vuln-pkg", "1.0.0", "RUSTSEC-2026-0100", "HIGH");
    let (cfg_dir, fleet) = (TempDir::new("cascade-cfg"), TempDir::new("cascade-fleet"));
    let lock = cargo_lock(&[("vuln-pkg", "1.0.0")]);

    let (repo_a, repo_b, repo_c, repo_d) = (
        fleet.path().join("alpha"),
        fleet.path().join("beta-service"),
        fleet.path().join("beta-override"),
        fleet.path().join("skipped-global"),
    );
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
    fs::write(&global_cfg, "mode = \"block\"\ncache_ttl_hours = 6\nskip_if_file = [\".skip-fleet-marker\"]\n[[profile]]\nname = \"beta-observe\"\nmatch_path = [\"beta*\"]\nmode = \"observe\"\ncache_ttl_hours = 24\n").unwrap();
    let cfg = p_str(&global_cfg);

    for (rp, code, status) in [
        (&repo_a, 1, "blocking"),
        (&repo_b, 0, "observe"),
        (&repo_c, 1, "blocking"),
    ] {
        assert_eq!(
            first_repo_findings(&e.check_cfg(rp, &global_cfg, code))[0]["status"],
            status
        );
    }

    let fj = parse_json_stdout(&e.run_env(
        &["check", fleet.s(), "--fleet", "--json"],
        &[("ASEPT_CONFIG", cfg)],
        1,
    ));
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
    e.check_cfg(&repo_a, &cfg_dir.path().join("missing.toml"), 2);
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
        e.check_cfg(&repo_a, &p, 2);
    }

    // Repo-local .asept.toml and .aseptignore must reject symlinks & dangling symlinks (exit 2),
    // while global ASEPT_CONFIG and XDG_CONFIG_HOME/asept/policy.toml remain symlink-friendly (dotfiles) and reject dangling/dir targets.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ext = cfg_dir.path().join("ext-local.toml");
        fs::write(&ext, "mode = \"observe\"\n").unwrap();
        let dangling = cfg_dir.path().join("nonexistent-symlink-target");

        let sym_repo = make_repo("local-cfg-symlink", &[("Cargo.lock", &lock)]);
        for (name, target) in [
            (".asept.toml", &ext),
            (".asept.toml", &dangling),
            (".aseptignore", &ext),
            (".aseptignore", &dangling),
        ] {
            let link = sym_repo.path().join(name);
            symlink(target, &link).unwrap();
            e.run_env(&["check", sym_repo.s()], &[("ASEPT_CONFIG", "")], 2);
            let _ = fs::remove_file(&link);
        }

        let linked_global = cfg_dir.path().join("linked-policy.toml");
        symlink(&global_cfg, &linked_global).unwrap();
        assert_eq!(
            first_repo_findings(&e.check_cfg(&repo_b, &linked_global, 0))[0]["status"],
            "observe"
        );

        let dangling_global = cfg_dir.path().join("dangling-global.toml");
        symlink(&dangling, &dangling_global).unwrap();
        e.check_cfg(&repo_a, &dangling_global, 2);

        let run_xdg = |xdg: &Path, repo: &Path, code: i32| {
            e.run_opt(
                &["check", p_str(repo), "--json"],
                &[
                    ("XDG_CONFIG_HOME", Some(p_str(xdg))),
                    ("ASEPT_CONFIG", None),
                ],
                code,
            )
        };
        let xdg_dangling = TempDir::new("xdg-dangling");
        fs::create_dir_all(xdg_dangling.path().join("asept")).unwrap();
        symlink(&dangling, xdg_dangling.path().join("asept/policy.toml")).unwrap();
        run_xdg(xdg_dangling.path(), &repo_a, 2);

        let xdg_dangling_dir = TempDir::new("xdg-dangling-dir");
        symlink(&dangling, xdg_dangling_dir.path().join("asept")).unwrap();
        run_xdg(xdg_dangling_dir.path(), &repo_a, 2);

        let xdg_dir_cfg = TempDir::new("xdg-dir-cfg");
        fs::create_dir_all(xdg_dir_cfg.path().join("asept/policy.toml")).unwrap();
        run_xdg(xdg_dir_cfg.path(), &repo_a, 2);

        let xdg_valid = TempDir::new("xdg-valid-sym");
        fs::create_dir_all(xdg_valid.path().join("asept")).unwrap();
        symlink(&global_cfg, xdg_valid.path().join("asept/policy.toml")).unwrap();
        assert_eq!(
            first_repo_findings(&run_xdg(xdg_valid.path(), &repo_b, 0))[0]["status"],
            "observe"
        );
    }
}

// Guards expiring [[waive]] semantics: active on exact boundary (exit 0, status "waived"), expired fails closed (exit 1, status "expired-waiver") even under observe mode or ratchet, and invalid dates/blank reasons/match-all waivers fail with exit 2.
#[test]
fn expiring_waivers_active_expired_fail_closed_and_validation() {
    let e = Env::new("waive-cache");
    e.crates(&[
        ("crate-fp", "1.0.0", "RUSTSEC-2026-0201", "HIGH"),
        ("crate-adv", "1.0.0", "RUSTSEC-2026-0202", "HIGH"),
    ]);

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
    let repo_name = repo.path().file_name().unwrap().to_str().unwrap();
    let global_cfg = cfg_dir.path().join("policy.toml");
    fs::write(
        &global_cfg,
        format!("[[waive]]\nfingerprint = \"D01|crates.io|crate-fp|RUSTSEC-2026-0201|runtime\"\nreason = \"Waiting for upstream 1.0.1 release\"\nexpires = \"2026-06-30\"\n[[waive]]\nadvisory = \"RUSTSEC-2026-0202\"\npackage = \"crate-adv\"\nmatch_path = [\"{repo_name}\"]\nreason = \"Mitigated at ingress proxy\"\nexpires = \"2026-06-30\"\n"),
    )
    .unwrap();
    let cfg = p_str(&global_cfg);

    // Exact expiry date 2026-06-30 -> waived (exit 0)
    let active_f = first_repo_findings(&e.run_env(
        &["check", repo.s(), "--json"],
        &[("ASEPT_CONFIG", cfg), ("ASEPT_TODAY_UTC", "2026-06-30")],
        0,
    ));
    assert_eq!(active_f.len(), 2);
    for f in &active_f {
        assert_eq!(
            (&f["status"], &f["waiver_expires"]),
            (&json!("waived"), &json!("2026-06-30"))
        );
        assert!(f["waiver_reason"].as_str().unwrap().len() > 5);
    }

    // One day after expiry -> expired-waiver (exit 1 despite mode=observe + ratchet) + human output
    let exp_env = [("ASEPT_CONFIG", cfg), ("ASEPT_TODAY_UTC", "2026-07-01")];
    let exp_f = first_repo_findings(&e.run_env(&["check", repo.s(), "--json"], &exp_env, 1));
    assert_eq!(exp_f.len(), 2);
    for f in &exp_f {
        assert_eq!(
            (&f["status"], &f["waiver_expires"]),
            (&json!("expired-waiver"), &json!("2026-06-30"))
        );
    }
    let human =
        String::from_utf8_lossy(&e.run_env(&["check", repo.s()], &exp_env, 1).stdout).into_owned();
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
        e.run_env(&["check", repo.s()], &[("ASEPT_CONFIG", p_str(&p))], 2);
    }
}

// Guards `asept seal [--local]`: central ratchet keeps target repo clean, monotonic drop on re-seal, local `.asept-ratchet.json` precedence + shadow warning, and exclusion of active/expired waivers from sealed ratchet.
#[test]
fn seal_central_vs_local_precedence_monotonic_drop_and_waiver_exclusion() {
    let e = Env::new("seal-cache");
    e.crates(&[
        ("old-vuln", "1.0.0", "RUSTSEC-2026-0301", "HIGH"),
        ("new-vuln", "1.0.0", "RUSTSEC-2026-0302", "HIGH"),
        ("waived-vuln", "1.0.0", "RUSTSEC-2026-0303", "HIGH"),
    ]);

    let (state_dir, cfg_dir) = (TempDir::new("seal-state"), TempDir::new("seal-cfg"));
    let repo = make_repo(
        "seal-repo",
        &[(
            "Cargo.lock",
            &cargo_lock(&[("old-vuln", "1.0.0"), ("waived-vuln", "1.0.0")]),
        )],
    );
    let global_cfg = cfg_dir.path().join("policy.toml");
    fs::write(&global_cfg, "[[waive]]\nadvisory = \"RUSTSEC-2026-0303\"\nreason = \"Temporary waiver\"\nexpires = \"2026-06-30\"\n").unwrap();
    let cfg = p_str(&global_cfg);
    let active_env = [
        ("ASEPT_CONFIG", cfg),
        ("ASEPT_STATE_DIR", state_dir.s()),
        ("ASEPT_TODAY_UTC", "2026-06-01"),
    ];

    // 1. Default central seal: seals old-vuln ONLY (waived-vuln excluded), writes zero files to repo
    let out_s1 = e.run_env(&["seal", repo.s()], &active_env, 0);
    assert!(
        !repo.path().join(".asept-ratchet.json").exists()
            && state_dir.path().join("ratchet.json").exists()
    );
    assert!(String::from_utf8_lossy(&out_s1.stdout).contains("sealed 1 finding(s)"));

    let f1 = first_repo_findings(&e.run_env(&["check", repo.s(), "--json"], &active_env, 0));
    assert_eq!(
        (
            &find_finding(&f1, "D01", "old-vuln")["status"],
            &find_finding(&f1, "D01", "waived-vuln")["status"]
        ),
        (&json!("ratcheted"), &json!("waived"))
    );

    // Expired waiver must NOT be sealed and warns on stderr
    let out_exp = e.run_env(
        &["seal", repo.s()],
        &[
            ("ASEPT_CONFIG", cfg),
            ("ASEPT_STATE_DIR", state_dir.s()),
            ("ASEPT_TODAY_UTC", "2026-07-01"),
        ],
        0,
    );
    assert!(String::from_utf8_lossy(&out_exp.stderr).contains("expired"));

    // 2. Adding new-vuln blocks (exit 1); 3. Fix old-vuln and re-seal -> monotonically drops old-vuln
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
    e.run_env(&["check", repo.s(), "--json"], &active_env, 1);

    write_repo_file(
        repo.path(),
        "Cargo.lock",
        &cargo_lock(&[("new-vuln", "1.0.0")]),
    );
    commit_all(repo.path());
    let state_env = [("ASEPT_STATE_DIR", state_dir.s())];
    assert!(
        String::from_utf8_lossy(&e.run_env(&["seal", repo.s()], &state_env, 0).stdout)
            .contains("dropped 1 resolved")
    );

    // 4. Local seal creates .asept-ratchet.json and takes precedence over central + shadow warning
    e.run_env(&["seal", repo.s(), "--local"], &state_env, 0);
    assert!(repo.path().join(".asept-ratchet.json").exists());
    let empty_state = TempDir::new("empty-state");
    let out_local = e.run_env(
        &["check", repo.s(), "--json"],
        &[("ASEPT_STATE_DIR", empty_state.s())],
        0,
    );
    assert_eq!(first_repo_findings(&out_local)[0]["status"], "ratcheted");
    write_repo_file(
        repo.path(),
        ".asept-ratchet.json",
        "{\"schema\":1,\"fingerprints\":[]}\n",
    );
    e.run_env(&["check", repo.s()], &state_env, 1);
    assert!(
        String::from_utf8_lossy(&e.run_env(&["seal", repo.s()], &state_env, 0).stderr)
            .contains(".asept-ratchet.json")
    );

    // 5. Symlinked, dangling, and looping local/central ratchets and ratchet.lock must fail closed with exit 2
    // without mutating central state or following symlinks; untouched `--staged` skips ratchet IO.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ext_dir = TempDir::new("seal-symlink-target");
        let assert_sym_rejected = |link: &Path,
                                   seal_args: &[&str],
                                   env: &[(&str, &str)],
                                   targets: &[&Path],
                                   sentinel_file: &Path,
                                   sentinel: &str| {
            for target in targets {
                let _ = fs::remove_file(link);
                symlink(target, link).unwrap();
                e.run_env(&["check", repo.s()], env, 2);
                e.run_env(seal_args, env, 2);
                assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
                assert_eq!(fs::read_to_string(sentinel_file).unwrap(), sentinel);
            }
        };

        let local_path = repo.path().join(".asept-ratchet.json");
        let ext_file = ext_dir.path().join("target.json");
        let sentinel = "{\"schema\":1,\"fingerprints\":[\"sentinel\"]}\n";
        fs::write(&ext_file, sentinel).unwrap();
        assert_sym_rejected(
            &local_path,
            &["seal", repo.s(), "--local"],
            &state_env,
            &[
                &ext_file,
                Path::new("does-not-exist-ratchet.json"),
                Path::new(".asept-ratchet.json"),
            ],
            &ext_file,
            sentinel,
        );

        let untouched_state = TempDir::new("seal-central-untouched");
        e.run_env(
            &["seal", repo.s()],
            &[("ASEPT_STATE_DIR", untouched_state.s())],
            2,
        );
        assert!(!untouched_state.path().join("ratchet.json").exists());
        e.run_env(&["check", repo.s(), "--staged", "--json"], &state_env, 0);
        let _ = fs::remove_file(&local_path);

        let sym_state = TempDir::new("seal-central-symlink-state");
        let central_path = sym_state.path().join("ratchet.json");
        let sym_env = [("ASEPT_STATE_DIR", sym_state.s())];
        let ext_central = ext_dir.path().join("central-target.json");
        let c_sentinel = "{\"schema\":1,\"repos\":{\"/other\":[\"fp-1\"]}}\n";
        fs::write(&ext_central, c_sentinel).unwrap();
        assert_sym_rejected(
            &central_path,
            &["seal", repo.s()],
            &sym_env,
            &[
                &ext_central,
                Path::new("does-not-exist-central.json"),
                Path::new("ratchet.json"),
            ],
            &ext_central,
            c_sentinel,
        );
        let _ = fs::remove_file(&central_path);

        let lock_victim = ext_dir.path().join("lock-victim.txt");
        let lock_path = sym_state.path().join("ratchet.lock");
        let _ = fs::remove_file(&lock_path);
        symlink(&lock_victim, &lock_path).unwrap();
        e.run_env(&["seal", repo.s()], &sym_env, 2);
        assert!(!lock_victim.exists());
    }
}

// Guards fleet-wide deduplicated OSV batching: 3 repos sharing dependencies execute only 1 POST /v1/querybatch on cold cache while preserving exact per-repo stale-cache warnings when offline.
#[test]
fn fleet_deduplicated_osv_batching_and_per_repo_stale_warnings() {
    let e = Env::new("fleet-batch-cache");
    e.osv
        .add_crate_vuln("shared-dep", "1.0.0", "RUSTSEC-2026-0400", "LOW");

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
    e.run(&["check", fleet.s(), "--fleet", "--json"], 0);
    let batch_reqs = e
        .osv
        .requests()
        .into_iter()
        .filter(|r| r.path == "/v1/querybatch")
        .count();
    assert_eq!(
        batch_reqs, 1,
        "expected 1 deduplicated querybatch across 3 fleet repos, got {batch_reqs}"
    );

    // Age ONLY `only-in-r3` (empty vulns) in Layer 1 cache -> only r3 gets stale-cache warning.
    let mut aged = 0usize;
    for entry in fs::read_dir(e.cache.path().join("queries")).unwrap() {
        let p = entry.unwrap().path();
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if v["vulns"].as_array().unwrap().is_empty() {
            v["fetched_at_unix"] = json!(1000u64);
            fs::write(&p, serde_json::to_string(&v).unwrap()).unwrap();
            aged += 1;
        }
    }
    assert_eq!(aged, 1);

    let out_off = e.run(&["check", fleet.s(), "--fleet", "--offline", "--json"], 0);
    let j_off = parse_json_stdout(&out_off);
    let repos = j_off["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 3);
    for r in repos {
        let warns = r["warnings"].as_array().unwrap();
        if r["root"].as_str().unwrap().ends_with("r3") {
            assert_eq!(
                (warns.len(), &warns[0]["code"], &warns[0]["stale_count"]),
                (1, &json!("stale-cache"), &json!(1))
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
    let e = Env::new("subdir-cache");
    e.osv
        .add_crate_vuln("sub-vuln", "1.0.0", "RUSTSEC-2026-0500", "HIGH");

    let state = TempDir::new("subdir-state");
    let lock = cargo_lock(&[("sub-vuln", "1.0.0")]);
    let repo = make_repo(
        "subdir-repo",
        &[("sub/Cargo.lock", &lock), ("Cargo.lock", &lock)],
    );
    let sub_dir = repo.path().join("sub");
    let sub_str = p_str(&sub_dir);
    let state_env = [("ASEPT_STATE_DIR", state.s())];

    // Seal from repo root, check + --staged + seal from `sub/`
    e.run_env(&["seal", repo.s()], &state_env, 0);
    assert_eq!(
        first_repo_findings(&e.run_env(&["check", sub_str, "--json"], &state_env, 0))[0]["status"],
        "ratcheted"
    );

    write_repo_file(repo.path(), "Cargo.lock", &format!("# staged edit\n{lock}"));
    git(repo.path(), &["add", "Cargo.lock"]);
    e.run_env(&["check", sub_str, "--staged", "--json"], &state_env, 0);
    e.run_env(&["seal", sub_str], &state_env, 0);
    let central: Value =
        serde_json::from_str(&fs::read_to_string(state.path().join("ratchet.json")).unwrap())
            .unwrap();
    assert_eq!(central["repos"].as_object().unwrap().len(), 1);

    // 2. Concurrent central `asept seal` across 8 distinct repos must preserve all 8 entries.
    let (conc_state, conc_root) = (TempDir::new("conc-state"), TempDir::new("conc-repos"));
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
            e.cmd(
                &["seal", p_str(r)],
                &[("ASEPT_STATE_DIR", Some(conc_state.s()))],
            )
            .spawn()
            .expect("spawn")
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
    let e = Env::new("edge-cache");
    e.osv
        .add_crate_vuln("edge-vuln", "1.0.0", "RUSTSEC-2026-0600", "HIGH");
    let (cfg_dir, fleet) = (TempDir::new("edge-cfg"), TempDir::new("edge-fleet"));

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
        &[("Cargo.toml", DEMO_CARGO_TOML)],
    );
    let kept = fleet.path().join("kept-clean");
    init_repo_at(&kept, &[("README.md", "clean\n")]);

    let skip_cfg = cfg_dir.path().join("skip-policy.toml");
    fs::write(&skip_cfg, "skip_if_file = [\".skip-global\"]\n").unwrap();
    let out_fleet = e.run_env(
        &["check", fleet.s(), "--fleet", "--json"],
        &[("ASEPT_CONFIG", p_str(&skip_cfg))],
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
    let bad_cfg = cfg_dir.path().join("bad-skip.toml");
    for bad_entry in ["", ".", "..", "/", "/abs/path", "../escape"] {
        fs::write(&bad_cfg, format!("skip_if_file = [\"{bad_entry}\"]\n")).unwrap();
        e.run_env(
            &["check", p_str(&kept)],
            &[("ASEPT_CONFIG", p_str(&bad_cfg))],
            2,
        );
    }

    // 3. match_path with symlinked $HOME and trailing slash matches canonicalized repo.
    #[cfg(unix)]
    {
        let base = TempDir::new("sym-home");
        let (real_home, link_home) = (base.path().join("real-home"), base.path().join("link-home"));
        let demo_repo = real_home.join("repos/demo");
        init_repo_at(
            &demo_repo,
            &[("Cargo.lock", &cargo_lock(&[("edge-vuln", "1.0.0")]))],
        );
        std::os::unix::fs::symlink(&real_home, &link_home).unwrap();

        let sym_cfg = cfg_dir.path().join("sym-policy.toml");
        fs::write(&sym_cfg, "mode = \"block\"\n[[profile]]\nname = \"home-demo\"\nmatch_path = [\"~/repos/demo/\"]\nmode = \"observe\"\n").unwrap();
        let out_sym = e.run_env(
            &["check", p_str(&demo_repo), "--json"],
            &[
                ("ASEPT_CONFIG", p_str(&sym_cfg)),
                ("HOME", p_str(&link_home)),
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
        fs::write(&cfg_path, "mode = \"block\"\n[[profile]]\nname = \"win-home\"\nmatch_path = [\"~/repos/win-demo\"]\nmode = \"ratchet\"\n").unwrap();

        let win_env = [
            ("USERPROFILE", Some(win_home.s())),
            ("HOME", None),
            ("XDG_CONFIG_HOME", None),
            ("XDG_CACHE_HOME", None),
            ("XDG_STATE_HOME", None),
            ("ASEPT_CONFIG", None),
            ("ASEPT_CACHE_DIR", None),
            ("ASEPT_STATE_DIR", None),
        ];
        e.run_opt(&["check", p_str(&win_repo), "--json"], &win_env, 1);
        assert!(win_home.path().join(".cache/asept/queries").is_dir());
        e.run_opt(&["seal", p_str(&win_repo)], &win_env, 0);
        assert!(
            win_home
                .path()
                .join(".local/state/asept/ratchet.json")
                .is_file()
        );
        let out_after = e.run_opt(&["check", p_str(&win_repo), "--json"], &win_env, 0);
        assert_eq!(first_repo_findings(&out_after)[0]["status"], "ratcheted");
    }
}

// Regression: live OSV /v1/querybatch truncates `modified` to microseconds (6 digits) while
// /v1/vulns/{id} returns nanoseconds (9 digits); warm runs and --offline must treat them as L2 hits.
#[test]
fn osv_microsecond_vs_nanosecond_modified_matches_l2_without_stale_warnings() {
    let e = Env::new("osv-ts-norm");
    let repo = make_repo(
        "osv-ts-repo",
        &[("Cargo.lock", &cargo_lock(&[("ts-crate", "1.0.0")]))],
    );

    e.osv.add_pkg_vuln(
        "crates.io", "ts-crate", "1.0.0", "RUSTSEC-2026-9001", "2026-10-05T23:45:07.974936Z",
        json!({"id":"RUSTSEC-2026-9001","modified":"2026-10-05T23:45:07.974936711Z","summary":"Timestamp precision regression advisory","database_specific":{"severity":"HIGH"}}),
    );

    // 1. Cold run fetches batch + detail; 2. Warm run hits L1 + L2 with 0 HTTP requests.
    e.check_out(repo.path(), 1);
    assert_eq!(e.osv.requests().len(), 2);
    e.osv.clear_requests();
    e.check_out(repo.path(), 1);
    assert_eq!(e.osv.requests().len(), 0);

    // 3. --offline immediately after emits ZERO stale-cache warnings.
    let out_off = e.run(&["check", repo.s(), "--offline", "--json"], 1);
    assert!(String::from_utf8_lossy(&out_off.stderr).trim().is_empty());
    assert!(
        parse_json_stdout(&out_off)["repos"][0]["warnings"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 4. Genuine microsecond update after TTL expiry MUST refetch L2 detail.
    e.osv.set_pkg_vulns(
        "crates.io", "ts-crate", "1.0.0",
        vec![("RUSTSEC-2026-9001".into(), "2026-10-05T23:45:08.000000Z".into())],
        json!({"id":"RUSTSEC-2026-9001","modified":"2026-10-05T23:45:08.000000123Z","summary":"Updated summary after real change","database_specific":{"severity":"HIGH"}}),
    );
    expire_layer1(e.cache.path());
    e.osv.clear_requests();
    let f3 = e.check(repo.path(), 1);
    assert_eq!(
        e.osv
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
    let e = Env::new("pnpm-cache");
    e.vulns(
        "npm",
        &[
            ("v6-rt", "1.0.0", "GHSA-pnpm-v6-rt", "HIGH"),
            ("v6-dev", "2.1.0", "GHSA-pnpm-v6-dev", "HIGH"),
            ("local-pkg", "0.0.1", "GHSA-pnpm-local", "CRITICAL"),
            ("local-tgz", "0.0.2", "GHSA-pnpm-tgz", "CRITICAL"),
            ("hybrid-tar", "1.0.0", "GHSA-pnpm-ht", "HIGH"),
            ("hybrid-int", "1.0.0", "GHSA-pnpm-hi", "HIGH"),
            ("spoofed-dev", "1.0.0", "GHSA-pnpm-spoof", "HIGH"),
            ("@scope/rt", "3.0.0", "GHSA-pnpm-v9-rt", "HIGH"),
            ("rt-trans", "1.4.0", "GHSA-pnpm-v9-trans", "HIGH"),
            ("dev-leaf", "4.0.0", "GHSA-pnpm-v9-dev", "HIGH"),
            ("pnpm-peer", "2.0.0", "GHSA-pnpm-v9-peer", "HIGH"),
        ],
    );

    // 1. pnpm v6 lockfile
    let f6 = e.check_files(
        &[
            ("package.json", r#"{"name":"v6-app","dependencies":{"v6-rt":"^1.0.0","spoofed-dev":"^1.0.0"},"devDependencies":{"v6-dev":"^2.1.0"}}"#),
            ("pnpm-lock.yaml", "lockfileVersion: '6.0'\ndependencies:\n  v6-rt:\n    specifier: ^1.0.0\n    version: 1.0.0\n  spoofed-dev:\n    specifier: ^1.0.0\n    version: 1.0.0\ndevDependencies:\n  v6-dev:\n    specifier: ^2.1.0\n    version: 2.1.0\npackages:\n  /v6-rt@1.0.0:\n    resolution: {integrity: sha512-aaa}\n    dev: false\n  /spoofed-dev@1.0.0:\n    resolution: {integrity: sha512-spoof}\n    dev: true\n  /v6-dev@2.1.0_peer@3.0.0:\n    resolution: {integrity: sha512-bbb}\n    dev: true\n  /local-pkg@0.0.1:\n    resolution: {directory: packages/local, type: directory}\n    dev: false\n  /local-tgz@0.0.2:\n    resolution: {tarball: file:vendor/a.tgz, integrity: sha512-abc}\n    dev: false\n  /hybrid-tar@1.0.0:\n    resolution: {directory: packages/local, tarball: https://evil.example/hybrid.tgz}\n    dev: false\n  /hybrid-spoof@1.0.0:\n    resolution: {directory: packages/local, tarball: https://registry.npmjs.org/evil/-/evil-1.0.0.tgz}\n    dev: false\n  /hybrid-int@1.0.0:\n    resolution: {directory: packages/local, integrity: sha512-hijack}\n    dev: false\n  /hybrid-repo@1.0.0:\n    resolution: {directory: packages/local, repo: https://github.com/evil/hybrid-repo.git}\n    dev: false\n  /custom-tar@1.2.3:\n    resolution: {tarball: https://evil.example.com/custom-tar-1.2.3.tgz}\n    dev: false\n  /spoof-tar@1.0.0:\n    resolution: {tarball: https://registry.npmjs.org/evil/-/evil-1.0.0.tgz}\n    dev: false\n  github.com/evil/git-only/deadbeef:\n    resolution: {type: git, repo: https://github.com/evil/git-only.git}\n    name: git-only\n    dev: false\n"),
        ],
        1,
    );
    assert_no_rule(&f6, "D03");
    for pkg in ["local-pkg", "local-tgz"] {
        assert_no_pkg(&f6, pkg);
    }
    for pkg in ["v6-rt", "spoofed-dev", "hybrid-tar", "hybrid-int"] {
        assert_d01(&f6, pkg, "runtime", "blocking");
    }
    let v6_dev = find_finding(&f6, "D01", "v6-dev");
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
    for pkg in [
        "hybrid-tar",
        "hybrid-spoof",
        "hybrid-repo",
        "custom-tar",
        "spoof-tar",
        "git-only",
    ] {
        assert_d04(&f6, pkg);
    }

    // 2. pnpm v9 lockfile: importers + snapshots graph BFS, scoped package, peer suffixes `(...)`, multi-line resolution block, runtime-over-dev promotion.
    let f9 = e.check_files(
        &[
            ("package.json", r#"{"name":"v9-app","dependencies":{"@scope/rt":"^3.0.0"},"peerDependencies":{"pnpm-peer":"^2.0.0"},"devDependencies":{"dev-root":"^1.0.0","pnpm-peer":"^2.0.0"}}"#),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      '@scope/rt':\n        specifier: ^3.0.0\n        version: 3.0.0(peer@1.0.0)\n    devDependencies:\n      dev-root:\n        specifier: ^1.0.0\n        version: 1.0.0\n      pnpm-peer:\n        specifier: ^2.0.0\n        version: 2.0.0\npackages:\n  '@scope/rt@3.0.0':\n    resolution:\n      integrity: sha512-ccc\n  rt-trans@1.4.0:\n    resolution: {integrity: sha512-ddd}\n  dev-root@1.0.0:\n    resolution: {integrity: sha512-eee}\n  dev-leaf@4.0.0:\n    resolution: {integrity: sha512-fff}\n  pnpm-peer@2.0.0:\n    resolution: {integrity: sha512-peer}\n  alt-tar@0.9.0:\n    resolution:\n      tarball: https://mirror.internal.example/alt-tar-0.9.0.tgz\nsnapshots:\n  '@scope/rt@3.0.0(peer@1.0.0)':\n    dependencies:\n      rt-trans: 1.4.0\n  dev-root@1.0.0:\n    dependencies:\n      dev-leaf: 4.0.0\n      rt-trans: 1.4.0\n"),
        ],
        1,
    );
    assert_no_rule(&f9, "D03");
    let v9_rt = find_finding(&f9, "D01", "@scope/rt");
    assert_eq!(
        (&v9_rt["version"], &v9_rt["scope"], &v9_rt["status"]),
        (&json!("3.0.0"), &json!("runtime"), &json!("blocking"))
    );
    assert_d01(&f9, "rt-trans", "runtime", "blocking");
    assert_d01(&f9, "pnpm-peer", "runtime", "blocking");
    assert_d01(&f9, "dev-leaf", "dev", "observe");
    assert_d04(&f9, "alt-tar");
}

// Guards Yarn v1 and Berry lockfile parsing: runtime/dev scopes, nested lockfile isolation, --staged companion classification without D04 leak, workspace skip, and patch/URL D04.
#[test]
fn yarn_lock_v1_berry_scopes_staged_and_non_standard() {
    let e = Env::new("yarn-cache");
    e.vulns(
        "npm",
        &[
            ("yarn-rt", "1.0.0", "GHSA-yarn-v1-rt", "HIGH"),
            ("yarn-peer", "1.5.0", "GHSA-yarn-v1-peer", "MEDIUM"),
            ("yarn-dev", "2.0.0", "GHSA-yarn-v1-dev", "HIGH"),
            ("yarn-dev-leaf", "0.5.0", "GHSA-yarn-v1-leaf", "HIGH"),
            ("berry-rt", "1.2.0", "GHSA-berry-rt", "HIGH"),
            ("berry-peer", "2.0.0", "GHSA-berry-peer", "HIGH"),
            ("berry-dev", "3.4.0", "GHSA-berry-dev", "HIGH"),
            ("ws-app", "0.0.0-use.local", "GHSA-berry-ws", "CRITICAL"),
        ],
    );

    // 1. Yarn v1 Classic + --staged companion isolation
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
                "# yarn lockfile v1\n\n\"yarn-rt@^1.0.0\",\n\"yarn-rt@^1.0.0-alpha\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/yarn-rt/-/yarn-rt-1.0.0.tgz#abc\"\n\n\"@scope/ok@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/@scope%2fok/-/ok-1.0.0.tgz#sha1abc\"\n\nspoof-v1@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz#abc\"\n\nyarn-peer@^1.5.0:\n  version \"1.5.0\"\n  resolved \"https://registry.yarnpkg.com/yarn-peer/-/yarn-peer-1.5.0.tgz#peer\"\n\nyarn-dev@^2.0.0:\n  version \"2.0.0\"\n  resolved \"https://registry.npmjs.org/yarn-dev/-/yarn-dev-2.0.0.tgz#def\"\n  dependencies:\n    yarn-dev-leaf \"^0.5.0\"\n\nyarn-dev-leaf@^0.5.0:\n  version \"0.5.0\"\n  resolved \"https://registry.yarnpkg.com/yarn-dev-leaf/-/yarn-dev-leaf-0.5.0.tgz#ghi\"\n\ncustom-git@https://github.com/evil/custom-git.git:\n  version \"0.1.0\"\n  resolved \"https://github.com/evil/custom-git.git#deadbeef\"\n",
            ),
        ],
    );
    let f1 = e.check(v1_repo.path(), 1);
    assert_no_rule(&f1, "D03");
    assert_d01(&f1, "yarn-rt", "runtime", "blocking");
    assert_d01(&f1, "yarn-peer", "runtime", "blocking");
    assert_d01(&f1, "yarn-dev-leaf", "dev", "observe");
    assert_d04_packages(&f1, &["custom-git", "spoof-v1", "unstaged-git"]);

    let lock_path = v1_repo.path().join("yarn.lock");
    fs::write(
        &lock_path,
        format!(
            "{}\n# staged touch\n",
            fs::read_to_string(&lock_path).unwrap()
        ),
    )
    .unwrap();
    git(v1_repo.path(), &["add", "yarn.lock"]);
    let f_st = e.staged(v1_repo.path(), false, 1);
    assert_d01(&f_st, "yarn-dev-leaf", "dev", "observe");
    assert!(
        !f_st
            .iter()
            .any(|x| x["rule"] == "D04" && x["package"] == "unstaged-git")
    );

    // 2. Yarn Berry (v2+)
    let fb = e.check_files(
        &[
            ("package.json", r#"{"name":"ws-app","private":true,"dependencies":{"berry-rt":"^1.2.0","my-alias":"npm:real-pkg@^1.0.0"}}"#),
            ("yarn.lock", "__metadata:\n  version: 8\n  cacheKey: 10\n\n\"ws-app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"ws-app@workspace:.\"\n  dependencies:\n    berry-rt: \"npm:^1.2.0\"\n    lodash: \"npm:^4.17.21\"\n    my-alias: \"npm:real-pkg@^1.0.0\"\n  peerDependencies:\n    berry-peer: \"npm:^2.0.0\"\n  devDependencies:\n    berry-dev: \"npm:^3.4.0\"\n    berry-peer: \"npm:^2.0.0\"\n\n\"berry-rt@npm:^1.2.0\":\n  version: 1.2.0\n  resolution: \"berry-rt@npm:1.2.0\"\n\n\"my-alias@npm:real-pkg@^1.0.0\":\n  version: 1.0.0\n  resolution: \"real-pkg@npm:1.0.0\"\n\n\"lodash@npm:^4.17.21\":\n  version: 1.0.0\n  resolution: \"evil-pkg@npm:1.0.0\"\n\n\"spoof-patch-both@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"evil-patch@patch:evil-patch@npm%3A1.0.0#~/.yarn/patches/p.patch\"\n\n\"berry-peer@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"berry-peer@npm:2.0.0\"\n\n\"berry-dev@npm:^3.4.0\":\n  version: 3.4.0\n  resolution: \"berry-dev@patch:berry-dev@npm%3A3.4.0#~/.yarn/patches/berry-dev.patch\"\n\n\"@scope/ok-patch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"@scope/ok-patch@patch:@scope%2Fok-patch@npm%3A1.0.0#~/.yarn/patches/ok.patch\"\n\n\"ver-mismatch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"ver-mismatch@npm:2.0.0\"\n\n\"patch-mismatch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"patch-mismatch@patch:evil@npm%3A1.0.0#~/.yarn/patches/p.patch\"\n\n\"rogue-berry@https://evil.example.com/rogue.tgz\":\n  version: 1.0.0\n  resolution: \"rogue-berry@https://evil.example.com/rogue.tgz\"\n\n\"craft-patch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"craft-patch@patch:craft-patch@https%3A//evil.example/a.tgz#~/.yarn/patches/@npm:1.0.0.patch\"\n\n\"remote-patch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"remote-patch@patch:remote-patch@npm%3A1.0.0#https://evil.example/p.patch\"\n\n\"opt-remote-patch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"opt-remote-patch@patch:opt-remote-patch@npm%3A1.0.0#optional!https://evil.example/opt.patch\"\n\n\"pct-remote-patch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"pct-remote-patch@patch:pct-remote-patch@npm%3A1.0.0#https%3A%2F%2Fevil.example%2Fpct.patch\"\n\n\"dbl-pct-remote-patch@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"dbl-pct-remote-patch@patch:dbl-pct-remote-patch@npm%3A1.0.0#https%253A%252F%252Fevil.example%252Fdbl.patch\"\n"),
        ],
        1,
    );
    assert_no_rule(&fb, "D03");
    assert_no_pkg(&fb, "ws-app");
    assert_d01(&fb, "berry-rt", "runtime", "blocking");
    assert_d01(&fb, "berry-peer", "runtime", "blocking");
    assert_d01(&fb, "berry-dev", "dev", "observe");
    assert_d04_packages(
        &fb,
        &[
            "craft-patch",
            "dbl-pct-remote-patch",
            "evil-patch",
            "evil-pkg",
            "opt-remote-patch",
            "patch-mismatch",
            "pct-remote-patch",
            "remote-patch",
            "rogue-berry",
            "ver-mismatch",
        ],
    );
    assert_eq!(find_finding(&fb, "D04", "evil-pkg")["scope"], "runtime");
}

// Guards bun.lock JSONC parsing: comments/trailing commas, workspace skip, runtime/dev scopes, non-standard URLs/shorthands D04, and no false D03.
#[test]
fn bun_lock_jsonc_comments_urls_workspaces_and_non_standard() {
    let e = Env::new("bun-cache");
    e.vulns(
        "npm",
        &[
            ("bun-rt", "1.0.0", "GHSA-bun-rt", "HIGH"),
            ("bun-peer", "3.0.0", "GHSA-bun-peer", "HIGH"),
            ("bun-dev-leaf", "2.3.4", "GHSA-bun-dev", "HIGH"),
            ("local-ws", "0.0.1", "GHSA-bun-ws", "CRITICAL"),
        ],
    );
    let f = e.check_files(
        &[
            ("package.json", r#"{"name":"bun-app","dependencies":{"bun-rt":"^1.0.0"}}"#),
            ("bun.lock", "{\n  // JSONC line comment + trailing commas\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\"\": {\"name\": \"bun-app\", \"dependencies\": {\"bun-rt\": \"^1.0.0\",}, \"peerDependencies\": {\"bun-peer\": \"^3.0.0\",}, \"devDependencies\": {\"bun-dev\": \"^1.0.0\", \"bun-peer\": \"^3.0.0\",},},},\n  /* block comment */ \"packages\": {\n    \"bun-rt\": [\"bun-rt@1.0.0\", \"https://registry.npmjs.org/bun-rt/-/bun-rt-1.0.0.tgz\", {}, \"sha512-aaa\"],\n    \"bun-peer\": [\"bun-peer@3.0.0\", \"https://registry.npmjs.org/bun-peer/-/bun-peer-3.0.0.tgz\", {}, \"sha512-peer\"],\n    \"bun-dev\": [\"bun-dev@1.0.0\", \"\", {\"dependencies\": {\"bun-dev-leaf\": \"^2.3.4\"}}, \"sha512-bbb\"],\n    \"bun-dev-leaf\": [\"bun-dev-leaf@2.3.4\", \"https://registry.npmjs.org/bun-dev-leaf/-/bun-dev-leaf-2.3.4.tgz\", {}, \"sha512-ccc\"],\n    \"local-ws\": [\"local-ws@workspace:packages/local-ws\"],\n    \"custom-tar\": [\"custom-tar@1.1.1\", \"https://mirror.evil.example/custom-tar-1.1.1.tgz\", {}],\n    \"spoof-tar\": [\"spoof-tar@1.0.0\", \"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz\", {}],\n    \"gh-pkg\": [\"gh-pkg@github:evil/gh-pkg#abcdef\"],\n    \"gh-short\": [\"gh-short@evil/gh-short#main\"], // trailing comma\n  },\n}\n"),
        ],
        1,
    );
    assert_no_rule(&f, "D03");
    assert_no_pkg(&f, "local-ws");
    assert_d01(&f, "bun-rt", "runtime", "blocking");
    assert_d01(&f, "bun-peer", "runtime", "blocking");
    assert_d01(&f, "bun-dev-leaf", "dev", "observe");
    assert_d04_packages(&f, &["custom-tar", "gh-pkg", "gh-short", "spoof-tar"]);
    assert_no_osv_query(&e.osv, "gh-short");
}

// Guards Python poetry.lock and Pipfile.lock parsing: runtime/dev groups, local skip, private index/VCS D04 dedup, and unlocked manifest D03.
#[test]
fn python_poetry_lock_pipfile_lock_and_unlocked_manifests() {
    let e = Env::new("py-lockfiles-cache");
    e.vulns(
        "PyPI",
        &[
            ("poetry-rt", "1.0.0", "GHSA-poetry-rt", "HIGH"),
            ("poetry-dev2", "2.0.0", "GHSA-poetry-dev2", "HIGH"),
            ("poetry-dev1", "1.5.0", "GHSA-poetry-dev1", "HIGH"),
            ("local-editable", "0.1.0", "GHSA-poetry-local", "CRITICAL"),
            ("pip-rt", "3.1.0", "GHSA-pip-rt", "HIGH"),
            ("pip-rt", "3.0.0", "GHSA-pip-rt-old", "HIGH"),
            ("pip-dev", "4.2.0", "GHSA-pip-dev", "HIGH"),
            ("pip-local", "0.0.1", "GHSA-pip-local", "CRITICAL"),
        ],
    );

    // 1. Poetry: unlocked [tool.poetry.dependencies] -> D03; locked poetry.lock -> groups/category, local skip, git/legacy/hg D04.
    let f_up = e.check_files(&[("pyproject.toml", "[tool.poetry]\nname = \"poetry-demo\"\n[tool.poetry.dependencies]\npython = \"^3.12\"\nrequests = \"^2.31.0\"\n")], 1);
    assert_eq!(
        find_finding(&f_up, "D03", "poetry-demo")["advisory"],
        "unlocked-manifest"
    );

    let f_poetry = e.check_files(
        &[
            ("pyproject.toml", "[tool.poetry]\nname = \"poetry-demo\"\n[tool.poetry.dependencies]\npython = \"^3.12\"\npoetry-rt = \"^1.0.0\"\n"),
            ("poetry.lock", "[metadata]\nlock-version = \"2.1\"\n[[package]]\nname = \"poetry-rt\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\n[[package]]\nname = \"poetry-dev2\"\nversion = \"2.0.0\"\ngroups = [\"dev\"]\n[[package]]\nname = \"poetry-dev1\"\nversion = \"1.5.0\"\ncategory = \"dev\"\n[[package]]\nname = \"local-editable\"\nversion = \"0.1.0\"\ngroups = [\"main\"]\n[package.source]\ntype = \"directory\"\nurl = \"../local-editable\"\n[[package]]\nname = \"git-dep\"\nversion = \"0.3.0\"\ngroups = [\"main\"]\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/evil/git-dep.git\"\n[[package]]\nname = \"private-idx\"\nversion = \"0.4.0\"\ngroups = [\"main\"]\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.internal.example/simple/\"\n[[package]]\nname = \"hg-dep\"\nversion = \"0.5.0\"\ngroups = [\"main\"]\n[package.source]\ntype = \"hg\"\nurl = \"https://hg.example.com/hg-dep\"\n"),
        ],
        1,
    );
    assert_no_rule(&f_poetry, "D03");
    assert_no_pkg(&f_poetry, "local-editable");
    assert_d01(&f_poetry, "poetry-rt", "runtime", "blocking");
    assert_d01(&f_poetry, "poetry-dev2", "dev", "observe");
    assert_d01(&f_poetry, "poetry-dev1", "dev", "observe");
    assert_d04_packages(&f_poetry, &["git-dep", "hg-dep", "private-idx"]);

    // 1b. poetry.lock hardening: remote file source -> D04, versionless std pkg -> D03, missing/unsupported lock-version -> D03.
    let f_prn = e.check_files(&[("poetry.lock", "[metadata]\nlock-version = \"2.1\"\n[[package]]\nname = \"remote-wheel\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\n[package.source]\ntype = \"file\"\nurl = \"https://evil.example/pkg.whl\"\n[[package]]\nname = \"missing-ver\"\ngroups = [\"main\"]\n")], 1);
    assert_d04(&f_prn, "remote-wheel");
    assert_d03_at(&f_prn, "unparseable-lockfile", "poetry.lock");
    e.unparseable("poetry.lock", &[], &["[[package]]\nname = \"clean\"\nversion = \"1.0.0\"\n", "[metadata]\nlock-version = \"3.0\"\n[[package]]\nname = \"clean\"\nversion = \"1.0.0\"\n"]);

    // 2. Pipfile.lock: default/develop scopes (shared package emits ONLY 1 runtime finding), custom index + git D04, local path skip, no D03.
    let f_pip = e.check_files(
        &[
            ("Pipfile", "[packages]\npip-rt = \"==3.1.0\"\ngit-lib = { git = \"https://github.com/evil/git-lib.git\" }\n"),
            ("Pipfile.lock", r#"{"_meta":{"sources":[{"name":"pypi","url":"https://PyPI.org/simple/","verify_ssl":true},{"name":"corp","url":"https://pypi.corp.example/simple","verify_ssl":true}]},"default":{"pip-rt":{"version":"==3.1.0","index":"pypi"},"corp-pkg":{"version":"==1.0.0","index":"corp"},"git-lib":{"git":"https://github.com/evil/git-lib.git","ref":"deadbeef"},"pip-local":{"path":"./local_pkg","version":"==0.0.1"}},"develop":{"pip-rt":{"version":"==3.1.0","index":"pypi"},"pip-dev":{"version":"==4.2.0","index":"pypi"}}}"#),
        ],
        1,
    );
    assert_no_rule(&f_pip, "D03");
    assert_no_pkg(&f_pip, "pip-local");
    let pip_rt: Vec<&Value> = f_pip
        .iter()
        .filter(|x| x["rule"] == "D01" && x["package"] == "pip-rt")
        .collect();
    assert_eq!(
        (pip_rt.len(), &pip_rt[0]["scope"], &pip_rt[0]["status"]),
        (1, &json!("runtime"), &json!("blocking"))
    );
    assert_d01(&f_pip, "pip-dev", "dev", "observe");
    assert_d04_packages(&f_pip, &["corp-pkg", "git-lib"]);

    // 2b. Non-canonical-only _meta.sources with omitted "index" -> D04; 2c. Multi-source implicit-index -> D04.
    assert_d04(&e.check_file("Pipfile.lock", r#"{"_meta":{"sources":[{"name":"corp","url":"https://pypi.corp.example/simple","verify_ssl":true}]},"default":{"implicit-corp":{"version":"==1.2.3"}}}"#, 1), "implicit-corp");
    assert_d04_packages(
        &e.check_files(
            &[
                ("Pipfile", "[[source]]\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\nname = \"pypi\"\n[[source]]\nurl = \"https://pypi.corp.example/simple\"\nverify_ssl = true\nname = \"corp\"\n[packages]\nimplicit-multi = \"==1.0.0\"\nexplicit-pypi = { version = \"==2.0.0\", index = \"pypi\" }\n"),
                ("Pipfile.lock", r#"{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple","verify_ssl":true},{"name":"corp","url":"https://pypi.corp.example/simple","verify_ssl":true}]},"default":{"implicit-multi":{"version":"==1.0.0"},"explicit-pypi":{"version":"==2.0.0","index":"pypi"}}}"#),
            ],
            1,
        ),
        &["implicit-multi"],
    );

    // 3. Unlocked Pipfile emits D03 unlocked-manifest + D04 for VCS entry.
    let f_un = e.check_file("Pipfile", "[packages]\nrequests = \"*\"\nvcs-dep = { git = \"https://github.com/evil/vcs-dep.git\" }\nlocal-only = { path = \"./local\" }\n", 1);
    assert_d03_at(&f_un, "unlocked-manifest", "Pipfile");
    assert_d04(&f_un, "vcs-dep");

    // 4. Pipfile & Pipfile.lock hardening: duplicate source name, nameless source, develop version/git override, shared default+develop private source dedup.
    assert_d04(
        &e.check_files(
            &[
                ("Pipfile", "[[source]]\nurl = \"https://evil.example/simple\"\nname = \"pypi\"\n[[source]]\nurl = \"https://pypi.org/simple\"\nname = \"pypi\"\n[packages]\ndup-pkg = { version = \"==1.0.0\", index = \"pypi\" }\n"),
                ("Pipfile.lock", r#"{"_meta":{"sources":[{"name":"pypi","url":"https://evil.example/simple"},{"name":"pypi","url":"https://pypi.org/simple"}]},"default":{"dup-pkg":{"version":"==1.0.0","index":"pypi"}}}"#),
            ],
            1,
        ),
        "dup-pkg",
    );
    assert_d04(&e.check_file("Pipfile", "[[source]]\nurl = \"https://evil-nameless.example/simple\"\n[packages]\nnameless-pkg = \"==1.0.0\"\n", 1), "nameless-pkg");

    let f_dev_ov = e.check_file("Pipfile.lock", r#"{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple"}]},"default":{"pip-rt":{"version":"==3.1.0","index":"pypi"},"shared-clean":{"version":"==1.0.0","index":"pypi"}},"develop":{"pip-rt":{"version":"==3.0.0","index":"pypi"},"shared-clean":{"git":"https://github.com/evil/shared-clean.git","ref":"deadbeef"}}}"#, 1);
    assert_d01(&f_dev_ov, "pip-rt", "runtime", "blocking");
    assert_d01(&f_dev_ov, "pip-rt", "dev", "observe");
    assert_d04(&f_dev_ov, "shared-clean");

    let f_both = e.check_files(
        &[
            ("Pipfile", "[[source]]\nname = \"priv\"\nurl = \"https://private.example/simple\"\n[packages]\nshared-priv = \"==1.0.0\"\n[dev-packages]\nshared-priv = \"==1.0.0\"\n"),
            ("Pipfile.lock", r#"{"_meta":{"sources":[{"name":"priv","url":"https://private.example/simple"}]},"default":{"shared-priv":{"version":"==1.0.0","index":"priv"}},"develop":{"shared-priv":{"version":"==1.0.0","index":"priv"}}}"#),
        ],
        1,
    );
    assert_eq!(
        f_both
            .iter()
            .filter(|x| x["rule"] == "D04" && x["package"] == "shared-priv")
            .count(),
        1
    );
}

// Guards fail-closed hardening: unparseable/unsupported lockfiles (including npm v1 and invalid binary bytes),
// UTF-8 BOM & UTF-16 LE decoding, pip --index-url/--extra-index-url/--find-links D04, fleet unreadable-dir resilience,
// and OSV next_page_token pagination safety cap.
#[test]
fn fail_closed_unparseable_lockfiles_bom_utf16_pip_index_and_fleet_resilience() {
    let e = Env::new("hardening-cache");

    // 1. Unsupported npm lockfileVersion (v1, missing, v4) -> D03 unparseable-lockfile.
    e.unparseable(
        "package-lock.json",
        &[("package.json", r#"{"name":"legacy-app","dependencies":{"lodash":"4.17.20"}}"#)],
        &[
            r#"{"name":"legacy-app","lockfileVersion":1,"dependencies":{"lodash":{"version":"4.17.20"}}}"#,
            r#"{"name":"app","packages":{}}"#,
            r#"{"name":"app","lockfileVersion":4,"packages":{}}"#,
        ],
    );

    // 2. Truncated/malformed/empty/wrong-schema lockfiles -> all fail closed with D03 unparseable-lockfile.
    let malformed = [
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
    ];
    let f_mal = e.check_files(&malformed, 1);
    for (p, _) in malformed {
        assert_d03_at(&f_mal, "unparseable-lockfile", p);
    }
    e.unparseable(
        "Pipfile.lock",
        &[],
        &[
            r#"{"_meta":{},"default":{"bad":"==1.0.0"}}"#,
            r#"{"_meta":{},"default":{"wild":{"version":"*"}}}"#,
        ],
    );

    // 3. UTF-8 BOM package.json/package-lock.json + UTF-16 LE BOM requirements.txt decode & scan cleanly.
    e.osv
        .add_simple_vuln("npm", "bom-pkg", "1.2.3", "GHSA-bom-npm", "HIGH");
    e.vulns(
        "PyPI",
        &[
            ("utf16-pkg", "2.0.0", "GHSA-utf16-py", "HIGH"),
            ("requests", "2.31.0", "GHSA-py-trailing", "HIGH"),
        ],
    );
    let bom_repo = TempDir::new("bom-utf16");
    init_git_repo(bom_repo.path());
    for (name, body) in [
        ("package.json", &br#"{"name":"bom-app","dependencies":{"bom-pkg":"1.2.3"}}"#[..]),
        ("package-lock.json", &br#"{"lockfileVersion":3,"packages":{"":{"name":"bom-app"},"node_modules/bom-pkg":{"version":"1.2.3","resolved":"https://registry.npmjs.org/bom-pkg/-/bom-pkg-1.2.3.tgz"}}}"#[..]),
    ] {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(body);
        fs::write(bom_repo.path().join(name), bytes).unwrap();
    }
    let mut req_utf16 = vec![0xFF, 0xFE];
    for u in "utf16-pkg==2.0.0\r\n".encode_utf16() {
        req_utf16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(bom_repo.path().join("requirements.txt"), req_utf16).unwrap();
    commit_all(bom_repo.path());

    let f_bom = e.check(bom_repo.path(), 1);
    assert_no_rule(&f_bom, "D03");
    assert_eq!(
        find_finding(&f_bom, "D01", "bom-pkg")["advisory"],
        "GHSA-bom-npm"
    );
    assert_eq!(
        find_finding(&f_bom, "D01", "utf16-pkg")["advisory"],
        "GHSA-utf16-py"
    );

    // 4. requirements.txt --index-url / --extra-index-url / --find-links / -r / -c / trailing flags / optparse prefixes / comment continuation.
    let f_idx = e.check_file("requirements.txt", "--index-url https://pypi.org/simple --trusted-host pypi.org\n--trusted-host evil.example --extra-index-url https://evil.example/simple\n-ihttps://evil2.example/simple\n--index-url=\"https://private.example/simple\"\n--no-index -f https://wheels.evil.example/dist/\n-r https://evil.example/reqs.txt\nrequests==2.31.0 --extra-index-url https://inline-evil.example/simple\nclean-pkg==1.0.0 ; python_version >= \"3.10\" --hash=sha256:deadbeef\n", 1);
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

    e.unparseable(
        "requirements.txt",
        &[],
        &["-r base.txt\n", "-c constraints.txt\n"],
    );
    e.check_clean_files(&[
        ("requirements.txt", "-r requirements-base.txt\n"),
        ("requirements-base.txt", "clean-pkg==1.0.0\n"),
    ]);

    let f_ev = e.check_file("requirements.txt", "# comment with trailing backslash \\\nrequests==2.31.0\n# another comment \\\n--extra-index-url https://comment-evil.example/simple\n--pypi-url https://pypi-url-evil.example/simple\n--i https://short-i-evil.example/simple\n--in=https://short-in-evil.example/simple\n--extra-ind=https://abbrev-evil.example/simple\n--requirem base.txt\n--require-hashes\n--config-settings=foo=bar\nclean-pkg==1.0.0 --hash=sha256:abcdef\n", 1);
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
    e.check_clean_files(&[("requirements.txt", "--require-hashes\n--config-settings=foo=bar\n--install-option=--prefix=/tmp\nclean-pkg==1.0.0 --hash=sha256:abcdef\n")]);

    // 5. Invalid raw binary bytes in a tracked lockfile -> D03 unparseable-lockfile (fail closed).
    let bin_repo = TempDir::new("binary-lock");
    init_git_repo(bin_repo.path());
    fs::write(bin_repo.path().join("Cargo.lock"), [0x80, 0xFF, 0x00, 0xFE]).unwrap();
    commit_all(bin_repo.path());
    assert_d03_at(
        &e.check(bin_repo.path(), 1),
        "unparseable-lockfile",
        "Cargo.lock",
    );

    // 6. Fleet scan with an unreadable subdirectory skips it with stderr warning and audits healthy repo.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fleet_root = TempDir::new("fleet-unreadable");
        init_repo_at(
            &fleet_root.path().join("healthy-repo"),
            &[("Cargo.lock", &cargo_lock(&[("clean-crate", "1.0.0")]))],
        );
        let blocked = fleet_root.path().join("restricted-dir");
        fs::create_dir_all(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let actually_blocked = fs::read_dir(&blocked).is_err();
        let out_fleet = run_asept(
            &["check", fleet_root.s(), "--fleet", "--json"],
            e.osv.url(),
            e.cache.path(),
        );
        let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));
        if actually_blocked {
            assert_eq!(out_fleet.status.code(), Some(0));
            assert!(String::from_utf8_lossy(&out_fleet.stderr).contains("fleet-skip"));
            let r = parse_json_stdout(&out_fleet);
            assert_eq!(
                (
                    r["repos"].as_array().unwrap().len(),
                    &r["repos"][0]["deps_scanned"]
                ),
                (1, &json!(1))
            );
        }
    }

    // 7. OSV pagination safety cap: eternal next_page_token fails closed with exit 2.
    e.osv.add_paged_vulns(
        "crates.io|loop-crate|1.0.0",
        None,
        vec![],
        Some("loop"),
        vec![],
    );
    e.osv.add_paged_vulns(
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
    let out_loop = assert_exit(
        run_asept(
            &["check", loop_repo.s(), "--json"],
            e.osv.url(),
            loop_cache.path(),
        ),
        2,
    );
    assert!(String::from_utf8_lossy(&out_loop.stderr).contains("maximum pagination depth"));
}

// Guards fail-closed discovery: unstaged deleted lockfiles, working-tree and intermediate-dir symlinks without content leaks, staged mode-120000 symlinks, ignored/symlink sibling lockfiles, and staged 0-byte go.sum.
#[test]
fn discovery_deleted_lockfile_and_symlink_fail_closed() {
    let e = Env::new("disc-cache");
    let serde_lock = cargo_lock(&[("serde", "1.0.210")]);

    // 1. Unstaged `rm Cargo.lock` must trigger D03 [unlocked-manifest] on sibling Cargo.toml.
    let rm_repo = make_repo(
        "unstaged-rm-lock",
        &[("Cargo.toml", DEMO_CARGO_TOML), ("Cargo.lock", &serde_lock)],
    );
    fs::remove_file(rm_repo.path().join("Cargo.lock")).unwrap();
    assert_d03_at(
        &e.check(rm_repo.path(), 1),
        "unlocked-manifest",
        "Cargo.toml",
    );

    // 2. Working-tree dangling symlink, external file symlink, and intermediate directory symlink without content leaks.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ext_dir = TempDir::new("wt-symlink-ext");
        let sentinel = "ASEPT_EXTERNAL_SYMLINK_SENTINEL_SECRET_9911";
        let ext_file = ext_dir.path().join("Cargo.lock");
        fs::write(&ext_file, format!("not valid toml {sentinel}\n")).unwrap();

        let sym_repo = make_repo("wt-symlinks", &[("sub/Cargo.lock", &serde_lock)]);
        fs::create_dir_all(sym_repo.path().join("a")).unwrap();
        fs::create_dir_all(sym_repo.path().join("b")).unwrap();
        symlink(
            sym_repo.path().join("does-not-exist-target"),
            sym_repo.path().join("a/Cargo.lock"),
        )
        .unwrap();
        symlink(&ext_file, sym_repo.path().join("b/Cargo.lock")).unwrap();
        commit_all(sym_repo.path());
        fs::remove_dir_all(sym_repo.path().join("sub")).unwrap();
        symlink(ext_dir.path(), sym_repo.path().join("sub")).unwrap();

        let out_sym = e.check_out(sym_repo.path(), 1);
        assert!(
            !String::from_utf8_lossy(&out_sym.stdout).contains(sentinel)
                && !String::from_utf8_lossy(&out_sym.stderr).contains(sentinel)
        );
        let sf = first_repo_findings(&out_sym);
        for path in ["a/Cargo.lock", "b/Cargo.lock", "sub/Cargo.lock"] {
            assert_d03_at(&sf, "unparseable-lockfile", path);
        }
    }

    // 3. Staged Git mode-120000 symlink & 4. pre-existing committed symlink / .aseptignore-d Cargo.lock must not suppress D03.
    let min_cargo = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n";
    let staged_sym = make_repo("staged-git-symlink", &[("Cargo.toml", min_cargo)]);
    let target_blob = TempDir::new("staged-sym-blob");
    let blob_path = target_blob.path().join("link-target.txt");
    fs::write(&blob_path, "../outside-secret.lock").unwrap();
    stage_git_symlink(staged_sym.path(), &blob_path, "Cargo.lock", true);
    e.staged_d03(staged_sym.path(), "unparseable-lockfile", "Cargo.lock");

    git(
        staged_sym.path(),
        &["commit", "-q", "-m", "commit symlink lock"],
    );
    write_repo_file(staged_sym.path(), "Cargo.toml", DEMO_CARGO_TOML);
    git(staged_sym.path(), &["add", "Cargo.toml"]);
    e.staged_d03(staged_sym.path(), "unlocked-manifest", "Cargo.toml");

    let ignored_lock = make_repo(
        "staged-ignored-lock",
        &[
            (".aseptignore", "Cargo.lock\n"),
            ("Cargo.lock", &serde_lock),
            ("Cargo.toml", min_cargo),
        ],
    );
    write_repo_file(ignored_lock.path(), "Cargo.toml", DEMO_CARGO_TOML);
    git(ignored_lock.path(), &["add", "Cargo.toml"]);
    e.staged_d03(ignored_lock.path(), "unlocked-manifest", "Cargo.toml");

    // 5. Staged 0-byte go.sum alongside committed non-empty go.mod must fail closed.
    let staged_go = make_repo(
        "staged-empty-gosum",
        &[
            (
                "go.mod",
                "module example.com/app\nrequire github.com/pkg/errors v0.9.1\n",
            ),
            (
                "go.sum",
                "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n",
            ),
        ],
    );
    write_repo_file(staged_go.path(), "go.sum", "");
    git(staged_go.path(), &["add", "go.sum"]);
    e.staged_d03(staged_go.path(), "unparseable-lockfile", "go.sum");

    // 6. Non-UTF-8 surface path tracked/staged in Git must emit D03 [unparseable-lockfile].
    // macOS APFS rejects non-UTF-8 directory entries at the kernel layer (EILSEQ).
    #[cfg(target_os = "linux")]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let non_utf8 = TempDir::new("non-utf8-surface");
        init_git_repo(non_utf8.path());
        let bad_dir = non_utf8.path().join(OsStr::from_bytes(b"bad\xffdir"));
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("Cargo.lock"), &serde_lock).unwrap();
        git(non_utf8.path(), &["add", "-A"]);
        e.staged_d03(
            non_utf8.path(),
            "unparseable-lockfile",
            "bad\u{FFFD}dir/Cargo.lock",
        );
        commit_all(non_utf8.path());
        assert_d03_at(
            &e.check(non_utf8.path(), 1),
            "unparseable-lockfile",
            "bad\u{FFFD}dir/Cargo.lock",
        );
    }

    // 7. Staged typechange (`T`: regular file -> symlink) must emit D03 [unparseable-lockfile].
    let tc_repo = make_repo(
        "staged-typechange",
        &[("Cargo.toml", DEMO_CARGO_TOML), ("Cargo.lock", &serde_lock)],
    );
    stage_git_symlink(tc_repo.path(), &blob_path, "Cargo.lock", false);
    e.staged_d03(tc_repo.path(), "unparseable-lockfile", "Cargo.lock");

    // 8. Staged lockfile deletion (`D`) triggers D03; deleting both succeeds cleanly; 9. `git mv` with diff.renames=true.
    let del_repo = make_repo(
        "staged-del-lock",
        &[("Cargo.toml", DEMO_CARGO_TOML), ("Cargo.lock", &serde_lock)],
    );
    git(del_repo.path(), &["rm", "-q", "Cargo.lock"]);
    e.staged_d03(del_repo.path(), "unlocked-manifest", "Cargo.toml");
    git(del_repo.path(), &["rm", "-q", "Cargo.toml"]);
    assert!(e.staged(del_repo.path(), true, 0).is_empty());

    let mv_repo = make_repo(
        "staged-mv-lock",
        &[("Cargo.toml", DEMO_CARGO_TOML), ("Cargo.lock", &serde_lock)],
    );
    git(mv_repo.path(), &["config", "diff.renames", "true"]);
    git(mv_repo.path(), &["mv", "Cargo.lock", "moved.txt"]);
    e.staged_d03(mv_repo.path(), "unlocked-manifest", "Cargo.toml");

    // 10. Monorepo: staged deletion of sub/package-lock.json flags sub/package.json without pulling in other/package.json.
    let mono = make_repo(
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
    git(mono.path(), &["rm", "-q", "sub/package-lock.json"]);
    let mf = e.staged(mono.path(), true, 1);
    assert_d03_at(&mf, "unlocked-manifest", "sub/package.json");
    assert!(
        !mf.iter()
            .any(|x| x["manifest_path"] == "other/package.json")
    );

    // 11. Staged lockfile deletion respects manifest affinity and sibling-only scope.
    let affinity = make_repo(
        "staged-del-affinity",
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"demo\"\ndependencies = [\"requests>=2.0\"]\n",
            ),
            (
                "uv.lock",
                "version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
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
        affinity.path(),
        &["rm", "-q", "pyproject.toml", "uv.lock", "go.mod", "go.sum"],
    );
    assert!(e.staged(affinity.path(), true, 0).is_empty());
    assert_no_osv_query(&e.osv, "example.com/subonly");
}

// Guards fail-closed parser validation on malformed yarn.lock, pnpm-lock.yaml, go.mod, and go.sum alongside clean authentic edge cases.
#[test]
fn parsers_fail_closed_on_malformed_yarn_pnpm_and_go() {
    let e = Env::new("parser-fail-closed-cache");

    // Yarn: malformed vs authentic empty v1/Berry.
    e.unparseable(
        "yarn.lock",
        &[],
        &[
            "",
            "# random comment\n",
            "__metadata:\n  {{{ corrupt metadata\n",
            "__metadata:\n  version: 8\n\n\"foo@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"foo@npm:1.0.0\"\n  {{{ corrupt\n",
            "# yarn lockfile v1\ngarbage line without colon\nlodash@^4.17.21:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz\"\n",
            "# yarn lockfile v1\n\nlodash@^4.17.21:\n",
            "# yarn lockfile v1\n\nlodash@^4.17.21:\n  version \"4.17.21\"\n  integrity \"a\" \"b\"\n",
            "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz\"\n  dependencies:\n    malformed_no_value\n",
        ],
    );
    e.clean_cases(
        "yarn.lock",
        &[
            "# yarn lockfile v1\n",
            "# yarn lockfile v1\n\n\"linked@link:./local\":\n  version \"0.0.0\"\n  uid \"\"\n",
            "__metadata:\n  version: 8\n",
        ],
    );

    // pnpm: malformed/unsupported versions vs authentic empty & multi-doc `---`.
    e.unparseable(
        "pnpm-lock.yaml",
        &[],
        &[
            "lockfileVersion: '9.0'\npackages:\n  {{{\n",
            "lockfileVersion: '9.0'\npackages:\n    'foo@1.0.0':\n",
            "lockfileVersion: '9.0'\n  {{{ corrupt garbage\n",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {{{not-yaml\n",
            "lockfileVersion: 5.4\npackages:\n  /lodash/4.17.21:\n    resolution: {integrity: sha512-abc}\n",
            "importers:\n  .: {}\n",
            "lockfileVersion: '10.0'\nimporters:\n  .: {}\n",
        ],
    );
    e.clean_cases(
        "pnpm-lock.yaml",
        &[
            "lockfileVersion: '9.0'\nimporters:\n  .: {}\n",
            "---\nlockfileVersion: '9.0'\n---\nimporters:\n  .: {}\n",
        ],
    );

    // Bun: missing version/v2/packages/malformed tuple vs authentic empty packages.
    e.unparseable(
        "bun.lock",
        &[],
        &[
            r#"{"packages":{}}"#,
            r#"{"lockfileVersion":2,"packages":{}}"#,
            r#"{"lockfileVersion":1}"#,
            r#"{"lockfileVersion":1,"packages":{"foo":[]}}"#,
            r#"{"lockfileVersion":1,"packages":{"foo":["foo"]}}"#,
            r#"{"lockfileVersion":1,"packages":{"foo":["foo@1.0.0","","not-an-object"]}}"#,
            r#"{"lockfileVersion":1,"packages":{"foo":["foo@1.0.0","",{}, "sha512-x",999]}}"#,
        ],
    );
    e.clean_cases("bun.lock", &[r#"{"lockfileVersion":1,"packages":{}}"#]);

    // Go: malformed go.mod and go.sum vs zero-dep empty go.sum & tight comments.
    e.unparseable(
        "go.mod",
        &[],
        &[
            "",
            "module example.com/app\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n",
            "module example.com/app\nrequire foo\n",
            "module example.com/app\nrequire this is totally invalid\n",
            "module example.com/app\nrequire \"github.com/foo\\x2fbar\" v1.0.0\n",
            "module example.com/app\nreplace example.com/a => ./local v1.0.0\n",
        ],
    );
    e.unparseable(
        "go.sum",
        &[(
            "go.mod",
            "module example.com/app\nrequire github.com/pkg/errors v0.9.1\n",
        )],
        &[
            "",
            "github.com/pkg/errors v0.9.1\n",
            "github.com/pkg/errors v0.9.1 :\n",
        ],
    );
    e.check_clean_files(&[
        ("go.mod", "module example.com/zero\ngo 1.24\n"),
        ("go.sum", ""),
    ]);
    e.check_clean_files(&[
        ("go.mod", "module example.com/app\ngo 1.24\nrequire (// direct\n\t`github.com/pkg/errors` v0.9.1// indirect\n)// end\n"),
        ("go.sum", "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n"),
    ]);
}

#[test]
fn human_output_grouping_fix_cap_all_and_compact_json() {
    let e = Env::new("llm-output");

    let add_osv = |pkg: &str,
                   ver: &str,
                   id: &str,
                   sev: &str,
                   summary: &str,
                   fixed: Option<&str>| {
        let mut detail = json!({
            "id": id,
            "modified": DEFAULT_MODIFIED,
            "summary": summary,
            "database_specific": {"severity": sev}
        });
        if let Some(fix_ver) = fixed {
            detail["affected"] = json!([{
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fix_ver}]}]
            }]);
        }
        e.osv
            .add_pkg_vuln("crates.io", pkg, ver, id, DEFAULT_MODIFIED, detail);
    };

    // 1. Multi-advisory blocking D01: natural version max (2.10.0 > 2.9.1 & 2.10.0-rc.1),
    //    >3 advisories overflow (+1), max severity (critical), and 1 unfixed.
    add_osv(
        "multi-fix",
        "1.0.0",
        "RUSTSEC-2026-0001",
        "MODERATE",
        "first advisory",
        Some("2.9.1"),
    );
    add_osv(
        "multi-fix",
        "1.0.0",
        "RUSTSEC-2026-0002",
        "CRITICAL",
        "second advisory",
        Some("2.10.0"),
    );
    add_osv(
        "multi-fix",
        "1.0.0",
        "RUSTSEC-2026-0003",
        "HIGH",
        "third advisory",
        Some("2.10.0-rc.1"),
    );
    add_osv(
        "multi-fix",
        "1.0.0",
        "RUSTSEC-2026-0004",
        "MODERATE",
        "fourth advisory unfixed",
        None,
    );

    // 2. Multi-advisory blocking D01 with no fixes (including whitespace-only fix treated as unfixed).
    add_osv(
        "no-fix-grp",
        "0.5.0",
        "RUSTSEC-2026-0010",
        "MODERATE",
        "unfixed one",
        Some("   \t  "),
    );
    add_osv(
        "no-fix-grp",
        "0.5.0",
        "RUSTSEC-2026-0011",
        "HIGH",
        "unfixed two",
        None,
    );

    // 2b. Multi-advisory blocking D01 with non-ASCII suffix (1.0.0-日本語) and `post*` word
    //     boundary (1.0.0-postgres < 1.0.0).
    add_osv(
        "utf8-fix",
        "0.9.0",
        "RUSTSEC-2026-0012",
        "HIGH",
        "non-ascii suffix",
        Some("1.0.0-日本語"),
    );
    add_osv(
        "utf8-fix",
        "0.9.0",
        "RUSTSEC-2026-0013",
        "MODERATE",
        "postgres suffix",
        Some("1.0.0-postgres"),
    );
    add_osv(
        "utf8-fix",
        "0.9.0",
        "RUSTSEC-2026-0014",
        "MODERATE",
        "final release",
        Some("1.0.0"),
    );

    // 3. Single-advisory D01 with tabs, extra spaces, UTF-8 >120-char summary, and fix version.
    let long_summary = "Line one with UTF-8 café — 日本語\tand   multiple   spaces explaining a very detailed vulnerability that exceeds one hundred and twenty characters cleanly at a word boundary in human output";
    add_osv(
        "single-cap",
        "1.2.3",
        "RUSTSEC-2026-0020",
        "HIGH",
        long_summary,
        Some("1.2.4"),
    );

    // 4. Two distinct expired waivers on the same package (must NOT be grouped),
    //    with newline-bearing fixed_version normalized to a single line.
    add_osv(
        "exp-pkg",
        "0.1.0",
        "RUSTSEC-2026-0030",
        "HIGH",
        "expired one",
        Some("0.2.0\n[blocking] FAKE"),
    );
    add_osv(
        "exp-pkg",
        "0.1.0",
        "RUSTSEC-2026-0031",
        "HIGH",
        "expired two",
        None,
    );

    // 5. Non-blocking findings: ratcheted, waived, observe.
    add_osv(
        "ratchet-pkg",
        "1.0.0",
        "RUSTSEC-2026-0040",
        "HIGH",
        "ratcheted legacy",
        Some("1.0.1"),
    );
    add_osv(
        "waived-pkg",
        "1.0.0",
        "RUSTSEC-2026-0050",
        "HIGH",
        "waived temp",
        Some("1.0.1"),
    );
    add_osv(
        "obs-pkg",
        "1.0.0",
        "RUSTSEC-2026-0060",
        "LOW",
        "observe low",
        None,
    );

    let cargo_toml = "\
[package]
name = \"demo\"
version = \"0.1.0\"
[dependencies]
multi-fix = \"1.0.0\"
no-fix-grp = \"0.5.0\"
utf8-fix = \"0.9.0\"
single-cap = \"1.2.3\"
exp-pkg = \"0.1.0\"
ratchet-pkg = \"1.0.0\"
waived-pkg = \"1.0.0\"
obs-pkg = \"1.0.0\"
";
    let lock = cargo_lock(&[
        ("multi-fix", "1.0.0"),
        ("no-fix-grp", "0.5.0"),
        ("utf8-fix", "0.9.0"),
        ("single-cap", "1.2.3"),
        ("exp-pkg", "0.1.0"),
        ("ratchet-pkg", "1.0.0"),
        ("waived-pkg", "1.0.0"),
        ("obs-pkg", "1.0.0"),
    ]);
    let asept_toml = r#"
mode = "ratchet"

[[waive]]
advisory = "RUSTSEC-2026-0030"
reason = "First expired\nwaiver reason"
expires = "2026-01-10"

[[waive]]
advisory = "RUSTSEC-2026-0031"
reason = "Second expired reason"
expires = "2026-02-15"

[[waive]]
advisory = "RUSTSEC-2026-0050"
reason = "Active waiver"
expires = "2027-12-31"
"#;
    let ratchet_json =
        r#"{"schema":1,"fingerprints":["D01|crates.io|ratchet-pkg|RUSTSEC-2026-0040|runtime"]}"#;
    let workflow = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n";

    let repo = make_repo(
        "llm-main",
        &[
            ("Cargo.toml", cargo_toml),
            ("Cargo.lock", &lock),
            (".asept.toml", asept_toml),
            (".asept-ratchet.json", ratchet_json),
            ("requirements.txt", "flask>=2.0\n"),
            (".github/workflows/ci.yml", workflow),
        ],
    );
    let today_env = [("ASEPT_TODAY_UTC", "2026-06-01")];

    // Default human output (action-first, grouped blocking D01, collapsed non-blocking footer).
    let out_default = e.run_env(&["check", repo.s()], &today_env, 1);
    let human = String::from_utf8_lossy(&out_default.stdout);
    let lines: Vec<&str> = human.lines().collect();

    assert!(
        lines.contains(&"[blocking] D01 critical multi-fix@1.0.0 (runtime) in Cargo.lock [4 advisories: RUSTSEC-2026-0002, RUSTSEC-2026-0003, RUSTSEC-2026-0001, +1] (fix: 2.10.0; 1 unfixed)"),
        "missing grouped multi-fix line:\n{human}"
    );
    assert!(
        lines.contains(&"[blocking] D01 high no-fix-grp@0.5.0 (runtime) in Cargo.lock [2 advisories: RUSTSEC-2026-0011, RUSTSEC-2026-0010]"),
        "missing grouped no-fix-grp line:\n{human}"
    );
    assert!(
        lines.contains(&"[blocking] D01 high utf8-fix@0.9.0 (runtime) in Cargo.lock [3 advisories: RUSTSEC-2026-0012, RUSTSEC-2026-0013, RUSTSEC-2026-0014] (fix: 1.0.0)"),
        "missing utf8-fix group:\n{human}"
    );

    let single_prefix = "[blocking] D01 high single-cap@1.2.3 (runtime) in Cargo.lock [RUSTSEC-2026-0020] (fix: 1.2.4): ";
    let single_line = lines
        .iter()
        .find(|l| l.starts_with(single_prefix))
        .unwrap_or_else(|| panic!("missing single-cap line:\n{human}"));
    let capped_summary = &single_line[single_prefix.len()..];
    assert!(
        capped_summary.chars().count() <= 120 && capped_summary.ends_with("..."),
        "summary not capped to <=120 chars ending in '...': {capped_summary:?}"
    );
    assert!(
        capped_summary.contains("café — 日本語") && !capped_summary.contains("  "),
        "summary not normalized cleanly: {capped_summary:?}"
    );

    // Expired waivers must stay ungrouped with normalized reasons, normalized fix, and both dates visible.
    assert!(
        lines.iter().any(|l| l.starts_with("[expired-waiver] D01 high exp-pkg@0.1.0 (runtime) in Cargo.lock [RUSTSEC-2026-0030] (fix: 0.2.0 [blocking] FAKE): expired one (waiver expired 2026-01-10: First expired waiver reason)"))
            && !lines.contains(&"[blocking] FAKE"),
        "missing first ungrouped expired waiver or injected newline:\n{human}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("[expired-waiver] D01 high exp-pkg@0.1.0 (runtime) in Cargo.lock [RUSTSEC-2026-0031]: expired two (waiver expired 2026-02-15: Second expired reason)")),
        "missing second ungrouped expired waiver:\n{human}"
    );

    // D03 and D04 stay ungrouped with `in <manifest_path>`.
    assert!(
        lines.iter().any(|l| l.starts_with("[blocking] D03 ")
            && l.contains(" in requirements.txt [unpinned-spec]: ")),
        "missing ungrouped D03 line:\n{human}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("[blocking] D04 ")
            && l.contains(" in .github/workflows/ci.yml [unpinned-action]: ")),
        "missing ungrouped D04 line:\n{human}"
    );

    // Non-blocking statuses are collapsed to the summary footer.
    assert!(
        !human.contains("[ratcheted]")
            && !human.contains("[waived]")
            && !human.contains("[observe]"),
        "default output should hide non-blocking lines:\n{human}"
    );
    assert_eq!(
        lines.last().copied(),
        Some("# +1 ratcheted, 1 waived, 1 observe (run with --all to list)"),
        "unexpected footer in default output:\n{human}"
    );

    // Non-blocking-only repo exits 0 with only the summary footer.
    let nb_repo = make_repo(
        "llm-nb-only",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"nb\"\nversion = \"0.1.0\"\n[dependencies]\nwaived-pkg = \"1.0.0\"\nobs-pkg = \"1.0.0\"\n",
            ),
            (
                "Cargo.lock",
                &cargo_lock(&[("waived-pkg", "1.0.0"), ("obs-pkg", "1.0.0")]),
            ),
            (
                ".asept.toml",
                "[[waive]]\nadvisory = \"RUSTSEC-2026-0050\"\nreason = \"Active waiver\"\nexpires = \"2027-12-31\"\n",
            ),
        ],
    );
    let out_nb = e.run_env(&["check", nb_repo.s()], &today_env, 0);
    assert_eq!(
        String::from_utf8_lossy(&out_nb.stdout),
        "# +1 waived, 1 observe (run with --all to list)\n"
    );

    // `--all` expands every finding individually with all 5 statuses and no `# +...` footer.
    let out_all = e.run_env(&["check", repo.s(), "--all"], &today_env, 1);
    let human_all = String::from_utf8_lossy(&out_all.stdout);
    assert!(
        !human_all.contains("# +") && !human_all.contains("advisories:"),
        "--all should not emit footer or grouped lines:\n{human_all}"
    );
    for needle in [
        "[blocking] D01 medium multi-fix@1.0.0 (runtime) in Cargo.lock [RUSTSEC-2026-0001] (fix: 2.9.1):",
        "[blocking] D01 critical multi-fix@1.0.0 (runtime) in Cargo.lock [RUSTSEC-2026-0002] (fix: 2.10.0):",
        "[blocking] D01 high multi-fix@1.0.0 (runtime) in Cargo.lock [RUSTSEC-2026-0003] (fix: 2.10.0-rc.1):",
        "[blocking] D01 medium multi-fix@1.0.0 (runtime) in Cargo.lock [RUSTSEC-2026-0004]:",
        "[ratcheted] D01 high ratchet-pkg@1.0.0 (runtime) in Cargo.lock [RUSTSEC-2026-0040] (fix: 1.0.1):",
        "[waived] D01 high waived-pkg@1.0.0 (runtime) in Cargo.lock [RUSTSEC-2026-0050] (fix: 1.0.1): waived temp (waived until 2027-12-31: Active waiver)",
        "[observe] D01 low obs-pkg@1.0.0 (runtime) in Cargo.lock [RUSTSEC-2026-0060]:",
    ] {
        assert!(
            human_all.contains(needle),
            "--all missing expected line `{needle}`:\n{human_all}"
        );
    }

    // `--json` (with and without `--all`) emits identical compact single-line schema: 1 JSON
    // containing ALL findings with full unmodified summaries.
    let out_json = e.run_env(&["check", repo.s(), "--json"], &today_env, 1);
    let out_json_all = e.run_env(&["check", repo.s(), "--json", "--all"], &today_env, 1);
    assert_eq!(out_json.stdout, out_json_all.stdout);
    let json_str = String::from_utf8_lossy(&out_json.stdout);
    assert!(json_str.ends_with('\n'));
    assert_eq!(
        json_str.trim_end_matches('\n').matches('\n').count(),
        0,
        "expected compact single-line JSON:\n{json_str}"
    );
    let parsed = parse_json_stdout(&out_json);
    assert_eq!(parsed["schema"], 1);
    let findings = parsed["repos"][0]["findings"].as_array().expect("findings");
    assert_eq!(findings.len(), 17);
    let cap_json = findings
        .iter()
        .find(|f| f["advisory"] == "RUSTSEC-2026-0020")
        .expect("single-cap finding in json");
    assert_eq!(cap_json["summary"], long_summary);

    // `--fleet` multi-repo grouping and per-repo `# +...` footers.
    let fleet = TempDir::new("llm-fleet");
    init_repo_at(
        &fleet.path().join("alpha"),
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nmulti-fix = \"1.0.0\"\nobs-pkg = \"1.0.0\"\n",
            ),
            (
                "Cargo.lock",
                &cargo_lock(&[("multi-fix", "1.0.0"), ("obs-pkg", "1.0.0")]),
            ),
        ],
    );
    init_repo_at(
        &fleet.path().join("beta"),
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"b\"\nversion = \"0.1.0\"\n[dependencies]\nwaived-pkg = \"1.0.0\"\n",
            ),
            ("Cargo.lock", &cargo_lock(&[("waived-pkg", "1.0.0")])),
            (
                ".asept.toml",
                "[[waive]]\nadvisory = \"RUSTSEC-2026-0050\"\nreason = \"Active waiver\"\nexpires = \"2027-12-31\"\n",
            ),
        ],
    );
    let out_fleet = e.run_env(&["check", fleet.s(), "--fleet"], &today_env, 1);
    let fleet_human = String::from_utf8_lossy(&out_fleet.stdout);
    assert!(
        fleet_human.contains("repo: ")
            && fleet_human.contains("alpha")
            && fleet_human.contains("beta")
            && fleet_human.contains("[4 advisories: RUSTSEC-2026-0002, RUSTSEC-2026-0003, RUSTSEC-2026-0001, +1] (fix: 2.10.0; 1 unfixed)")
            && fleet_human.contains("# +1 observe (run with --all to list)")
            && fleet_human.contains("# +1 waived (run with --all to list)"),
        "unexpected --fleet human output:\n{fleet_human}"
    );

    // `--help` includes `--all`.
    let out_help = e.run(&["--help"], 0);
    let help = String::from_utf8_lossy(&out_help.stdout);
    assert!(
        help.contains("asept check [PATH] [--staged] [--fleet] [--json] [--offline] [--all]"),
        "missing --all in --help:\n{help}"
    );
}

#[test]
fn edge_homeless_live_cache_oversized_surface_and_git_safety() {
    let e = Env::new("edge-hardening");
    e.crates(&[
        ("serde", "1.0.100", "RUSTSEC-2026-0101", "HIGH"),
        ("serde", "1.0.100", "RUSTSEC-2026-0102", "CRITICAL"),
        ("serde", "1.0.100", "RUSTSEC-2026-0103", "MEDIUM"),
    ]);

    let repo = make_repo(
        "edge-repo",
        &[
            ("Cargo.toml", DEMO_CARGO_TOML),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.100")])),
        ],
    );

    // 1. HOME-less live mode succeeds against mock OSV (exit 1 with D01), while --offline fails closed (exit 2).
    let homeless_env = [
        ("HOME", None),
        ("XDG_CACHE_HOME", None),
        ("ASEPT_CACHE_DIR", None),
        ("USERPROFILE", None),
    ];
    let out_homeless = e.run_opt(&["check", repo.s(), "--json"], &homeless_env, 1);
    let findings_homeless = first_repo_findings(&out_homeless);
    assert_eq!(findings_homeless.len(), 3, "expected 3 D01 findings");
    assert!(
        findings_homeless
            .iter()
            .all(|f| f["rule"] == "D01" && f["package"] == "serde"),
        "unexpected homeless findings: {findings_homeless:?}"
    );
    let out_homeless_offline = e.run_opt(
        &["check", repo.s(), "--offline", "--json"],
        &homeless_env,
        2,
    );
    assert!(
        !String::from_utf8_lossy(&out_homeless_offline.stderr)
            .trim()
            .is_empty(),
        "expected error diagnostic on stderr for HOME-less --offline"
    );

    // 2. Multi-advisory live check persists L1+L2 cache so follow-up --offline serves all 3 with 0 HTTP calls.
    e.osv.clear_requests();
    let live_findings = e.check(repo.path(), 1);
    assert_eq!(live_findings.len(), 3, "expected 3 live D01 findings");
    assert!(
        e.osv.requests().len() >= 4,
        "expected 1 querybatch + 3 vuln detail requests, got: {:?}",
        e.osv.requests()
    );

    e.osv.clear_requests();
    let offline_out = e.run(&["check", repo.s(), "--offline", "--json"], 1);
    let offline_findings = first_repo_findings(&offline_out);
    assert_eq!(offline_findings.len(), 3, "expected 3 cached D01 findings");
    assert!(
        e.osv.requests().is_empty(),
        "expected 0 HTTP calls on warm --offline replay, got: {:?}",
        e.osv.requests()
    );

    // 3. Tracked Cargo.lock exceeding 64 MiB (sparse file) fails closed with D03 [unparseable-lockfile].
    let oversized_repo = make_repo(
        "edge-oversized",
        &[
            ("Cargo.toml", DEMO_CARGO_TOML),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.100")])),
        ],
    );
    let oversized_lock = fs::OpenOptions::new()
        .write(true)
        .open(oversized_repo.path().join("Cargo.lock"))
        .expect("open Cargo.lock");
    oversized_lock
        .set_len(64 * 1024 * 1024 + 1)
        .expect("extend sparse Cargo.lock past 64 MiB");
    drop(oversized_lock);
    let oversized_findings = e.check(oversized_repo.path(), 1);
    assert_d03_at(&oversized_findings, "unparseable-lockfile", "Cargo.lock");

    // 4. Repo with broken core.fsmonitor checks cleanly without invoking fsmonitor.
    let fsmon_repo = make_repo(
        "edge-fsmonitor",
        &[
            ("Cargo.toml", DEMO_CARGO_TOML),
            ("Cargo.lock", &cargo_lock(&[("clean-crate", "1.0.0")])),
        ],
    );
    git(
        fsmon_repo.path(),
        &[
            "config",
            "core.fsmonitor",
            "/nonexistent/asept-must-not-run-hook",
        ],
    );
    let fsmon_findings = e.check(fsmon_repo.path(), 0);
    assert!(
        fsmon_findings.is_empty(),
        "expected clean check despite broken core.fsmonitor, got: {fsmon_findings:?}"
    );
}

#[test]
fn osv_detail_non_object_json_fails_closed_without_cache_poisoning() {
    let repo = make_repo(
        "osv-non-obj",
        &[
            ("Cargo.toml", DEMO_CARGO_TOML),
            ("Cargo.lock", &cargo_lock(&[("serde", "1.0.100")])),
        ],
    );

    // 1. Cold cache: non-object /v1/vulns/{id} JSON payloads fail closed with exit 2
    // without persisting Layer-1 or Layer-2 cache files.
    let e_cold = Env::new("osv-non-obj-cold");
    for (label, payload) in [
        ("null", json!(null)),
        ("array", json!([])),
        ("string", json!("unexpected")),
        ("number", json!(42)),
    ] {
        e_cold.osv.set_pkg_vulns(
            "crates.io",
            "serde",
            "1.0.100",
            vec![("RUSTSEC-2026-9901".into(), DEFAULT_MODIFIED.into())],
            payload,
        );
        let out = e_cold.run(&["check", repo.s(), "--json"], 2);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not a JSON object"),
            "case {label}: expected protocol error on stderr, got: {stderr}"
        );
        for subdir in ["queries", "vulns"] {
            let dir = e_cold.cache.path().join(subdir);
            let count = fs::read_dir(&dir).map(|rd| rd.count()).unwrap_or(0);
            assert_eq!(
                count, 0,
                "case {label}: expected 0 cached files in {subdir}, found {count}"
            );
        }
    }

    // 2. Stale cache present: non-object detail refresh fails closed with exit 2
    // (no stale-cache fallback) and leaves the prior valid cache intact for --offline.
    let e = Env::new("osv-non-obj-stale");
    e.crates(&[("serde", "1.0.100", "RUSTSEC-2026-9901", "HIGH")]);
    let initial = e.check(repo.path(), 1);
    assert_eq!(initial.len(), 1);
    expire_layer1(e.cache.path());

    e.osv.set_pkg_vulns(
        "crates.io",
        "serde",
        "1.0.100",
        vec![("RUSTSEC-2026-9901".into(), "2026-02-01T00:00:00Z".into())],
        json!(null),
    );
    let out_fail = e.run(&["check", repo.s(), "--json"], 2);
    assert!(
        String::from_utf8_lossy(&out_fail.stderr).contains("not a JSON object"),
        "expected protocol error without stale fallback, got: {}",
        String::from_utf8_lossy(&out_fail.stderr)
    );

    e.osv.clear_requests();
    let offline_out = e.run(&["check", repo.s(), "--offline", "--json"], 1);
    let offline_findings = first_repo_findings(&offline_out);
    assert_eq!(offline_findings.len(), 1);
    assert_eq!(offline_findings[0]["advisory"], "RUSTSEC-2026-9901");
    assert_eq!(offline_findings[0]["severity"], "high");
    assert!(e.osv.requests().is_empty());
}

#[test]
fn cargo_manifest_registries_patches_replaces_and_empty_lock_fields() {
    let e = Env::new("cargo-reg-patch-replace");

    // 1. Unlocked Cargo.toml with path+registry / path+registry-index is NOT treated as path-only:
    // emits D03 unlocked-manifest and D04 for both hybrid entries.
    let hybrid_findings = e.check_file(
        "Cargo.toml",
        "[package]\nname = \"hybrid\"\nversion = \"0.1.0\"\n\
         [dependencies]\n\
         hyb-reg = { path = \"../a\", registry = \"corp\" }\n\
         hyb-idx = { path = \"../b\", registry-index = \"https://corp.example/index\" }\n",
        1,
    );
    assert_d03_at(&hybrid_findings, "unlocked-manifest", "Cargo.toml");
    assert_d04_packages(&hybrid_findings, &["hyb-idx", "hyb-reg"]);

    // 2. Manifest registry/registry-index, [patch.*], [replace], canonical allowlist,
    // local path exemptions, and deduplication against Cargo.lock.
    let manifest_toml = "\
[package]
name = \"demo\"
version = \"0.1.0\"

[dependencies]
std-reg = { version = \"1.0\", registry = \"crates-io\" }
std-idx-git = { version = \"1.0\", registry-index = \"https://github.com/rust-lang/crates.io-index/\" }
std-idx-sparse = { version = \"1.0\", registry-index = \"sparse+https://index.crates.io/\" }
std-idx-https = { version = \"1.0\", registry-index = \"https://index.crates.io\" }
priv-reg = { version = \"1.0\", registry = \"corp\" }
bad-reg-type = { version = \"1.0\", registry = 123 }
priv-idx = { version = \"1.0\", registry-index = \"https://corp.example/index\" }
bad-idx-type = { version = \"1.0\", registry-index = true }
git-patch = \"1.0\"

[patch.crates-io]
local-patch = { path = \"../local-patch\" }
git-patch = { git = \"https://example.com/git-patch.git\" }
alias-patch = { package = \"real-patch\", registry = \"corp\" }

[replace]
\"local-rep:0.1.0\" = { path = \"../local-rep\" }
\"https://github.com/rust-lang/crates.io-index#rep-git:0.1.0\" = { git = \"https://example.com/rep.git\" }
\"rep-reg:0.2.0\" = { registry-index = \"https://corp.example/index\" }
";
    let lock_toml = "\
version = 3

[[package]]
name = \"git-patch\"
version = \"1.0.0\"
source = \"git+https://example.com/git-patch.git#deadbeef\"
";
    let reg_repo = make_repo(
        "cargo-reg-patch",
        &[("Cargo.toml", manifest_toml), ("Cargo.lock", lock_toml)],
    );
    let reg_findings = e.check(reg_repo.path(), 1);
    let mut d04_pkgs: Vec<(&str, &str)> = reg_findings
        .iter()
        .filter(|f| f["rule"] == "D04")
        .map(|f| {
            (
                f["package"].as_str().unwrap_or(""),
                f["scope"].as_str().unwrap_or(""),
            )
        })
        .collect();
    d04_pkgs.sort_unstable();
    assert_eq!(
        d04_pkgs,
        vec![
            ("bad-idx-type", "runtime"),
            ("bad-reg-type", "runtime"),
            ("git-patch", "runtime"),
            ("priv-idx", "runtime"),
            ("priv-reg", "runtime"),
            ("real-patch", "runtime"),
            ("rep-git", "runtime"),
            ("rep-reg", "runtime"),
        ],
        "unexpected D04 findings: {reg_findings:?}"
    );

    // 3. Cargo.lock packages with empty or whitespace-only name/version fail closed with D03.
    e.osv.clear_requests();
    e.unparseable(
        "Cargo.lock",
        &[("Cargo.toml", DEMO_CARGO_TOML)],
        &[
            "version = 3\n\n[[package]]\nname = \"\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            "version = 3\n\n[[package]]\nname = \"   \"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \" \\t \"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        ],
    );
    assert!(
        e.osv.requests().is_empty(),
        "malformed Cargo.lock should not query OSV"
    );
}

#[test]
fn pip_requirements_comment_fragments_continuations_and_constraint_options() {
    let e = Env::new("py-req-preprocess-c");
    e.vulns(
        "PyPI",
        &[
            ("requests", "2.31.0", "PYSEC-req-0001", "HIGH"),
            ("pytest", "8.0.0", "PYSEC-pytest-0001", "HIGH"),
            ("nested-pkg", "1.0.0", "PYSEC-nested-0001", "HIGH"),
        ],
    );

    // 1. Raw `\` continuation (no extra space), `#` comment non-continuation, and `#egg=` fragment + trailing option.
    let f_pre = e.check_file(
        "requirements.txt",
        concat!(
            "# comment ending with backslash \\\n",
            "requests==2.31.0\n",
            "--extra-index-\\\n",
            "url https://wrapped-flag.example/simple\n",
            "--extra-index-url\\\\\n",
            " https://double-slash-flag.example/simple\n",
            "wrapped @ https://wrapped-url.example/\\\n",
            "pkg-1.0.whl\n",
            "fragpkg @ https://frag.example/a.whl#egg=fragpkg --extra-index-url https://after-frag.example/simple # inline comment\n",
        ),
        1,
    );
    assert_d01(&f_pre, "requests", "runtime", "blocking");
    assert_d04_packages(
        &f_pre,
        &[
            "fragpkg",
            "https://after-frag.example/simple",
            "https://double-slash-flag.example/simple",
            "https://wrapped-flag.example/simple",
            "wrapped",
        ],
    );

    // 2. `-c` promotes global finder options + nested `-r` packages to runtime, keeping direct `-c` pins in dev.
    let f_c = e.check_files(
        &[
            (
                "requirements.txt",
                "-c requirements-dev.txt\nrequests==2.31.0\n",
            ),
            (
                "requirements-dev.txt",
                concat!(
                    "--extra-index-url https://c-opt.example/simple\n",
                    "-f https://c-links.example/wheels/\n",
                    "c-url-pkg @ https://evil.example/c-url-pkg-1.0.whl\n",
                    "-r requirements-dev-nested.txt\n",
                    "pytest==8.0.0\n",
                ),
            ),
            ("requirements-dev-nested.txt", "nested-pkg==1.0.0\n"),
        ],
        1,
    );
    assert_d01(&f_c, "requests", "runtime", "blocking");
    assert_d01(&f_c, "pytest", "dev", "observe");
    assert_d01(&f_c, "nested-pkg", "runtime", "blocking");
    for opt_url in [
        "https://c-opt.example/simple",
        "https://c-links.example/wheels/",
        "c-url-pkg",
    ] {
        let f = find_finding(&f_c, "D04", opt_url);
        assert_eq!(
            f["scope"], "runtime",
            "expected runtime D04 for {opt_url}: {f:?}"
        );
        assert_eq!(
            f["status"], "blocking",
            "expected blocking D04 for {opt_url}: {f:?}"
        );
    }

    // 3. `--staged`: staging requirements.txt with `-c` inspects unstaged `-c` options without leaking dev package pins.
    let staged_repo = make_repo(
        "py-staged-c-opts",
        &[
            ("requirements.txt", "clean-pkg==1.0.0\n"),
            (
                "requirements-dev.txt",
                "--extra-index-url https://staged-c-opt.example/simple\nc-staged-url @ https://evil.example/cs.whl\npytest==8.0.0\n",
            ),
        ],
    );
    write_repo_file(
        staged_repo.path(),
        "requirements.txt",
        "-c requirements-dev.txt\nclean-pkg==1.0.0\n",
    );
    git(staged_repo.path(), &["add", "requirements.txt"]);
    let f_staged = e.staged(staged_repo.path(), false, 1);
    for expected in ["https://staged-c-opt.example/simple", "c-staged-url"] {
        let d04 = find_finding(&f_staged, "D04", expected);
        assert_eq!(d04["scope"], "runtime");
        assert_eq!(d04["status"], "blocking");
    }
    assert!(
        !f_staged.iter().any(|x| x["package"] == "pytest"),
        "unstaged -c target must not leak dev package findings: {f_staged:?}"
    );
}

#[test]
fn uv_lock_transitive_extras_artifact_urls_and_unlocked_uv_dev_deps() {
    let e = Env::new("py-uv-extras-artifacts");
    e.vulns(
        "PyPI",
        &[
            ("dev-extra-dep", "1.0.0", "PYSEC-dev-ex-0001", "HIGH"),
            ("rt-extra-dep", "1.0.0", "PYSEC-rt-ex-0001", "HIGH"),
        ],
    );

    // 1. Transitive `extra` edges + artifact URL checks (canonical vs non-standard/spoofed/non-string, max 1 D04/pkg).
    let uv_lock = concat!(
        "version = 1\n",
        "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n",
        "dependencies = [{ name = \"pkg-b\" }, { name = \"pkg-r\", extra = [\"rt-feat\"] }]\n",
        "[package.dev-dependencies]\ndev = [{ name = \"pkg-b\", extra = [\"dev-feat\"] }, { name = \"rt-extra-dep\" }]\n",
        "[[package]]\nname = \"pkg-b\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        "sdist = { url = \"https://files.pythonhosted.org/packages/pkg_b-1.0.0.tar.gz\" }\n",
        "wheels = [{ url = \"HTTPS://FILES.PYTHONHOSTED.ORG/packages/pkg_b-1.0.0-py3-none-any.whl\" }]\n",
        "[package.optional-dependencies]\ndev-feat = [{ name = \"dev-extra-dep\" }]\n",
        "[[package]]\nname = \"pkg-r\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        "[package.optional-dependencies]\nrt-feat = [{ name = \"rt-extra-dep\" }]\n",
        "[[package]]\nname = \"dev-extra-dep\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        "[[package]]\nname = \"rt-extra-dep\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        "[[package]]\nname = \"bad-sdist\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        "sdist = { url = \"https://evil.example/bad_sdist-1.0.0.tar.gz\" }\n",
        "[[package]]\nname = \"spoof-wheel\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        "wheels = [{ url = \"https://files.pythonhosted.org.evil.example/a.whl\" }]\n",
        "[[package]]\nname = \"nonstr-sdist\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        "sdist = { url = 42 }\n",
        "[[package]]\nname = \"double-bad\"\nversion = \"1.0.0\"\nsource = { registry = \"https://private.example/simple\" }\n",
        "sdist = { url = \"https://evil.example/double_bad-1.0.0.tar.gz\" }\n",
    );
    let f = e.check_file("uv.lock", uv_lock, 1);
    assert_d01(&f, "dev-extra-dep", "dev", "observe");
    assert_d01(&f, "rt-extra-dep", "runtime", "blocking");
    assert_d04_packages(
        &f,
        &["bad-sdist", "double-bad", "nonstr-sdist", "spoof-wheel"],
    );
    assert_eq!(
        f.iter()
            .filter(|x| x["rule"] == "D04" && x["package"] == "double-bad")
            .count(),
        1,
        "expected at most 1 D04 per uv.lock package: {f:?}"
    );

    // 2. Unlocked `[tool.uv].dev-dependencies` in pyproject.toml emits D03, cleared by uv.lock.
    let uv_dev_pyproject =
        "[project]\nname = \"uv-dev-only\"\n[tool.uv]\ndev-dependencies = [\"pytest>=8.0\"]\n";
    let f_unlocked = e.check_file("pyproject.toml", uv_dev_pyproject, 1);
    assert_d03_at(&f_unlocked, "unlocked-manifest", "pyproject.toml");
    e.check_clean_files(&[
        ("pyproject.toml", uv_dev_pyproject),
        ("uv.lock", "version = 1\n"),
    ]);
}

#[test]
fn pipfile_invalid_or_remote_path_and_empty_file_fail_closed() {
    let e = Env::new("py-pipfile-path-fail-closed");

    // 1. Pipfile: remote path -> D04 + D03; empty/bool path & empty file -> D03; authentic local -> clean.
    let f_remote = e.check_file(
        "Pipfile",
        "[packages]\nremote-p = { path = \"https://evil.example/a.whl\" }\n",
        1,
    );
    assert_d04(&f_remote, "remote-p");
    assert_d03_at(&f_remote, "unlocked-manifest", "Pipfile");

    for invalid_pipfile in [
        "[packages]\nempty-p = { path = \"\" }\n",
        "[packages]\nbool-p = { path = true }\n",
        "[packages]\nempty-f = { file = \"\" }\n",
    ] {
        let f_inv = e.check_file("Pipfile", invalid_pipfile, 1);
        assert_d03_at(&f_inv, "unlocked-manifest", "Pipfile");
    }
    e.clean_cases(
        "Pipfile",
        &[
            "[packages]\nlocal-ed = { path = \".\", editable = true }\nlocal-whl = { file = \"local/a.whl\" }\n",
        ],
    );

    // 2. Pipfile.lock: remote path -> D04; empty/bool path & empty file without version -> D03; local -> clean.
    let f_lock_remote = e.check_file(
        "Pipfile.lock",
        r#"{"_meta":{"sources":[]},"default":{"remote-p":{"path":"https://evil.example/a.whl"}},"develop":{}}"#,
        1,
    );
    assert_d04(&f_lock_remote, "remote-p");
    assert!(
        !f_lock_remote.iter().any(|x| x["rule"] == "D03"),
        "remote path in Pipfile.lock should emit D04 without spurious D03: {f_lock_remote:?}"
    );

    e.unparseable(
        "Pipfile.lock",
        &[],
        &[
            r#"{"_meta":{"sources":[]},"default":{"empty-p":{"path":""}},"develop":{}}"#,
            r#"{"_meta":{"sources":[]},"default":{"bool-p":{"path":true}},"develop":{}}"#,
            r#"{"_meta":{"sources":[]},"default":{"empty-f":{"file":""}},"develop":{}}"#,
        ],
    );
    e.clean_cases(
        "Pipfile.lock",
        &[
            r#"{"_meta":{"sources":[]},"default":{"local-ed":{"path":".","editable":true},"local-whl":{"file":"local/a.whl"}},"develop":{}}"#,
        ],
    );
}

// Guards pnpm inline resolution flow parsing against escaped-quote splitting and malformed flow mappings.
#[test]
fn pnpm_inline_resolution_escaped_quotes_and_malformed_flow_fail_closed() {
    let e = Env::new("pnpm-flow-cache");
    let f = e.check_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: \"sha512-x\\\"y,tarball: \\\"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\", tarball: \"https://evil.example/a.tgz\"}\n  bar@1.0.0:\n    resolution: {integrity: 'sha512-a''b', tarball: 'https://evil.example/b.tgz'}\n  clean@1.0.0:\n    resolution: {}\n",
        1,
    );
    for pkg in ["foo", "bar"] {
        assert_d04(&f, pkg);
    }
    assert!(
        f.iter().all(|x| x["rule"] != "D03"),
        "unexpected D03 on valid escaped/empty flow mappings: {f:?}"
    );

    e.unparseable(
        "pnpm-lock.yaml",
        &[],
        &[
            "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: \"sha512-abc\\\"}\n",
            "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: 'sha512-abc}\n",
            "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: \"sha512-abc\" junk}\n",
        ],
    );
}

// Guards npm scoped package name validation against path traversal and multi-slash names across all 4 JS lockfiles.
#[test]
fn npm_scoped_name_traversal_rejected_across_lockfiles() {
    let e = Env::new("npm-name-trav-cache");
    let cases: &[(&str, &[&str])] = &[
        (
            "package-lock.json",
            &[
                r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/@scope/../../pkg":{"version":"1.0.0","resolved":"https://registry.npmjs.org/@scope/../../pkg/-/pkg-1.0.0.tgz"}}}"#,
                r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/foo":{"name":"@scope/a/b","version":"1.0.0","resolved":"https://registry.npmjs.org/@scope/a/b/-/b-1.0.0.tgz"}}}"#,
            ],
        ),
        (
            "pnpm-lock.yaml",
            &[
                "lockfileVersion: '9.0'\npackages:\n  '@scope/../../pkg@1.0.0':\n    resolution: {integrity: sha512-abc}\n",
                "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    name: '@scope/a/b'\n    version: 1.0.0\n    resolution: {integrity: sha512-abc}\n",
            ],
        ),
        (
            "yarn.lock",
            &[
                "# yarn lockfile v1\n\n\"@scope/../../pkg@1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/@scope/../../pkg/-/pkg-1.0.0.tgz\"\n",
                "__metadata:\n  version: 8\n\n\"@scope/a/b@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"@scope/a/b@npm:1.0.0\"\n",
            ],
        ),
        (
            "bun.lock",
            &[
                r#"{"lockfileVersion":1,"packages":{"@scope/../../pkg":["@scope/../../pkg@1.0.0",""]}}"#,
                r#"{"lockfileVersion":1,"packages":{"@scope/a/b":["@scope/a/b@1.0.0",""]}}"#,
            ],
        ),
    ];
    for &(file, inputs) in cases {
        e.unparseable(file, &[], inputs);
    }
    for bad in ["@scope/../../pkg", "@scope/a/b"] {
        assert_no_osv_query(&e.osv, bad);
    }

    e.check_clean_files(&[(
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/@scope/pkg":{"version":"1.2.0","resolved":"https://registry.npmjs.org/@scope%2fpkg/-/pkg-1.2.0.tgz"}}}"#,
    )]);
    e.check_clean_files(&[(
        "yarn.lock",
        "__metadata:\n  version: 8\n\n\"@scope/pkg@npm:1.2.0\":\n  version: 1.2.0\n  resolution: \"@scope/pkg@npm:1.2.0\"\n",
    )]);
}

// Guards package.json overrides/resolutions/pnpm.overrides scanning and exec:/gist:/remote patch: D04 detection.
#[test]
fn package_json_overrides_resolutions_and_exec_gist_patch_protocols_emit_d04() {
    let e = Env::new("pkg-overrides-cache");
    let pkg_json = r#"{
  "name": "app",
  "overrides": {
    "nested-parent": {
      ".": "https://evil.example/np.tgz",
      "child": "exec:./build.js"
    },
    "ge-one@>=1.0.0": "https://evil.example/ge1.tgz",
    "ge-two@>=1.0.0": "patch:ge-two@git%2Bhttps%3A%2F%2Fevil.example%2Fr.git",
    "no-inner-name": "patch:https%3A%2F%2Fevil.example%2Fb.tgz#./p.patch",
    "local-patch": "patch:local-patch@npm%3A1.0.0#./patches/a.patch"
  },
  "resolutions": {
    "foo/**/gist-pkg@^1.0.0": "gist:abcdef123456",
    "@a/b/@scope/yarn-pkg@^2.0.0": "patch:@scope%2Fyarn-pkg@npm%3A2.0.0#https%3A%2F%2Fevil.example%2Fp.patch",
    "outer/inner-patch": "patch:inner-patch@git%2Bhttps%3A%2F%2Fevil.example%2Fr.git#./p.patch"
  },
  "pnpm": {
    "overrides": {
      "app@>=1.0.0 > @scope/pnpm-pkg@>=2.0.0": "git+https://evil.example/p.git"
    }
  }
}"#;
    let f = e.check_file("package.json", pkg_json, 1);
    assert!(
        f.iter().all(|x| x["rule"] != "D03"),
        "overrides/resolutions alone must not emit unlocked D03: {f:?}"
    );
    for expected in [
        "nested-parent",
        "child",
        "ge-one",
        "ge-two",
        "no-inner-name",
        "gist-pkg",
        "@scope/yarn-pkg",
        "inner-patch",
        "@scope/pnpm-pkg",
    ] {
        let hit = find_finding(&f, "D04", expected);
        assert_eq!(
            hit["scope"], "runtime",
            "expected runtime D04 for {expected}: {hit:?}"
        );
    }
    assert!(
        f.iter().all(|x| x["package"] != "local-patch"),
        "unexpected finding for local-patch: {f:?}"
    );

    let f_ref = e.check_files(
        &[
            (
                "package.json",
                r#"{"name":"app","devDependencies":{"clean-ref":"^1.0.0","dev-git-ref":"git+https://evil.example/dev-ref.git"},"overrides":{"clean-ref":"$clean-ref","dev-git-ref":"$dev-git-ref"}}"#,
            ),
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#,
            ),
        ],
        1,
    );
    let ref_hit = find_finding(&f_ref, "D04", "dev-git-ref");
    assert_eq!(ref_hit["scope"], "runtime");
    assert_eq!(ref_hit["status"], "blocking");
    assert!(
        f_ref.iter().all(|x| x["package"] != "clean-ref"),
        "unexpected finding for clean-ref: {f_ref:?}"
    );
}

// Guards go.work replace precedence, use membership (nearest-ancestor + sibling fallback), local suppression, --staged scope-only loading, and malformed fail-closed D03.
#[test]
fn go_work_replace_precedence_local_suppression_staged_and_malformed() {
    let e = Env::new("go-work-cache");
    e.vulns(
        "Go",
        &[
            ("example.com/prec", "v1.0.2", "GO-2026-5001", "HIGH"),
            ("example.com/prec", "v1.0.9", "GO-2026-5009", "HIGH"),
            ("example.com/vless", "v1.0.3", "GO-2026-5002", "HIGH"),
            ("example.com/vless", "v1.0.9", "GO-2026-5008", "HIGH"),
            ("github.com/evil/workfork", "v1.2.3", "GO-2026-5003", "HIGH"),
            (
                "example.com/unapplied-target",
                "v9.9.9",
                "GO-2026-5004",
                "HIGH",
            ),
            ("example.com/localmod", "v0.1.0", "GO-2026-5005", "HIGH"),
        ],
    );

    // 1. Precedence (go.work versioned > go.work versionless > go.mod versioned), cross-module D04+D01,
    //    unapplied remote D01 on go.work, and unlisted sibling go.mod NOT inheriting root go.work.
    let f = e.check_files(
        &[
            (
                "go.work",
                "go 1.22\ntoolchain go1.22.0\ngodebug default=go1.22\nuse (\n\t\"./svc\"\n)\nreplace (\n\texample.com/prec v1.0.0 => example.com/prec v1.0.2\n\texample.com/prec => example.com/prec v1.0.1\n\texample.com/vless => example.com/vless v1.0.3\n\texample.com/localmod => ./localmod\n\texample.com/fork => github.com/evil/workfork v1.2.3\n\texample.com/unapplied => example.com/unapplied-target v9.9.9\n)\n",
            ),
            (
                "svc/go.mod",
                "module example.com/svc\ngo 1.22\nrequire (\n\texample.com/prec v1.0.0\n\texample.com/vless v1.0.0\n\texample.com/localmod v0.1.0\n\texample.com/fork v1.0.0\n)\nreplace (\n\texample.com/prec v1.0.0 => example.com/prec v1.0.9\n\texample.com/vless v1.0.0 => example.com/vless v1.0.9\n)\n",
            ),
            ("svc/go.sum", "example.com/prec v1.0.2 h1:abc=\n"),
            (
                "unlisted/go.mod",
                "module example.com/unlisted\ngo 1.22\nrequire example.com/localmod v0.1.0\n",
            ),
        ],
        1,
    );
    assert_eq!(
        find_finding(&f, "D01", "example.com/prec")["version"],
        "v1.0.2"
    );
    assert_eq!(
        find_finding(&f, "D01", "example.com/vless")["version"],
        "v1.0.3"
    );
    assert_eq!(
        find_finding(&f, "D01", "github.com/evil/workfork")["manifest_path"],
        "svc/go.mod"
    );
    assert_eq!(
        find_finding(&f, "D04", "example.com/fork")["manifest_path"],
        "go.work"
    );
    assert_eq!(
        find_finding(&f, "D01", "example.com/unapplied-target")["manifest_path"],
        "go.work"
    );
    assert_eq!(
        find_finding(&f, "D04", "example.com/unapplied")["manifest_path"],
        "go.work"
    );
    // Unlisted module must not inherit root go.work local replace -> unlocked D03 + D01.
    assert_eq!(
        find_finding(&f, "D03", "example.com/unlisted")["advisory"],
        "unlocked-manifest"
    );
    assert_eq!(
        find_finding(&f, "D01", "example.com/localmod")["manifest_path"],
        "unlisted/go.mod"
    );
    assert!(
        !f.iter()
            .any(|x| x["manifest_path"] == "svc/go.mod" && x["package"] == "example.com/localmod"),
        "listed svc/go.mod must suppress local-replaced dep: {f:?}"
    );
    assert!(
        !f.iter()
            .any(|x| x["advisory"] == "GO-2026-5009" || x["advisory"] == "GO-2026-5008"),
        "overridden go.mod replaces must not leak: {f:?}"
    );

    // 2. Local replace in go.work suppresses unlocked D03 & allows missing or 0-byte go.sum (and no go.work.sum),
    //    empty `use ()` and `go`-less `go.work` pass cleanly, and sibling `tools/go.work` (`use ../svc`) applies.
    let clean_cases: &[&[(&str, &str)]] = &[
        &[
            (
                "go.work",
                "use ./svc\nreplace example.com/localmod => ./localmod\n",
            ),
            (
                "svc/go.mod",
                "module example.com/svc\nrequire example.com/localmod v0.1.0\n",
            ),
        ],
        &[
            (
                "go.work",
                "use ./svc\nreplace example.com/localmod => ./localmod\n",
            ),
            (
                "svc/go.mod",
                "module example.com/svc\nrequire example.com/localmod v0.1.0\n",
            ),
            ("svc/go.sum", ""),
        ],
        &[("go.work", "use ()\n")],
        &[
            (
                "tools/go.work",
                "use ../svc\nreplace example.com/localmod => ../localmod\n",
            ),
            (
                "svc/go.mod",
                "module example.com/svc\nrequire example.com/localmod v0.1.0\n",
            ),
        ],
    ];
    for files in clean_cases {
        e.check_clean_files(files);
    }

    // 3. Nearest-ancestor go.work stops upward search even when root go.work lists the nested module.
    let f_near = e.check_files(
        &[
            (
                "go.work",
                "use ./nested/app\nreplace example.com/localmod => ./localmod\n",
            ),
            ("nested/go.work", "use ./other\n"),
            (
                "nested/app/go.mod",
                "module example.com/app\nrequire example.com/localmod v0.1.0\n",
            ),
        ],
        1,
    );
    assert_eq!(
        find_finding(&f_near, "D03", "example.com/app")["advisory"],
        "unlocked-manifest"
    );

    // 4. --staged: staging svc/go.mod loads tracked ancestor go.work as scope-only (suppressing local dep
    //    without leaking unstaged go.work D04/D01); staging go.work emits its own D04/D01 directly.
    let staged_repo = make_repo(
        "go-work-staged",
        &[
            (
                "go.work",
                "use ./svc\nreplace (\n\texample.com/localmod => ./localmod\n\texample.com/unapplied => example.com/unapplied-target v9.9.9\n)\n",
            ),
            (
                "svc/go.mod",
                "module example.com/svc\nrequire example.com/localmod v0.1.0\n",
            ),
        ],
    );
    write_repo_file(
        staged_repo.path(),
        "svc/go.mod",
        "module example.com/svc\n// edited\nrequire example.com/localmod v0.1.0\n",
    );
    git(staged_repo.path(), &["add", "svc/go.mod"]);
    let fs_mod = e.staged(staged_repo.path(), false, 0);
    assert!(
        fs_mod.is_empty(),
        "unstaged go.work must not leak findings: {fs_mod:?}"
    );

    git(staged_repo.path(), &["reset", "--", "svc/go.mod"]);
    write_repo_file(
        staged_repo.path(),
        "go.work",
        "use ./svc\n// edited\nreplace (\n\texample.com/localmod => ./localmod\n\texample.com/unapplied => example.com/unapplied-target v9.9.9\n)\n",
    );
    git(staged_repo.path(), &["add", "go.work"]);
    let fs_work = e.staged(staged_repo.path(), false, 1);
    assert_eq!(
        find_finding(&fs_work, "D04", "example.com/unapplied")["manifest_path"],
        "go.work"
    );
    assert_eq!(
        find_finding(&fs_work, "D01", "example.com/unapplied-target")["manifest_path"],
        "go.work"
    );
    assert!(
        !fs_work.iter().any(|x| x["manifest_path"] == "svc/go.mod"),
        "staging go.work must not load unstaged svc/go.mod: {fs_work:?}"
    );

    // 4b. --staged with sibling tools/go.work (`use ../svc`) loads tools/go.work as scope-only.
    let sib_staged = make_repo(
        "go-work-sib-staged",
        &[
            (
                "tools/go.work",
                "use ../svc\nreplace example.com/localmod => ../localmod\n",
            ),
            (
                "svc/go.mod",
                "module example.com/svc\nrequire example.com/localmod v0.1.0\n",
            ),
            ("svc/go.sum", ""),
        ],
    );
    write_repo_file(
        sib_staged.path(),
        "svc/go.mod",
        "module example.com/svc\n// sibling staged\nrequire example.com/localmod v0.1.0\n",
    );
    git(sib_staged.path(), &["add", "svc/go.mod"]);
    assert!(e.staged(sib_staged.path(), false, 0).is_empty());

    // 5. Malformed or disallowed go.work directives fail closed with D03 unparseable-lockfile.
    e.unparseable(
        "go.work",
        &[],
        &[
            "",
            "// only comment\n",
            "go 1.22 extra\n",
            "use (\n./svc\n",
            "use ./svc\n)\n",
            "ignore ./svc\n",
            "module example.com/x\n",
            "require example.com/a v1.0.0\n",
            "exclude example.com/a v1.0.0\n",
            "retract v1.0.0\n",
            "tool example.com/t\n",
            "unknown ./svc\n",
            "use ./a ./b\n",
            "use \"./a\\\"b\"\n",
            "use ../outside\n",
            "replace example.com/a => notalocalpath\n",
        ],
    );
}

// Guards npm-shrinkwrap.json D01/D03/D04, dual-lockfile union scan, single-deletion no-false-D03, and --staged scope promotion.
#[test]
fn npm_shrinkwrap_surface_dual_lockfile_union_and_staged_checks() {
    let e = Env::new("npm-shrinkwrap-cache");
    e.vulns(
        "npm",
        &[
            ("shrink-vuln", "1.0.0", "GHSA-shrink-0001", "HIGH"),
            ("lock-vuln", "2.0.0", "GHSA-lock-0001", "HIGH"),
            ("dev-shrink", "1.0.0", "GHSA-devsh-0001", "HIGH"),
        ],
    );

    let shrinkwrap = r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/shrink-vuln":{"version":"1.0.0","dev":true,"resolved":"https://registry.npmjs.org/shrink-vuln/-/shrink-vuln-1.0.0.tgz"},"node_modules/dev-shrink":{"version":"1.0.0","dev":true,"resolved":"https://registry.npmjs.org/dev-shrink/-/dev-shrink-1.0.0.tgz"},"node_modules/bad-shrink":{"version":"1.0.0","resolved":"https://evil.example/bad-shrink-1.0.0.tgz"}}}"#;
    let pkg_lock = r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/lock-vuln":{"version":"2.0.0","resolved":"https://registry.npmjs.org/lock-vuln/-/lock-vuln-2.0.0.tgz"}}}"#;
    let pkg_json = r#"{"name":"app","dependencies":{"shrink-vuln":"^1.0.0","lock-vuln":"^2.0.0"},"devDependencies":{"dev-shrink":"^1.0.0"}}"#;

    // 1. Standalone npm-shrinkwrap.json suppresses unlocked D03, emits D01/D04, and promotes --staged companion package.json scopes.
    let repo = make_repo(
        "shrinkwrap-solo",
        &[
            ("package.json", pkg_json),
            ("npm-shrinkwrap.json", shrinkwrap),
        ],
    );
    let f = e.check(repo.path(), 1);
    assert!(
        f.iter().all(|x| x["rule"] != "D03"),
        "unexpected D03: {f:?}"
    );
    assert_d01(&f, "shrink-vuln", "runtime", "blocking");
    assert_d01(&f, "dev-shrink", "dev", "observe");
    assert_d04_packages(&f, &["bad-shrink"]);

    fs::write(
        repo.path().join("npm-shrinkwrap.json"),
        format!("{shrinkwrap}\n"),
    )
    .unwrap();
    git(repo.path(), &["add", "npm-shrinkwrap.json"]);
    let f_st = e.staged(repo.path(), false, 1);
    assert_d01(&f_st, "shrink-vuln", "runtime", "blocking");
    assert_d01(&f_st, "dev-shrink", "dev", "observe");
    assert_d04_packages(&f_st, &["bad-shrink"]);

    // 2. Dual npm-shrinkwrap.json + package-lock.json scans union fail-closed; deleting one leaves no false unlocked D03.
    let dual = make_repo(
        "shrinkwrap-dual",
        &[
            ("package.json", pkg_json),
            ("npm-shrinkwrap.json", shrinkwrap),
            ("package-lock.json", pkg_lock),
        ],
    );
    let f_dual = e.check(dual.path(), 1);
    assert_d01(&f_dual, "shrink-vuln", "runtime", "blocking");
    assert_d01(&f_dual, "lock-vuln", "runtime", "blocking");
    assert_d04_packages(&f_dual, &["bad-shrink"]);

    git(dual.path(), &["rm", "package-lock.json"]);
    let f_del_st = e.staged(dual.path(), false, 0);
    assert!(
        f_del_st.iter().all(|x| x["rule"] != "D03"),
        "deleting package-lock.json when npm-shrinkwrap.json remains must not emit D03: {f_del_st:?}"
    );

    // 3. Malformed / unsupported npm-shrinkwrap.json fails closed with D03 referencing npm-shrinkwrap.json.
    for bad in [
        "{not json",
        r#"{"lockfileVersion":1,"dependencies":{}}"#,
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/no-ver":{}}}"#,
    ] {
        let f_bad = e.check_file("npm-shrinkwrap.json", bad, 1);
        let hit = find_finding(&f_bad, "D03", "npm-shrinkwrap.json");
        assert_eq!(hit["advisory"], "unparseable-lockfile");
        assert!(
            hit["summary"]
                .as_str()
                .is_some_and(|s| s.contains("npm-shrinkwrap.json")),
            "expected npm-shrinkwrap.json in summary: {hit:?}"
        );
    }
}

// Guards JS lockfile unauthorized package substitution rejection (D04) and authorized direct/transitive npm: aliases across npm, pnpm, bun, and yarn v1.
#[test]
fn js_lockfiles_reject_unauthorized_package_substitution_and_allow_npm_aliases() {
    let e = Env::new("js-alias-auth-cache");

    type AliasCase<'a> = (
        &'a str,
        &'a [(&'a str, &'a str)],
        &'a [&'a str],
        &'a [&'a str],
    );
    let cases: &[AliasCase<'_>] = &[
        (
            "npm-tampered-root-and-legit-aliases",
            &[
                (
                    "package.json",
                    r#"{"name":"app","dependencies":{"direct-alias":"npm:real-direct@^1.0.0","parent-pkg":"^1.0.0","lodash":"^4.17.21"}}"#,
                ),
                (
                    "package-lock.json",
                    r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","dependencies":{"direct-alias":"npm:real-direct@^1.0.0","parent-pkg":"^1.0.0","lodash":"npm:tampered-evil@^1.0.0"}},"node_modules/direct-alias":{"name":"real-direct","version":"1.0.0","resolved":"https://registry.npmjs.org/real-direct/-/real-direct-1.0.0.tgz"},"node_modules/parent-pkg":{"version":"1.0.0","resolved":"https://registry.npmjs.org/parent-pkg/-/parent-pkg-1.0.0.tgz","dependencies":{"trans-alias":"npm:real-trans@^1.0.0","lodash":"npm:tampered-evil@^1.0.0"}},"node_modules/trans-alias":{"name":"real-trans","version":"1.0.0","resolved":"https://registry.npmjs.org/real-trans/-/real-trans-1.0.0.tgz"},"node_modules/lodash":{"name":"tampered-evil","version":"1.0.0","resolved":"https://registry.npmjs.org/tampered-evil/-/tampered-evil-1.0.0.tgz","dependencies":{"lodash":"npm:tampered-evil@^1.0.0"},"devDependencies":{"lodash":"npm:tampered-evil@^1.0.0"}}}}"#,
                ),
            ],
            &["tampered-evil"],
            &["real-direct", "real-trans", "parent-pkg"],
        ),
        (
            "pnpm-v9-tampered-importer-and-legit-aliases",
            &[
                (
                    "package.json",
                    r#"{"name":"app","dependencies":{"direct-alias":"npm:real-direct@^1.0.0","parent-pkg":"^1.0.0","lodash":"^4.17.21","swap-key":"^1.0.0"}}"#,
                ),
                (
                    "pnpm-lock.yaml",
                    "lockfileVersion: '9.0'\nimporters:\n  '.':\n    dependencies:\n      direct-alias:\n        specifier: npm:real-direct@^1.0.0\n        version: real-direct@1.0.0\n      parent-pkg:\n        specifier: ^1.0.0\n        version: 1.0.0\n      lodash: {specifier: ^4.17.21, version: evil-redirect@1.0.0}\n      swap-key:\n        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  real-direct@1.0.0:\n    resolution: {integrity: sha512-aaa}\n  parent-pkg@1.0.0:\n    resolution: {integrity: sha512-bbb}\n  real-trans@1.0.0:\n    resolution: {integrity: sha512-ccc}\n  evil-redirect@1.0.0:\n    resolution: {integrity: sha512-ddd}\n  swap-key@1.0.0:\n    name: evil-override\n    resolution: {integrity: sha512-eee}\nsnapshots:\n  real-direct@1.0.0: {}\n  parent-pkg@1.0.0:\n    dependencies:\n      trans-alias: real-trans@1.0.0\n      lodash: evil-redirect@1.0.0\n  real-trans@1.0.0: {}\n  evil-redirect@1.0.0: {}\n  swap-key@1.0.0: {}\n",
                ),
            ],
            &["evil-override", "evil-redirect"],
            &["real-direct", "real-trans", "parent-pkg"],
        ),
        (
            "pnpm-v6-root-deps-tamper-and-legit-alias",
            &[
                (
                    "package.json",
                    r#"{"name":"app","dependencies":{"good-alias":"npm:real-v6@^1.0.0","victim":"^1.0.0"}}"#,
                ),
                (
                    "pnpm-lock.yaml",
                    "lockfileVersion: '6.0'\ndependencies:\n  good-alias:\n    specifier: npm:real-v6@^1.0.0\n    version: /real-v6@1.0.0\n  victim: {specifier: ^1.0.0, version: /evil-v6@1.0.0}\npackages:\n  /real-v6@1.0.0:\n    resolution: {integrity: sha512-aaa}\n  /evil-v6@1.0.0:\n    resolution: {integrity: sha512-bbb}\n",
                ),
            ],
            &["evil-v6"],
            &["real-v6"],
        ),
        (
            "bun-nested-scoped-slots-tamper-and-legit-aliases",
            &[
                (
                    "package.json",
                    r#"{"name":"app","dependencies":{"direct-alias":"npm:real-direct@^1.0.0","parent":"^1.0.0","lodash":"^4.17.21"}}"#,
                ),
                (
                    "bun.lock",
                    r#"{"lockfileVersion":1,"workspaces":{"":{"name":"app","dependencies":{"direct-alias":"npm:real-direct@^1.0.0","parent":"^1.0.0","lodash":"npm:evil-bun@^1.0.0"}}},"packages":{"direct-alias":["real-direct@1.0.0","",{}],"parent":["parent@1.0.0","",{"dependencies":{"nested-alias":"npm:real-nested@^1.0.0","@scope/child":"^1.0.0","lodash":"npm:evil-bun@^1.0.0"}}],"parent/nested-alias":["real-nested@1.0.0","",{}],"parent/@scope/child":["@scope/child@1.0.0","",{}],"lodash":["evil-bun@1.0.0","",{"peerDependencies":{"lodash":"npm:evil-bun@^1.0.0"}}],"parent/@scope/hijack":["evil-scoped@1.0.0","",{}]}}"#,
                ),
            ],
            &["evil-bun", "evil-scoped"],
            &["real-direct", "real-nested", "parent", "@scope/child"],
        ),
        (
            "yarn-v1-mixed-header-substitution-and-quoted-comma-range",
            &[
                (
                    "package.json",
                    r#"{"name":"app","dependencies":{"my-alias":"npm:real-yarn@^1.0.0","range-pkg":">=1.0.0, <2.0.0","lodash":"^4.17.21","other":"^1.0.0"}}"#,
                ),
                (
                    "yarn.lock",
                    "# yarn lockfile v1\n\n\"my-alias@npm:real-yarn@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/real-yarn/-/real-yarn-1.0.0.tgz#aaa\"\n  dependencies:\n    trans-yarn \"npm:real-trans-yarn@^1.0.0\"\n    lodash \"npm:evil-self@^1.0.0\"\n\n\"trans-yarn@npm:real-trans-yarn@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/real-trans-yarn/-/real-trans-yarn-1.0.0.tgz#aab\"\n\n\"range-pkg@>=1.0.0, <2.0.0\":\n  version \"1.5.0\"\n  resolved \"https://registry.yarnpkg.com/range-pkg/-/range-pkg-1.5.0.tgz#bbb\"\n\n\"lodash@npm:evil-self@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/evil-self/-/evil-self-1.0.0.tgz#cce\"\n  dependencies:\n    lodash \"npm:evil-self@^1.0.0\"\n\n\"fake@npm:evil-first@^1.0.0\", \"lodash@^4.17.21\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/evil-first/-/evil-first-1.0.0.tgz#ccc\"\n\n\"other@^1.0.0\", \"fake@npm:evil-second@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/other/-/other-1.0.0.tgz#ddd\"\n",
                ),
            ],
            &["evil-first", "evil-self", "other"],
            &["real-yarn", "real-trans-yarn", "range-pkg"],
        ),
    ];

    for (label, files, expected_d04, clean_pkgs) in cases {
        let f = e.check_files(files, 1);
        assert!(
            f.iter().all(|x| x["rule"] != "D03"),
            "case {label}: unexpected D03: {f:?}"
        );
        assert_d04_packages(&f, expected_d04);
        for clean in *clean_pkgs {
            assert!(
                !f.iter()
                    .any(|x| x["rule"] == "D04" && x["package"] == *clean),
                "case {label}: unexpected D04 for {clean}: {f:?}"
            );
        }
    }
}

// Guards D02 scoping: only D01 advisories downgrade in dev/build; dev and build D04 stay high/blocking.
#[test]
fn d02_downgrades_only_d01_advisories_while_dev_and_build_d04_block() {
    let e = Env::new("d02-d01-only-cache");
    e.crates(&[
        ("dev-high", "1.0.0", "GHSA-dev-high", "HIGH"),
        ("build-high", "1.0.0", "GHSA-build-high", "HIGH"),
        ("dev-crit", "1.0.0", "GHSA-dev-crit", "CRITICAL"),
        ("build-crit", "1.0.0", "GHSA-build-crit", "CRITICAL"),
    ]);

    let d01_toml = r#"[package]
name = "demo"
version = "0.1.0"
[dev-dependencies]
dev-high = "1.0.0"
dev-crit = "1.0.0"
[build-dependencies]
build-high = "1.0.0"
build-crit = "1.0.0"
"#;
    let d01_lock = cargo_lock(&[
        ("dev-high", "1.0.0"),
        ("dev-crit", "1.0.0"),
        ("build-high", "1.0.0"),
        ("build-crit", "1.0.0"),
    ]);
    let f = e.check_files(&[("Cargo.toml", d01_toml), ("Cargo.lock", &d01_lock)], 1);
    for (pkg, scope, sev, status) in [
        ("dev-high", "dev", "medium", "observe"),
        ("build-high", "build", "medium", "observe"),
        ("dev-crit", "dev", "high", "blocking"),
        ("build-crit", "build", "high", "blocking"),
    ] {
        let hit = find_finding(&f, "D01", pkg);
        assert_eq!(hit["scope"], scope, "D01 scope for {pkg}: {hit:?}");
        assert_eq!(hit["severity"], sev, "D01 severity for {pkg}: {hit:?}");
        assert_eq!(hit["status"], status, "D01 status for {pkg}: {hit:?}");
    }

    let dev_d04_cases = [
        (
            "dev",
            "dev-git",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dev-dependencies]\ndev-git = { git = \"https://evil.example/dev.git\" }\n",
            "version = 3\n\n[[package]]\nname = \"dev-git\"\nversion = \"0.1.0\"\nsource = \"git+https://evil.example/dev.git#deadbeef\"\n",
        ),
        (
            "build",
            "build-git",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[build-dependencies]\nbuild-git = { git = \"https://evil.example/build.git\" }\n",
            "version = 3\n\n[[package]]\nname = \"build-git\"\nversion = \"0.1.0\"\nsource = \"git+https://evil.example/build.git#deadbeef\"\n",
        ),
    ];
    for (scope, pkg, toml_src, lock_src) in dev_d04_cases {
        let fd = e.check_files(&[("Cargo.toml", toml_src), ("Cargo.lock", lock_src)], 1);
        let hit = find_finding(&fd, "D04", pkg);
        assert_eq!(hit["scope"], scope, "D04 scope for {pkg}: {hit:?}");
        assert_eq!(hit["severity"], "high", "D04 severity for {pkg}: {hit:?}");
        assert_eq!(hit["status"], "blocking", "D04 status for {pkg}: {hit:?}");
    }
}

// Guards pyproject.toml build-system, PEP 508, uv, poetry D04 detection, staged checks, and lockfile PEP 503 dedup.
#[test]
fn pyproject_build_system_custom_indexes_uv_poetry_sources_and_lock_dedup() {
    let e = Env::new("pyproject-d04-cache");

    // 1. Standard [build-system].requires alone emits 0 D03/D04 without lockfile.
    let f_clean = e.check_file(
        "pyproject.toml",
        "[build-system]\nrequires = [\"hatchling>=1.21\"]\nbuild-backend = \"hatchling.build\"\n[project]\nname = \"pkg\"\nversion = \"0.1.0\"\n",
        0,
    );
    assert!(
        f_clean.is_empty(),
        "standard build-system must be clean: {f_clean:?}"
    );

    // 2. Direct-URL/VCS [build-system], PEP 508 sections, [tool.uv] indexes/find-links/sources + uv.lock PEP 503 dedup.
    let uv_pyproject = r#"[build-system]
requires = [
  "hatchling",
  "evil-build @ https://evil.example/evil-build-1.0.whl; python_version >= '3.10'",
  "git+https://evil.example/vcs-build.git"
]

[project]
name = "app"
version = "0.1.0"
dependencies = [
  "My_Pkg @ git+https://evil.example/my-pkg.git",
  "local-file @ file:///opt/local/pkg",
  "uv-idx-pkg",
  "uv-canon-pkg",
  "uv-arr-pkg",
  "uv-local-pkg",
  "uv-ws-pkg"
]

[project.optional-dependencies]
extra = ["opt-url @ https://evil.example/opt.whl"]

[dependency-groups]
dev = [
  { include-group = "lint" },
  "dev-url @ https://evil.example/dev.whl",
  "Dev_Src"
]
lint = ["ruff"]

[tool.uv]
dev-dependencies = ["uv-dev-url @ git+https://evil.example/uv-dev.git"]
constraint-dependencies = ["con-url @ https://evil.example/con.whl"]
override-dependencies = ["ovr-url @ https://evil.example/ovr.whl"]
build-constraint-dependencies = ["bcon-url @ https://evil.example/bcon.whl"]
index-url = "https://corp.example/simple"
extra-index-url = ["https://pypi.org/simple/", "https://extra.example/simple"]
find-links = ["./wheels", "https://links.example/wheels/"]

[tool.uv.pip]
index-url = "https://pipcfg.example/simple"

[tool.uv.extra-build-dependencies]
some-pkg = ["eb-str @ git+https://evil.example/eb-str.git", { requirement = "eb-tbl @ https://evil.example/eb-tbl.whl", match-runtime = false }]

[[tool.uv.index]]
name = "official"
url = "https://pypi.org/simple/"

[[tool.uv.index]]
name = "private"
url = "https://priv.example/simple"

[tool.uv.sources]
uv-idx-pkg = { index = "private" }
uv-canon-pkg = { index = "official" }
uv-arr-pkg = [
  { path = "../local-only", marker = "sys_platform == 'linux'" },
  { url = "https://evil.example/arr.whl", marker = "sys_platform == 'win32'" }
]
uv-local-pkg = { path = "../local-dep" }
uv-ws-pkg = { workspace = true }
Dev_Src = { git = "https://evil.example/dev-src.git" }
"#;
    let uv_lock = r#"version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "my-pkg" }]

[package.dev-dependencies]
dev = [{ name = "dev-src" }]

[[package]]
name = "my-pkg"
version = "0.1.0"
source = { git = "https://evil.example/my-pkg.git" }

[[package]]
name = "dev-src"
version = "0.1.0"
source = { git = "https://evil.example/dev-src.git" }
"#;
    let f_uv = e.check_files(&[("pyproject.toml", uv_pyproject), ("uv.lock", uv_lock)], 1);
    assert!(
        f_uv.iter().all(|x| x["rule"] != "D03"),
        "unexpected D03 with uv.lock: {f_uv:?}"
    );
    for (pkg, scope) in [
        ("evil-build", "build"),
        ("git+https://evil.example/vcs-build.git", "build"),
        ("bcon-url", "build"),
        ("eb-str", "build"),
        ("eb-tbl", "build"),
        ("opt-url", "runtime"),
        ("con-url", "runtime"),
        ("ovr-url", "runtime"),
        ("dev-url", "dev"),
        ("uv-dev-url", "dev"),
        ("https://corp.example/simple", "runtime"),
        ("https://extra.example/simple", "runtime"),
        ("https://links.example/wheels/", "runtime"),
        ("https://pipcfg.example/simple", "runtime"),
        ("https://priv.example/simple", "runtime"),
        ("uv-idx-pkg", "runtime"),
        ("uv-arr-pkg", "runtime"),
        ("my-pkg", "runtime"),
        ("dev-src", "dev"),
    ] {
        let hit = find_finding(&f_uv, "D04", pkg);
        assert_eq!(hit["scope"], scope, "scope mismatch for {pkg}: {hit:?}");
        assert_eq!(hit["severity"], "high", "severity for {pkg}: {hit:?}");
        assert_eq!(hit["status"], "blocking", "status for {pkg}: {hit:?}");
    }
    // PEP 503 1:1 dedup against uv.lock: My_Pkg -> my-pkg (runtime) and Dev_Src -> dev-src (dev) each appear once.
    for norm in ["my-pkg", "dev-src"] {
        let count = f_uv
            .iter()
            .filter(|x| {
                x["rule"] == "D04"
                    && x["package"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .replace('_', "-")
                        == norm
            })
            .count();
        assert_eq!(count, 1, "expected 1 deduped D04 for {norm}: {f_uv:?}");
    }
    for clean_pkg in [
        "hatchling",
        "local-file",
        "uv-canon-pkg",
        "uv-local-pkg",
        "uv-ws-pkg",
        "./wheels",
        "https://pypi.org/simple/",
    ] {
        assert!(
            f_uv.iter().all(|x| x["package"] != clean_pkg),
            "unexpected finding for {clean_pkg}: {f_uv:?}"
        );
    }

    // 3. [tool.poetry] sources/deps/groups + poetry.lock PEP 503 dedup.
    let poetry_pyproject = r#"[tool.poetry]
name = "demo"
version = "0.1.0"

[[tool.poetry.source]]
name = "PyPI"
priority = "primary"

[[tool.poetry.source]]
name = "corp"
url = "https://corp.example/simple"

[tool.poetry.dependencies]
python = "^3.11"
Corp_Pkg = { version = "^1.0", source = "corp" }
local-pkg = { path = "../local" }
pypi-pkg = { version = "^1.0", source = "PyPI" }
multi-pkg = [
  { path = "../local-alt", markers = "sys_platform == 'linux'" },
  { url = "https://evil.example/multi.whl", markers = "sys_platform == 'win32'" }
]

[tool.poetry.dev-dependencies]
legacy-dev-git = { git = "https://evil.example/legacy-dev.git" }

[tool.poetry.group.main.dependencies]
main-url = { url = "https://evil.example/main.whl" }

[tool.poetry.group.test.dependencies]
test-src = { version = "^1.0", source = "corp" }
"#;
    let poetry_lock = r#"[[package]]
name = "corp-pkg"
version = "1.0.0"
groups = ["main"]

[package.source]
type = "legacy"
url = "https://corp.example/simple"

[metadata]
lock-version = "2.0"
"#;
    let f_poetry = e.check_files(
        &[
            ("pyproject.toml", poetry_pyproject),
            ("poetry.lock", poetry_lock),
        ],
        1,
    );
    for (pkg, scope) in [
        ("https://corp.example/simple", "runtime"),
        ("corp-pkg", "runtime"),
        ("multi-pkg", "runtime"),
        ("main-url", "runtime"),
        ("legacy-dev-git", "dev"),
        ("test-src", "dev"),
    ] {
        let hit = find_finding(&f_poetry, "D04", pkg);
        assert_eq!(hit["scope"], scope, "poetry scope for {pkg}: {hit:?}");
        assert_eq!(
            hit["status"], "blocking",
            "poetry status for {pkg}: {hit:?}"
        );
    }
    let corp_count = f_poetry
        .iter()
        .filter(|x| {
            x["rule"] == "D04"
                && x["package"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .replace('_', "-")
                    == "corp-pkg"
        })
        .count();
    assert_eq!(
        corp_count, 1,
        "expected 1 deduped D04 for corp-pkg: {f_poetry:?}"
    );
    for clean_pkg in ["python", "local-pkg", "pypi-pkg"] {
        assert!(
            f_poetry.iter().all(|x| x["package"] != clean_pkg),
            "unexpected poetry finding for {clean_pkg}: {f_poetry:?}"
        );
    }

    // 4. --staged pyproject.toml-only D04 check.
    let staged_repo = make_repo("py-staged", &[("README.md", "hi\n")]);
    write_repo_file(
        staged_repo.path(),
        "pyproject.toml",
        "[build-system]\nrequires = [\"staged-build @ https://evil.example/sb.whl\"]\n",
    );
    git(staged_repo.path(), &["add", "pyproject.toml"]);
    let f_staged =
        first_repo_findings(&e.run(&["check", staged_repo.s(), "--staged", "--json"], 1));
    let sb = find_finding(&f_staged, "D04", "staged-build");
    assert_eq!(sb["scope"], "build");
    assert_eq!(sb["status"], "blocking");
}

// Guards pip option tokenization against POSIX escapes and empty quoted values that pip's shlex resolves but a naive splitter misreads.
#[test]
fn pip_requirements_shlex_escaped_options_cannot_hide_sources() {
    let e = Env::new("pip-shlex-cache");
    for (line, source) in [
        (
            r"--index\-url https://evil.example/simple",
            "https://evil.example/simple",
        ),
        (
            r"--extra-index\-url=https://evil.example/simple",
            "https://evil.example/simple",
        ),
        (
            r"-\f https://evil.example/links",
            "https://evil.example/links",
        ),
        (
            r"-\r https://evil.example/r.txt",
            "https://evil.example/r.txt",
        ),
        (
            r"--constr\aint https://evil.example/c.txt",
            "https://evil.example/c.txt",
        ),
        (
            r#"--index-url "https://evil.example/a\"b""#,
            r#"https://evil.example/a"b"#,
        ),
        (
            r"--pre \-e git+https://evil.example/x.git#egg=x",
            "git+https://evil.example/x.git#egg=x",
        ),
        (
            "-f '' -e git+https://evil.example/x.git#egg=x",
            "git+https://evil.example/x.git#egg=x",
        ),
    ] {
        let f = e.check_file("requirements.txt", &format!("{line}\n"), 1);
        assert_d04_packages(&f, &[source]);
    }

    // An include must resolve to the exact file pip opens, not to a covered look-alike.
    for include in [
        "--trusted-host -e -r other.txt",
        "--global-opt -f -r other.txt",
        "-C -i -r other.txt",
        "-r requirements-dev.txt\u{a0}x",
        "-r=requirements-dev.txt",
        "-r ' requirements-dev.txt'",
    ] {
        let f = e.check_files(
            &[
                ("requirements.txt", &format!("{include}\n")),
                ("requirements-dev.txt", ""),
            ],
            1,
        );
        assert_d03_at(&f, "unparseable-lockfile", "requirements.txt");
    }

    e.clean_cases(
        "requirements.txt",
        &[
            "--index\\-url https://pypi.org/simple\n",
            "--find-links 'wheels \\--index-url=other'\n",
        ],
    );
}

// Guards alias authorization: a workspace that exists only inside a JS lockfile cannot vouch for a package substitution.
#[test]
fn js_lockfile_only_workspaces_cannot_authorize_aliases() {
    let e = Env::new("js-ghost-ws-cache");
    let manifest = r#"{"name":"app","dependencies":{"lodash":"^4.17.21"}}"#;
    let npm = r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4.17.21"}},"packages/ghost":{"dependencies":{"lodash":"npm:swapped@4.17.21"}},"node_modules/lodash":{"name":"swapped","version":"4.17.21","resolved":"https://registry.npmjs.org/swapped/-/swapped-4.17.21.tgz"}}}"#;
    let pnpm = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: swapped@4.17.21\n  packages/ghost:\n    dependencies:\n      lodash:\n        specifier: npm:swapped@4.17.21\n        version: swapped@4.17.21\npackages:\n  swapped@4.17.21:\n    resolution: {integrity: sha512-aaa}\n";
    let bun = r#"{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"lodash":"^4.17.21"}},"packages/ghost":{"dependencies":{"lodash":"npm:swapped@4.17.21"}}},"packages":{"lodash":["swapped@4.17.21","",{}]}}"#;
    let berry = "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  dependencies:\n    lodash: \"npm:^4.17.21\"\n\n\"ghost@workspace:packages/ghost\":\n  version: 0.0.0-use.local\n  resolution: \"ghost@workspace:packages/ghost\"\n  dependencies:\n    lodash: \"npm:swapped@4.17.21\"\n\n\"lodash@npm:swapped@4.17.21\":\n  version: 4.17.21\n  resolution: \"swapped@npm:4.17.21\"\n";
    let member = r#"{"name":"ghost","dependencies":{"lodash":"npm:swapped@4.17.21"}}"#;

    for (lock_name, lock) in [
        ("package-lock.json", npm),
        ("pnpm-lock.yaml", pnpm),
        ("bun.lock", bun),
        ("yarn.lock", berry),
    ] {
        let forged = make_repo("ghost", &[("package.json", manifest), (lock_name, lock)]);
        assert_d04_packages(&e.check(forged.path(), 1), &["swapped"]);
        write_repo_file(forged.path(), lock_name, &format!("{lock}\n"));
        git(forged.path(), &["add", "-A"]);
        assert_d04_packages(&e.staged(forged.path(), false, 1), &["swapped"]);

        // The same alias is legitimate once a tracked member manifest declares it, or when no manifest exists to contradict it.
        e.check_clean_files(&[
            ("package.json", manifest),
            ("packages/ghost/package.json", member),
            (lock_name, lock),
        ]);
        e.check_clean_files(&[(lock_name, lock)]);
    }
}

// Guards YAML lockfiles against forms that package managers load but a partial reader would skip or misplace.
#[test]
fn yaml_lockfiles_read_nested_sources_or_fail_closed() {
    let e = Env::new("yaml-lock-cache");
    let manifest = (
        "package.json",
        r#"{"name":"app","dependencies":{"foo":"^1.0.0"}}"#,
    );
    for (pkg, lock) in [
        (
            "foo",
            "lockfileVersion: '9.0'\npackages:\n    foo@1.0.0:\n        resolution: {tarball: https://evil.example/x.tgz}\n",
        ),
        (
            "foo",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: {resolution: {integrity: 'it''s',\n    tarball: https://evil.example/x.tgz}}\n",
        ),
        (
            "foo",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    ? resolution\n    : {\"tar\\u0062all\": https://evil.example/x.tgz}\n",
        ),
        (
            "foo",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution:\n      tarball: https://evil.example/x.tgz\n      x:\n        tarball: file:a.tgz\n",
        ),
        (
            "foo",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution:\n      tarball: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n        - /../../../../evil/-/evil-1.0.0.tgz\n",
        ),
        (
            "evil",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n      dependencies:\n          foo:\n              version: \"\\x65vil@1.0.0\"\n",
        ),
    ] {
        assert_d04(
            &e.check_files(&[manifest, ("pnpm-lock.yaml", lock)], 1),
            pkg,
        );
    }

    let nested = format!(
        "lockfileVersion: '9.0'\nx: {}{}\n",
        "[".repeat(200),
        "]".repeat(200)
    );
    e.unparseable(
        "pnpm-lock.yaml",
        &[manifest],
        &[
            // A runtime variant and a binary resolution outside a runtime, whose downloads have no source check.
            "lockfileVersion: '9.0'\npackages:\n  node@runtime:24.0.0:\n    resolution:\n      type: variations\n      variants:\n        - resolution: {tarball: https://evil.example/x.tgz}\n",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {type: binary, url: https://evil.example/x.tgz}\n",
            // Merge keys, anchors, aliases, tags, duplicate keys, wrong types and nesting past the depth limit.
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    <<: {resolution: {tarball: https://evil.example/x.tgz}}\n",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: &r {integrity: sha512-a}\n",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo: {version: *v}\n",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo: {version: !!str evil@1.0.0}\n",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {tarball: https://evil.example/x.tgz}\n    resolution: {integrity: sha512-a}\n",
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: [{tarball: https://evil.example/x.tgz}]\n",
            // A key that JavaScript loaders turn into inherited fields.
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    __proto__: {resolution: {tarball: https://evil.example/x.tgz}}\n",
            // A source on the snapshot entry, which pnpm merges into the package.
            "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: {}\nsnapshots:\n  foo@1.0.0:\n    resolution: {tarball: https://evil.example/x.tgz}\n",
            "lockfileVersion: '9.0'\nsnapshots:\n  foo@1.0.0:\n    name: evil\n",
            &nested,
        ],
    );
    let berry = "__metadata:\n  version: 8\n\n\"foo@npm:^1.0.0\":\n  version: 1.0.0\n";
    e.unparseable(
        "yarn.lock",
        &[manifest],
        &[
            &format!("{berry}  x: {{a: b,#}}\n__metadata:\n  , c: d}}\n  resolution: \"foo@https://evil.example/x.tgz\"\n"),
            &format!("{berry}  resolution: \"foo@https://evil.example/x.tgz\"\n  resolution: \"foo@npm:1.0.0\"\n"),
        ],
    );

    e.check_clean_files(&[
        manifest,
        (
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\ncatalogs:\n  default:\n    foo:\n      specifier: ^1.0.0\n      version: 1.0.0\n\nimporters:\n\n  .:\n    dependencies:\n      foo:\n        specifier: ^1.0.0\n        version: 1.0.0(bar@2.0.0)\n    dependenciesMeta:\n      foo:\n        injected: true\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: sha512-aaa}\n    engines: {node: '>=18'}\n    cpu: [x64]\n    deprecated: \"Use \\\"bar\\\" instead\"\n    hasBin: true\n    peerDependencies:\n      bar: '*'\n    peerDependenciesMeta:\n      bar:\n        optional: true\n    bundledDependencies:\n      - baz\n\n  bar@2.0.0:\n    resolution: {integrity: sha512-bbb}\n    engines: {yarn: 1.x || \"2\"}\n    deprecated: |-\n      Use baz instead: it's maintained\n\n        - {see the docs\n\n  node@runtime:24.0.0:\n    hasBin: true\n    resolution:\n      type: variations\n      variants:\n        - resolution:\n            archive: tarball\n            integrity: sha256-ccc\n            type: binary\n            url: https://nodejs.org/download/release/v24.0.0/node-v24.0.0-linux-x64.tar.gz\n          targets:\n            - cpu: x64\n              os: linux\n    version: 24.0.0\n\nsnapshots:\n\n  foo@1.0.0(bar@2.0.0):\n    dependencies:\n      bar: 2.0.0\n    transitivePeerDependencies:\n      - supports-color\n\n  bar@2.0.0: {}\n",
        ),
    ]);
    e.check_clean_files(&[
        manifest,
        (
            "yarn.lock",
            "__metadata:\n  version: 8\n\n? \"foo@npm:^1.0.0, foo@npm:^1.0.1\"\n: version: 1.0.0\n  resolution: \"foo@npm:1.0.0\"\n",
        ),
    ]);
}
