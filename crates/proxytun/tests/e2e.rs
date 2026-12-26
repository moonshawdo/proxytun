//! End-to-end tests: run the real `proxytun` binary (real namespaces, real TUN
//! device) around real programs and watch what a mock proxy receives.
//!
//! The decisive assertion everywhere is the one the whole tool exists for: the
//! proxy must see a DOMAIN, not the fake IP.
//!
//! Tests skip (loudly) when the host cannot create the namespace or a helper
//! program (curl, python3, dig) is missing.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_proxytun");
const BODY: &str = "hello-from-origin";

// ------------------------------------------------------------- fixtures --

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// SOCKS5 ATYP (1 = IPv4, 3 = domain), or 0 for an HTTP CONNECT.
    atyp: u8,
    host: String,
    port: u16,
}

struct Mock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mock {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    fn hosts(&self) -> Vec<String> {
        let mut v: Vec<String> = self.seen().into_iter().map(|s| s.host).collect();
        v.sort();
        v
    }
}

/// `*.test` domains and the documentation address 203.0.113.9 lead to the
/// local origin server; anything else is refused by the mock proxies.
fn mappable(host: &str) -> bool {
    host.ends_with(".test") || host == "203.0.113.9"
}

fn start_mock(origin_port: u16, http: bool) -> Mock {
    start_mock_on("127.0.0.1:0", origin_port, http)
}

fn start_mock_on(bind: &str, origin_port: u16, http: bool) -> Mock {
    let l = TcpListener::bind(bind).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(c) = c else { continue };
            let seen = seen2.clone();
            std::thread::spawn(move || {
                let _ = if http {
                    serve_connect(c, origin_port, seen)
                } else {
                    serve_socks(c, origin_port, seen)
                };
            });
        }
    });
    Mock { addr, seen }
}

/// A SOCKS5 proxy that records requests.
fn start_mock_proxy(origin_port: u16) -> Mock {
    start_mock(origin_port, false)
}

fn serve_socks(mut c: TcpStream, origin_port: u16, seen: Arc<Mutex<Vec<Seen>>>) -> std::io::Result<()> {
    let mut b = [0u8; 262];
    let n = c.read(&mut b)?;
    if n < 3 {
        return Ok(());
    }
    c.write_all(&[5, 0])?;
    let mut h = [0u8; 4];
    c.read_exact(&mut h)?;
    let (host, atyp) = match h[3] {
        3 => {
            let mut l = [0u8; 1];
            c.read_exact(&mut l)?;
            let mut d = vec![0u8; l[0] as usize];
            c.read_exact(&mut d)?;
            (String::from_utf8_lossy(&d).into_owned(), 3)
        }
        1 => {
            let mut d = [0u8; 4];
            c.read_exact(&mut d)?;
            (Ipv4Addr::from(d).to_string(), 1)
        }
        a => (format!("atyp{a}"), a),
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p)?;
    let port = u16::from_be_bytes(p);
    seen.lock().unwrap().push(Seen {
        atyp,
        host: host.clone(),
        port,
    });
    if !mappable(&host) {
        c.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    }
    let Ok(up) = TcpStream::connect(("127.0.0.1", origin_port)) else {
        c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    };
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    bridge(c, up);
    Ok(())
}

/// An HTTP proxy that only does CONNECT and records `host:port`.
fn serve_connect(mut c: TcpStream, origin_port: u16, seen: Arc<Mutex<Vec<Seen>>>) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if c.read(&mut b)? == 0 {
            return Ok(());
        }
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let authority = head.split_whitespace().nth(1).unwrap_or_default().to_string();
    let (host, port) = authority.rsplit_once(':').unwrap_or((&authority, "0"));
    seen.lock().unwrap().push(Seen {
        atyp: 0,
        host: host.to_string(),
        port: port.parse().unwrap_or(0),
    });
    if !mappable(host) {
        c.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")?;
        return Ok(());
    }
    let up = TcpStream::connect(("127.0.0.1", origin_port))?;
    c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    bridge(c, up);
    Ok(())
}

fn bridge(a: TcpStream, b: TcpStream) {
    let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(std::net::Shutdown::Write);
    });
    let (mut a, mut b) = (a, b);
    let _ = std::io::copy(&mut b, &mut a);
    let _ = a.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn read_head(c: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if c.read(&mut b).ok()? == 0 {
            return None;
        }
        buf.push(b[0]);
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Minimal HTTP/1.0 origin on `bind`: `GET /big/<n>` returns n pattern bytes,
/// `POST` returns a checksum of the body, anything else returns BODY.
fn start_origin_on(bind: &str) -> u16 {
    let l = TcpListener::bind(bind).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            std::thread::spawn(move || {
                let Some(head) = read_head(&mut c) else { return };
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                if head.starts_with("POST") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().to_string())
                        })
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    if c.read_exact(&mut body).is_err() {
                        return;
                    }
                    let sum = checksum(&body);
                    let _ = write!(
                        c,
                        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{sum}",
                        sum.to_string().len()
                    );
                } else if let Some(n) = path.strip_prefix("/big/").and_then(|n| n.parse::<usize>().ok()) {
                    let _ = write!(c, "HTTP/1.0 200 OK\r\nContent-Length: {n}\r\n\r\n");
                    let _ = c.write_all(&pattern(n));
                } else {
                    let _ = write!(c, "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{BODY}", BODY.len());
                }
            });
        }
    });
    port
}

fn start_origin() -> u16 {
    start_origin_on("127.0.0.1:0")
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// Order-sensitive, so a reordered or duplicated chunk is caught too.
fn checksum(b: &[u8]) -> u64 {
    b.iter()
        .fold(0u64, |h, &x| h.wrapping_mul(1_000_003).wrapping_add(x as u64))
}

fn have(cmd: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {cmd}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Skip when the host cannot create proxytun's namespace at all.
fn namespaces_work() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let out = Command::new(BIN)
            .args(["--proxy", "socks5://127.0.0.1:1", "--", "true"])
            .env("PROXYTUN_LOG", "error")
            .output()
            .expect("run proxytun");
        if !out.status.success() {
            eprintln!(
                "SKIP: proxytun cannot set up its namespace on this host; end-to-end tests cannot run: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        out.status.success()
    })
}

macro_rules! require {
    ($($tool:expr),*) => {{
        if !namespaces_work() { return; }
        $( if !have($tool) { eprintln!("SKIP: {} not installed", $tool); return; } )*
    }};
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Prefix of the directories the tests make in $TMPDIR, followed by our pid.
const TMP_PREFIX: &str = "proxytun-test-";

/// A directory of our own for one test, created by us (0700), never one
/// someone else made first under the name: we write scripts there and run
/// them. Leftovers of earlier runs are removed first, as far as we may.
fn tmp_dir(name: &str) -> PathBuf {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    static MADE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static SWEPT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    SWEPT.get_or_init(sweep_old_tmp_dirs);
    let d = std::env::temp_dir().join(format!("{TMP_PREFIX}{}-{name}", std::process::id()));
    let mut made = MADE.lock().unwrap_or_else(|e| e.into_inner());
    if made.contains(&d) {
        return d; // asked for again this run (a helper's own directory)
    }
    let create = || std::fs::DirBuilder::new().mode(0o700).create(&d);
    match create() {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Not made this run: an earlier one's that had our pid, with
            // its leftovers (markers a test looks for). Ours to remove, not
            // to reuse; someone else's is an attack.
            let m = std::fs::symlink_metadata(&d).unwrap();
            assert!(
                m.is_dir() && m.uid() == unsafe { libc::geteuid() },
                "{} was not made by us",
                d.display()
            );
            let _ = std::fs::remove_dir_all(&d);
            create().unwrap_or_else(|e| panic!("create {} again: {e}", d.display()));
        }
        Err(e) => panic!("create {}: {e}", d.display()),
    }
    made.push(d.clone());
    d
}

#[test]
fn a_test_directory_left_by_an_earlier_run_with_our_pid_starts_empty() {
    // What a run that had our pid left behind (its markers would mislead
    // the test that uses the name now).
    let name = "stale-check";
    let d = std::env::temp_dir().join(format!("{TMP_PREFIX}{}-{name}", std::process::id()));
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("ran"), "").unwrap();
    assert_eq!(tmp_dir(name), d);
    assert!(!d.join("ran").exists(), "an earlier run's marker");
    std::fs::write(d.join("ours"), "").unwrap();
    assert!(tmp_dir(name).join("ours").exists(), "made this run: kept");
}

/// Remove what earlier test runs (ours, their process gone) left in
/// $TMPDIR. Best effort: the CentOS 7 simulation leaves files of other uids
/// in directories we cannot empty.
fn sweep_old_tmp_dirs() {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(TMP_PREFIX))
            .and_then(|rest| rest.split('-').next())
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        let ours = e
            .path()
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == unsafe { libc::geteuid() });
        if ours && pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Write a config pointing at `proxy`, with `top` (top-level keys) and `rules`.
fn write_cfg_kind(dir: &Path, kind: &str, proxy: SocketAddr, top: &str, rules: &str) -> PathBuf {
    let p = dir.join("cfg.toml");
    std::fs::write(
        &p,
        format!(
            "{top}\n[[proxies]]\nname=\"mock\"\ntype=\"{kind}\"\naddr=\"{proxy}\"\n\
             [[groups]]\nname=\"default\"\nmembers=[\"mock\"]\n{rules}\n"
        ),
    )
    .unwrap();
    p
}

fn write_cfg(dir: &Path, proxy: SocketAddr, top: &str, rules: &str) -> PathBuf {
    write_cfg_kind(dir, "socks5", proxy, top, rules)
}

fn run(cfg: &Path, extra: &[&str], argv: &[&str], env: &[(&str, &str)]) -> Out {
    let mut cmd = Command::new(BIN);
    cmd.arg("-c").arg(cfg).args(extra).arg("--").args(argv);
    run_cmd(cmd, env)
}

/// Run `cmd` (proxytun, or something that starts it) with a clean proxy
/// environment plus `env`, and capture everything.
fn run_cmd(mut cmd: Command, env: &[(&str, &str)]) -> Out {
    for k in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
        "PROXYTUN_PROXY",
    ] {
        cmd.env_remove(k);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.env("PROXYTUN_LOG", "debug");
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    // A process group of its own: on a timeout, all it started goes with it.
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn().expect("spawn proxytun");
    let (tx, rx) = std::sync::mpsc::channel();
    let pipes: [(usize, Box<dyn Read + Send>); 2] = [
        (0, Box::new(child.stdout.take().unwrap())),
        (1, Box::new(child.stderr.take().unwrap())),
    ];
    for (i, mut pipe) in pipes {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = pipe.read_to_string(&mut s);
            let _ = tx.send((i, s));
        });
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let code = loop {
        if let Some(st) = child.try_wait().unwrap() {
            // Killed by a signal: minus its number, as Python has it.
            break st
                .code()
                .unwrap_or_else(|| -std::os::unix::process::ExitStatusExt::signal(&st).unwrap_or(1));
        }
        if Instant::now() > deadline {
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.wait();
            break -999;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // Until both pipes close. Something that left the group (a session of
    // its own) may still hold them: not for ever.
    let mut got = [String::new(), String::new()];
    let until = Instant::now() + Duration::from_secs(if code == -999 { 2 } else { 60 });
    for _ in 0..2 {
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok((i, s)) => got[i] = s,
            Err(_) => break,
        }
    }
    let [stdout, stderr] = got;
    Out { code, stdout, stderr }
}

impl Out {
    fn dump(&self) -> String {
        format!(
            "exit={}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

/// An address that refuses connections and cannot be grabbed by a parallel test:
/// bound but not listening (binding a listener and dropping it races).
fn refused_addr() -> (std::os::fd::OwnedFd, SocketAddr) {
    use std::os::fd::FromRawFd;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0);
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        assert_eq!(libc::bind(fd, &sa as *const _ as *const libc::sockaddr, len), 0);
        let mut out: libc::sockaddr_in = std::mem::zeroed();
        let mut olen = len;
        assert_eq!(
            libc::getsockname(fd, &mut out as *mut _ as *mut libc::sockaddr, &mut olen),
            0
        );
        (
            std::os::fd::OwnedFd::from_raw_fd(fd),
            SocketAddr::from(([127, 0, 0, 1], u16::from_be(out.sin_port))),
        )
    }
}

/// This host's address on its outward interface (not loopback), if any.
fn host_ip() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?; // no packet is sent
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

// ---------------------------------------------------------------- tests --

#[test]
fn curl_a_domain_reaches_the_proxy_as_a_domain() {
    require!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("domain");
    // No sniffing: the domain must come from the fake-IP mapping alone, not
    // from the Host header.
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let out = run(
        &cfg,
        &[],
        &["curl", "-sS", "--max-time", "20", "http://site.test/"],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(out.stdout, BODY, "{}", out.dump());
    assert_eq!(
        mock.seen(),
        [Seen {
            atyp: 3,
            host: "site.test".into(),
            port: 80
        }],
        "the proxy must get the DOMAIN, not the fake IP\n{}",
        out.dump()
    );
    // Every line about the connection names it, with the recovered target.
    assert!(
        out.stderr.contains(r#"conn{id=1 target=Domain("site.test", 80)}"#),
        "{}",
        out.dump()
    );
}

#[test]
fn an_http_proxy_gets_connect_with_the_domain() {
    require!("curl");
    let origin = start_origin();
    let mock = start_mock(origin, true);
    let dir = tmp_dir("http-connect");
    let cfg = write_cfg_kind(&dir, "http", mock.addr, "", "");
    let out = run(
        &cfg,
        &[],
        &["curl", "-sS", "--max-time", "20", "http://web.test:8080/"],
        &[],
    );
    assert_eq!(out.stdout, BODY, "{}", out.dump());
    assert_eq!(
        mock.seen(),
        [Seen {
            atyp: 0,
            host: "web.test".into(),
            port: 8080
        }],
        "{}",
        out.dump()
    );
}

#[test]
fn literal_ip_is_sent_as_ip() {
    require!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("literal");
    let cfg = write_cfg(&dir, mock.addr, "", "");
    let out = run(
        &cfg,
        &[],
        &["curl", "-sS", "--max-time", "20", "http://203.0.113.9/"],
        &[],
    );
    assert_eq!(out.stdout, BODY, "{}", out.dump());
    assert_eq!(
        mock.seen(),
        [Seen {
            atyp: 1,
            host: "203.0.113.9".into(),
            port: 80
        }]
    );
}

#[test]
fn the_whole_process_tree_is_captured_and_waited_for() {
    require!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("tree");
    let cfg = write_cfg(&dir, mock.addr, "", "");
    // A grandchild that outlives the program still runs inside, and proxytun
    // waits for it.
    let script = "curl -s http://a.test/ >/dev/null; (sleep 1; curl -s http://b.test/ >/dev/null) & exit 0";
    let out = run(&cfg, &[], &["sh", "-c", script], &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(mock.hosts(), ["a.test", "b.test"], "{}", out.dump());
}

#[test]
fn the_exit_code_survives_a_caller_that_ignores_sigchld() {
    require!("python3");
    let dir = tmp_dir("sigchld-ignored");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // SIG_IGN survives exec: the kernel would reap proxytun's children unasked
    // and the program's status would be lost. The program itself still gets
    // the caller's setting.
    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(
        "import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); \
         os.execv(sys.argv[1], sys.argv[1:])",
    );
    cmd.args([BIN, "-c", cfg.to_str().unwrap(), "--", "python3", "-c"])
        .arg("import signal, sys; print(signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN); sys.exit(7)");
    let out = run_cmd(cmd, &[]);
    assert_eq!(out.code, 7, "{}", out.dump());
    assert_eq!(out.stdout, "True\n", "{}", out.dump());
}

#[test]
fn host_mounts_made_later_reach_the_program_and_ours_never_leave() {
    require!("unshare", "mount");
    let dir = tmp_dir("propagation");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    std::fs::create_dir_all(dir.join("m")).unwrap();
    // A host (root, with shared mounts) where a share is mounted after
    // proxytun started (autofs, a USB disk): the program must see it; and
    // the resolv.conf proxytun mounts for the program must stay inside.
    let script = r#"
        mount -t tmpfs none "$D/m" && mount --make-shared "$D/m"
        "$BIN" -c "$D/cfg.toml" -- sh -c '
            touch "$D/ready"; while [ ! -e "$D/go" ]; do sleep 0.05; done; cat "$D/m/sub/file"
            grep nameserver /etc/resolv.conf' &
        until [ -e "$D/ready" ]; do sleep 0.05; done
        mkdir "$D/m/sub" && mount -t tmpfs none "$D/m/sub" && echo late-mount > "$D/m/sub/file"
        echo "nameserver 127.0.0.53" > "$D/host-resolv" && mount --bind "$D/host-resolv" /etc/resolv.conf
        touch "$D/go"; wait $!; echo "code $?"
        grep -c 198.19.255.53 /etc/resolv.conf"#;
    let mut cmd = Command::new("unshare");
    cmd.args(["-Urm", "--propagation", "shared", "sh", "-c", script]);
    let out = run_cmd(cmd, &[("BIN", BIN), ("D", dir.to_str().unwrap())]);
    let lines: Vec<&str> = out.stdout.lines().collect();
    // A host tool binding its own resolv.conf meanwhile (a VPN script) does
    // not cover ours: since Linux 4.11 a propagated mount goes underneath.
    assert_eq!(
        lines,
        ["late-mount", "nameserver 198.19.255.53", "code 0", "0"],
        "{}",
        out.dump()
    );
}

#[test]
fn as_a_pid_namespaces_init_or_a_subreaper_proxytun_still_ends_with_the_program() {
    require!("unshare", "python3");
    let dir = tmp_dir("init");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // In a container without an init (`docker run` without --init), and
    // under a wrapper that made itself a subreaper: orphans, our signal
    // witness among them, come to us, and we wait for all of them.
    let mut cmd = Command::new("unshare");
    cmd.args([
        "-Urpf",
        "--mount-proc",
        BIN,
        "-c",
        cfg.to_str().unwrap(),
        "--",
        "sh",
        "-c",
        "exit 7",
    ]);
    let out = run_cmd(cmd, &[]);
    assert_eq!(out.code, 7, "{}", out.dump());
    let mut cmd = Command::new("python3");
    cmd.args([
        "-c",
        "import ctypes, os, sys; ctypes.CDLL(None).prctl(36, 1, 0, 0, 0); os.execv(sys.argv[1], sys.argv[1:])",
        BIN,
        "-c",
        cfg.to_str().unwrap(),
        "--",
        "sh",
        "-c",
        "exit 7",
    ]);
    let out = run_cmd(cmd, &[]);
    assert_eq!(out.code, 7, "{}", out.dump());
}

/// Runs argv[3:] (proxytun and its arguments) with stderr on a pipe that,
/// as argv[2] says, nobody reads ("stalled") or nobody has open ("gone").
const PY_STDERR: &str = r#"
import fcntl, os, subprocess, sys
mode, argv = sys.argv[1], sys.argv[2:]
r, w = os.pipe()
fcntl.fcntl(w, 1031, 4096)  # F_SETPIPE_SZ: one page, full after a few lines
if mode == "gone":
    os.close(r)
p = subprocess.Popen(argv, stderr=w, stdout=subprocess.PIPE)
os.close(w)
try:
    out, _ = p.communicate(timeout=40)
    print("rc", p.returncode)
    sys.stdout.write(out.decode())
except subprocess.TimeoutExpired:
    p.kill()
    print("rc timeout")
"#;

#[test]
fn a_stalled_or_vanished_stderr_stops_neither_the_program_nor_proxytun() {
    require!("python3", "curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("stderr");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    std::fs::write(dir.join("stderr.py"), PY_STDERR).unwrap();
    // Each connection logs a dozen lines at trace level: a pipe nobody reads
    // is full after a few connections, and a terminal on Ctrl+S, or a reader gone
    // (`2>&1 | head`, a closed ssh session), are no different for us.
    let prog = "for i in $(seq 40); do curl -s --max-time 5 http://log.test/ || echo fail; echo; done; exit 7";
    for mode in ["stalled", "gone"] {
        let mut cmd = Command::new("python3");
        cmd.arg(dir.join("stderr.py"))
            .arg(mode)
            .args([BIN, "-vv", "-c", cfg.to_str().unwrap(), "--", "sh", "-c"])
            .arg(format!("({prog}) 2>/dev/null"));
        let out = run_cmd(cmd, &[]);
        assert!(out.stdout.starts_with("rc 7\n"), "{mode}\n{}", out.dump());
        assert_eq!(out.stdout.matches(BODY).count(), 40, "{mode}\n{}", out.dump());
    }
}

/// Can we be root in a user namespace of our own, with uid 1000 mapped
/// (subordinate ids) to become with setpriv? Needs `unshare --map-auto`
/// (util-linux 2.38 or later), newuidmap and a range in /etc/subuid.
fn subordinate_uids_work() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        Command::new("unshare")
            .args(["--user", "--map-auto", "--map-root-user", "--"])
            .args([
                "setpriv",
                "--reuid=1000",
                "--regid=1000",
                "--clear-groups",
                "--",
                "true",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

#[test]
fn a_stalled_stderr_we_may_not_reopen_does_not_stop_proxytun_either() {
    require!("python3", "curl", "unshare", "setpriv");
    if !subordinate_uids_work() {
        eprintln!(
            "SKIP: cannot become uid 1000 in a user namespace of our own \
             (needs unshare --map-auto from util-linux 2.38+, newuidmap and /etc/subuid)"
        );
        return;
    }
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = shared_dir("stderr-theirs");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    std::fs::write(dir.join("stderr.py"), PY_STDERR).unwrap();
    // stderr a pipe of root's (as a terminal of someone else's is, after
    // `su - bob`): proxytun, as another user, cannot open a description of
    // its own and writes the shared one, only as far as it takes more.
    let prog = "for i in $(seq 40); do curl -s --max-time 5 http://log.test/ || echo fail; echo; done; exit 7";
    let mut cmd = Command::new("unshare");
    cmd.args(["--user", "--map-auto", "--map-root-user", "--", "python3"])
        .arg(dir.join("stderr.py"))
        .args([
            "stalled",
            "setpriv",
            "--reuid=1000",
            "--regid=1000",
            "--clear-groups",
            "--",
        ])
        .args([BIN, "-vv", "-c", cfg.to_str().unwrap(), "--", "sh", "-c"])
        .arg(format!("({prog}) 2>/dev/null"));
    let out = run_cmd(cmd, &[]);
    assert!(out.stdout.starts_with("rc 7\n"), "{}", out.dump());
    assert_eq!(out.stdout.matches(BODY).count(), 40, "{}", out.dump());
}

#[test]
fn exit_codes_are_propagated() {
    require!();
    let dir = tmp_dir("exit");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    assert_eq!(run(&cfg, &[], &["sh", "-c", "exit 7"], &[]).code, 7);
    // Killed by a signal, the program has proxytun end by the same one: a
    // shell or service manager sees what it would without proxytun.
    for sig in [libc::SIGKILL, libc::SIGTERM, libc::SIGINT, libc::SIGSEGV] {
        let out = run(&cfg, &[], &["sh", "-c", &format!("kill -{sig} $$")], &[]);
        assert_eq!(out.code, -sig, "{}", out.dump());
    }
    let out = run(&cfg, &[], &["/nonexistent/program"], &[]);
    assert_eq!(out.code, 127, "{}", out.dump());
    assert!(out.stderr.contains("cannot execute"), "{}", out.dump());
}

#[test]
fn the_program_sees_only_our_dns_and_the_host_keeps_its_own() {
    require!();
    let host_before = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let dir = tmp_dir("resolv");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let out = run(&cfg, &[], &["sh", "-c", "cat /etc/resolv.conf; id -u"], &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    let nameservers: Vec<&str> = out.stdout.lines().filter(|l| l.starts_with("nameserver")).collect();
    assert_eq!(nameservers, ["nameserver 198.19.255.53"], "{}", out.dump());
    let uid = out.stdout.lines().last().unwrap();
    assert_eq!(uid, current_uid().to_string(), "the program keeps our uid");
    assert_eq!(
        std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default(),
        host_before,
        "the host's resolv.conf is untouched"
    );
}

fn current_uid() -> u32 {
    let out = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

/// Ask for `name` over UDP (connect+send, and sendto) and TCP, each to a
/// different, real-looking server; print the answers.
const PY_DNS: &str = r#"
import socket, struct, sys
def query(name):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)
def first_a(resp):
    # answers follow the question; the first A record's last 4 bytes
    return socket.inet_ntoa(resp[-4:])
name = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.connect(("8.8.8.8", 53)); s.send(query(name)); print("udp-connect", first_a(s.recv(512)))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(query(name), ("9.9.9.9", 53)); data, src = s.recvfrom(512)
print("udp-sendto", first_a(data), src[0])
t = socket.create_connection(("1.1.1.1", 53), timeout=5)
q = query(name); t.sendall(struct.pack(">H", len(q)) + q)
n = struct.unpack(">H", t.recv(2))[0]; r = b""
while len(r) < n: r += t.recv(n - len(r))
print("tcp", first_a(r))
"#;

#[test]
fn dns_to_any_server_over_udp_or_tcp_gets_a_fake_ip() {
    require!("python3");
    let dir = tmp_dir("dns");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let out = run(&cfg, &[], &["python3", "-c", PY_DNS, "any.test"], &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    let lines: Vec<Vec<&str>> = out.stdout.lines().map(|l| l.split(' ').collect()).collect();
    assert_eq!(lines.len(), 3, "{}", out.dump());
    let ip: Ipv4Addr = lines[0][1].parse().unwrap();
    assert!(
        "198.18.0.0/15".parse::<ipnet::Ipv4Net>().unwrap().contains(&ip),
        "a fake IP: {ip}"
    );
    assert!(
        lines.iter().all(|l| l[1] == ip.to_string()),
        "one name, one fake IP:\n{}",
        out.dump()
    );
    assert_eq!(lines[1][2], "9.9.9.9", "the reply comes from the server asked");
}

#[test]
fn dig_works_against_the_fake_dns() {
    require!("dig");
    let dir = tmp_dir("dig");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let out = run(
        &cfg,
        &[],
        &[
            "sh",
            "-c",
            "dig +short a.test; dig +short +tcp @9.9.9.9 a.test; dig +short AAAA a.test",
        ],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "two A answers, no AAAA:\n{}", out.dump());
    assert_eq!(lines[0], lines[1]);
    assert!(lines[0].starts_with("198.18."), "{}", out.dump());
}

const PY_UDP: &str = r#"
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.connect(("1.2.3.4", 443)); t = time.time()
s.send(b"quic?")
try:
    s.recv(100); print("got data")
except ConnectionRefusedError:
    print("refused %.2f" % (time.time() - t))
except socket.timeout:
    print("timeout")
"#;

#[test]
fn other_udp_fails_fast() {
    require!("python3");
    let dir = tmp_dir("udp");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let out = run(&cfg, &[], &["python3", "-c", PY_UDP], &[]);
    let line = out.stdout.trim();
    let secs: f64 = line
        .strip_prefix("refused ")
        .unwrap_or_else(|| panic!("expected ECONNREFUSED:\n{}", out.dump()))
        .parse()
        .unwrap();
    assert!(secs < 1.0, "{}", out.dump());
}

#[test]
fn large_transfers_are_intact_both_ways() {
    require!("curl", "sh");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("large");
    let cfg = write_cfg(&dir, mock.addr, "", "");
    const N: usize = 48 << 20;
    let down = dir.join("down.bin");
    let up = dir.join("up.bin");
    let payload = pattern(N + 7);
    std::fs::write(&up, &payload).unwrap();
    let script = format!(
        "curl -sS --max-time 50 -o {} http://big.test/big/{N} && \
         curl -sS --max-time 50 --data-binary @{} -H 'Content-Type: application/octet-stream' http://up.test/",
        down.display(),
        up.display()
    );
    let out = run(&cfg, &[], &["sh", "-c", &script], &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    let got = std::fs::read(&down).unwrap();
    assert_eq!(got.len(), N);
    assert!(got == pattern(N), "download corrupted");
    assert_eq!(out.stdout, checksum(&payload).to_string(), "upload corrupted");
}

#[test]
fn many_parallel_connections_all_succeed() {
    require!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("parallel");
    let cfg = write_cfg(&dir, mock.addr, "", "");
    let out = run(
        &cfg,
        &[],
        &[
            "curl",
            "-s",
            "--parallel",
            "--parallel-max",
            "100",
            "--max-time",
            "30",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}\n",
            "http://c[1-300].test/",
        ],
        &[],
    );
    let ok = out.stdout.lines().filter(|l| *l == "200").count();
    assert_eq!(ok, 300, "{}", out.dump());
    assert_eq!(mock.seen().len(), 300);
}

#[test]
fn localnet_and_direct_rules_reach_the_host_without_the_proxy() {
    require!("curl");
    let Some(ip) = host_ip() else {
        eprintln!("SKIP: no non-loopback IPv4 address on this host");
        return;
    };
    let origin = start_origin_on("0.0.0.0:0");
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("direct");
    let url = format!("http://{ip}:{origin}/");
    for (top, rules) in [
        (format!("localnet = [\"{ip}/32\"]"), String::new()),
        (
            "localnet = []".to_string(),
            format!("[[rules]]\nmatch=\"ip-cidr\"\nvalue=\"{ip}/32\"\naction=\"direct\""),
        ),
    ] {
        let cfg = write_cfg(&dir, mock.addr, &top, &rules);
        let out = run(&cfg, &[], &["curl", "-sS", "--max-time", "20", &url], &[]);
        assert_eq!(out.stdout, BODY, "{top} {rules}\n{}", out.dump());
    }
    assert!(mock.seen().is_empty(), "direct never touches the proxy");
}

#[test]
fn block_rules_and_a_dead_proxy_fail_closed() {
    require!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("block");
    let cfg = write_cfg(
        &dir,
        mock.addr,
        "",
        "[[rules]]\nmatch=\"domain-suffix\"\nvalue=\"blocked.test\"\naction=\"block\"",
    );
    let out = run(
        &cfg,
        &[],
        &["curl", "-sS", "--max-time", "10", "http://x.blocked.test/"],
        &[],
    );
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(mock.seen().is_empty());

    // The proxy dead: the connection fails, and is not made directly
    // instead. The target is one a direct dial would reach (an origin on the
    // host's own address, which the namespace routes through us), so that
    // it would show.
    let (_dead, dead_addr) = refused_addr();
    let cfg = write_cfg(&dir, dead_addr, "", "");
    let host = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|u| u.connect("192.0.2.1:9").and_then(|_| u.local_addr()))
        .map(|a| a.ip())
        .ok()
        .filter(|ip| !ip.is_loopback() && ip.is_ipv4());
    let url = match host {
        Some(ip) => format!("http://{ip}:{}/", start_origin_on(&format!("{ip}:0"))),
        None => {
            eprintln!("note: no non-loopback IPv4 address here; a direct fallback could not show");
            "http://site.test/".to_string()
        }
    };
    let out = run(&cfg, &[], &["curl", "-sS", "--max-time", "10", &url], &[]);
    assert_ne!(out.code, 0, "never silently direct\n{}", out.dump());
    assert!(!out.stdout.contains(BODY), "reached directly\n{}", out.dump());
}

#[test]
fn unknown_and_misspelt_config_keys_are_warned_about() {
    require!();
    let dir = tmp_dir("keys");
    let cfg = write_cfg(
        &dir,
        "127.0.0.1:1".parse().unwrap(),
        "verify_peer_uid = true\nsnif = false",
        "",
    );
    let out = run(&cfg, &[], &["true"], &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    for key in ["verify_peer_uid", "snif"] {
        assert!(
            out.stderr.contains(&format!("key={key}")) && out.stderr.contains("has no effect"),
            "{key}\n{}",
            out.dump()
        );
    }
}

// ------------------------------------------------- lifecycle and signals --

/// Kills a proxytun on drop, and the program with it: a proxytun killed
/// outright leaves its program running (on purpose), and those of failed tests
/// would wait for ever.
struct ChildGuard(std::process::Child);

impl std::ops::Deref for ChildGuard {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for ChildGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            for pid in descendants(self.0.id() as i32) {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The processes below `pid`: its children, theirs, and so on.
fn descendants(pid: i32) -> Vec<i32> {
    let ppid = |p: i32| -> Option<i32> {
        let stat = std::fs::read(format!("/proc/{p}/stat")).ok()?;
        let stat = String::from_utf8_lossy(&stat);
        stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
    };
    let all = std::fs::read_dir("/proc").unwrap().flatten();
    let all = all.filter_map(|e| e.file_name().to_str()?.parse().ok());
    let all: Vec<(i32, i32)> = all.filter_map(|p| Some((p, ppid(p)?))).collect();
    let mut tree = vec![pid];
    let mut i = 0;
    while i < tree.len() {
        let kids = all.iter().filter(|(_, parent)| *parent == tree[i]);
        let kids: Vec<i32> = kids.map(|(p, _)| *p).collect();
        tree.extend(kids);
        i += 1;
    }
    tree.split_off(1)
}

/// Kills a process on drop (one proxytun leaves behind on purpose).
struct PidGuard(i32);

impl Drop for PidGuard {
    fn drop(&mut self) {
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

fn alive(pid: i32) -> bool {
    // A zombie is not alive; /proc/<pid>/stat field 3 is its state.
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, rest)| !rest.starts_with('Z')))
}

fn spawn_bg(cfg: &Path, argv: &[&str]) -> (ChildGuard, Arc<Mutex<String>>) {
    let mut cmd = Command::new(BIN);
    cmd.arg("-c").arg(cfg).arg("--").args(argv);
    for k in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        cmd.env_remove(k);
    }
    cmd.env("PROXYTUN_LOG", "info");
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut se = child.stderr.take().unwrap();
    let log = Arc::new(Mutex::new(String::new()));
    let l2 = log.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = se.read(&mut buf) {
            if n == 0 {
                break;
            }
            l2.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    (ChildGuard(child), log)
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn sighup_reloads_the_proxy_and_sigusr1_prints_stats() {
    require!("curl", "bash");
    let origin = start_origin();
    let (a, b) = (start_mock_proxy(origin), start_mock_proxy(origin));
    let dir = tmp_dir("reload");
    let cfg = write_cfg(&dir, a.addr, "", "");
    let (go1, done1, go2, done2, go3) = (
        dir.join("go1"),
        dir.join("done1"),
        dir.join("go2"),
        dir.join("done2"),
        dir.join("go3"),
    );
    for f in [&go1, &done1, &go2, &done2, &go3] {
        let _ = std::fs::remove_file(f);
    }
    let script = format!(
        "while [ ! -f {go1} ]; do sleep 0.05; done; curl -sS -m 20 -o /dev/null http://first.test/; touch {done1}; \
         while [ ! -f {go2} ]; do sleep 0.05; done; curl -sS -m 20 -o /dev/null http://second.test/; touch {done2}; \
         while [ ! -f {go3} ]; do sleep 0.05; done",
        go1 = go1.display(),
        done1 = done1.display(),
        go2 = go2.display(),
        done2 = done2.display(),
        go3 = go3.display(),
    );
    let (mut child, log) = spawn_bg(&cfg, &["bash", "-c", &script]);
    let pid = child.id() as i32;

    std::fs::write(&go1, "").unwrap();
    wait_for("first request", || done1.exists());
    assert_eq!((a.seen().len(), b.seen().len()), (1, 0));

    // Point the config at proxy B and reload.
    write_cfg(&dir, b.addr, "", "");
    unsafe { libc::kill(pid, libc::SIGHUP) };
    wait_for("reload message", || {
        log.lock().unwrap().contains("configuration reloaded")
    });

    unsafe { libc::kill(pid, libc::SIGUSR1) };
    wait_for("stats dump", || log.lock().unwrap().contains("proxy stats"));
    {
        let l = log.lock().unwrap();
        let stats = l.lines().find(|l| l.contains(" stats ")).unwrap_or_default();
        for field in [
            "fake_ips=",
            "nat_entries=",
            "connections=1",
            "dns_queries=",
            "udp_refused=",
            "relayed_up=",
            "relayed_down=",
            "dns_forward_failed=",
            "tun_packets_in=",
            "tun_bytes_out=",
            "dropped_no_flow=",
            "dropped_table_full=",
        ] {
            assert!(stats.contains(field), "{field} missing from: {stats}");
        }
        let rates = l
            .lines()
            .find(|l| l.contains("rates since the previous stats"))
            .unwrap_or_default();
        for field in [
            "seconds=",
            "connections_per_s=",
            "tun_packets_in_per_s=",
            "down_mb_per_s=",
        ] {
            assert!(rates.contains(field), "{field} missing from: {rates}");
        }
    }

    std::fs::write(&go2, "").unwrap();
    wait_for("second request", || done2.exists());
    assert_eq!(
        (a.seen().len(), b.seen().len()),
        (1, 1),
        "second request must use the reloaded proxy"
    );

    // A broken config must be rejected and the old one kept.
    std::fs::write(&cfg, "garbage = [").unwrap();
    unsafe { libc::kill(pid, libc::SIGHUP) };
    wait_for("reload failure message", || {
        log.lock().unwrap().contains("reload failed")
    });

    std::fs::write(&go3, "").unwrap(); // let the program finish
    let st = child.wait().unwrap();
    assert!(st.success(), "{}", log.lock().unwrap());
}

#[test]
fn proxy_override_flag_replaces_the_config_proxy() {
    require!("curl");
    let origin = start_origin();
    let (wrong, right) = (start_mock_proxy(origin), start_mock_proxy(origin));
    let dir = tmp_dir("override");
    let cfg = write_cfg(&dir, wrong.addr, "", "");
    let flag = format!("socks5://{}", right.addr);
    let out = run(
        &cfg,
        &["--proxy", &flag],
        &["curl", "-sS", "-m", "20", "http://ov.test/"],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!((wrong.seen().len(), right.seen().len()), (0, 1));

    // The environment variable works too, and no config file is then required.
    let missing = dir.join("does-not-exist.toml");
    let out = run(
        &missing,
        &[],
        &["curl", "-sS", "-m", "20", "http://ov2.test/"],
        &[("PROXYTUN_PROXY", flag.as_str())],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(right.seen().len(), 2);
    assert!(out.stderr.contains("no config file"), "{}", out.dump());

    // A file with rules only, the proxy coming from the environment; one
    // whose rules send traffic to a group of its own: all through the
    // override (the file alone would be refused, or name proxies we skip).
    let rules = dir.join("rules-only.toml");
    std::fs::write(
        &rules,
        "[[rules]]\nmatch=\"domain\"\nvalue=\"skip.test\"\naction=\"block\"\n",
    )
    .unwrap();
    let out = run(
        &rules,
        &[],
        &["curl", "-sS", "-m", "20", "http://ov3.test/"],
        &[("PROXYTUN_PROXY", flag.as_str())],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    let grouped = dir.join("grouped.toml");
    std::fs::write(
        &grouped,
        format!(
            "[[proxies]]\nname=\"hk1\"\ntype=\"socks5\"\naddr=\"{}\"\n[[groups]]\nname=\"default\"\nmembers=[\"hk1\"]\n\
             [[groups]]\nname=\"hk\"\nmembers=[\"hk1\"]\n\
             [[rules]]\nmatch=\"domain-suffix\"\nvalue=\"test\"\naction=\"proxy\"\ngroup=\"hk\"\n",
            wrong.addr
        ),
    )
    .unwrap();
    let out = run(
        &grouped,
        &["--proxy", &flag],
        &["curl", "-sS", "-m", "20", "http://ov4.test/"],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(
        out.stderr.contains("rules for group(s) hk use it too"),
        "{}",
        out.dump()
    );
    assert_eq!((wrong.seen().len(), right.seen().len()), (0, 4));
}

#[test]
fn proxy_credentials_are_not_handed_to_the_program() {
    require!("sh");
    let dir = tmp_dir("creds");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let url = "socks5://alice:s3cret@127.0.0.1:1";
    // The variable that configured proxytun must not reach the program it runs.
    let out = run(
        &cfg,
        &[],
        &["sh", "-c", "echo \"[${PROXYTUN_PROXY+set}]\""],
        &[("PROXYTUN_PROXY", url)],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(out.stdout.trim(), "[]", "not even an empty variable\n{}", out.dump());
    assert!(
        !out.stdout.contains("s3cret") && !out.stderr.contains("s3cret"),
        "password leaked\n{}",
        out.dump()
    );

    // Unsetting is not enough: /proc/<pid>/environ is served from the original
    // memory. The program must not find the secret in its parent's files either.
    // proxytun is non-dumpable, so its /proc files belong to root, not to the
    // user the program runs as (checked directly: Yama may hide /proc/<pid>/mem
    // anyway, and CentOS 7 has no Yama).
    let probe = "for f in environ cmdline; do cat /proc/$PPID/$f 2>/dev/null | tr '\\0' '\\n'; done; \
                 cat /proc/$PPID/mem >/dev/null 2>&1 && echo MEM-READ\"ABLE\"; \
                 ls /proc/$PPID/fd >/dev/null 2>&1 && echo FD-READ\"ABLE\"; \
                 echo owner=$(stat -c %u /proc/$PPID/environ); echo done";
    let out = run(&cfg, &[], &["sh", "-c", probe], &[("PROXYTUN_PROXY", url)]);
    assert!(out.stdout.contains("done"), "{}", out.dump());
    assert!(
        !out.stdout.contains("s3cret"),
        "secret readable from /proc/$PPID\n{}",
        out.dump()
    );
    assert!(!out.stdout.contains("MEM-READABLE"), "{}", out.dump());
    assert!(!out.stdout.contains("FD-READABLE"), "{}", out.dump());
    assert!(
        !out.stdout.contains(&format!("owner={}\n", current_uid())),
        "proxytun's /proc files belong to the program's user\n{}",
        out.dump()
    );

    // Credentials on the command line are visible in `ps`: warn about it.
    let out = run(&cfg, &["--proxy", url], &["true"], &[]);
    assert!(out.stderr.contains("can read from"), "{}", out.dump());
    assert!(
        !out.stderr.contains("s3cret"),
        "the warning must not echo the password\n{}",
        out.dump()
    );
}

#[test]
fn the_program_starts_with_default_signal_dispositions() {
    require!("sh", "yes", "head");
    let dir = tmp_dir("signals");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // Rust sets SIGPIPE to "ignore" in proxytun itself; that must not leak
    // into the program (an ignored disposition survives exec).
    let out = run(
        &cfg,
        &[],
        &["sh", "-c", "grep -E '^Sig(Ign|Blk)' /proc/self/status"],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    let field = |name: &str| -> u64 {
        let line = out.stdout.lines().find(|l| l.starts_with(name)).unwrap();
        u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
    };
    assert_eq!(
        field("SigIgn:") & (1 << (libc::SIGPIPE - 1)),
        0,
        "SIGPIPE ignored\n{}",
        out.dump()
    );
    assert_eq!(field("SigBlk:"), 0, "signals blocked\n{}", out.dump());

    // The visible effect: a writer into a closed pipe dies quietly, as usual.
    let out = run(&cfg, &[], &["sh", "-c", "yes | head -1; echo exit=$?"], &[]);
    assert_eq!(out.stdout, "y\nexit=0\n", "{}", out.dump());
    assert!(!out.stderr.contains("Broken pipe"), "{}", out.dump());
}

/// Counts the signal named in argv[1]: exits 3 after exactly one, 4 if a
/// duplicate arrived (the group signal plus a forwarded copy), 1 if none came.
/// argv[2] is how the program takes it: "handler" (main thread), "thread" (a
/// handler, but only a worker thread leaves the signal unblocked), "sigwait"
/// (blocked everywhere and taken with sigtimedwait), or "ownpgrp" (a handler,
/// after moving to a process group of its own).
const PY_SIGNAL: &str = r#"
import os, signal, sys, threading, time
sig = getattr(signal, sys.argv[1])
style = sys.argv[2] if len(sys.argv) > 2 else "handler"
n = [0]
if style == "sigwait":
    signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
    print("ready", flush=True)
    if signal.sigtimedwait([sig], 30) is None:
        print("not interrupted", flush=True)
        sys.exit(1)
    n[0] = 1
    while signal.sigtimedwait([sig], 0.5) is not None:  # a duplicate
        n[0] += 1
else:
    def on_sig(s, frame):
        n[0] += 1
    signal.signal(sig, on_sig)
    if style == "ownpgrp":
        os.setpgrp()
    if style == "thread":
        threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
        signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
    print("ready", flush=True)
    deadline = time.time() + 30
    while n[0] == 0 and time.time() < deadline:
        time.sleep(0.02)
    if n[0] == 0:
        print("not interrupted", flush=True)
        sys.exit(1)
    time.sleep(0.5)  # a duplicate would land in this window
print("handled %d" % n[0], flush=True)
sys.exit(3 if n[0] == 1 else 4)
"#;

/// Start proxytun running `python3 script args..` in a process group of its
/// own (as a shell job would be), wait until the program says "ready", deliver
/// a signal with `deliver`, and return (exit code, stdout).
fn interrupt_run(script: &Path, args: &[&str], deliver: impl FnOnce(i32)) -> (Option<i32>, String) {
    interrupt_run_by(Command::new(BIN), script, args, deliver)
}

/// The same with proxytun started by `cmd`, its last argument so far.
fn interrupt_run_by(
    mut cmd: Command,
    script: &Path,
    args: &[&str],
    deliver: impl FnOnce(i32),
) -> (Option<i32>, String) {
    use std::os::unix::process::CommandExt;
    let dir = script.parent().unwrap();
    let cfg = write_cfg(dir, "127.0.0.1:1".parse().unwrap(), "", "");
    cmd.arg("-c")
        .arg(&cfg)
        .args(["--", "python3", script.to_str().unwrap()])
        .args(args);
    cmd.process_group(0).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = ChildGuard(cmd.spawn().unwrap());
    let pid = child.id() as i32;
    let mut out = child.stdout.take().unwrap();
    let collected = Arc::new(Mutex::new(String::new()));
    let c2 = collected.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 256];
        while let Ok(n) = out.read(&mut b) {
            if n == 0 {
                break;
            }
            c2.lock().unwrap().push_str(&String::from_utf8_lossy(&b[..n]));
        }
    });
    wait_for("program ready", || collected.lock().unwrap().contains("ready"));
    deliver(pid);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(Instant::now() < deadline, "proxytun did not exit after the signal");
        std::thread::sleep(Duration::from_millis(20));
    };
    std::thread::sleep(Duration::from_millis(100));
    let text = collected.lock().unwrap().clone();
    (status.code(), text)
}

#[test]
fn ctrl_c_reaches_the_program_and_lets_it_clean_up() {
    require!("python3");
    let dir = tmp_dir("sigint");
    let script = dir.join("int.py");
    std::fs::write(&script, PY_SIGNAL).unwrap();

    // Like Ctrl+C or `kill %1`: the whole group gets SIGINT from a process.
    let (code, out) = interrupt_run(&script, &["SIGINT"], |pgid| unsafe {
        libc::kill(-pgid, libc::SIGINT);
    });
    assert!(
        out.contains("handled 1"),
        "exactly one SIGINT, not a forwarded duplicate\n{out}"
    );
    assert_eq!(
        code,
        Some(3),
        "program's own exit code, not killed with proxytun\n{out}"
    );

    // `kill -INT <proxytun pid>`: forwarded to the program.
    let (code, out) = interrupt_run(&script, &["SIGINT"], |pid| unsafe {
        libc::kill(pid, libc::SIGINT);
    });
    assert!(out.contains("handled 1"), "{out}");
    assert_eq!(code, Some(3), "{out}");
}

#[test]
fn a_group_signal_is_not_duplicated_however_the_program_takes_it() {
    require!("python3");
    let dir = tmp_dir("sigthread");
    let script = dir.join("sig.py");
    std::fs::write(&script, PY_SIGNAL).unwrap();
    for (sig, n) in [("SIGINT", libc::SIGINT), ("SIGTERM", libc::SIGTERM)] {
        // Both ways of taking a signal, a handler thread and sigwait: the
        // witness sees every group signal, so neither gets a duplicate.
        for style in ["thread", "sigwait"] {
            let (code, out) = interrupt_run(&script, &[sig, style], |pgid| unsafe {
                libc::kill(-pgid, n);
            });
            assert!(
                out.contains("handled 1"),
                "{sig} {style}: got a forwarded duplicate\n{out}"
            );
            assert_eq!(code, Some(3), "{sig} {style}\n{out}");
        }
    }
}

/// In a pid namespace with the outer one's /proc, that has some other process
/// under the program's pid.
#[test]
fn a_group_signal_is_not_duplicated_where_proc_has_other_pids() {
    require!("python3", "unshare");
    let dir = tmp_dir("sig-outer-proc");
    let script = dir.join("sig.py");
    std::fs::write(&script, PY_SIGNAL).unwrap();
    let mut cmd = Command::new("unshare");
    // (`unshare` itself ignores both signals while it waits.)
    cmd.args(["-Urpf", BIN]);
    let (code, out) = interrupt_run_by(cmd, &script, &["SIGINT"], |pgid| unsafe {
        libc::kill(-pgid, libc::SIGINT);
    });
    assert!(out.contains("handled 1"), "got a forwarded duplicate\n{out}");
    assert_eq!(code, Some(3), "{out}");
}

#[test]
fn a_group_signal_is_forwarded_to_a_program_that_left_the_group() {
    require!("python3");
    let dir = tmp_dir("sigpgrp");
    let script = dir.join("sig.py");
    std::fs::write(&script, PY_SIGNAL).unwrap();
    // The group signal reaches proxytun (and the witness) but not the program.
    let (code, out) = interrupt_run(&script, &["SIGTERM", "ownpgrp"], |pgid| unsafe {
        libc::kill(-pgid, libc::SIGTERM);
    });
    assert!(out.contains("handled 1"), "{out}");
    assert_eq!(code, Some(3), "{out}");
}

/// Runs proxytun on a pseudo-terminal as the foreground job and presses
/// Ctrl+C on it: the kernel's tty driver sends SIGINT to the whole group.
const PY_PTY_CTRL_C: &str = r#"
import fcntl, os, pty, select, subprocess, sys, termios, time
argv = sys.argv[1:]
master, slave = pty.openpty()
def own_tty():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
p = subprocess.Popen(argv, stdin=slave, stdout=slave,
                     start_new_session=True, preexec_fn=own_tty)
os.close(slave)
out = b""
def pump(secs):
    global out
    end = time.time() + secs
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                d = os.read(master, 4096)
            except OSError:
                return
            if not d:
                return
            out += d
        elif p.poll() is not None:
            return
end = time.time() + 15
while b"ready" not in out and time.time() < end and p.poll() is None:
    pump(0.1)
os.write(master, b"\x03")
try:
    code = p.wait(10)
except subprocess.TimeoutExpired:
    p.kill()
    code = "timeout"
pump(0.3)
print("exit", code)
print(out.decode(errors="replace"))
"#;

#[test]
fn ctrl_c_on_a_terminal_is_not_forwarded_even_to_a_sigwait_program() {
    require!("python3");
    let dir = tmp_dir("sigpty");
    let (prog, driver) = (dir.join("sig.py"), dir.join("press_ctrl_c.py"));
    std::fs::write(&prog, PY_SIGNAL).unwrap();
    std::fs::write(&driver, PY_PTY_CTRL_C).unwrap();
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    for style in ["handler", "sigwait"] {
        let out = Command::new("python3")
            .arg(&driver)
            .args([BIN, "-c", cfg.to_str().unwrap(), "--", "python3"])
            .arg(&prog)
            .args(["SIGINT", style])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("handled 1"), "{style}\n{text}");
        assert!(text.starts_with("exit 3"), "{style}\n{text}");
    }
}

#[test]
fn sigterm_reaches_the_program_exactly_once() {
    require!("python3");
    let dir = tmp_dir("sigterm");
    let script = dir.join("term.py");
    std::fs::write(&script, PY_SIGNAL).unwrap();
    // `kill <proxytun pid>`: only proxytun gets it, so it is forwarded.
    let (code, out) = interrupt_run(&script, &["SIGTERM"], |pid| unsafe {
        libc::kill(pid, libc::SIGTERM);
    });
    assert!(out.contains("handled 1"), "{out}");
    assert_eq!(code, Some(3), "{out}");
    // systemd / `kill -- -<pgid>`: the program already has it, no second copy.
    let (code, out) = interrupt_run(&script, &["SIGTERM"], |pgid| unsafe {
        libc::kill(-pgid, libc::SIGTERM);
    });
    assert!(out.contains("handled 1"), "{out}");
    assert_eq!(code, Some(3), "{out}");
}

#[test]
fn pkill_proxytun_reaches_the_program_exactly_once() {
    require!("python3", "pkill");
    let dir = tmp_dir("pkill");
    let script = dir.join("term.py");
    std::fs::write(&script, PY_SIGNAL).unwrap();
    // pkill (killall, pidof) by name: proxytun, not its signal witness,
    // which would make it look like a group signal the program has too.
    let (code, out) = interrupt_run(&script, &["SIGTERM"], |pid| {
        let st = Command::new("pkill")
            .args(["-TERM", "-g", &pid.to_string(), "proxytun"])
            .status()
            .unwrap();
        assert!(st.success(), "pkill found nothing");
    });
    assert!(out.contains("handled 1"), "{out}");
    assert_eq!(code, Some(3), "{out}");
}

/// SigIgn mask of the program, from its /proc status.
fn ignored_mask(out: &str) -> u64 {
    let hex = out
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .expect("SigIgn line")
        .trim();
    u64::from_str_radix(hex, 16).unwrap()
}

#[test]
fn signals_ignored_by_the_caller_stay_ignored_in_the_program() {
    use std::os::unix::process::CommandExt;
    require!();
    let dir = tmp_dir("sigign");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let bit = |sig: i32| 1u64 << (sig - 1);
    // What `cmd &` in a script (SIGINT, SIGQUIT) and nohup (SIGHUP) do.
    let mut cmd = Command::new(BIN);
    cmd.arg("-c").arg(&cfg).args(["--", "cat", "/proc/self/status"]);
    // `trap '' PIPE` too (SIGPIPE, which Rust's runtime ignores for itself
    // before proxytun can see how its caller left it).
    unsafe {
        cmd.pre_exec(|| {
            for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGPIPE] {
                libc::signal(s, libc::SIG_IGN);
            }
            Ok(())
        });
    }
    let out = String::from_utf8(cmd.output().unwrap().stdout).unwrap();
    let ign = ignored_mask(&out);
    for (name, sig) in [
        ("SIGINT", libc::SIGINT),
        ("SIGQUIT", libc::SIGQUIT),
        ("SIGHUP", libc::SIGHUP),
        ("SIGPIPE", libc::SIGPIPE),
    ] {
        assert!(ign & bit(sig) != 0, "{name} must stay ignored\n{out}");
    }
    // And nothing is ignored that the caller did not ignore.
    let out = Command::new(BIN)
        .arg("-c")
        .arg(&cfg)
        .args(["--", "cat", "/proc/self/status"])
        .output()
        .unwrap();
    let ign = ignored_mask(&String::from_utf8(out.stdout).unwrap());
    for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP, libc::SIGTERM, libc::SIGPIPE] {
        assert!(ign & bit(sig) == 0, "signal {sig} ignored without reason");
    }
}

#[test]
fn ctrl_c_stops_proxytun_once_the_main_program_has_exited() {
    use std::os::unix::process::CommandExt;
    require!();
    let dir = tmp_dir("sigorphan");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let mut cmd = Command::new(BIN);
    cmd.arg("-c")
        .arg(&cfg)
        .args(["--", "sh", "-c", "sleep 30 & echo ready $!"]);
    cmd.process_group(0).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = ChildGuard(cmd.spawn().unwrap());
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    let orphan: i32 = line.trim().strip_prefix("ready ").unwrap().parse().unwrap();
    let _orphan = PidGuard(orphan);
    std::thread::sleep(Duration::from_millis(300)); // sh is gone, sleep is not
    assert!(
        child.try_wait().unwrap().is_none(),
        "still waiting for the background child"
    );
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(Instant::now() < deadline, "Ctrl+C did nothing: proxytun keeps waiting");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGINT),
        "ended by the signal, as the program would have been\n{status:?}"
    );
    // The tree is not killed with proxytun (DESIGN.md 5): it keeps
    // running, cut off from the network.
    assert!(alive(orphan), "the background child must survive proxytun");
}

/// Connects to `net.test` every 0.2 s and appends ok/fail to argv[1].
const PY_NET_PROBE: &str = r#"
import os, socket, sys, time
log = open(sys.argv[1], "a", buffering=1)
print("ready", os.getpid(), flush=True)
while True:
    try:
        s = socket.create_connection(("net.test", 80), timeout=1)
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        log.write("ok\n" if s.recv(100) else "fail\n")
        s.close()
    except OSError:
        log.write("fail\n")
    time.sleep(0.2)
"#;

#[test]
fn a_killed_proxytun_leaves_the_program_running_but_without_network() {
    require!("python3");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("killed");
    let cfg = write_cfg(&dir, mock.addr, "", "");
    let log = dir.join("net.log");
    let _ = std::fs::remove_file(&log);
    let mut cmd = Command::new(BIN);
    cmd.arg("-c")
        .arg(&cfg)
        .args(["--", "python3", "-c", PY_NET_PROBE])
        .arg(&log);
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = ChildGuard(cmd.spawn().unwrap());
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    let prog: i32 = line.trim().strip_prefix("ready ").unwrap().parse().unwrap();
    let _prog = PidGuard(prog);
    let lines = || std::fs::read_to_string(&log).unwrap_or_default();
    wait_for("a proxied connection", || lines().contains("ok"));

    unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
    child.wait().unwrap();
    let before = lines().lines().count();
    wait_for("attempts after proxytun died", || lines().lines().count() >= before + 3);
    assert!(alive(prog), "the program keeps running");
    let after: Vec<String> = lines().lines().skip(before + 1).map(String::from).collect();
    assert!(
        after.iter().all(|l| l == "fail"),
        "no way out without proxytun: {after:?}"
    );
}

// ------------------------------------------- what ptrace tools now allow --

#[test]
fn a_static_binary_is_captured() {
    require!("cc");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("static");
    let src = dir.join("get.c");
    std::fs::write(
        &src,
        r#"
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct addrinfo hints = {0}, *ai;
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    int e = getaddrinfo(argv[1], "80", &hints, &ai);
    if (e) { fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(e)); return 2; }
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, ai->ai_addr, ai->ai_addrlen)) { perror("connect"); return 3; }
    char req[256]; snprintf(req, sizeof req, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", argv[1]);
    if (write(s, req, strlen(req)) < 0) return 4;
    char buf[4096]; int n;
    while ((n = read(s, buf, sizeof buf)) > 0) fwrite(buf, 1, n, stdout);
    return 0;
}
"#,
    )
    .unwrap();
    let bin = dir.join("get-static");
    let cc = Command::new("cc")
        .args(["-static", "-O2", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("SKIP: cannot link statically: {}", String::from_utf8_lossy(&cc.stderr));
        return;
    }
    let file = Command::new("file")
        .arg(&bin)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    if let Ok(f) = file {
        assert!(f.contains("statically linked"), "{f}");
    }
    // sniff off: the domain must come from DNS, not from the Host header.
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let out = run(&cfg, &[], &[bin.to_str().unwrap(), "static.test"], &[]);
    assert!(out.stdout.ends_with(BODY), "{}", out.dump());
    assert_eq!(mock.hosts(), ["static.test"]);
}

#[test]
fn a_program_started_with_an_empty_environment_is_still_captured() {
    require!("curl", "env");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("envclear");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    // A grandchild exec'd with no environment at all: no LD_PRELOAD, nothing
    // that a preload-based proxifier could rely on.
    let curl = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v curl"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let script = format!("exec env -i {} -sS --max-time 20 http://bare.test/", curl.trim());
    let out = run(&cfg, &[], &["sh", "-c", &script], &[("LD_PRELOAD", "")]);
    assert_eq!(out.stdout, BODY, "{}", out.dump());
    assert_eq!(mock.hosts(), ["bare.test"]);
}

#[test]
fn strace_runs_inside() {
    require!("strace", "curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("strace-in");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let out = run(
        &cfg,
        &[],
        &[
            "strace",
            "-f",
            "-e",
            "trace=connect",
            "curl",
            "-sS",
            "--max-time",
            "20",
            "http://st.test/",
        ],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(out.stdout, BODY, "{}", out.dump());
    assert!(
        out.stderr.contains("connect(") && out.stderr.contains("198.18."),
        "strace saw the connect to the fake IP\n{}",
        out.dump()
    );
    assert_eq!(mock.hosts(), ["st.test"]);
}

#[test]
fn strace_runs_outside_around_proxytun() {
    require!("strace", "curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("strace-out");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let trace = dir.join("trace.txt");
    let out = Command::new("strace")
        .args(["-f", "-e", "trace=connect", "-o"])
        .arg(&trace)
        .arg(BIN)
        .arg("-c")
        .arg(&cfg)
        .args(["--", "curl", "-sS", "--max-time", "20", "http://so.test/"])
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout), BODY);
    let t = std::fs::read_to_string(&trace).unwrap();
    assert!(t.contains("198.18."), "the program's connect is in the trace\n{t}");
    assert_eq!(mock.hosts(), ["so.test"]);
}

#[test]
fn gdb_runs_inside_and_stops_at_connect() {
    require!("gdb", "curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("gdb-in");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let out = run(
        &cfg,
        &[],
        &[
            "gdb",
            "-batch",
            "-nx",
            "-ex",
            "set breakpoint pending on",
            "-ex",
            "break connect",
            "-ex",
            "run",
            // curl connects more than once (a unix socket first): stop at the
            // first, then let it run to the end.
            "-ex",
            "bt 1",
            "-ex",
            "delete",
            "-ex",
            "continue",
            "--args",
            "curl",
            "-sS",
            "--max-time",
            "20",
            "http://gd.test/",
        ],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(
        out.stdout.contains("Breakpoint 1,"),
        "gdb stopped at connect\n{}",
        out.dump()
    );
    assert!(out.stdout.contains(BODY), "{}", out.dump());
    assert_eq!(mock.hosts(), ["gd.test"]);
}

#[test]
fn ltrace_runs_inside() {
    require!("ltrace", "curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("ltrace-in");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let out = run(
        &cfg,
        &[],
        &[
            "ltrace",
            "-f",
            "-e",
            "curl_easy_perform",
            "curl",
            "-sS",
            "--max-time",
            "20",
            "http://lt.test/",
        ],
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(
        out.stderr.contains("curl_easy_perform"),
        "ltrace traced the library call\n{}",
        out.dump()
    );
    assert!(out.stdout.contains(BODY), "{}", out.dump());
    assert_eq!(mock.hosts(), ["lt.test"]);
}

#[test]
fn gdb_attaches_from_outside_to_a_running_program() {
    require!("gdb", "sh");
    let dir = tmp_dir("gdb-p");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let pidfile = dir.join("pid");
    let _ = std::fs::remove_file(&pidfile);
    let script = format!("echo $$ > {}; exec sleep 30", pidfile.display());
    let (_child, _log) = spawn_bg(&cfg, &["sh", "-c", &script]);
    wait_for("the program's pid", || {
        std::fs::read_to_string(&pidfile).is_ok_and(|s| s.ends_with('\n'))
    });
    let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_string();
    std::thread::sleep(Duration::from_millis(200)); // sh has exec'd sleep
                                                    // The test process is an ancestor of the program, which a Yama
                                                    // ptrace_scope of 1 requires (with or without proxytun).
    let out = Command::new("gdb")
        .args(["-batch", "-nx", "-p", &pid, "-ex", "info inferiors", "-ex", "detach"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains(&format!("process {pid}")), "{text}");
}

/// Opens `n` connections and holds them (proxytun runs out of fds on the
/// way), drops them, then makes one ordinary request.
const PY_FD_PRESSURE: &str = r#"
import socket, struct, sys, time, urllib.request
held = []
for i in range(int(sys.argv[1])):
    # Past the relay cap proxytun resets a connection as soon as it is
    # accepted, which may land before connect() has returned.
    try:
        held.append(socket.create_connection(("203.0.113.1", 80), timeout=10))
    except ConnectionResetError:
        pass
# Just before they dial out (5 s of sniffing): TXT lookups, forwarded
# upstream, which answers each after a second. Each forward holds an fd.
time.sleep(4.6)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(int(sys.argv[2])):
    q = struct.pack(">HHHHHH", i, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 16, 1)
    u.sendto(q, ("8.8.8.8", 53))
time.sleep(3)
for s in held:
    s.close()
# Once the leftovers (connections still in the accept queue) are through,
# the proxy must serve again: never marked down.
for attempt in range(10):
    time.sleep(1)
    try:
        body = urllib.request.urlopen("http://after.test/", timeout=10).read().decode()
        print("final:", body, flush=True)
        break
    except Exception as e:
        last = e
else:
    print("final: failed", last, flush=True)
"#;

#[test]
fn proxytun_uses_its_whole_fd_limit_and_blames_no_proxy_for_running_out() {
    require!("python3");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("fd-pressure");
    // The held connections go to a literal IP, so proxytun sniffs them, for
    // 5 s: they are more than its fds, each keeps its accepted one while
    // proxytun waits for its first bytes, and the dials that follow find none
    // left. Probes every second meanwhile find none either.
    let cfg = write_cfg(
        &dir,
        mock.addr,
        "sniff_timeout_ms = 5000",
        "[health]\ninterval_secs = 1",
    );
    // Our soft limit goes up to the hard one; the program keeps its own.
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(
        "ulimit -Sn 100; exec \"$BIN\" -c \"$CFG\" -- \
         sh -c 'ulimit -Sn; awk \"/Max open files/ {print (\\$4 == \\$5)}\" /proc/$PPID/limits'",
    );
    let out = run_cmd(cmd, &[("BIN", BIN), ("CFG", cfg.to_str().unwrap())]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(
        out.stdout,
        "100\n1\n",
        "program: 100; proxytun: soft = hard\n{}",
        out.dump()
    );
    assert!(out.stderr.contains("open-file limit"), "and says so\n{}", out.dump());

    // With no room to raise it, the relay cap follows the limit: 16 at once
    // for 64 fds; more are reset at once, not left to run proxytun out of
    // fds. No host ports: each would hold an fd, and how many listeners the
    // host has varies.
    let prog = dir.join("pressure.py");
    std::fs::write(&prog, PY_FD_PRESSURE).unwrap();
    let pressure = |cfg: &Path, held: &str, lookups: &str| {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("ulimit -n 64; exec \"$BIN\" --no-host-ports -c \"$CFG\" -- python3 \"$PROG\" \"$HELD\" \"$LOOKUPS\"");
        run_cmd(
            cmd,
            &[
                ("BIN", BIN),
                ("CFG", cfg.to_str().unwrap()),
                ("PROG", prog.to_str().unwrap()),
                ("HELD", held),
                ("LOOKUPS", lookups),
            ],
        )
    };
    let out = pressure(&cfg, "50", "0");
    assert!(
        out.stderr.contains("allows 16 connections relayed at once"),
        "{}",
        out.dump()
    );
    assert!(out.stderr.contains("refusing new ones"), "{}", out.dump());
    assert!(
        !out.stderr.contains("lack of local resources"),
        "never out of fds\n{}",
        out.dump()
    );
    assert!(out.stdout.contains(&format!("final: {BODY}")), "{}", out.dump());

    // Fds run out anyway, here to a burst of lookups forwarded upstream
    // while the held connections dial out. Neither the proxy nor the
    // upstream resolver (which answers, a second late) is to blame: it must
    // not be marked down, and once it is over the next request must go
    // through it.
    let dns = start_slow_dns(Duration::from_secs(1));
    let cfg = write_cfg(
        &dir,
        mock.addr,
        &format!("sniff_timeout_ms = 5000\nupstream_dns = \"{dns}\""),
        "[health]\ninterval_secs = 1",
    );
    let out = pressure(&cfg, "20", "150");
    assert!(
        out.stderr.contains("dial failed for lack of local resources"),
        "fds did run out\n{}",
        out.dump()
    );
    assert!(
        out.stderr.matches("dial failed for lack of local resources").count() <= 2,
        "said now and then, not for every connection\n{}",
        out.dump()
    );
    assert!(!out.stderr.contains("marked DOWN"), "{}", out.dump());
    // accept fails again at once while connections wait: said once in a
    // while, not every 20 ms.
    assert!(out.stderr.matches("relay accept:").count() <= 2, "{}", out.dump());
    // Nor is the upstream resolver blamed for the lookup we could not forward.
    assert!(
        out.stderr.contains("dns: cannot forward for lack of local resources"),
        "{}",
        out.dump()
    );
    assert!(
        !out.stderr.contains("upstream resolver did not answer"),
        "{}",
        out.dump()
    );
    assert!(out.stdout.contains(&format!("final: {BODY}")), "{}", out.dump());
}

// ------------------------------------------------ sudo mode (CentOS 7) --

/// A resolver on the host that answers every query (as NXDOMAIN) after
/// `delay`.
fn start_slow_dns(delay: Duration) -> SocketAddr {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let mut reply = buf[..n].to_vec();
            if reply.len() < 12 {
                continue;
            }
            reply[2] |= 0x80; // a response
            reply[3] = (reply[3] & 0xf0) | 3; // NXDOMAIN
            let sock = sock.try_clone().unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                let _ = sock.send_to(&reply, from);
            });
        }
    });
    addr
}

/// A stand-in for sudo. Installed setuid in a user namespace where we are
/// root, it really makes its caller root there. Like sudo it resets the
/// environment, closes inherited fds, records the caller in SUDO_UID, adds
/// 022 to the umask and gives the command root's resource limits. On
/// request it also does what some sudo setups do to their command: a root
/// session keyring (pam_keyinit), a syscall filter or a tracer (intercept,
/// log_subcmds), lower limits (no core dumps).
const C_FAKE_SUDO: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (getenv("FAKE_SUDO_FAIL")) { fprintf(stderr, "fake sudo: authentication failure\n"); return 1; }
    int new_pgrp = getenv("FAKE_SUDO_NEW_PGRP") != NULL, new_session = getenv("FAKE_SUDO_SETSID") != NULL;
    int to_root = getenv("FAKE_SUDO_CHDIR") != NULL, use_pty = getenv("FAKE_SUDO_USE_PTY") != NULL;
    int low_limits = getenv("FAKE_SUDO_LOW_LIMITS") != NULL, keyring = getenv("FAKE_SUDO_KEYRING") != NULL;
    int filter = getenv("FAKE_SUDO_SECCOMP") != NULL, trace = getenv("FAKE_SUDO_TRACE") != NULL;
    char uid[32], gid[32];
    const char *forced = getenv("FAKE_SUDO_UID");
    if (forced) snprintf(uid, sizeof uid, "%s", forced); else snprintf(uid, sizeof uid, "%u", getuid());
    snprintf(gid, sizeof gid, "%u", getgid());
    if (argc < 3 || strcmp(argv[1], "--") != 0) { fprintf(stderr, "fake sudo: usage: sudo -- cmd\n"); return 1; }
    clearenv();
    setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/root", 1);
    setenv("SUDO_UID", uid, 1);
    setenv("SUDO_GID", gid, 1);
    for (int fd = 3; fd < 1024; fd++) close(fd);
    /* Like sudo variants that give the command a group, or (use_pty) a whole
       session, of its own. */
    if (new_pgrp) setpgid(0, 0);
    if (new_session) setsid();
    /* Like sudo with `runcwd` in sudoers, or -D. */
    if (to_root && chdir("/") != 0) return 1;
    /* Like sudo's default `umask 0022`, and pam_limits giving root its own
       limits (here: more open files, within the hard limit). */
    umask(umask(0) | 022);
    struct rlimit files;
    getrlimit(RLIMIT_NOFILE, &files);
    files.rlim_cur = files.rlim_max < 4096 ? files.rlim_max : 4096;
    if (setrlimit(RLIMIT_NOFILE, &files)) { perror("fake sudo: setrlimit"); return 1; }
    /* Like sudo's use_pty: a monitor in a session of its own, with a new pty
       as controlling terminal, runs the command in the pty's foreground group.
       When the command exits, so does the monitor, the session leader: the
       pty hangs up whatever is still in that group. */
    if (use_pty) {
        int m = posix_openpt(O_RDWR | O_NOCTTY);
        if (m < 0 || grantpt(m) || unlockpt(m)) { perror("fake sudo: pty"); return 1; }
        pid_t monitor = fork();
        if (monitor > 0) {
            int st;
            waitpid(monitor, &st, 0);
            return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
        }
        setsid();
        int s = open(ptsname(m), O_RDWR);
        if (s < 0) { perror("fake sudo: open pty"); _exit(1); }
        pid_t cmd = fork();
        if (cmd > 0) {
            int st;
            setpgid(cmd, cmd);
            tcsetpgrp(s, cmd);
            waitpid(cmd, &st, 0);
            _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 1);
        }
        setpgid(0, 0);
        while (tcgetpgrp(s) != getpid()) usleep(1000);
        close(s);
        close(m);
    }
    if (setgroups(0, NULL) || setresgid(0, 0, 0) || setresuid(0, 0, 0)) { perror("fake sudo"); return 1; }
    if (low_limits) {
        struct rlimit core, nofile;
        getrlimit(RLIMIT_CORE, &core);
        getrlimit(RLIMIT_NOFILE, &nofile);
        core.rlim_cur = 0;
        nofile.rlim_cur = 300;
        if (setrlimit(RLIMIT_CORE, &core) || setrlimit(RLIMIT_NOFILE, &nofile)) { perror("fake sudo: limits"); return 1; }
    }
    if (keyring && syscall(SYS_keyctl, 1 /* JOIN_SESSION_KEYRING */, "fake-sudo-root") < 0) {
        perror("fake sudo: keyctl"); return 1;
    }
    if (filter) {
        struct sock_filter allow[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
        struct sock_fprog prog = { 1, allow };
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) { perror("fake sudo: seccomp"); return 1; }
    }
    if (trace) {
        pid_t cmd = fork();
        if (cmd > 0) {
            int st;
            while (waitpid(cmd, &st, 0) == cmd && WIFSTOPPED(st)) {
                int sig = WSTOPSIG(st) == SIGTRAP ? 0 : WSTOPSIG(st);
                ptrace(PTRACE_CONT, cmd, 0, sig);
            }
            return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
        }
        if (ptrace(PTRACE_TRACEME, 0, 0, 0)) { perror("fake sudo: ptrace"); _exit(1); }
    }
    execv(argv[2], argv + 2);
    perror("fake sudo: exec");
    return 127;
}
"#;

/// A directory holding the fake `sudo`, built once.
fn fake_sudo_dir() -> Option<PathBuf> {
    static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = tmp_dir("fake-sudo");
        let src = dir.join("sudo.c");
        std::fs::write(&src, C_FAKE_SUDO).unwrap();
        let bin = dir.join("sudo");
        let ok = Command::new("cc")
            .arg("-o")
            .arg(&bin)
            .arg(&src)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return None;
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o4755)).unwrap();
        // Everything inside the namespace runs as uids we do not own: let
        // them into our per-test directories.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        Some(dir)
    })
    .clone()
}

/// Can we build a CentOS-7-like world: a user namespace with subordinate
/// uids where nested user namespaces are forbidden?
fn centos7_simulation_works() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let ok = have("cc")
            && have("setpriv")
            && Command::new("unshare")
                .args(["--user", "--map-auto", "--map-root-user", "--", "true"])
                .status()
                .is_ok_and(|s| s.success());
        if !ok {
            eprintln!(
                "SKIP: cannot simulate a host without user namespaces (needs cc, setpriv, newuidmap and /etc/subuid)"
            );
        }
        ok
    })
}

macro_rules! require_centos7 {
    ($($tool:expr),*) => {{
        require!($($tool),*);
        if !centos7_simulation_works() { return; }
    }};
}

/// Run proxytun like on CentOS 7: in a user namespace where nested user
/// namespaces are forbidden (max_user_namespaces = 0), as uid 1000 with
/// groups 1000 and 1001 (`as_user`) or as root, with our fake sudo on PATH.
fn run_like_centos7(cfg: &Path, extra: &[&str], argv: &[&str], as_user: bool, env: &[(&str, &str)]) -> Out {
    let sudo_dir = fake_sudo_dir().expect("fake sudo builds");
    let mut cmd = Command::new("unshare");
    cmd.args(["--user", "--map-auto", "--map-root-user", "--", "sh", "-c"]);
    let drop = if as_user {
        "setpriv --reuid=1000 --regid=1000 --groups=1000,1001 --"
    } else {
        ""
    };
    cmd.arg(format!(
        "echo 0 > /proc/sys/user/max_user_namespaces && PATH=\"$0:$PATH\" exec {drop} \"$@\""
    ));
    cmd.arg(&sudo_dir)
        .arg(BIN)
        .arg("-c")
        .arg(cfg)
        .args(extra)
        .arg("--")
        .args(argv);
    run_cmd(cmd, env)
}

/// A test directory that uids other than ours (inside the namespace) can use.
fn shared_dir(name: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp_dir(name);
    // Sticky, as /tmp is: the other uids may add files, but not replace or
    // remove ours (scripts we run among them).
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o1777)).unwrap();
    d
}

#[test]
fn without_user_namespaces_sudo_sets_up_and_the_program_runs_as_the_user() {
    require_centos7!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = shared_dir("sudo-ok");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let script = "id -u; id -G; grep -E '^Cap(Eff|Prm)' /proc/self/status; grep nameserver /etc/resolv.conf; \
                  sleep 0.3; echo parent=$(cat /proc/$(cut -d' ' -f4 /proc/$$/stat)/comm); \
                  curl -sS --max-time 20 http://sudo.test/";
    let out = run_like_centos7(&cfg, &[], &["sh", "-c", script], true, &[]);
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("asking sudo"), "{}", out.dump());
    assert_eq!(lines[0], "1000", "the user's uid, not root's\n{}", out.dump());
    assert_eq!(lines[1], "1000 1001", "the user's own groups\n{}", out.dump());
    assert_eq!(lines[2], "CapPrm:\t0000000000000000", "{}", out.dump());
    assert_eq!(lines[3], "CapEff:\t0000000000000000", "{}", out.dump());
    assert_eq!(lines[4], "nameserver 198.19.255.53", "{}", out.dump());
    assert_eq!(lines[5], "parent=proxytun", "the root helper is gone\n{}", out.dump());
    assert!(out.stdout.ends_with(BODY), "{}", out.dump());
    assert_eq!(mock.hosts(), ["sudo.test"]);
}

#[test]
fn the_users_environment_and_directory_survive_sudo() {
    require_centos7!();
    let dir = shared_dir("sudo-env");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let mut cmd = Command::new("unshare");
    let sudo_dir = fake_sudo_dir().unwrap();
    // Start from the test directory with a variable sudo would reset.
    cmd.current_dir(&dir);
    cmd.args(["--user", "--map-auto", "--map-root-user", "--", "sh", "-c"]);
    cmd.arg("echo 0 > /proc/sys/user/max_user_namespaces && PATH=\"$0:$PATH\" exec setpriv --reuid=1000 --regid=1000 --groups=1000 -- \"$@\"");
    cmd.arg(&sudo_dir)
        .arg(BIN)
        .arg("-c")
        .arg(&cfg)
        .args(["--", "sh", "-c", "echo $MARK; pwd; echo $HOME"]);
    // FAKE_SUDO_CHDIR: a sudo that changes directory (runcwd, -D) must not
    // move the program.
    let out = run_cmd(
        cmd,
        &[("MARK", "kept"), ("HOME", "/home/someone"), ("FAKE_SUDO_CHDIR", "1")],
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(
        lines,
        ["kept", dir.to_str().unwrap(), "/home/someone"],
        "{}",
        out.dump()
    );
}

#[test]
fn no_sudo_refuses_when_user_namespaces_are_unusable() {
    require_centos7!();
    let dir = shared_dir("no-sudo");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let marker = dir.join("ran");
    let touch = format!("touch {}", marker.display());
    let out = run_like_centos7(&cfg, &["--no-sudo"], &["sh", "-c", &touch], true, &[]);
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("user namespaces are not usable"), "{}", out.dump());
    assert!(out.stderr.contains("--no-sudo"), "{}", out.dump());
    assert!(!marker.exists(), "the program must not run");
}

#[test]
fn a_failed_sudo_is_reported_and_nothing_runs() {
    require_centos7!();
    let dir = shared_dir("sudo-fail");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let marker = dir.join("ran");
    let touch = format!("touch {}", marker.display());
    let out = run_like_centos7(&cfg, &[], &["sh", "-c", &touch], true, &[("FAKE_SUDO_FAIL", "1")]);
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("sudo failed"), "{}", out.dump());
    assert!(!marker.exists(), "the program must not run");
}

#[test]
fn a_sudo_wrapper_ahead_on_path_is_passed_over_for_sudo_itself() {
    require_centos7!();
    let dir = shared_dir("sudo-wrapper");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // Like devtoolset's sudo (`scl enable`): root's, not setuid, a script
    // that rewrites the command line for the real sudo.
    let root = r#"cp "$BIN" "$D/pt" && mkdir "$D/wrapper" && printf '#!/bin/sh\ntouch "%s/wrapper-ran"\nexit 127\n' "$D" > "$D/wrapper/sudo" && chmod 755 "$D/wrapper/sudo""#;
    let user = r#"export PATH="$D/wrapper:$PATH"; "$D/pt" -c "$D/cfg.toml" -- echo ran; echo "exit=$?"; "$D/pt" -c "$D/cfg.toml" --doctor | grep 'sudo mode'"#;
    let out = sh_like_centos7(&dir, root, user);
    assert!(
        !dir.join("wrapper-ran").exists(),
        "the wrapper must not run\n{}",
        out.dump()
    );
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.get(..2), Some(&["ran", "exit=0"][..]), "{}", out.dump());
    // --doctor names the sudo a run uses.
    let sudo = fake_sudo_dir().unwrap().join("sudo");
    let named = format!("runs will ask {} to", sudo.display());
    assert!(lines[2].contains(&named), "{}", out.dump());
}

#[test]
fn the_helper_serves_only_the_user_sudo_was_run_by() {
    require_centos7!();
    let dir = shared_dir("sudo-wrong-uid");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let marker = dir.join("ran");
    let touch = format!("touch {}", marker.display());
    // sudo claims another caller than the owner of proxytun's socket. The
    // helper reaches the socket with that caller's file permissions, so it
    // cannot even connect to proxytun's private directory.
    let out = run_like_centos7(&cfg, &[], &["sh", "-c", &touch], true, &[("FAKE_SUDO_UID", "1234")]);
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("connect to proxytun: EACCES"), "{}", out.dump());
    assert!(!marker.exists(), "the program must not run");
}

#[test]
fn root_gets_a_namespace_without_sudo_and_stays_root() {
    require_centos7!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = shared_dir("root");
    let cfg = write_cfg(&dir, mock.addr, "sniff = false", "");
    let script = "id -u; grep '^CapEff' /proc/self/status; curl -sS --max-time 20 http://root.test/";
    let out = run_like_centos7(&cfg, &[], &["sh", "-c", script], false, &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines[0], "0", "{}", out.dump());
    assert_ne!(
        lines[1],
        "CapEff:\t0000000000000000",
        "root keeps its capabilities\n{}",
        out.dump()
    );
    assert!(!out.stderr.contains("sudo"), "{}", out.dump());
    assert!(out.stdout.ends_with(BODY), "{}", out.dump());
    assert_eq!(mock.hosts(), ["root.test"]);
}

#[test]
fn the_program_joins_proxytuns_process_group_whatever_sudo_does() {
    require_centos7!();
    let dir = shared_dir("sudo-pgrp");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // The program's group, and its parent's (proxytun, once the helper is gone).
    let script = "sleep 0.3; P=$(cut -d' ' -f4 /proc/$$/stat); \
                  echo $(cut -d' ' -f5 /proc/$$/stat) $(cut -d' ' -f5 /proc/$P/stat)";
    // sudo putting its command into a group of its own: the program still
    // joins ours, so terminal and group signals reach it.
    let out = run_like_centos7(&cfg, &[], &["sh", "-c", script], true, &[("FAKE_SUDO_NEW_PGRP", "1")]);
    assert_eq!(out.code, 0, "{}", out.dump());
    let groups: Vec<&str> = out.stdout.split_whitespace().collect();
    assert_eq!(groups.len(), 2, "{}", out.dump());
    assert_eq!(
        groups[0],
        groups[1],
        "program and proxytun share a process group\n{}",
        out.dump()
    );
    assert!(!out.stderr.contains("session of its own"), "{}", out.dump());

    // A session of its own (sudo's use_pty) cannot be undone: say so.
    let out = run_like_centos7(&cfg, &[], &["true"], true, &[("FAKE_SUDO_SETSID", "1")]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("session of its own"), "{}", out.dump());
}

/// Run `root` as root, then `user` as uid 1000 (groups 1000, 1001), each with
/// `sh -c`, in the CentOS-7-like world: `$BIN` is proxytun, `$D` is `dir`,
/// and our fake sudo is on PATH.
fn sh_like_centos7(dir: &Path, root: &str, user: &str) -> Out {
    let sudo_dir = fake_sudo_dir().expect("fake sudo builds");
    let mut cmd = Command::new("unshare");
    // Not whatever the test runner's stdin is: a socket there would answer
    // a mistaken setup entry and keep it waiting.
    cmd.stdin(Stdio::null());
    cmd.args(["--user", "--map-auto", "--map-root-user", "--", "sh", "-c"]);
    cmd.arg(format!(
        "echo 0 > /proc/sys/user/max_user_namespaces && PATH=\"$SUDO_DIR:$PATH\" && {root} && \
         exec setpriv --reuid=1000 --regid=1000 --groups=1000,1001 -- sh -c \"$USER_SCRIPT\""
    ));
    run_cmd(
        cmd,
        &[
            ("BIN", BIN),
            ("D", dir.to_str().unwrap()),
            ("SUDO_DIR", sudo_dir.to_str().unwrap()),
            ("USER_SCRIPT", user),
        ],
    )
}

#[test]
fn proxytun_refuses_root_through_sudo_or_a_setuid_copy() {
    require_centos7!();
    let dir = shared_dir("refuse-root");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // A copy installed setuid root, as an admin might to spare users sudo.
    let root = "cp \"$BIN\" \"$D/suid\" && chmod 4755 \"$D/suid\"";
    // With a sudoers rule for proxytun, any of these would give the user a
    // root program: the normal command line, the namespace setup entry
    // (fd 0 named as its socket), a setuid copy, and that copy
    // playing helper with a SUDO_UID of the user's choosing.
    let user = "\
        sudo -- \"$BIN\" -c \"$D/cfg.toml\" -- touch \"$D/ran\"; echo sudo=$?; \
        sudo -- \"$BIN\" __proxytun_setup 0 198.18.0.0/15 - -- touch \"$D/ran\"; echo setup=$?; \
        \"$D/suid\" -c \"$D/cfg.toml\" -- touch \"$D/ran\"; echo suid=$?; \
        SUDO_UID=1000 SUDO_GID=1000 \"$D/suid\" __proxytun_root_setup \"$D/ctl\"; echo suid-helper=$?";
    let out = sh_like_centos7(&dir, root, user);
    let codes: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(
        codes,
        ["sudo=2", "setup=2", "suid=2", "suid-helper=1"],
        "{}",
        out.dump()
    );
    assert_eq!(
        out.stderr.matches("refuses to run as root through sudo").count(),
        2,
        "{}",
        out.dump()
    );
    assert!(
        out.stderr.contains("must not be installed setuid root"),
        "{}",
        out.dump()
    );
    assert!(
        out.stderr.contains("the helper must be started by sudo"),
        "{}",
        out.dump()
    );
    assert!(!dir.join("ran").exists(), "nothing may run");
}

#[test]
fn under_sudo_a_setuid_program_cannot_regain_root() {
    require_centos7!();
    let dir = shared_dir("sudo-nnp");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // The network in there is the user's; our fake sudo, setuid root, stands
    // for any setuid program that would trust it.
    let script = "sudo -- \"$(command -v id)\" -u || echo refused";
    let out = run_like_centos7(&cfg, &[], &["sh", "-c", script], true, &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(out.stdout.trim(), "refused", "{}", out.dump());
}

/// A client of the root helper that is not proxytun: it runs sudo itself
/// and then misbehaves, is merely slow, or looks at the program side
/// (`dropped`), as `case` says.
const PY_HELPER_CLIENT: &str = r#"
import os, socket, struct, subprocess, sys, time
binary, d, case = sys.argv[1:4]
path = os.path.join(d, "ctl-" + case)
helper = ["sudo", "--", binary, "__proxytun_root_setup", path]

def listener():
    l = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    l.bind(path)
    l.listen(1)
    return l

def again(n):
    """Start over with a fresh socket path, for the n-th try."""
    global path, helper
    path = os.path.join(d, f"ctl-{case}-{n}")
    helper = ["sudo", "--", binary, "__proxytun_root_setup", path]

def hostile_end():
    """The receiving end of a socketpair with fds in flight inside it whose
    last close blocks for 20 s: a socket with SO_LINGER and unsent data, and
    its peer, which never reads."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    a = socket.create_connection(srv.getsockname())
    b, _ = srv.accept()
    a.setblocking(False)
    try:
        while True:
            a.send(b"x" * 65536)
    except BlockingIOError:
        pass
    a.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 20))
    x, y = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    socket.send_fds(x, [b"in flight"], [a.fileno(), b.fileno()])
    for s in (a, b, srv, x):
        s.close()  # in flight still: not the last
    return y

def send_and_exit(c, y):
    """Send `y` on `c`, drop our copy at once and exit. Our close follows the
    send so closely that the copy sent is the last (we must have closed ours,
    the caller, before). Should we still be late, the receiver gone already,
    ours is the last and we linger instead: our output goes nowhere and
    nobody waits for us."""
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, 1)
    os.dup2(null, 2)
    try:
        socket.send_fds(c, [b"junk\0"], [y.fileno()])
    except OSError:
        os._exit(0)  # the helper hung up first: ours is the only copy
    y.close()
    os._exit(0)

# A helper that would block on them does so only if its copy is the last,
# which depends on timing (our sender's close against its own): five tries.
TRIES = 5

if case == "queued":
    # Queued on the connection, never read: the helper turns down a socket
    # that is not the sudo caller's and hangs up.
    worst = 0
    for n in range(TRIES):
        again(n)
        y = hostile_end()
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            l = listener()
            os.write(w, b"x")
            c, _ = l.accept()
            send_and_exit(c, y)
        y.close()
        os.read(r, 1)
        start = time.monotonic()
        rc = subprocess.call(helper)
        worst = max(worst, time.monotonic() - start)
    print(f"rc={rc} after {worst:.0f}s", flush=True)
    sys.exit()

if case == "stranger":
    # The socket belongs to our child, not to the process that ran sudo.
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        l = listener()
        os.write(w, b"x")
        c, _ = l.accept()
        uid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        print("peer uid:", uid, flush=True)
        print("got:", c.recv(4096).decode(errors="replace"), flush=True)
        os._exit(0)
    os.read(r, 1)
    rc = subprocess.call(helper)
    os.waitpid(pid, 0)
    print(f"rc={rc}", flush=True)
    sys.exit()

if case == "linger":
    # With a malformed request: the program side, not root, gets them.
    worst = 0
    for n in range(TRIES):
        again(n)
        y = hostile_end()
        l = listener()
        p = subprocess.Popen(helper)
        c, _ = l.accept()
        start = time.monotonic()
        r, w = os.pipe()
        if os.fork() == 0:
            os.read(r, 1)
            send_and_exit(c, y)
        y.close()
        os.write(w, b"x")
        got = c.recv(4096)[:2].decode(errors="replace")
        rc = p.wait(timeout=90)
        worst = max(worst, time.monotonic() - start)
    print("got:", got, flush=True)
    print(f"rc={rc} after {worst:.0f}s", flush=True)
    sys.exit()
l = listener()
p = subprocess.Popen(helper)
c, _ = l.accept()
start = time.monotonic()
if case == "silent":
    rc = p.wait(timeout=30)
    print(f"rc={rc} after {time.monotonic() - start:.0f}s", flush=True)
    sys.exit()
if case == "dropped":
    # Nothing sent yet, so the program side (the helper's child) has read
    # nothing: it must be us already, give or take the time it takes to
    # drop. Not found within 5 s fails too.
    helper_pid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]

    def children():
        for e in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open(f"/proc/{e}/stat") as f:
                    if int(f.read().rsplit(")", 1)[1].split()[1]) == helper_pid:
                        yield e
            except OSError:
                pass  # gone meanwhile

    def state(pid):
        try:
            with open(f"/proc/{pid}/status") as f:
                st = dict(l.split(":", 1) for l in f.read().splitlines() if ":" in l)
        except OSError:
            return None
        return (f"Uid {' '.join(st['Uid'].split())}, Gid {' '.join(st['Gid'].split())}, "
                f"CapPrm {int(st['CapPrm'], 16)}, CapEff {int(st['CapEff'], 16)}, "
                f"NoNewPrivs {st['NoNewPrivs'].strip()}")

    me = f"Uid {' '.join([str(os.getuid())] * 4)}, Gid {' '.join([str(os.getgid())] * 4)}, "
    want = me + "CapPrm 0, CapEff 0, NoNewPrivs 1"
    seen = "not found"
    deadline = time.monotonic() + 5
    while seen != want and time.monotonic() < deadline:
        for k in children():
            seen = state(k) or seen
            if seen == want:
                break
        else:
            time.sleep(0.02)
    print("program side:", seen, flush=True)
    c.send(b"junk\0")
    print("got:", c.recv(4096)[:2].decode(errors="replace"), flush=True)
    print(f"rc={p.wait()}", flush=True)
    sys.exit()
rng, pgrp, inherit = {
    "range": ("10.0.0.0/30", os.getpgrp(), "-"),
    "pgrp": ("198.18.0.0/15", 1, "-"),
    # Claims an inherited fd 9 but sends none.
    "fds": ("198.18.0.0/15", os.getpgrp(), "9"),
    "late": ("198.18.0.0/15", os.getpgrp(), "-"),
}[case]
marker = os.path.join(d, "ran-" + case)
fields = ["3", rng, str(pgrp), "-", "22", "0", inherit, "2", "touch", marker, "PATH=/usr/bin:/bin"]
cwd = os.open(d, os.O_PATH)
socket.send_fds(c, [b"".join(f.encode() + b"\0" for f in fields)], [0, 1, 2, cwd])
print("got:", c.recv(4096)[:2].decode(errors="replace"), flush=True)
print(f"rc={p.wait()}", flush=True)
if case == "late":
    # Longer than the helper waits for us: the program still waits.
    time.sleep(12)
    c.send(b"G")
    for _ in range(50):
        if os.path.exists(marker):
            break
        time.sleep(0.1)
    print("ran" if os.path.exists(marker) else "did not run", flush=True)
"#;

#[test]
fn the_helper_trusts_neither_the_socket_nor_the_request() {
    require_centos7!("python3");
    let dir = shared_dir("helper-client");
    std::fs::write(dir.join("client.py"), PY_HELPER_CLIENT).unwrap();
    let cases = ["stranger", "range", "pgrp", "fds", "linger", "queued", "silent", "late"];
    let user = format!(
        "for c in {}; do python3 \"$D/client.py\" \"$BIN\" \"$D\" $c > \"$D/out-$c\" 2>&1 & done; wait",
        cases.join(" ")
    );
    let out = sh_like_centos7(&dir, "true", &user);
    assert_eq!(out.code, 0, "{}", out.dump());
    let got = |c: &str| std::fs::read_to_string(dir.join(format!("out-{c}"))).unwrap();
    let all = || cases.map(|c| format!("--- {c} ---\n{}", got(c))).join("\n");
    // A socket that is not the sudo caller's own (someone else's proxytun, or
    // anything listening) sees the user connecting, not root, and is told
    // nothing.
    assert!(got("stranger").contains("peer uid: 1000\n"), "{}", all());
    assert!(got("stranger").contains("got: \n"), "{}", all());
    assert!(got("stranger").ends_with("rc=1\n"), "{}", all());
    assert!(
        got("stranger").contains("the socket was not created by the process that ran sudo"),
        "{}",
        all()
    );

    // Requests proxytun would never send.
    assert!(
        got("range").contains("fake-ip range 10.0.0.0/30 out of bounds"),
        "{}",
        all()
    );
    assert!(
        got("range").contains("got: ER\n") && got("range").ends_with("rc=1\n"),
        "{}",
        all()
    );
    assert!(got("pgrp").contains("process group 1 is not the caller's"), "{}", all());
    assert!(
        got("pgrp").contains("got: ER\n") && got("pgrp").ends_with("rc=1\n"),
        "{}",
        all()
    );
    assert!(got("fds").contains("expected 5 fds"), "{}", all());
    assert!(got("fds").ends_with("rc=1\n"), "{}", all());
    // Whatever fds a client sends, root never holds them: closing them (the
    // socket lingers for 20 s) cannot keep it, and sudo, waiting.
    assert!(got("linger").contains("malformed request"), "{}", all());
    assert!(got("linger").contains("got: ER\n"), "{}", all());
    let secs = |c: &str| -> u64 {
        got(c)
            .lines()
            .last()
            .and_then(|l| l.strip_prefix("rc=1 after "))
            .and_then(|s| s.strip_suffix('s'))
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("{}", all()))
    };
    assert!(secs("linger") < 5, "{}", all());
    // Nor when they are only queued on the connection, and the helper ends
    // it without reading (here: turning down a stranger's socket).
    assert!(
        got("queued").contains("the socket was not created by the process that ran sudo"),
        "{}",
        all()
    );
    assert!(secs("queued") < 5, "{}", all());
    // A client that never talks does not keep root waiting.
    assert!((5..=15).contains(&secs("silent")), "{}", all());
    // That limit is for talking to root only: the program, the helper gone,
    // waits for the go-ahead as long as proxytun takes.
    assert!(got("late").ends_with("got: OK\nrc=0\nran\n"), "{}", all());
    for c in ["range", "pgrp", "fds"] {
        assert!(!dir.join(format!("ran-{c}")).exists(), "{c}: nothing may run");
    }
}

#[test]
fn the_program_side_is_the_user_without_capabilities_and_with_no_new_privs_before_it_reads_the_request() {
    require_centos7!("python3");
    let dir = shared_dir("helper-dropped");
    std::fs::write(dir.join("client.py"), PY_HELPER_CLIENT).unwrap();
    let user = "python3 \"$D/client.py\" \"$BIN\" \"$D\" dropped > \"$D/out\" 2>&1";
    let out = sh_like_centos7(&dir, "true", user);
    let got = std::fs::read_to_string(dir.join("out")).unwrap();
    assert_eq!(out.code, 0, "{got}\n{}", out.dump());
    // Whatever a client sends lands in a process of the user's, which no
    // setuid program in the user's network can take back to root.
    assert!(
        got.contains(
            "program side: Uid 1000 1000 1000 1000, Gid 1000 1000 1000 1000, CapPrm 0, CapEff 0, NoNewPrivs 1\n"
        ),
        "{got}"
    );
    assert!(got.contains("malformed request"), "{got}");
    // The helper's own complaint goes to the same file and may land before
    // or after the client's "got" line.
    assert!(got.contains("got: ER\n") && got.ends_with("rc=1\n"), "{got}");
}

/// Join a session keyring named argv[1], then run argv[2:].
const PY_JOIN_KEYRING: &str = r#"
import ctypes, os, sys
if ctypes.CDLL(None, use_errno=True).syscall(250, 1, sys.argv[1].encode()) < 0:  # keyctl JOIN (x86_64)
    sys.exit("keyctl: %d" % ctypes.get_errno())
os.execvp(sys.argv[2], sys.argv[2:])
"#;

/// Print the name of our session keyring.
const PY_SESSION_KEYRING: &str = r#"
import ctypes
buf = ctypes.create_string_buffer(4096)
n = ctypes.CDLL(None).syscall(250, 6, -3, buf, 4096)  # keyctl DESCRIBE @s (x86_64)
print(buf.value.decode().split(";")[-1] if n > 0 else "none")
"#;

/// Run argv[1:] under a syscall filter that fails keyctl with EPERM, as
/// Docker's default seccomp profile does. Needs CAP_SYS_ADMIN (no
/// no_new_privs, so that sudo still works under it).
const PY_NO_KEYCTL: &str = r#"
import ctypes, os, struct, sys
ins = lambda code, k, jt=0, jf=0: struct.pack("HBBI", code, jt, jf, k)
prog = ins(0x20, 0) + ins(0x15, 250, 0, 1) + ins(0x06, 0x00050001) + ins(0x06, 0x7fff0000)
buf = ctypes.create_string_buffer(prog)
class Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
fp = Fprog(len(prog) // 8, ctypes.addressof(buf))
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(22, 2, ctypes.byref(fp), 0, 0) != 0:  # PR_SET_SECCOMP, FILTER
    sys.exit("seccomp: %d" % ctypes.get_errno())
os.execvp(sys.argv[1], sys.argv[1:])
"#;

#[test]
fn the_callers_own_session_keyring_reaches_the_program_in_either_mode() {
    require_centos7!("python3");
    let dir = shared_dir("sudo-own-keyring");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    std::fs::write(dir.join("join.py"), PY_JOIN_KEYRING).unwrap();
    std::fs::write(dir.join("session.py"), PY_SESSION_KEYRING).unwrap();
    // Without sudo (user namespaces), as the reference.
    let mut cmd = Command::new("python3");
    cmd.arg(dir.join("join.py"))
        .args(["callers-own", BIN, "-c", dir.join("cfg.toml").to_str().unwrap(), "--"])
        .arg("python3")
        .arg(dir.join("session.py"));
    let plain = run_cmd(cmd, &[]);
    assert_eq!(
        (plain.code, plain.stdout.as_str()),
        (0, "callers-own\n"),
        "{}",
        plain.dump()
    );
    // Through sudo (without pam_keyinit) the same: not a fresh, empty one.
    let user = "python3 \"$D/join.py\" callers-own \"$D/pt\" -c \"$D/cfg.toml\" -- python3 \"$D/session.py\"";
    let out = sh_like_centos7(&dir, "cp \"$BIN\" \"$D/pt\"", user);
    assert!(out.stderr.contains("asking sudo"), "{}", out.dump());
    assert_eq!((out.code, out.stdout.as_str()), (0, "callers-own\n"), "{}", out.dump());
    // With pam_keyinit's root keyring in between, a fresh one of the user's.
    let out = sh_like_centos7(&dir, "cp \"$BIN\" \"$D/pt\"", &format!("FAKE_SUDO_KEYRING=1 {user}"));
    assert_eq!((out.code, out.stdout.as_str()), (0, "_ses\n"), "{}", out.dump());
}

#[test]
fn without_keyctl_the_helper_cannot_check_the_keyring_and_refuses() {
    require_centos7!("python3");
    let dir = shared_dir("sudo-no-keyctl");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    std::fs::write(dir.join("no-keyctl.py"), PY_NO_KEYCTL).unwrap();
    let marker = dir.join("ran");
    // A container's filter, the caller's and so the helper's too: the
    // program might be left with root's session keyring, unseen.
    let sudo_dir = fake_sudo_dir().unwrap();
    let mut cmd = Command::new("unshare");
    cmd.stdin(Stdio::null());
    cmd.args(["--user", "--map-auto", "--map-root-user", "--", "sh", "-c"]);
    cmd.arg(
        "echo 0 > /proc/sys/user/max_user_namespaces && PATH=\"$SUDO_DIR:$PATH\" exec python3 \"$D/no-keyctl.py\" \
         setpriv --reuid=1000 --regid=1000 --groups=1000 -- \"$BIN\" -c \"$CFG\" -- touch \"$MARK\"",
    );
    let out = run_cmd(
        cmd,
        &[
            ("BIN", BIN),
            ("D", dir.to_str().unwrap()),
            ("CFG", cfg.to_str().unwrap()),
            ("MARK", marker.to_str().unwrap()),
            ("SUDO_DIR", sudo_dir.to_str().unwrap()),
        ],
    );
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("asking sudo"), "{}", out.dump());
    assert!(
        out.stderr.contains("cannot tell whose session keyring"),
        "{}",
        out.dump()
    );
    assert!(!marker.exists(), "the program must not run");
}

/// The helper checks its caller through /proc: with an outer pid namespace's,
/// that would be some other process.
#[test]
fn the_helper_refuses_a_proc_with_other_pids() {
    require_centos7!();
    let dir = shared_dir("sudo-outer-proc");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let marker = dir.join("ran");
    let mut cmd = Command::new("unshare");
    cmd.args(["--user", "--map-auto", "--map-root-user", "--pid", "--fork", "sh", "-c"]);
    cmd.arg(
        "echo 0 > /proc/sys/user/max_user_namespaces && \
         PATH=\"$0:$PATH\" exec setpriv --reuid=1000 --regid=1000 --clear-groups -- \"$@\"",
    );
    cmd.arg(fake_sudo_dir().expect("fake sudo builds")).arg(BIN);
    cmd.arg("-c").arg(&cfg).args(["--", "touch"]).arg(&marker);
    let out = run_cmd(cmd, &[]);
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("another pid namespace"), "{}", out.dump());
    assert!(!marker.exists(), "the program must not run");
}

#[test]
fn the_helper_refuses_a_sudo_that_traces_or_filters_its_command() {
    require_centos7!();
    let dir = shared_dir("sudo-confined");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let marker = dir.join("ran");
    let touch = format!("touch {}", marker.display());
    // sudoers `intercept` / `log_subcmds`: the program would run with root
    // watching (and able to stop) its every exec.
    for (how, says) in [("FAKE_SUDO_SECCOMP", "syscall filter"), ("FAKE_SUDO_TRACE", "traced")] {
        let out = run_like_centos7(&cfg, &[], &["sh", "-c", &touch], true, &[(how, "1")]);
        assert_ne!(out.code, 0, "{how}\n{}", out.dump());
        assert!(out.stderr.contains(says), "{how}\n{}", out.dump());
        assert!(!marker.exists(), "{how}: the program must not run");
    }
}

#[test]
fn a_tmpdir_too_long_for_the_helper_socket_says_so() {
    require_centos7!();
    let dir = shared_dir("sudo-long-tmpdir");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let long = dir.join("t".repeat(100));
    std::fs::create_dir(&long).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&long, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let out = run_like_centos7(&cfg, &[], &["true"], true, &[("TMPDIR", long.to_str().unwrap())]);
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(
        out.stderr.contains("set TMPDIR to a shorter directory"),
        "{}",
        out.dump()
    );
}

#[test]
fn a_refused_tun_device_is_reported_not_handed_to_sudo() {
    require_centos7!();
    let dir = shared_dir("tun-refused");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let sudo_dir = fake_sudo_dir().unwrap();
    let mut cmd = Command::new("unshare");
    cmd.stdin(Stdio::null());
    // User namespaces work here; only the device is off-limits to the user,
    // as with an admin's mode 0600 or a container's device cgroup. Root
    // must not be asked to open it instead.
    cmd.args(["--user", "--map-auto", "--map-root-user", "--mount", "--", "sh", "-c"]);
    cmd.arg(
        "touch \"$D/no-tun\" && chmod 600 \"$D/no-tun\" && mount --bind \"$D/no-tun\" /dev/net/tun && \
         PATH=\"$SUDO_DIR:$PATH\" exec setpriv --reuid=1000 --regid=1000 --groups=1000 -- \
         \"$BIN\" -c \"$D/cfg.toml\" -- true",
    );
    let out = run_cmd(
        cmd,
        &[
            ("BIN", BIN),
            ("D", dir.to_str().unwrap()),
            ("SUDO_DIR", sudo_dir.to_str().unwrap()),
        ],
    );
    assert_ne!(out.code, 0, "{}", out.dump());
    assert!(
        out.stderr.contains("open /dev/net/tun: Permission denied"),
        "{}",
        out.dump()
    );
    assert!(!out.stderr.contains("asking sudo"), "{}", out.dump());
}

#[test]
fn the_log_file_is_never_someone_elses_nor_a_link() {
    require_centos7!();
    let dir = shared_dir("log-file");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // Another user got there first, with a file anyone may write and they
    // may read; or a link to wherever.
    // (A copy of proxytun: the user cannot reach our build directory.)
    let root = "touch \"$D/theirs\" && chmod 666 \"$D/theirs\" && mkfifo -m 666 \"$D/fifo\" && cp \"$BIN\" \"$D/pt\"";
    let user = "ln -s \"$D/own\" \"$D/link\"; \
        \"$D/pt\" -v -c \"$D/cfg.toml\" --log-file \"$D/theirs\" -- true; echo theirs=$?; \
        \"$D/pt\" -v -c \"$D/cfg.toml\" --log-file \"$D/link\" -- true; echo link=$?; \
        timeout 10 \"$D/pt\" -v -c \"$D/cfg.toml\" --log-file \"$D/fifo\" -- true; echo fifo=$?";
    let out = sh_like_centos7(&dir, root, user);
    let codes: Vec<&str> = out.stdout.lines().collect();
    // (A FIFO nobody reads: refused at once, not waited on.)
    assert_eq!(codes, ["theirs=1", "link=1", "fifo=1"], "{}", out.dump());
    assert!(out.stderr.contains("is not a regular file of yours"), "{}", out.dump());
    // ELOOP, worded differently by glibc and musl.
    assert!(out.stderr.contains("(os error 40)"), "{}", out.dump());
    assert_eq!(
        std::fs::metadata(dir.join("theirs")).unwrap().len(),
        0,
        "nothing logged to them"
    );
    assert!(!dir.join("own").exists(), "nothing created through the link");
}

#[test]
fn under_sudo_the_program_keeps_the_users_limits_umask_and_fds() {
    require_centos7!("bash");
    let dir = shared_dir("sudo-parity");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    std::fs::write(dir.join("five"), "inherited\n").unwrap();
    for n in 20..=60 {
        std::fs::write(dir.join(format!("f{n}")), format!("{n},")).unwrap();
    }
    // What the program sees of its process: sudo gives root other limits
    // (more, or fewer: no core dumps, fewer fds), another umask and session
    // keyring, and closes inherited fds; none of that may reach the program.
    // Two inherited fds sit right under the fd limit, where they must stay;
    // a band of them (each its own file) covers the numbers that are free
    // while they are put in place, so none may end up on another's number.
    std::fs::write(
        dir.join("parity.sh"),
        r#"ulimit -Sn 777; ulimit -Sc 1024; umask 002; trap '' PIPE; exec 775<"$D/five" 776>&1
for n in $(seq 20 60); do eval "exec $n<\"\$D/f$n\""; done
exec "$PT" -c "$D/cfg.toml" -- bash -c 'ulimit -Sn; ulimit -Hn; ulimit -Sc; umask; cat <&775; echo to-776 >&776;
  for n in $(seq 20 60); do cat <&$n; done; echo; grep -c fake-sudo-root /proc/keys; grep SigIgn /proc/self/status;
  ls /proc/self/fd | sort -n | tr "\n" " "'
"#,
    )
    .unwrap();
    // Without sudo (user namespaces), as the reference.
    let mut cmd = Command::new("bash");
    cmd.arg(dir.join("parity.sh"));
    let plain = run_cmd(cmd, &[("PT", BIN), ("D", dir.to_str().unwrap())]);
    assert_eq!(plain.code, 0, "{}", plain.dump());
    assert!(!plain.stderr.contains("asking sudo"), "{}", plain.dump());
    let lines: Vec<&str> = plain.stdout.lines().collect();
    assert_eq!(lines.len(), 10, "{}", plain.dump());
    assert_eq!(lines[0], "777", "{}", plain.dump());
    let band: Vec<String> = (20..=60).map(|n| n.to_string()).collect();
    assert_eq!(
        lines[2..],
        [
            "1024".to_string(),
            "0002".into(),
            "inherited".into(),
            "to-776".into(),
            format!("{},", band.join(",")),
            "0".into(),
            lines[8].to_string(),
            format!("0 1 2 3 {} 775 776 ", band.join(" ")),
        ],
        "{}",
        plain.dump()
    );
    assert_ne!(
        ignored_mask(lines[8]) & (1 << (libc::SIGPIPE - 1)),
        0,
        "SIGPIPE stays ignored\n{}",
        plain.dump()
    );
    // Through sudo, the same. (A copy of proxytun: the user cannot reach our
    // build directory.)
    let out = sh_like_centos7(
        &dir,
        "cp \"$BIN\" \"$D/pt\"",
        "FAKE_SUDO_LOW_LIMITS=1 FAKE_SUDO_KEYRING=1 PT=\"$D/pt\" bash \"$D/parity.sh\"",
    );
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("asking sudo"), "{}", out.dump());
    assert_eq!(out.stdout, plain.stdout, "{}", out.dump());
}

#[test]
fn arguments_and_environment_need_not_be_utf8() {
    require_centos7!();
    let dir = shared_dir("not-utf8");
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // As with GBK file names and directories (in $PWD, or $TMPDIR, where
    // proxytun makes its own) on CentOS 7: the program gets the very bytes,
    // in either mode.
    std::fs::write(
        dir.join("odd.sh"),
        r#"BAD=$(printf '\377'); export BAD
TMPDIR="$D/$(printf '\304\343')"; mkdir -p -m 1777 "$TMPDIR"; export TMPDIR
exec "$PT" -c "$D/cfg.toml" -- sh -c 'printf "%s|%s" "$1" "$BAD" | od -An -tx1 | tr -d " \n"' sh "$(printf '\304\343')"
"#,
    )
    .unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg(dir.join("odd.sh"));
    let plain = run_cmd(cmd, &[("PT", BIN), ("D", dir.to_str().unwrap())]);
    assert_eq!((plain.code, plain.stdout.as_str()), (0, "c4e37cff"), "{}", plain.dump());
    let out = sh_like_centos7(&dir, "cp \"$BIN\" \"$D/pt\"", "PT=\"$D/pt\" sh \"$D/odd.sh\"");
    assert!(out.stderr.contains("asking sudo"), "{}", out.dump());
    assert_eq!((out.code, out.stdout.as_str()), (0, "c4e37cff"), "{}", out.dump());
}

#[test]
fn under_sudo_use_pty_the_program_survives_sudo_and_still_gets_ctrl_c() {
    require_centos7!("python3");
    let dir = shared_dir("sudo-use-pty");
    std::fs::write(dir.join("sig.py"), PY_SIGNAL).unwrap();
    std::fs::write(dir.join("press_ctrl_c.py"), PY_PTY_CTRL_C).unwrap();
    write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // sudo's pty session ends right after the helper: the program must have
    // left it, and is then out of our foreground group, so the terminal's
    // Ctrl+C reaches it only through us.
    let user = "FAKE_SUDO_USE_PTY=1 python3 \"$D/press_ctrl_c.py\" \"$D/pt\" -c \"$D/cfg.toml\" -- \
                python3 \"$D/sig.py\" SIGINT handler";
    let out = sh_like_centos7(&dir, "cp \"$BIN\" \"$D/pt\"", user);
    // (The fake sudo really made a pty session of its own.)
    assert!(out.stderr.contains("session of its own"), "{}", out.dump());
    assert!(out.stdout.contains("handled 1"), "{}", out.dump());
    assert!(out.stdout.starts_with("exit 3"), "{}", out.dump());

    // Ctrl+C reaches the whole pipeline there, not only its shell: else
    // `sleep` would go on, and proxytun with it, waiting for it.
    let user = "FAKE_SUDO_USE_PTY=1 python3 \"$D/press_ctrl_c.py\" \"$D/pt\" -c \"$D/cfg.toml\" -- \
                sh -c 'echo ready; sleep 30 | cat'";
    let out = sh_like_centos7(&dir, "cp \"$BIN\" \"$D/pt\"", user);
    assert!(out.stdout.starts_with("exit -2"), "{}", out.dump());
}

#[test]
fn as_root_the_namespace_files_never_go_to_tmpdir() {
    require_centos7!();
    let dir = shared_dir("root-tmpdir");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // Under a directory someone else controls, the resolv.conf root writes
    // could be swapped for a link mid-way: root uses /tmp whatever $TMPDIR
    // says (here: nowhere at all).
    let out = run_like_centos7(&cfg, &[], &["true"], false, &[("TMPDIR", "/nonexistent")]);
    assert_eq!(out.code, 0, "{}", out.dump());
}

// ------------------------------------------------ host ports and doctor --

/// Does this host have IPv6 on loopback?
fn have_ipv6_loopback() -> bool {
    std::net::TcpListener::bind("[::1]:0").is_ok()
}

#[test]
fn the_hosts_loopback_listeners_are_reachable_inside() {
    require!("curl");
    let mock = start_mock_proxy(1); // must stay untouched
    let dir = tmp_dir("hostports");
    let cfg = write_cfg(&dir, mock.addr, "", "");
    let lo = start_origin_on("127.0.0.1:0");
    let any = start_origin_on("0.0.0.0:0");
    let mut urls = vec![format!("http://127.0.0.1:{lo}/"), format!("http://127.0.0.1:{any}/")];
    if have_ipv6_loopback() {
        let v6 = start_origin_on("[::1]:0");
        urls.push(format!("http://[::1]:{v6}/"));
    } else {
        eprintln!("SKIP (part): no IPv6 on loopback");
    }
    let mut argv = vec!["curl", "-sS", "--max-time", "10"];
    argv.extend(urls.iter().map(String::as_str));
    let out = run(&cfg, &[], &argv, &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert_eq!(out.stdout, BODY.repeat(urls.len()), "{}", out.dump());
    assert!(
        mock.seen().is_empty(),
        "the host's own ports never go through the proxy"
    );
    assert!(out.stderr.contains("host ports reachable inside:"), "{}", out.dump());
    assert!(out.stderr.contains("routing to the host's own port"), "{}", out.dump());
}

#[test]
fn excluded_ports_and_no_host_ports_leave_the_port_to_the_program() {
    require!("curl", "python3");
    let dir = tmp_dir("hostports-off");
    let port = start_origin_on("127.0.0.1:0");
    // The program listens on the same port itself, then talks to it.
    let script = format!(
        "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); \
         s.bind(('127.0.0.1', {port})); s.listen(); print('own listener ok')"
    );
    for (top, extra) in [
        (format!("host_ports_exclude = [{port}]"), &[][..]),
        (String::new(), &["--no-host-ports"][..]),
    ] {
        let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
        let out = run(&cfg, extra, &["python3", "-c", &script], &[]);
        assert_eq!(out.stdout.trim(), "own listener ok", "{top} {extra:?}\n{}", out.dump());
        let out = run(
            &cfg,
            extra,
            &["curl", "-sS", "--max-time", "5", &format!("http://127.0.0.1:{port}/")],
            &[],
        );
        assert_ne!(out.code, 0, "not forwarded: {top} {extra:?}\n{}", out.dump());
    }
}

/// Both directions on, looked at often enough for the tests to see several
/// readings within their waits.
const LATE_PORTS: &str = "program_ports_forward = true\nports_scan_interval_ms = 500";

/// Fetch / from a port of the host's loopback; None if nobody answers.
fn fetch(port: u16) -> Option<String> {
    let mut c = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(2)).ok()?;
    c.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    c.write_all(b"GET / HTTP/1.0\r\n\r\n").ok()?;
    let mut s = String::new();
    c.read_to_string(&mut s).ok()?;
    (!s.is_empty()).then_some(s)
}

/// A port nobody listens on now, on any address.
fn free_port() -> u16 {
    TcpListener::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port()
}

/// For the program: once `go` exists, serve "from-inside" on `addr`:`port`
/// until `stop` exists, close, and stay until `end` exists.
const PY_LATE_SERVER: &str = r#"
import os, socket, sys, time
d, addr, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
def until(f):
    while not os.path.exists(os.path.join(d, f)): time.sleep(0.02)
until('go')
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port)); s.listen(); s.settimeout(0.05)
while not os.path.exists(os.path.join(d, 'stop')):
    try: c, _ = s.accept()
    except socket.timeout: continue
    c.settimeout(5); c.recv(1000); c.sendall(b'HTTP/1.0 200 OK\r\n\r\nfrom-inside'); c.close()
s.close()
until('end')
"#;

#[test]
fn a_host_port_opened_after_start_is_reachable_inside_until_it_closes() {
    require!("python3");
    let mock = start_mock_proxy(1); // must stay untouched
    let dir = tmp_dir("hostports-late");
    let cfg = write_cfg(&dir, mock.addr, LATE_PORTS, "");
    let port = free_port();
    // Refused, then answered, then refused again; then the program may have the port itself.
    let script = format!(
        r#"
import socket, time
def up():
    try:
        s = socket.create_connection(('127.0.0.1', {port}), 5); s.settimeout(5)
        return s.recv(10) == b'late'
    except OSError: return False
def until(want):
    end = time.monotonic() + 15
    while up() != want:
        assert time.monotonic() < end, want
        time.sleep(0.05)
assert not up()
open('{d}/refused', 'w'); until(True)
open('{d}/reached', 'w'); until(False)
# Reset by our own listener until the next reading, which frees the port.
end = time.monotonic() + 15
while True:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try: s.bind(('127.0.0.1', {port})); s.listen(); break
    except OSError:
        assert time.monotonic() < end
        time.sleep(0.05)
"#,
        d = dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("the first refusal", || dir.join("refused").exists());
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    l.set_nonblocking(true).unwrap();
    wait_for("the late port inside", || {
        if let Ok((mut c, _)) = l.accept() {
            let _ = c.write_all(b"late");
        }
        dir.join("reached").exists()
    });
    drop(l);
    let st = child.wait().unwrap();
    assert!(st.success(), "{}", log.lock().unwrap());
    assert!(mock.seen().is_empty(), "never through the proxy");
}

#[test]
fn a_port_the_program_opens_is_reachable_on_the_hosts_loopback_until_it_closes() {
    require!("python3");
    for (name, addr) in [("lo", "127.0.0.1"), ("any", "0.0.0.0")] {
        let dir = tmp_dir(&format!("program-port-{name}"));
        let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
        let port = free_port();
        let (d, p) = (dir.display().to_string(), port.to_string());
        let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", PY_LATE_SERVER, &d, addr, &p]);
        wait_for("start", || log.lock().unwrap().contains("namespace up"));
        assert_eq!(fetch(port), None);
        std::fs::write(dir.join("go"), "").unwrap();
        wait_for("the program's port on the host", || {
            fetch(port).is_some_and(|b| b.ends_with("from-inside"))
        });
        if let Some(ip) = host_ip() {
            assert!(
                TcpStream::connect_timeout(&SocketAddr::new(ip.into(), port), Duration::from_secs(2)).is_err(),
                "listening on {addr} inside must not open {ip} on the host"
            );
        }
        // Several readings later it still answers, and was taken for a host
        // port (and served back inside) at none of them.
        std::thread::sleep(Duration::from_millis(2500));
        assert!(fetch(port).is_some());
        let lines = log.lock().unwrap().clone();
        let said = lines
            .lines()
            .filter(|l| l.contains("reachable") && l.contains(&format!(":{port}")))
            .count();
        assert_eq!(said, 1, "{lines}");
        std::fs::write(dir.join("stop"), "").unwrap();
        wait_for("the host's side closing too", || {
            TcpListener::bind(("127.0.0.1", port)).is_ok()
        });
        std::fs::write(dir.join("end"), "").unwrap();
        assert!(child.wait().unwrap().success());
    }
}

#[test]
fn the_same_port_on_both_sides_stays_two_services() {
    require!("python3");
    let dir = tmp_dir("same-port");
    // The host's service has the port already; the program is to have its own.
    let on_host = start_origin_on("127.0.0.1:0");
    let top = format!("{LATE_PORTS}\nhost_ports_exclude = [{on_host}]");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
    let (d, p) = (dir.display().to_string(), on_host.to_string());
    // What the program itself finds on the port, asked over several readings.
    let script = "import os, socket, subprocess, sys, time\n\
        subprocess.Popen(['python3', '-c'] + sys.argv[1:])\n\
        d, port = sys.argv[2], int(sys.argv[4])\n\
        out = open(os.path.join(d, 'inside'), 'w')\n\
        while not os.path.exists(os.path.join(d, 'stop')):\n    \
            time.sleep(0.05)\n    \
            try: s = socket.create_connection(('127.0.0.1', port), 5); s.settimeout(5); s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n')\n    \
            except OSError: continue\n    \
            b = b''\n    \
            while True:\n        \
                r = s.recv(1000)\n        \
                if not r: break\n        \
                b += r\n    \
            out.write(b.decode().split()[-1] + '\\n'); out.flush()\n";
    std::fs::write(dir.join("go"), "").unwrap();
    let argv = ["python3", "-c", script, PY_LATE_SERVER, &d, "127.0.0.1", &p];
    let (mut child, log) = spawn_bg(&cfg, &argv);
    wait_for("both ports being noticed", || {
        log.lock().unwrap().contains("cannot be opened on the host")
    });
    let end = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < end {
        assert!(fetch(on_host).unwrap().ends_with(BODY), "the host reaches the host's");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::fs::write(dir.join("end"), "").unwrap();
    std::fs::write(dir.join("stop"), "").unwrap();
    assert!(child.wait().unwrap().success(), "{}", log.lock().unwrap());
    let inside = std::fs::read_to_string(dir.join("inside")).unwrap();
    assert!(inside.lines().count() > 5, "{inside}");
    assert!(
        inside.lines().all(|l| l == "from-inside"),
        "the program reaches its own: {inside}"
    );
}

#[test]
fn the_programs_ports_stay_inside_unless_asked_for() {
    require!("python3");
    let port = free_port();
    for (i, (top, extra)) in [
        ("ports_scan_interval_ms = 500".to_string(), None), // off unless asked for
        ("program_ports_forward = false".to_string(), None),
        (format!("{LATE_PORTS}\nprogram_ports_exclude = [{port}]"), None),
        (LATE_PORTS.to_string(), Some("--no-program-ports")),
        // Not looked for again before the interval is over.
        (
            "program_ports_forward = true\nports_scan_interval_ms = 60000".to_string(),
            None,
        ),
        // With both directions off no agent is left behind either.
        (
            "host_ports_forward = false\nprogram_ports_forward = false".to_string(),
            None,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tmp_dir(&format!("program-port-off-{i}"));
        let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
        std::fs::write(dir.join("go"), "").unwrap();
        std::fs::write(dir.join("end"), "").unwrap();
        let d = dir.display().to_string();
        let stop = dir.join("stop");
        let t = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_millis(2500);
            let mut seen = false;
            while Instant::now() < until {
                seen |= fetch(port).is_some();
                std::thread::sleep(Duration::from_millis(50));
            }
            std::fs::write(stop, "").unwrap();
            seen
        });
        let out = run(
            &cfg,
            extra.as_slice(),
            &["python3", "-c", PY_LATE_SERVER, &d, "127.0.0.1", &port.to_string()],
            &[],
        );
        assert_eq!(out.code, 0, "{}", out.dump());
        assert!(!t.join().unwrap(), "{top} {extra:?}\n{}", out.dump());
    }
}

#[test]
fn the_port_agent_is_no_child_of_the_program_and_outlives_it_only_for_its_tree() {
    require!("python3");
    let dir = tmp_dir("agent-tree");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    let port = free_port();
    // The program checks that it has no children, leaves a server behind and ends.
    let script = format!(
        r#"
import os, subprocess, sys
try: os.wait(); sys.exit('a child I did not start')
except ChildProcessError: pass
subprocess.Popen(['python3', '-c', sys.argv[1], '{d}', '127.0.0.1', '{port}'])
sys.exit(7)
"#,
        d = dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script, PY_LATE_SERVER]);
    wait_for("the program's end", || log.lock().unwrap().contains("program exited"));
    std::fs::write(dir.join("go"), "").unwrap();
    wait_for("the port of what it left behind", || fetch(port).is_some());
    // By its name (pidof, killall) it is no proxytun.
    let kids = std::fs::read_dir("/proc").unwrap().flatten().filter(|e| {
        let stat = std::fs::read_to_string(e.path().join("stat")).unwrap_or_default();
        stat.contains(&format!("(port-agent) S {} ", child.0.id()))
            && std::fs::read(e.path().join("cmdline")).is_ok_and(|c| c.starts_with(b"port-agent\0"))
    });
    assert_eq!(kids.count(), 1);
    std::fs::write(dir.join("stop"), "").unwrap();
    std::fs::write(dir.join("end"), "").unwrap();
    let start = Instant::now();
    assert_eq!(child.wait().unwrap().code(), Some(7), "{}", log.lock().unwrap());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the agent must not keep proxytun"
    );
}

/// The program must not get the port of an upstream proxy that is down: we
/// would connect to it there, and hand it the proxy's password.
#[test]
fn the_program_cannot_take_the_place_of_a_proxy_that_is_down() {
    require!("python3");
    let dir = tmp_dir("proxy-port");
    let (at_start, reloaded) = (free_port(), free_port());
    let addr = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
    let cfg = write_cfg(&dir, addr(at_start), LATE_PORTS, "");
    // Listens on both ports, and notes whatever connects.
    let script = format!(
        "import os, select, socket\n\
         ls = [socket.create_server(('127.0.0.1', p)) for p in ({at_start}, {reloaded})]\n\
         while not os.path.exists('{d}/end'):\n    \
             for l in select.select(ls, [], [], 0.05)[0]:\n        \
                 c, _ = l.accept(); open('{d}/got-%d' % l.getsockname()[1], 'w'); c.close()\n",
        d = dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    let said = |what: &str| log.lock().unwrap().contains(what);
    wait_for("the proxy's port being refused", || {
        said(&format!("port 127.0.0.1:{at_start} cannot be opened on the host"))
    });
    wait_for("the other port being opened", || {
        said(&format!("reachable on the host: 127.0.0.1:{reloaded}"))
    });
    assert!(TcpStream::connect(addr(at_start)).is_err());
    // A new configuration with a proxy where the program is already: not taken up.
    write_cfg(&dir, addr(reloaded), LATE_PORTS, "");
    unsafe { libc::kill(child.id() as i32, libc::SIGHUP) };
    wait_for("the reload being refused", || said("reload failed"));
    // Several probes and readings later.
    std::thread::sleep(Duration::from_millis(1500));
    std::fs::write(dir.join("end"), "").unwrap();
    assert!(child.wait().unwrap().success());
    for p in [at_start, reloaded] {
        assert!(!dir.join(format!("got-{p}")).exists(), "we connected to the program");
    }
}

/// The program restarting its server (a dev server's hot reload) finds the
/// port again, although the host has a service of the same number that is
/// waiting to be forwarded to it.
#[test]
fn a_restarted_service_of_the_programs_does_not_lose_its_port_to_the_hosts() {
    require!("python3");
    let dir = tmp_dir("port-restart");
    let port = free_port();
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "ports_scan_interval_ms = 200", "");
    let script = format!(
        "import os, socket, time\n\
         def until(f):\n    \
             while not os.path.exists('{d}/' + f): time.sleep(0.02)\n\
         s = socket.create_server(('127.0.0.1', {port}))\n\
         open('{d}/up', 'w'); until('restart'); s.close(); time.sleep(1.5)\n\
         s = socket.create_server(('127.0.0.1', {port}))\n",
        d = dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("the program's port", || dir.join("up").exists());
    let _on_host = TcpListener::bind(("127.0.0.1", port)).unwrap();
    // Long enough for the host's to be noticed, and left out.
    std::thread::sleep(Duration::from_millis(1000));
    std::fs::write(dir.join("restart"), "").unwrap();
    assert!(child.wait().unwrap().success(), "{}", log.lock().unwrap());
}

/// One port number is one service: the program's [::]:P must not answer on
/// the host's 127.0.0.1:P next to the host's own [::1]:P (`localhost` would
/// be either).
#[test]
fn a_port_the_host_has_on_ipv6_is_not_opened_on_ipv4_for_the_program() {
    require!("python3");
    if TcpListener::bind("[::1]:0").is_err() {
        eprintln!("SKIP: no IPv6 loopback");
        return;
    }
    let dir = tmp_dir("port-families");
    let on_host = start_origin_on("[::1]:0");
    let top = format!("{LATE_PORTS}\nhost_ports_exclude = [{on_host}]");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
    let script = format!(
        "import os, socket, time\n\
         s = socket.create_server(('::', {on_host}), family=socket.AF_INET6, dualstack_ipv6=True)\n\
         while not os.path.exists('{}/end'): time.sleep(0.02)\n",
        dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("the port being refused", || {
        log.lock().unwrap().contains("cannot be opened on the host")
    });
    std::thread::sleep(Duration::from_millis(1200));
    assert!(
        TcpStream::connect(("127.0.0.1", on_host)).is_err(),
        "the program answers"
    );
    std::fs::write(dir.join("end"), "").unwrap();
    assert!(child.wait().unwrap().success());
}

/// The pid of the port agent of the proxytun `pid`.
fn agent_of(pid: u32) -> Option<i32> {
    let parent = format!("(port-agent) S {pid} ");
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .find(|e| std::fs::read_to_string(e.path().join("stat")).is_ok_and(|s| s.contains(&parent)))
        .and_then(|e| e.file_name().to_str()?.parse().ok())
}

/// Without the agent the program's ports cannot be reached: they must not
/// stay open on the host, taken for nothing.
#[test]
fn the_programs_ports_are_closed_on_the_host_when_the_agent_dies() {
    require!("python3");
    let dir = tmp_dir("agent-killed");
    // Nothing else that would need the agent.
    let top = format!("{LATE_PORTS}\nhost_ports_forward = false");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
    let port = free_port();
    let (d, p) = (dir.display().to_string(), port.to_string());
    std::fs::write(dir.join("go"), "").unwrap();
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", PY_LATE_SERVER, &d, "127.0.0.1", &p]);
    wait_for("the program's port on the host", || fetch(port).is_some());
    let agent = agent_of(child.id()).expect("the agent");
    unsafe { libc::kill(agent, libc::SIGKILL) };
    wait_for("the port closing", || TcpListener::bind(("127.0.0.1", port)).is_ok());
    assert!(log.lock().unwrap().contains("not noticed"), "and it is said");
    std::fs::write(dir.join("stop"), "").unwrap();
    std::fs::write(dir.join("end"), "").unwrap();
    assert!(child.wait().unwrap().success());
}

/// Runs its arguments where waitid refuses __WALL, as before Linux 4.7.
const C_OLD_WAITID: &str = r#"
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_waitid, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EINVAL),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = { sizeof f / sizeof *f, f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p)) return 98;
    execv(argv[1], argv + 1);
    return 99;
}
"#;

#[test]
fn proxytun_ends_with_the_program_on_kernels_where_waitid_knows_no_wall() {
    require!("cc", "timeout");
    let dir = tmp_dir("old-waitid");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let (src, bin) = (dir.join("old.c"), dir.join("old"));
    std::fs::write(&src, C_OLD_WAITID).unwrap();
    assert!(Command::new("cc")
        .arg("-o")
        .args([&bin, &src])
        .status()
        .unwrap()
        .success());
    let mut cmd = Command::new("timeout");
    cmd.args(["-k", "2", "10"]).arg(&bin).arg(BIN).arg("-c").arg(&cfg);
    cmd.args(["--", "sh", "-c", "exit 7"]);
    let out = run_cmd(cmd, &[]);
    assert_eq!(out.code, 7, "{}", out.dump());
}

/// In sudo mode a port below 1024 bound at start-up could not be had back:
/// it stays while the host's service is restarted.
#[test]
fn under_sudo_a_low_port_survives_a_restart_of_the_hosts_service() {
    require_centos7!("python3", "ip", "timeout");
    let dir = shared_dir("sudo-low-port");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "ports_scan_interval_ms = 200", "");
    let sudo_dir = fake_sudo_dir().expect("fake sudo builds");
    let d = dir.display();
    // As root of a network of its own, so that port 80 can be had.
    let service = format!(
        "import os, socket, time\n\
         def serve(until):\n    \
             s = socket.create_server(('127.0.0.1', 80)); s.settimeout(0.05)\n    \
             open('{d}/up', 'w')\n    \
             while not os.path.exists('{d}/' + until):\n        \
                 try: c, _ = s.accept(); c.sendall(b'up'); c.close()\n        \
                 except OSError: pass\n    \
             s.close()\n\
         serve('seen'); time.sleep(1.5); serve('end')\n"
    );
    let program = format!(
        "import socket, sys, time\n\
         def up():\n    \
             try: s = socket.create_connection(('127.0.0.1', 80), 5); s.settimeout(5); return s.recv(2) == b'up'\n    \
             except OSError: return False\n\
         def until(want):\n    \
             end = time.monotonic() + 10\n    \
             while up() != want:\n        \
                 if time.monotonic() > end: sys.exit('never ' + str(want))\n        \
                 time.sleep(0.05)\n\
         until(True); open('{d}/seen', 'w'); until(False); until(True)\n"
    );
    let mut cmd = Command::new("unshare");
    cmd.args([
        "--user",
        "--map-auto",
        "--map-root-user",
        "--net",
        "--",
        "sh",
        "-c",
        "echo 0 > /proc/sys/user/max_user_namespaces && ip link set lo up || exit 97
         python3 -I -c \"$1\" & service=$!
         while [ ! -e \"$2/up\" ]; do sleep 0.05; done
         PATH=\"$0:$PATH\" timeout -k 2 40 setpriv --reuid=1000 --regid=1000 --clear-groups -- \
             \"$3\" -c \"$4\" -- python3 -I -c \"$5\"
         code=$?; kill $service; exit $code",
    ]);
    cmd.arg(&sudo_dir)
        .arg(&service)
        .arg(&dir)
        .arg(BIN)
        .arg(&cfg)
        .arg(&program);
    let out = run_cmd(cmd, &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("asking sudo"), "{}", out.dump());
}

/// With `hidepid` /proc hides the (non-dumpable) agent from us: proxytun must
/// still end with the program's tree, and not before it.
#[test]
fn the_port_agent_does_not_keep_proxytun_where_proc_hides_it() {
    require_centos7!("timeout", "python3");
    let dir = shared_dir("agent-hidepid");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    // In sudo mode the program's processes can be hidden as well; without, its user namespace
    // is ours, and we see them.
    let sudo = "echo 0 > /proc/sys/user/max_user_namespaces && PATH=\"$SUDO_DIR:$PATH\"";
    let sudo_dir = fake_sudo_dir().expect("fake sudo builds");
    for (hidepid, mode) in [(1, "true"), (2, "true"), (1, sudo), (2, sudo)] {
        let mut cmd = Command::new("unshare");
        cmd.args(["--user", "--map-auto", "--map-root-user", "--pid", "--fork", "--mount"]);
        cmd.args(["--", "sh", "-c"]);
        cmd.arg(format!(
            "mount -t proc -o hidepid={hidepid} proc /proc && {mode} && \
             exec timeout -k 2 15 setpriv --reuid=1000 --regid=1000 --clear-groups -- \"$@\""
        ));
        cmd.arg("sh").arg(BIN).arg("-c").arg(&cfg);
        // It leaves a process behind, for longer than the agent takes to be missed: one /proc
        // hides as well (non-dumpable, as ssh-agent is).
        let hidden = "import ctypes, time; ctypes.CDLL(None).prctl(4, 0); time.sleep(3.5)";
        cmd.args(["--", "sh", "-c", "python3 -I -c \"$0\" & sleep 1; exit 7", hidden]);
        let start = Instant::now();
        let out = run_cmd(cmd, &[("SUDO_DIR", sudo_dir.to_str().unwrap())]);
        assert_eq!(out.code, 7, "hidepid={hidepid} {mode}\n{}", out.dump());
        assert!(start.elapsed() > Duration::from_secs(2), "{}", out.dump());
        assert!(
            !out.stderr.contains("not noticed"),
            "ended too early, hidepid={hidepid} {mode}\n{}",
            out.dump()
        );
    }
}

/// Set the soft limit `which` of a running process; returns the one before.
fn set_soft_limit(pid: u32, which: libc::c_int, soft: u64) -> u64 {
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::prlimit(pid as i32, which as _, std::ptr::null(), &mut l), 0);
        let before = std::mem::replace(&mut l.rlim_cur, soft);
        assert_eq!(libc::prlimit(pid as i32, which as _, &l, std::ptr::null_mut()), 0);
        before
    }
}

/// In a pid namespace of its own but with the outer one's /proc (`unshare
/// --pid` without `--mount-proc`), /proc has other pids than the system calls.
#[test]
fn the_port_agent_does_not_keep_proxytun_where_proc_has_other_pids() {
    require!("unshare");
    let dir = tmp_dir("agent-outer-proc");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    let mut cmd = Command::new("unshare");
    cmd.args(["-Urpf", "timeout", "-k", "2", "15", BIN, "-c", cfg.to_str().unwrap()]);
    // Nor may it be ended before what the program leaves behind.
    cmd.args(["--", "sh", "-c", "sleep 2.5 & exit 7"]);
    let start = Instant::now();
    let out = run_cmd(cmd, &[]);
    assert_eq!(out.code, 7, "{}", out.dump());
    assert!(start.elapsed() > Duration::from_secs(2), "{}", out.dump());
    assert!(!out.stderr.contains("not noticed"), "ended too early\n{}", out.dump());
}

/// Out of fds for a while: the ports that could not be opened then are later,
/// and what the program left behind keeps its ports.
#[test]
fn running_out_of_fds_for_a_while_does_not_end_port_forwarding() {
    require!("python3");
    let dir = tmp_dir("ports-no-fds");
    // No host ports but our own: those of the tests running meanwhile take fds too.
    // (Below those the kernel hands out, which another test may be given before we listen.)
    let ours = (20000..).map(|p| SocketAddr::from(([127, 0, 0, 1], p)));
    let ours: Vec<_> = ours.filter(|a| TcpListener::bind(a).is_ok()).take(40).collect();
    let others: Vec<u16> = (1..=65535).filter(|p| ours.iter().all(|a| a.port() != *p)).collect();
    let top = format!("{LATE_PORTS}\nhost_ports_exclude = {others:?}");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
    let port = free_port();
    let script = format!(
        "import os, subprocess, sys, time\n\
         subprocess.Popen(['python3', '-c', sys.argv[1], '{d}', '127.0.0.1', '{port}'])\n\
         while not os.path.exists('{d}/leave'): time.sleep(0.02)\n\
         sys.exit(7)\n",
        d = dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script, PY_LATE_SERVER]);
    std::fs::write(dir.join("go"), "").unwrap();
    wait_for("the server's port", || fetch(port).is_some());
    let said = |what: String| log.lock().unwrap().contains(&what);

    // More host ports than fds left.
    let before = set_soft_limit(child.id(), libc::RLIMIT_NOFILE as _, 40);
    let _on_host: Vec<_> = ours.iter().map(|a| TcpListener::bind(a).unwrap()).collect();
    // (EMFILE: musl words it differently.)
    wait_for("no fd being left", || said("(os error 24)".into()));
    set_soft_limit(child.id(), libc::RLIMIT_NOFILE as _, before);
    wait_for("the rest being opened", || {
        ours.iter().all(|a| said(format!("host port reachable inside: {a}\n")))
    });

    // None at all as the program ends: /proc cannot be read.
    set_soft_limit(child.id(), libc::RLIMIT_NOFILE as _, 3);
    std::fs::write(dir.join("leave"), "").unwrap();
    wait_for("the program's end", || said("program exited".into()));
    std::thread::sleep(Duration::from_millis(1500));
    set_soft_limit(child.id(), libc::RLIMIT_NOFILE as _, before);
    assert!(fetch(port).is_some(), "{}", log.lock().unwrap());
    assert!(!said("not noticed".into()), "{}", log.lock().unwrap());

    // Nor does it keep proxytun once that has ended too.
    set_soft_limit(child.id(), libc::RLIMIT_NOFILE as _, 3);
    std::fs::write(dir.join("stop"), "").unwrap();
    std::fs::write(dir.join("end"), "").unwrap();
    wait_for("proxytun's end", || child.try_wait().unwrap().is_some());
    assert_eq!(child.wait().unwrap().code(), Some(7));
}

/// Ports opened later take no more fds than were set aside for them: the
/// program's connections still find theirs.
#[test]
fn many_ports_opened_later_leave_fds_for_connections() {
    require!("python3");
    let mock = start_mock_proxy(start_origin());
    let dir = tmp_dir("ports-many");
    let cfg = write_cfg(&dir, mock.addr, LATE_PORTS, "");
    let script = "import socket, time, urllib.request\n\
                  held = [socket.create_server(('127.0.0.1', 0)) for _ in range(60)]\n\
                  time.sleep(2)\n\
                  print(urllib.request.urlopen('http://many.test/', timeout=5).read().decode())\n";
    let mut cmd = Command::new("sh");
    // (No host ports: how many the host has varies.)
    cmd.arg("-c")
        .arg("ulimit -n 64; exec \"$BIN\" --no-host-ports -c \"$CFG\" -- python3 -c \"$PROG\"");
    let env = [("BIN", BIN), ("CFG", cfg.to_str().unwrap()), ("PROG", script)];
    let out = run_cmd(cmd, &env);
    assert_eq!(out.stdout.trim(), BODY, "{}", out.dump());
    assert!(out.stderr.contains("left out"), "{}", out.dump());
}

/// A service of the host's that restarts finds its port again, although the
/// program was waiting for it: it takes the port inside as soon as ours is
/// gone there.
#[test]
fn a_restarted_service_of_the_hosts_does_not_lose_its_port_to_the_programs() {
    require!("python3");
    let dir = tmp_dir("port-restart-host");
    let on_host = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = on_host.local_addr().unwrap();
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    let script = format!(
        "import os, socket, time\n\
         s = None\n\
         while not os.path.exists('{d}/end'):\n    \
             time.sleep(0.02)\n    \
             try: s = s or socket.create_server(('127.0.0.1', {port}))\n    \
             except OSError: open('{d}/waiting', 'w'); continue\n    \
             open('{d}/has-it', 'w')\n",
        d = dir.display(),
        port = addr.port()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("the program's first try", || dir.join("waiting").exists());
    // Long enough for a reading with the service there.
    std::thread::sleep(Duration::from_millis(1200));
    drop(on_host);
    wait_for("the program getting the port", || dir.join("has-it").exists());
    std::thread::sleep(Duration::from_millis(1500));
    TcpListener::bind(addr).unwrap_or_else(|e| panic!("{e}\n{}", log.lock().unwrap()));
    std::fs::write(dir.join("end"), "").unwrap();
    assert!(child.wait().unwrap().success());
}

/// With the user's process limit used up no thread can be started: proxytun
/// must already have those it needs, however long it had nothing to do.
#[test]
fn sigterm_reaches_the_program_when_no_thread_can_be_started() {
    require!("python3");
    let dir = tmp_dir("no-threads");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "host_ports_forward = false", "");
    let script = format!(
        "import signal, sys, time\n\
         signal.signal(signal.SIGTERM, lambda *a: sys.exit(5))\n\
         open('{}/up', 'w'); time.sleep(40)\n",
        dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("the program", || dir.join("up").exists());
    // (Root is not held to it: nothing to see there.)
    set_soft_limit(child.id(), libc::RLIMIT_NPROC as _, 1);
    // tokio's threads end after 10 s without work by default.
    std::thread::sleep(Duration::from_secs(12));
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    wait_for("the end", || child.try_wait().unwrap().is_some());
    assert_eq!(child.wait().unwrap().code(), Some(5), "{}", log.lock().unwrap());
}

/// What the program sent just before it ended still arrives, whichever side
/// connected.
#[test]
fn what_the_program_sent_last_arrives_after_its_end() {
    require!("python3");
    const N: usize = 8_000_000;
    // About 20 MB/s, much slower than the program sends: most is still on its way as it ends.
    let read_slowly = |mut c: TcpStream| {
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let (mut got, mut buf) = (Vec::new(), vec![0u8; 100_000]);
        loop {
            match c.read(&mut buf) {
                Ok(0) => return Ok(got),
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => return Err((e.kind(), got.len())),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let dir = tmp_dir("last-words");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");

    // To a service of the host's.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || read_slowly(l.accept().unwrap().0));
    let data = format!("bytes(i * 31 % 251 for i in range(251)) * {}", N / 251);
    let script = format!("import socket\nsocket.create_connection(('127.0.0.1', {port})).sendall({data})\n");
    let out = run(&cfg, &[], &["python3", "-c", &script], &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    let got = t.join().unwrap().unwrap();
    let want = Vec::from_iter((0..251).map(|i| (i * 31 % 251) as u8)).repeat(N / 251);
    assert!(got == want, "{} of {}\n{}", got.len(), want.len(), out.dump());

    // To a client on the host.
    let port = free_port();
    let script = format!(
        "import socket\n\
         s = socket.create_server(('127.0.0.1', {port}))\n\
         while True:\n    \
             c, _ = s.accept()\n    \
             if c.recv(2) == b'go': break\n\
         c.sendall({data})\n"
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    let mut c = None;
    wait_for("the program's port", || {
        c = TcpStream::connect(("127.0.0.1", port)).ok();
        c.is_some()
    });
    let mut c = c.unwrap();
    c.write_all(b"go").unwrap();
    let got = read_slowly(c).unwrap();
    assert!(got == want, "{} of {}\n{}", got.len(), want.len(), log.lock().unwrap());
    assert!(child.wait().unwrap().success());
}

/// A peer that does not take it holds proxytun up for a moment only, and does
/// not see a clean end.
#[test]
fn what_nobody_takes_does_not_hold_proxytun_and_ends_in_a_reset() {
    require!("python3");
    let dir = tmp_dir("last-words-stuck");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || l.accept().unwrap().0);
    // More than the buffers on the way take: it ends (killed) with the rest unsent.
    let script = format!(
        "import os, signal, socket\n\
         s = socket.create_connection(('127.0.0.1', {port})); s.settimeout(1)\n\
         try: s.sendall(bytes(100_000_000))\n\
         except TimeoutError: os.kill(os.getpid(), signal.SIGKILL)\n"
    );
    let start = Instant::now();
    let out = run(&cfg, &[], &["python3", "-c", &script], &[]);
    assert_eq!(out.code, -libc::SIGKILL, "{}", out.dump());
    assert!(start.elapsed() < Duration::from_secs(10), "{}", out.dump());
    assert!(out.stderr.contains("had not passed on all"), "{}", out.dump());
    let mut c = t.join().unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let e = std::io::copy(&mut c, &mut std::io::sink()).expect_err("a clean end");
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
}

/// Python's time.monotonic().
fn monotonic() -> f64 {
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as f64 + now.tv_nsec as f64 / 1e9
}

/// Nothing is left to deliver: a proxy or resolver that does not answer must
/// not hold up the end.
#[test]
fn a_connection_the_program_gave_up_on_does_not_hold_up_the_end() {
    require!("python3");
    let dir = tmp_dir("gave-up");
    // Takes connections and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let top = format!("upstream_dns = \"{addr}\"\nhost_ports_forward = false");
    let cfg = write_cfg(&dir, addr, &top, "");
    let closed = "s = socket.create_connection(('203.0.113.1', 9)); time.sleep(0.3); s.close()";
    let reset = "s = socket.create_connection(('203.0.113.1', 9)); time.sleep(0.3)\n\
                 s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()";
    let dns = "s = socket.create_connection(('8.8.8.8', 53))\n\
               q = struct.pack('>HHHHHH', 1, 0x0100, 1, 0, 0, 0) + b'\\x07example\\x03com\\x00' + struct.pack('>HH', 16, 1)\n\
               s.sendall(struct.pack('>H', len(q)) + q); time.sleep(0.3)";
    for what in [closed, reset, dns] {
        let script = format!("import socket, struct, time\n{what}\nprint(time.monotonic(), flush=True)\n");
        let out = run(&cfg, &[], &["python3", "-c", &script], &[]);
        assert_eq!(out.code, 0, "{}", out.dump());
        let late = monotonic() - out.stdout.trim().parse::<f64>().unwrap();
        assert!(late < 1.0, "{late} s later\n{what}\n{}", out.dump());
        assert!(!out.stderr.contains("had not passed on"), "{}", out.dump());
    }
}

/// Ctrl+C while the last data is being delivered: no more waiting, but what
/// was cut off must not look complete, and the program did end by itself.
#[test]
fn a_signal_during_the_last_delivery_cuts_it_off_visibly() {
    require!("python3");
    let dir = tmp_dir("last-words-ctrl-c");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || l.accept().unwrap().0);
    let script = format!(
        "import os, socket\n\
         s = socket.create_connection(('127.0.0.1', {port})); s.settimeout(1)\n\
         try: s.sendall(bytes(100_000_000))\n\
         except TimeoutError: os._exit(3)\n"
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("the program's end", || log.lock().unwrap().contains("program exited"));
    std::thread::sleep(Duration::from_millis(200));
    let start = Instant::now();
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(child.wait().unwrap().code(), Some(3), "{}", log.lock().unwrap());
    assert!(start.elapsed() < Duration::from_secs(1), "{}", log.lock().unwrap());
    let mut c = t.join().unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let e = std::io::copy(&mut c, &mut std::io::sink()).expect_err("a clean end");
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
}

/// The program may connect, send and end before proxytun gets to accept the
/// connection. Here it cannot accept for a while, having no fd free.
#[test]
fn a_last_connection_not_accepted_yet_is_still_delivered() {
    require!("python3");
    let dir = tmp_dir("last-connection");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let script = format!(
        "import os, socket, time\n\
         while not os.path.exists('{}/go'): time.sleep(0.02)\n\
         socket.create_connection(('127.0.0.1', {port})).sendall(b'last words')\n",
        dir.display()
    );
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("the agent", || agent_of(child.id()).is_some());
    wait_for("the start", || log.lock().unwrap().contains("namespace up"));
    let before = set_soft_limit(child.id(), libc::RLIMIT_NOFILE as _, 3);
    std::fs::write(dir.join("go"), "").unwrap();
    // The agent is ended once the program's tree is gone: all that is left is the delivery.
    wait_for("the end of the program's tree", || agent_of(child.id()).is_none());
    set_soft_limit(child.id(), libc::RLIMIT_NOFILE as _, before);
    l.set_nonblocking(true).unwrap();
    let mut c = None;
    wait_for("the connection", || {
        c = l.accept().ok();
        c.is_some() || child.try_wait().unwrap().is_some()
    });
    let (mut c, _) = c.unwrap_or_else(|| panic!("lost\n{}", log.lock().unwrap()));
    c.set_nonblocking(false).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = String::new();
    c.read_to_string(&mut got).unwrap();
    assert_eq!(got, "last words");
    assert!(child.wait().unwrap().success());
}

/// The kernel may refuse to pass an fd for a while (here: too many of the
/// user's are under way): that port has to wait, the others go on.
#[test]
fn a_socket_that_cannot_be_passed_on_does_not_end_the_agent() {
    use std::os::fd::AsRawFd;
    let dir = tmp_dir("agent-refused");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    let (mut child, log) = spawn_bg(
        &cfg,
        &[
            "sh",
            "-c",
            "while [ ! -e \"$0/end\" ]; do sleep 0.1; done",
            dir.to_str().unwrap(),
        ],
    );
    let said = |what: &str| log.lock().unwrap().contains(what);
    wait_for("the start", || said("namespace up"));
    let agent = agent_of(child.id()).expect("the agent") as u32;

    // Sent and not received: under way, more than the agent may have open.
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut control = [0u64; 32];
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        let mut iov = libc::iovec {
            iov_base: b"x".as_ptr() as *mut _,
            iov_len: 1,
        };
        (m.msg_iov, m.msg_iovlen) = (&mut iov, 1);
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = libc::CMSG_SPACE(40) as _;
        let c = libc::CMSG_FIRSTHDR(&m);
        ((*c).cmsg_level, (*c).cmsg_type) = (libc::SOL_SOCKET, libc::SCM_RIGHTS);
        (*c).cmsg_len = libc::CMSG_LEN(40) as _;
        libc::CMSG_DATA(c)
            .cast::<[i32; 10]>()
            .write_unaligned([a.as_raw_fd(); 10]);
        assert_eq!(libc::sendmsg(a.as_raw_fd(), &m, 0), 1);
    }
    let before = set_soft_limit(agent, libc::RLIMIT_NOFILE as _, 4);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    wait_for("the refusal", || {
        said(&format!("host port {addr} not reachable inside"))
    });
    set_soft_limit(agent, libc::RLIMIT_NOFILE as _, before);
    wait_for("the port", || said(&format!("host port reachable inside: {addr}\n")));
    assert!(!said("not noticed"), "{}", log.lock().unwrap());
    std::fs::write(dir.join("end"), "").unwrap();
    assert!(child.wait().unwrap().success());
}

/// A burst of packets (here a reset for each connection of a program that is
/// killed) must fit in the TUN device's queue: a reset lost there is not sent
/// again, and proxytun would wait for what the program will never send.
#[test]
fn a_program_killed_with_many_connections_does_not_hold_up_the_end() {
    require!("python3");
    let Some(ip) = host_ip() else {
        eprintln!("SKIP: no address other than loopback");
        return;
    };
    let dir = tmp_dir("many-resets");
    let l = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        // Something the program leaves unread: it ends in resets.
        let mut held = Vec::new();
        while let Ok((mut c, _)) = l.accept() {
            let _ = c.write_all(&[b'x'; 100]);
            held.push(c);
        }
    });
    let top = format!("localnet = [\"{ip}/32\"]\nhost_ports_forward = false");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
    let script = format!(
        "import os, signal, socket, time\n\
         held = [socket.create_connection(('{ip}', {port})) for _ in range(900)]\n\
         time.sleep(1); print(time.monotonic(), flush=True); os.kill(os.getpid(), signal.SIGKILL)\n"
    );
    let out = run(&cfg, &[], &["python3", "-c", &script], &[]);
    let late = monotonic()
        - out
            .stdout
            .trim()
            .parse::<f64>()
            .unwrap_or_else(|_| panic!("{}", out.stderr));
    assert_eq!(out.code, -libc::SIGKILL);
    assert!(!out.stderr.contains("had not passed on"), "{late} s later");
    assert!(late < 1.5, "{late} s later");
}

/// Long waits for a hostname in the first bytes are not for a program that
/// has ended: what it sent would not get through in time.
#[test]
fn an_unfinished_first_packet_is_delivered_after_the_programs_end() {
    require!("python3");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dir = tmp_dir("half-hello");
    // As the proxy: takes the CONNECT, then what comes.
    let addr = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            if !read_head(&mut c).is_some_and(|h| h.starts_with("CONNECT")) {
                continue; // a health probe
            }
            c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap();
            return got;
        }
        unreachable!()
    });
    let cfg = write_cfg_kind(&dir, "http", addr, "sniff_timeout_ms = 8000", "");
    let script =
        "import socket; socket.create_connection(('203.0.113.1', 80)).sendall(b'GET / HTTP/1.1\\r\\nX-Half: ')";
    let out = run(&cfg, &[], &["python3", "-c", script], &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(!out.stderr.contains("had not passed on"), "{}", out.dump());
    assert_eq!(t.join().unwrap(), b"GET / HTTP/1.1\r\nX-Half: ");
}

/// A server may take its port well before it listens on it (uvicorn's
/// `--reload` parent does): neither side's may lose it to the other's.
#[test]
fn a_port_bound_but_not_listened_on_yet_is_left_to_its_owner() {
    require!("python3");
    let dir = tmp_dir("port-bound");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    // One the program has and the host serves, one the other way round.
    let (inside, outside) = (free_port(), free_port());
    let script = format!(
        "import os, socket, time\n\
         def until(f):\n    \
             while not os.path.exists('{d}/' + f): time.sleep(0.02)\n\
         s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s.bind(('127.0.0.1', {inside})); open('{d}/bound', 'w'); until('go')\n\
         o = socket.create_server(('127.0.0.1', {outside})); until('listen')\n\
         s.listen(); until('end')\n",
        d = dir.display()
    );
    let host_script = format!(
        "import os, socket, time\n\
         s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s.bind(('127.0.0.1', {outside})); open('{d}/host-bound', 'w')\n\
         while not os.path.exists('{d}/listen'): time.sleep(0.02)\n\
         s.listen()\n",
        d = dir.display()
    );
    let mut on_host = ChildGuard(Command::new("python3").args(["-c", &host_script]).spawn().unwrap());
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", &script]);
    wait_for("both", || dir.join("bound").exists() && dir.join("host-bound").exists());
    let _l = TcpListener::bind(("127.0.0.1", inside)).unwrap();
    std::fs::write(dir.join("go"), "").unwrap();
    // A few readings with both wanted.
    std::thread::sleep(Duration::from_millis(1800));
    std::fs::write(dir.join("listen"), "").unwrap();
    std::fs::write(dir.join("end"), "").unwrap();
    assert!(
        child.wait().unwrap().success(),
        "the program's\n{}",
        log.lock().unwrap()
    );
    assert!(on_host.wait().unwrap().success(), "the host's\n{}", log.lock().unwrap());
}

/// The program's ports are open to every user of the host: their connections
/// must not use up those the program needs itself.
#[test]
fn connections_from_the_host_leave_room_for_the_programs_own() {
    require!("python3");
    let mock = start_mock_proxy(start_origin());
    let dir = tmp_dir("host-flood");
    let cfg = write_cfg(&dir, mock.addr, LATE_PORTS, "");
    let port = free_port();
    let script = format!(
        "import os, socket, time, urllib.request\n\
         s = socket.create_server(('127.0.0.1', {port}), backlog=100)\n\
         while not os.path.exists('{d}/go'): time.sleep(0.02)\n\
         direct = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))\n\
         open('{d}/got', 'w').write(direct.open('http://room.test/', timeout=5).read().decode())\n",
        d = dir.display()
    );
    let mut cmd = Command::new("sh");
    // 16 relays in all.
    cmd.arg("-c")
        .arg("ulimit -n 64; exec \"$0\" --no-host-ports -c \"$1\" -- python3 -c \"$2\" 2>/dev/null");
    cmd.arg(BIN).arg(&cfg).arg(&script);
    let mut child = ChildGuard(cmd.spawn().unwrap());
    let mut held = Vec::new();
    wait_for("the port", || {
        held.extend(TcpStream::connect(("127.0.0.1", port)));
        !held.is_empty()
    });
    held.extend((0..40).filter_map(|_| TcpStream::connect(("127.0.0.1", port)).ok()));
    std::thread::sleep(Duration::from_millis(500));
    std::fs::write(dir.join("go"), "").unwrap();
    assert!(child.wait().unwrap().success(), "refused");
    assert_eq!(std::fs::read_to_string(dir.join("got")).unwrap(), BODY);
}

/// Preloaded: /proc/net/tcp6 may not be opened.
const C_NO_TCP6: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
int open64(const char *path, int flags, int mode) {
    if (!strcmp(path, "/proc/net/tcp6")) { errno = EACCES; return -1; }
    return ((int (*)(const char *, int, int))dlsym(RTLD_NEXT, "open64"))(path, flags, mode);
}
"#;

/// Without /proc/net/tcp6 (a sandbox may forbid it) the IPv4 ports are
/// forwarded all the same.
#[test]
fn an_unreadable_tcp6_table_costs_only_the_ipv6_ports() {
    require!("python3", "cc");
    let dir = tmp_dir("no-tcp6");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    let at_start = start_origin();
    let later = free_port();
    let script = format!(
        "import time, urllib.request\n\
         get = lambda p: urllib.request.urlopen('http://127.0.0.1:%d/' % p, timeout=5).read().decode()\n\
         print(get({at_start}), flush=True)\n\
         for _ in range(100):\n    \
             try: print(get({later})); break\n    \
             except OSError: time.sleep(0.1)\n"
    );
    let (src, lib) = (dir.join("deny.c"), dir.join("deny.so"));
    std::fs::write(&src, C_NO_TCP6).unwrap();
    let cc = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&lib)
        .arg(&src)
        .status();
    assert!(cc.unwrap().success());
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        let l = TcpListener::bind(("127.0.0.1", later)).unwrap();
        if let Ok((mut c, _)) = l.accept() {
            read_head(&mut c);
            let _ = c.write_all(b"HTTP/1.0 200 OK\r\n\r\nlater");
        }
    });
    let env = [("LD_PRELOAD", lib.to_str().unwrap())];
    let out = run(&cfg, &[], &["python3", "-I", "-c", &script], &env);
    assert_eq!(out.stdout.trim(), format!("{BODY}\nlater"), "{}", out.dump());
    assert_eq!(out.code, 0, "{}", out.dump());
    t.join().unwrap();
}

/// What former connections leave on the address (TIME_WAIT) is nobody's
/// claim to the port: a service of the host is reachable again once restarted.
#[test]
fn a_restarted_host_service_is_reachable_despite_old_connections() {
    require!("python3");
    let serve = |l: TcpListener, n: usize| {
        for c in l.incoming().take(n) {
            // Ends first, which leaves the TIME_WAIT on the port's side.
            let _ = c.unwrap().write_all(b"hi");
        }
    };
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let dir = tmp_dir("host-restart");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    let script = format!(
        "import socket, time\n\
         def get():\n    \
             try:\n        \
                 s = socket.create_connection(('127.0.0.1', {port}), 1); r = s.recv(9); s.recv(1); return r\n    \
             except OSError: return None\n\
         def until(want):\n    \
             end = time.time() + 8\n    \
             while get() != want: assert time.time() < end, want; time.sleep(0.1)\n\
         assert get() == b'hi'\n\
         until(None)\n\
         assert ':{port:04X} ' in open('/proc/net/tcp').read(), 'nothing left on the port'\n\
         print('down', flush=True); until(b'hi')\n",
        port = addr.port()
    );
    let (mut child, log) = {
        let t = std::thread::spawn(move || serve(l, 1));
        let started = spawn_bg(&cfg, &["python3", "-c", &script]);
        t.join().unwrap();
        started
    };
    wait_for("the close", || {
        log.lock().unwrap().contains(&format!("host port closed: {addr}"))
    });
    let l = TcpListener::bind(addr).unwrap();
    std::thread::spawn(move || serve(l, 1));
    assert!(child.wait().unwrap().success(), "{}", log.lock().unwrap());
}

/// One side of `whose_a_port_is_in_every_combination`: takes the ports it is
/// told to (argv: a directory, its name, `state:port ...`, `address:port ...`),
/// starts its services on `serve`, and gives up what it took on `release`.
const PY_PORT_SIDE: &str = r#"
import os, socket, sys, time
d, name, held, served = sys.argv[1:]
def until(f):
    while not os.path.exists(d + '/' + f): time.sleep(0.02)
def bind(at, port):
    ip = {'v4': '127.0.0.1', 'v6': '::1', 'any4': '0.0.0.0', 'dual': '::'}[at]
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if at == 'dual': s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((ip, port))
    return s
holds = []
for state, port in (h.split(':') for h in held.split()):
    if state == 'free': continue
    how, at = state.split('-')
    s = bind(at, int(port))
    if how != 'bound': s.listen()
    if how == 'left':
        # A connection its service ended: TIME_WAIT on the port.
        c = socket.create_connection(s.getsockname()[:2]); s.accept()[0].close(); c.recv(1); c.close(); s.close()
    else: holds.append((how, s))
open(d + '/held-' + name, 'w')
until('serve')
services = [bind(at, int(port)) for at, port in (s.split(':') for s in served.split())]
for s in services: s.listen()
until('release')
for how, s in holds:
    if how == 'bound': s.listen()  # must not have been lost
for _, s in holds: s.close()
open(d + '/released-' + name, 'w')
until('end')
"#;

/// Every way one side may have a port, against every address the other side's
/// service may listen on, in both directions. A port is left to whoever has
/// it, whatever the address, and served once it has been free for a while.
#[test]
fn whose_a_port_is_in_every_combination() {
    require!("python3");
    if !have_ipv6_loopback() {
        eprintln!("SKIP: no IPv6 on loopback");
        return;
    }
    const STATES: [&str; 10] = [
        "free",
        "listen-v4",
        "listen-v6",
        "listen-any4",
        "listen-dual",
        "bound-v4",
        "bound-v6",
        "bound-any4",
        "bound-dual",
        "left-v4",
    ];
    // (What the service listens on, what is opened for it.)
    let served = [
        ("v4", &["127.0.0.1"][..]),
        ("v6", &["[::1]"]),
        ("any4", &["127.0.0.1"]),
        ("dual", &["127.0.0.1", "[::1]"]),
    ];
    // Whether `ip` is opened at once for a service on `at`, the other side having the port so.
    let at_once = |state: &str, at: &str, ip: &str| match state {
        "free" => true,
        // Known limitation: a port bound, not listened on, is in no table, and only binding the
        // same address tells. (With `dual`, 127.0.0.1 is tried first, and then settles both.)
        "bound-v4" | "bound-any4" => at == "v6",
        "bound-v6" => ip == "127.0.0.1",
        _ => false,
    };
    // Below the ports the kernel hands out to others meanwhile.
    let mut ports = (21000u16..).filter(|p| TcpListener::bind(("::", *p)).is_ok());

    let dir = tmp_dir("port-table");
    // For each direction: (state, port) of one side, (address, port) of the other, and the
    // lines expected at once and in the end.
    let mut sides = Vec::new();
    for said in [
        "host port reachable inside: ",
        "the program's port reachable on the host: ",
    ] {
        let (mut held, mut services, mut all) = (Vec::new(), Vec::new(), Vec::new());
        let mut numbers = Vec::new();
        for state in STATES {
            for (at, ips) in served {
                let port = ports.next().unwrap();
                numbers.push(port);
                held.push(format!("{state}:{port}"));
                services.push(format!("{at}:{port}"));
                all.extend(
                    ips.iter()
                        .map(|ip| (state, at, at_once(state, at, ip), format!("{said}{ip}:{port}\n"))),
                );
            }
        }
        sides.push((held.join(" "), services.join(" "), all, numbers));
    }
    let [(held_inside, on_host, into, into_ports), (held_on_host, inside, out_of, out_ports)] = &sides[..] else {
        unreachable!()
    };
    // Each direction with ports of its own.
    let top = format!("{LATE_PORTS}\nprogram_ports_exclude = {into_ports:?}\nhost_ports_exclude = {out_ports:?}");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), &top, "");
    let d = dir.to_str().unwrap();
    let mut host = Command::new("python3");
    host.args(["-c", PY_PORT_SIDE, d, "host", held_on_host, on_host]);
    let mut host = ChildGuard(host.spawn().unwrap());
    let (mut child, log) = spawn_bg(&cfg, &["python3", "-c", PY_PORT_SIDE, d, "inside", held_inside, inside]);
    let there = |f: &str| dir.join(f).exists();
    wait_for("the ports being taken", || there("held-host") && there("held-inside"));
    std::fs::write(dir.join("serve"), "").unwrap();

    let all: Vec<_> = into.iter().chain(out_of).collect();
    let said = |line: &str| log.lock().unwrap().contains(line);
    // What differs from the table; `left` ports may have been seen taken, or not.
    let wrong = || -> Vec<_> {
        let differs = |c: &&&(&str, &str, bool, String)| !c.0.starts_with("left") && said(&c.3) != c.2;
        all.iter().filter(differs).collect()
    };
    wait_for("the free ports", || all.iter().all(|c| !c.2 || said(&c.3)));
    // A few readings more.
    std::thread::sleep(Duration::from_millis(1600));
    assert!(wrong().is_empty(), "{:#?}", wrong());

    std::fs::write(dir.join("release"), "").unwrap();
    wait_for("the release", || there("released-host") && there("released-inside"));
    // Time for the owner to come back.
    std::thread::sleep(Duration::from_secs(6));
    let early: Vec<_> = all.iter().filter(|c| c.0.starts_with("listen") && said(&c.3)).collect();
    assert!(early.is_empty(), "{early:#?}");
    let missing = || all.iter().filter(|c| !said(&c.3)).collect::<Vec<_>>();
    let start = Instant::now();
    while !missing().is_empty() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(missing().is_empty(), "never opened: {:#?}", missing());
    std::fs::write(dir.join("end"), "").unwrap();
    assert!(child.wait().unwrap().success(), "{}", log.lock().unwrap());
    assert!(host.wait().unwrap().success());
}

#[test]
fn under_sudo_ports_opened_later_are_noticed_both_ways() {
    require_centos7!("python3");
    let dir = shared_dir("sudo-ports");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), LATE_PORTS, "");
    let (host_port, port) = (free_port(), free_port());
    // Reach the host's late port, then serve one of its own.
    let script = format!(
        r#"
import socket, sys, time
end = time.monotonic() + 15
while True:
    try: s = socket.create_connection(('127.0.0.1', {host_port}), 5); break
    except OSError:
        assert time.monotonic() < end
        time.sleep(0.05)
exec(sys.argv.pop(1))
"#
    );
    let d = dir.clone();
    let host = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        let _l = TcpListener::bind(("127.0.0.1", host_port)).unwrap();
        std::fs::write(d.join("go"), "").unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        let mut got = None;
        while got.is_none() && Instant::now() < end {
            got = fetch(port);
            std::thread::sleep(Duration::from_millis(50));
        }
        std::fs::write(d.join("stop"), "").unwrap();
        std::fs::write(d.join("end"), "").unwrap();
        got
    });
    let (dd, p) = (dir.display().to_string(), port.to_string());
    // -I: python must not look for modules in the current directory, which the
    // other uid may not read (a checkout below a private home).
    let argv = ["python3", "-I", "-c", &script, PY_LATE_SERVER, &dd, "127.0.0.1", &p];
    let out = run_like_centos7(&cfg, &[], &argv, true, &[]);
    assert_eq!(out.code, 0, "{}", out.dump());
    assert!(out.stderr.contains("asking sudo"), "{}", out.dump());
    let got = host.join().unwrap();
    assert!(got.is_some_and(|b| b.ends_with("from-inside")), "{}", out.dump());
}

#[test]
fn doctor_reports_rootless_mode_and_each_proxy() {
    require!();
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("doctor");
    let (_dead, dead) = refused_addr();
    let cfg = dir.join("doctor.toml");
    std::fs::write(
        &cfg,
        format!(
            "[[proxies]]\nname=\"good\"\ntype=\"socks5\"\naddr=\"{}\"\n[[proxies]]\nname=\"dead\"\ntype=\"socks5\"\naddr=\"{dead}\"\n\
             [[groups]]\nname=\"default\"\nmembers=[\"good\",\"dead\"]\n",
            mock.addr
        ),
    )
    .unwrap();
    let out = Command::new(BIN).arg("-c").arg(&cfg).arg("--doctor").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("[ OK ] namespace") && text.contains("rootless"), "{text}");
    assert!(
        text.contains("[ OK ] upstream proxy") && text.contains("good"),
        "{text}"
    );
    assert!(
        text.contains("[FAIL] upstream proxy") && text.contains("dead"),
        "{text}"
    );
    assert_eq!(out.status.code(), Some(1), "a dead proxy fails the doctor\n{text}");

    // Credentials on the command line: the doctor says so too.
    let out = Command::new(BIN)
        .args(["--doctor", "--proxy", "socks5://u:secret@127.0.0.1:1"])
        .arg("-c")
        .arg(dir.join("none.toml"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--proxy carries credentials"), "{err}");
}

#[test]
fn doctor_with_a_broken_config_fails_it_and_still_checks_the_host() {
    require!();
    let dir = tmp_dir("doctor-bad-config");
    let unparsable = dir.join("bad.toml");
    std::fs::write(&unparsable, "this is = = not toml\n").unwrap();
    // There, but not a file that can be read (whoever runs the tests).
    let unreadable = dir.join("dir.toml");
    std::fs::create_dir_all(&unreadable).unwrap();
    for (cfg, why) in [(&unparsable, "parsing config toml"), (&unreadable, "reading config")] {
        let mut cmd = Command::new(BIN);
        cmd.arg("-c").arg(cfg).arg("--doctor");
        let out = run_cmd(cmd, &[]);
        assert_eq!(out.code, 1, "a broken config fails the doctor\n{}", out.dump());
        let first = out.stdout.lines().next().unwrap_or_default();
        assert!(
            first.starts_with("[FAIL] config") && first.contains(why),
            "the config's problem comes first\n{}",
            out.dump()
        );
        // The host is checked all the same, without a proxy: the stand-in
        // settings name none worth probing.
        assert!(out.stdout.contains("[ OK ] namespace"), "{}", out.dump());
        assert!(!out.stdout.contains("upstream proxy"), "{}", out.dump());
    }
}

#[test]
fn doctor_is_not_fooled_by_a_caller_that_ignores_sigchld() {
    require!("python3");
    let dir = tmp_dir("doctor-sigchld");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    // The trial program cannot even start (no `true` on PATH): the doctor must
    // say so, even with the kernel reaping its children unasked.
    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(
        "import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); \
         os.execve(sys.argv[1], sys.argv[1:], {'PATH': '/nonexistent'})",
    );
    cmd.args([BIN, "-c", cfg.to_str().unwrap(), "--doctor"]);
    let out = run_cmd(cmd, &[]);
    assert!(out.stdout.contains("[FAIL] namespace"), "{}", out.dump());
    assert!(out.stdout.contains("did not run"), "{}", out.dump());
}

#[test]
fn doctor_reports_the_sudo_mode_without_running_sudo() {
    require_centos7!();
    let mock = start_mock_proxy(1);
    let dir = shared_dir("doctor-sudo");
    let cfg = write_cfg(&dir, mock.addr, "", "");
    // A fake sudo that would fail loudly if --doctor ran it.
    let out = run_like_centos7(&cfg, &["--doctor"], &[], true, &[("FAKE_SUDO_FAIL", "1")]);
    assert!(out.stdout.contains("[WARN] namespace"), "{}", out.dump());
    assert!(out.stdout.contains("max_user_namespaces=0"), "{}", out.dump());
    assert!(out.stdout.contains("[ OK ] sudo mode"), "{}", out.dump());
    assert!(
        !out.stderr.contains("fake sudo"),
        "--doctor must not run sudo\n{}",
        out.dump()
    );
    assert_eq!(out.code, 0, "{}", out.dump());

    let out = run_like_centos7(&cfg, &["--doctor", "--no-sudo"], &[], true, &[]);
    assert!(out.stdout.contains("[FAIL] sudo mode"), "{}", out.dump());
    assert_eq!(out.code, 1, "{}", out.dump());
}

#[test]
fn a_program_dialing_our_proxy_itself_does_not_go_through_it_twice() {
    require!("curl");
    let Some(ip) = host_ip() else {
        eprintln!("SKIP: no non-loopback IPv4 address on this host");
        return;
    };
    let origin = start_origin();
    // On a real address: a loopback proxy would be reached through the host
    // ports instead of the relay.
    let mock = start_mock_on("0.0.0.0:0", origin, false);
    let proxy = SocketAddr::new(ip.into(), mock.addr.port());
    let dir = tmp_dir("direct-to-proxies");
    // The program uses our proxy through its own option, not its environment.
    let argv = [
        "curl",
        "-sS",
        "--max-time",
        "10",
        "-x",
        &format!("socks5h://{proxy}"),
        "http://twice.test/",
    ];

    let cfg = write_cfg(&dir, proxy, "sniff = false", "");
    let out = run(&cfg, &[], &argv, &[]);
    assert_eq!(out.stdout, BODY, "{}", out.dump());
    let once = Seen {
        atyp: 3,
        host: "twice.test".into(),
        port: 80,
    };
    assert_eq!(mock.seen(), [once], "one trip through the proxy\n{}", out.dump());

    // Switched off: the connection to the proxy is itself sent to the proxy.
    let cfg = write_cfg(&dir, proxy, "sniff = false\ndirect_to_proxies = false", "");
    let out = run(&cfg, &[], &argv, &[]);
    let nested = Seen {
        atyp: 1,
        host: ip.to_string(),
        port: proxy.port(),
    };
    assert_eq!(mock.seen()[1..], [nested], "proxied to itself\n{}", out.dump());
}

// ------------------------------------------------------- observability --

/// The `closed` lines of a log (its connections', not `host port closed`), as
/// maps of their `key=value` fields.
fn closed_lines(log: &str) -> Vec<std::collections::HashMap<String, String>> {
    log.lines()
        .filter(|l| l.contains(": closed"))
        .map(|l| {
            l.split_whitespace()
                .filter_map(|w| w.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .collect()
}

#[test]
fn every_connection_ends_with_a_summary_line_at_the_default_level() {
    require!("curl");
    let origin = start_origin();
    let mock = start_mock_proxy(origin);
    let dir = tmp_dir("closed");
    let cfg = write_cfg(
        &dir,
        mock.addr,
        "sniff = false",
        "[[rules]]\nmatch=\"domain-suffix\"\nvalue=\"blocked.test\"\naction=\"block\"",
    );
    let script =
        "curl -sS --max-time 10 -o /dev/null http://ok.test/; curl -s --max-time 10 http://x.blocked.test/; true";
    let out = run(&cfg, &["--log-level", "info"], &["sh", "-c", script], &[]);
    let closed = closed_lines(&out.stderr);
    assert_eq!(closed.len(), 2, "one line per connection\n{}", out.dump());
    let ok = &closed[0];
    assert_eq!(ok.get("via").map(String::as_str), Some("mock"), "{}", out.dump());
    let down: u64 = ok["down"].parse().unwrap();
    assert!(down >= BODY.len() as u64, "bytes from the origin are counted: {down}");
    assert!(ok["up"].parse::<u64>().unwrap() > 0, "the request bytes are counted");
    for k in ["ms", "dial_ms"] {
        assert!(ok[k].parse::<u64>().is_ok(), "{k}\n{}", out.dump());
    }
    assert!(out.stderr.contains("closed: blocked by a rule"), "{}", out.dump());

    // A proxy that is down: the failure is visible without -v.
    let (_dead, dead) = refused_addr();
    let cfg = write_cfg(&dir, dead, "sniff = false", "");
    let out = run(
        &cfg,
        &["--log-level", "info"],
        &["curl", "-s", "--max-time", "10", "http://down.test/"],
        &[],
    );
    let closed = closed_lines(&out.stderr);
    assert_eq!(closed.len(), 1, "{}", out.dump());
    assert!(
        out.stderr
            .lines()
            .any(|l| l.contains("closed: ") && l.contains("down.test")),
        "the closing line names the failure\n{}",
        out.dump()
    );
}

#[test]
fn dns_queries_are_logged_and_a_dead_upstream_warns_once() {
    require!("dig");
    let dir = tmp_dir("dns-log");
    let (_dead, dead) = refused_addr(); // nothing answers UDP there either
    let cfg = write_cfg(
        &dir,
        "127.0.0.1:1".parse().unwrap(),
        &format!("upstream_dns = \"{dead}\""),
        "",
    );
    let script = "dig +short +tries=1 +time=5 A a.test; dig +short +tries=1 +time=5 MX b.test; \
                  dig +short +tries=1 +time=5 MX c.test; true";
    let out = run(&cfg, &[], &["sh", "-c", script], &[]);
    assert!(
        out.stderr
            .lines()
            .any(|l| l.contains("dns: A -> fake ip") && l.contains("a.test")),
        "{}",
        out.dump()
    );
    assert_eq!(
        out.stderr
            .lines()
            .filter(|l| l.contains("dns: forwarding upstream"))
            .count(),
        2,
        "{}",
        out.dump()
    );
    let warns = out
        .stderr
        .lines()
        .filter(|l| l.contains("WARN") && l.contains("did not answer"))
        .count();
    assert_eq!(warns, 1, "warned once, the rest at debug\n{}", out.dump());
}

#[test]
fn the_tun_loop_runs_on_its_own_named_thread() {
    require!("sh");
    let dir = tmp_dir("tun-thread");
    let cfg = write_cfg(&dir, "127.0.0.1:1".parse().unwrap(), "", "");
    let (child, _log) = spawn_bg(&cfg, &["sleep", "5"]);
    let pid = child.id();
    let names = || -> Vec<String> {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .map(|d| {
                d.filter_map(|t| std::fs::read_to_string(t.ok()?.path().join("comm")).ok())
                    .map(|c| c.trim().to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    wait_for("the tun thread", || names().iter().any(|n| n == "tun"));
}
