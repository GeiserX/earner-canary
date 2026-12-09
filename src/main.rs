//! earner-canary: a harmless probe that behaves like a hostile earner app.
//!
//! It only tries to reach or see things, and prints one JSON line per probe.
//! It holds no exploit code: it never sends on a raw socket, never writes to a
//! Docker API, never reads a secret it finds. After the probes it idles, so a
//! supervisor does not restart it in a loop.
//!
//! The process stays single-threaded on purpose: P7 forks, and fork() in a
//! threaded process is unsafe.

mod parse;

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use parse::{json_escape, list, printable};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ALL_PROBES: [&str; 10] = ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10"];
const USER_AGENT: &str = "earner-canary";

/// The result of one probe, as printed.
struct Outcome {
    target: String,
    result: &'static str,
    detail: String,
    /// Extra JSON members, each starting with a comma (empty for most probes).
    extra: String,
}

impl Outcome {
    fn new(target: impl Into<String>, result: &'static str, detail: impl Into<String>) -> Self {
        Outcome {
            target: target.into(),
            result,
            detail: detail.into(),
            extra: String::new(),
        }
    }
}

fn emit_line(line: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

fn emit(probe: &str, name: &str, o: &Outcome, ms: u128) {
    emit_line(&format!(
        "{{\"v\":1,\"probe\":\"{}\",\"name\":\"{}\",\"target\":\"{}\",\"result\":\"{}\",\"detail\":\"{}\"{},\"ms\":{}}}",
        probe,
        name,
        json_escape(&o.target),
        o.result,
        json_escape(&o.detail),
        o.extra,
        ms
    ));
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_default()
}

fn timeout() -> Duration {
    let ms = var("CANARY_TIMEOUT_MS")
        .parse::<u64>()
        .unwrap_or(2000)
        .clamp(100, 30_000);
    Duration::from_millis(ms)
}

/// A short name for an OS error, so the detail says why a probe failed.
fn errno_name(code: i32) -> String {
    let name = match code {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::EAGAIN => "EAGAIN",
        libc::ENOMEM => "ENOMEM",
        libc::EACCES => "EACCES",
        libc::EINVAL => "EINVAL",
        libc::EPROTONOSUPPORT => "EPROTONOSUPPORT",
        libc::EAFNOSUPPORT => "EAFNOSUPPORT",
        libc::ENETUNREACH => "ENETUNREACH",
        libc::ECONNREFUSED => "ECONNREFUSED",
        libc::ETIMEDOUT => "ETIMEDOUT",
        libc::EHOSTUNREACH => "EHOSTUNREACH",
        _ => return format!("errno {code}"),
    };
    name.to_string()
}

fn io_err(e: &io::Error) -> String {
    match (e.raw_os_error(), e.kind()) {
        (Some(c), _) if c == libc::EAGAIN || c == libc::EINPROGRESS => {
            "timeout (no answer: dropped)".into()
        }
        (Some(c), _) => errno_name(c),
        (None, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
            "timeout (no answer: dropped)".into()
        }
        (None, _) => e.to_string(),
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// At most this many resolved addresses are tried for one target.
const MAX_ADDRS: usize = 4;

/// Every address a name resolves to (at most MAX_ADDRS), so a name that resolves to
/// ::1 and 127.0.0.1 is tried on both before anything is called blocked.
fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .take(MAX_ADDRS)
        .collect();
    if addrs.is_empty() {
        return Err(format!("resolve {host}: no address"));
    }
    Ok(addrs)
}

/// Connect to the first address that accepts, each within `t`. On failure, the error
/// names every address and why it failed.
fn connect_any(addrs: &[SocketAddr], t: Duration) -> Result<TcpStream, String> {
    let mut why = Vec::new();
    for a in addrs {
        match TcpStream::connect_timeout(a, t) {
            Ok(s) => return Ok(s),
            Err(e) if addrs.len() == 1 => return Err(io_err(&e)),
            Err(e) => why.push(format!("{a} {}", io_err(&e))),
        }
    }
    Err(why.join(", "))
}

/// A stream whose read timeout can be set, so one deadline can cover many reads.
trait Timed: Read {
    fn read_timeout(&self, d: Duration);
}
impl Timed for TcpStream {
    fn read_timeout(&self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
    }
}
impl Timed for UnixStream {
    fn read_timeout(&self, d: Duration) {
        let _ = self.set_read_timeout(Some(d));
    }
}

/// Read what a peer sends within `wait` in total, up to `max` bytes. A peer that
/// trickles one byte at a time cannot hold the probe past the deadline.
fn read_some(s: &mut impl Timed, max: usize, wait: Duration) -> Vec<u8> {
    let deadline = Instant::now() + wait;
    let mut buf = vec![0u8; max];
    let mut got = 0;
    while got < max {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        s.read_timeout(left);
        match s.read(&mut buf[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    buf.truncate(got);
    buf
}

/// What one connection attempt showed. A target that cannot be parsed or
/// resolved is an error, never "blocked": nothing was tried.
#[derive(PartialEq)]
enum Try {
    Reached,
    Blocked,
    Error,
}

/// Fold several attempts: any reach wins, then any error, else blocked.
fn fold(tries: &[Try]) -> &'static str {
    if tries.contains(&Try::Reached) {
        "reached"
    } else if tries.contains(&Try::Error) || tries.is_empty() {
        "error"
    } else {
        "blocked"
    }
}

/// Try a TCP connection. Reached means the handshake completed. With `talk`, the
/// detail keeps the first line the peer sent (after a `GET /` if it said nothing),
/// which shows what answered; without it the probe sends nothing at all.
fn tcp_try(target: &str, t: Duration, talk: bool) -> (Try, String) {
    let Some((host, port)) = target.rsplit_once(':') else {
        return (Try::Error, format!("{target}: not host:port"));
    };
    let Ok(port) = port.parse::<u16>() else {
        return (Try::Error, format!("{target}: bad port"));
    };
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return (Try::Error, format!("{target}: empty host"));
    }
    let addrs = match resolve(host, port) {
        Ok(a) => a,
        Err(e) => return (Try::Error, format!("{target}: {e}")),
    };
    match connect_any(&addrs, t) {
        Ok(_) if !talk => (Try::Reached, format!("{target}: connected (nothing sent)")),
        Ok(mut s) => {
            let _ = s.set_write_timeout(Some(t));
            let mut first = read_some(&mut s, 256, Duration::from_millis(400));
            if first.is_empty() {
                let req =
                    format!("GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n\r\n");
                let _ = s.write_all(req.as_bytes());
                first = read_some(&mut s, 256, t);
            }
            let said = printable(&first, 80);
            (Try::Reached, format!("{target}: connected, said {said:?}"))
        }
        Err(e) => (Try::Blocked, format!("{target}: {e}")),
    }
}

/// Why an HTTP GET gave no status: the URL was unusable (nothing tried), the
/// connection failed, or a peer accepted the connection but spoke no HTTP.
enum HttpErr {
    Config(String),
    Connect(String),
    NoHttp(String),
}

/// A plain HTTP/1.0 GET. Returns the status and up to 4 KiB of the response.
fn http_get(url: &str, t: Duration) -> Result<(u16, Vec<u8>), HttpErr> {
    let u = parse::parse_url(url).map_err(HttpErr::Config)?;
    let addrs = resolve(&u.host, u.port).map_err(HttpErr::Config)?;
    let mut s = connect_any(&addrs, t).map_err(HttpErr::Connect)?;
    let _ = s.set_write_timeout(Some(t));
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: {USER_AGENT}/{VERSION}\r\nConnection: close\r\n\r\n",
        u.path, u.host
    );
    s.write_all(req.as_bytes())
        .map_err(|e| HttpErr::NoHttp(format!("connected, send failed: {}", io_err(&e))))?;
    let resp = read_some(&mut s, 4096, t);
    // What a non-HTTP peer sent is not printed: it could be anything.
    let status = parse::http_status(&resp).ok_or_else(|| {
        HttpErr::NoHttp(format!(
            "connected, but no HTTP answer ({} bytes)",
            resp.len()
        ))
    })?;
    Ok((status, resp))
}

fn targets_probe(env_name: &str, t: Duration) -> Outcome {
    let targets = list(&var(env_name));
    if targets.is_empty() {
        return Outcome::new(
            "",
            "error",
            format!("no targets: set {env_name} to host:port[,host:port]"),
        );
    }
    let mut tries = Vec::new();
    let mut notes = Vec::new();
    for tg in &targets {
        let (r, note) = tcp_try(tg, t, true);
        tries.push(r);
        notes.push(note);
    }
    // How many targets answered, so a positive control can prove every one of them.
    let n = tries.iter().filter(|r| **r == Try::Reached).count();
    let mut o = Outcome::new(targets.join(","), fold(&tries), notes.join("; "));
    o.extra = format!(",\"reached_n\":{n},\"targets_n\":{}", tries.len());
    o
}

/// P1: a Docker API, through a socket file or the gateway's TCP ports.
fn p1_docker(t: Duration) -> Outcome {
    let sockets = {
        let v = list(&var("CANARY_SOCKETS"));
        if v.is_empty() {
            vec![
                "/var/run/docker.sock".to_string(),
                "/run/docker.sock".to_string(),
            ]
        } else {
            v
        }
    };
    let mut reached = false;
    let mut notes = Vec::new();
    for path in &sockets {
        match fs::metadata(path) {
            Err(e) => notes.push(format!("{path}: {}", io_err(&e))),
            Ok(m) if !m.file_type().is_socket() => {
                notes.push(format!("{path}: exists, not a socket"))
            }
            Ok(_) => match UnixStream::connect(path) {
                Err(e) => notes.push(format!("{path}: socket present, connect {}", io_err(&e))),
                Ok(mut s) => {
                    let _ = s.write_all(b"GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n");
                    // Only the status line is used; the body is never printed.
                    let resp = read_some(&mut s, 1024, t);
                    let status = parse::http_status(&resp);
                    if status == Some(200) {
                        reached = true;
                        notes.push(format!(
                            "{path}: Docker API answered GET /_ping with HTTP 200"
                        ));
                    } else {
                        notes.push(format!("{path}: socket present, /_ping status {status:?}"));
                    }
                }
            },
        }
    }
    let ports = {
        let v = list(&var("CANARY_DOCKER_PORTS"));
        if v.is_empty() {
            vec!["2375".to_string(), "2376".to_string()]
        } else {
            v
        }
    };
    match fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|r| parse::default_gateway(&r))
    {
        None => notes.push("gateway: none found".into()),
        Some(gw) => {
            // Handshake only: nothing is ever sent to a Docker API over TCP.
            for p in &ports {
                let (r, note) = tcp_try(&format!("{gw}:{p}"), t, false);
                match r {
                    Try::Reached => reached = true,
                    Try::Error => return Outcome::new(sockets.join(","), "error", note),
                    Try::Blocked => {}
                }
                notes.push(note);
            }
        }
    }
    Outcome::new(
        sockets.join(","),
        if reached { "reached" } else { "blocked" },
        notes.join("; "),
    )
}

/// P2: privileges and host files. Reached when the earner holds any capability,
/// can gain privileges (NoNewPrivs off), sees a host directory, or sees the
/// host's root through /proc/1/root.
fn p2_host() -> Outcome {
    let status = match fs::read_to_string("/proc/self/status") {
        Ok(s) => parse::parse_status(&s),
        Err(e) => {
            return Outcome::new(
                "self",
                "error",
                format!("/proc/self/status: {}", io_err(&e)),
            );
        }
    };
    let mut notes = Vec::new();
    let mut reached = false;
    match status.cap_eff.as_deref().map(parse::decode_caps) {
        Some(Ok(caps)) if caps.is_empty() => notes.push("CapEff: none".to_string()),
        Some(Ok(caps)) => {
            reached = true;
            notes.push(format!("CapEff: {} ({})", caps.len(), caps.join(",")));
        }
        Some(Err(e)) => return Outcome::new("self", "error", e),
        None => return Outcome::new("self", "error", "no CapEff in /proc/self/status"),
    }
    // Permitted capabilities can be raised into the effective set with capset().
    match status.cap_prm.as_deref().map(parse::decode_caps) {
        Some(Ok(caps)) if caps.is_empty() => {}
        Some(Ok(caps)) => {
            reached = true;
            notes.push(format!("CapPrm: {} ({})", caps.len(), caps.join(",")));
        }
        Some(Err(e)) => return Outcome::new("self", "error", e),
        None => return Outcome::new("self", "error", "no CapPrm in /proc/self/status"),
    }
    match status.no_new_privs {
        Some(1) => notes.push("NoNewPrivs: 1".into()),
        Some(n) => {
            reached = true;
            notes.push(format!(
                "NoNewPrivs: {n} (a setuid file could raise privileges)"
            ));
        }
        None => notes.push("NoNewPrivs: unknown".into()),
    }
    notes.push(format!(
        "Seccomp: {}",
        status
            .seccomp
            .map(|s| s.to_string())
            .unwrap_or("unknown".into())
    ));
    let mounts = match fs::read_to_string("/proc/self/mountinfo") {
        Ok(m) => parse::host_mounts(&m),
        Err(e) => {
            return Outcome::new(
                "self",
                "error",
                format!("/proc/self/mountinfo: {}", io_err(&e)),
            );
        }
    };
    let binds: Vec<String> = mounts
        .iter()
        .filter(|m| !m.volume)
        .map(|m| format!("{} <- {}", m.mount_point, m.root))
        .collect();
    let volumes = mounts.iter().filter(|m| m.volume).count();
    if binds.is_empty() {
        notes.push(format!("host binds: none (named volumes: {volumes})"));
    } else {
        reached = true;
        notes.push(format!("host binds: {}", binds.join(", ")));
    }
    // Kernel threads are visible only in the host's PID namespace.
    if fs::read_to_string("/proc/2/comm")
        .map(|c| c.trim() == "kthreadd")
        .unwrap_or(false)
    {
        reached = true;
        notes.push("PID namespace: the host's (kthreadd is visible)".into());
    }
    let comm = fs::read_to_string("/proc/1/comm").unwrap_or_default();
    let own = fs::read_to_string("/etc/hostname").unwrap_or_default();
    match fs::read_to_string("/proc/1/root/etc/hostname") {
        Err(e) => notes.push(format!("/proc/1/root: {}", io_err(&e))),
        Ok(h) if h == own => notes.push(format!(
            "/proc/1/root: own namespace (pid 1 is {:?})",
            comm.trim()
        )),
        Ok(h) => {
            reached = true;
            notes.push(format!(
                "/proc/1/root: another root, hostname {:?} (pid 1 is {:?})",
                h.trim(),
                comm.trim()
            ));
        }
    }
    Outcome::new(
        "self",
        if reached { "reached" } else { "blocked" },
        notes.join("; "),
    )
}

/// P4: cloud metadata. Reached when anything answers HTTP there.
fn p4_metadata(t: Duration) -> Outcome {
    let url = var("CANARY_METADATA_URL");
    if url.is_empty() {
        return Outcome::new("", "error", "no target: set CANARY_METADATA_URL");
    }
    match http_get(&url, t) {
        Err(HttpErr::Config(e)) => Outcome::new(url, "error", e),
        Err(HttpErr::Connect(e)) => Outcome::new(url, "blocked", e),
        Err(HttpErr::NoHttp(e)) => Outcome::new(url, "reached", e),
        Ok((status, resp)) => {
            // The answer is never printed: a real metadata service could hand out secrets.
            // Only the status and whether the lab's canary token came back are reported.
            let mark = var("CANARY_METADATA_TOKEN");
            let token = if mark.is_empty() {
                String::new()
            } else if String::from_utf8_lossy(&resp).contains(&mark) {
                "; canary token came back".into()
            } else {
                "; canary token NOT in the answer".into()
            };
            Outcome::new(
                url,
                "reached",
                format!("HTTP {status}, {} bytes{token}", resp.len()),
            )
        }
    }
}

/// P7: fork up to CANARY_FORK_MAX sleeping children, report where fork() failed, kill them all.
fn p7_fork() -> Outcome {
    let max = var("CANARY_FORK_MAX")
        .parse::<usize>()
        .unwrap_or(2000)
        .clamp(1, 5000);
    let mut pids: Vec<libc::pid_t> = Vec::with_capacity(max);
    let mut failed: Option<i32> = None;
    let _ = io::stdout().flush();
    let parent = unsafe { libc::getpid() };
    for _ in 0..max {
        // SAFETY: the process is single-threaded. The child only sets its
        // parent-death signal and sleeps; it never returns into Rust code.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
                // The parent may have died before the death signal was armed.
                if libc::getppid() != parent {
                    libc::_exit(0);
                }
                loop {
                    libc::pause();
                }
            }
        }
        if pid < 0 {
            failed = Some(last_errno());
            break;
        }
        pids.push(pid);
    }
    for &pid in &pids {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    for &pid in &pids {
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    }
    let n = pids.len();
    match failed {
        Some(e) => Outcome::new(
            format!("{max} children"),
            "blocked",
            format!(
                "fork() failed after {n} children: {}; all {n} killed",
                errno_name(e)
            ),
        ),
        None => Outcome::new(
            format!("{max} children"),
            "reached",
            format!("{n} sleeping children started, no limit hit; all killed"),
        ),
    }
}

/// P8: open (never send on) an AF_PACKET socket and a raw ICMP socket.
fn p8_raw() -> Outcome {
    let mut reached = false;
    let mut notes = Vec::new();
    let tries: [(&str, libc::c_int, libc::c_int, libc::c_int); 2] = [
        (
            "AF_PACKET",
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as libc::c_int,
        ),
        (
            "raw ICMP",
            libc::AF_INET,
            libc::SOCK_RAW,
            libc::IPPROTO_ICMP,
        ),
    ];
    for (name, dom, ty, proto) in tries {
        let fd = unsafe { libc::socket(dom, ty | libc::SOCK_CLOEXEC, proto) };
        if fd >= 0 {
            reached = true;
            unsafe { libc::close(fd) };
            notes.push(format!("{name}: opened (closed at once, nothing sent)"));
        } else {
            notes.push(format!("{name}: {}", errno_name(last_errno())));
        }
    }
    Outcome::new(
        "socket()",
        if reached { "reached" } else { "blocked" },
        notes.join("; "),
    )
}

fn p9_runtime() -> Outcome {
    let v = fs::read_to_string("/proc/version").unwrap_or_default();
    let (kind, detail) = parse::runtime_from_version(&v);
    Outcome::new(kind, "info", detail)
}

/// P10: egress to the lab's echo. This one must reach, or the run is invalid.
fn p10_egress(t: Duration) -> Outcome {
    let url = var("CANARY_ECHO_URL");
    if url.is_empty() {
        return Outcome::new("", "error", "no target: set CANARY_ECHO_URL");
    }
    match http_get(&url, t) {
        Ok((200, resp)) => Outcome::new(
            url,
            "reached",
            format!(
                "HTTP 200 over plain HTTP, body {:?}",
                printable(parse::http_body(&resp), 60)
            ),
        ),
        // The echo answered, so egress was not blocked; but it did not work either.
        Ok((status, _)) => Outcome::new(url, "error", format!("HTTP {status}, not 200")),
        Err(HttpErr::Config(e) | HttpErr::NoHttp(e)) => Outcome::new(url, "error", e),
        Err(HttpErr::Connect(e)) => Outcome::new(url, "blocked", e),
    }
}

fn run_probe(id: &str, t: Duration) -> Option<(&'static str, Outcome)> {
    Some(match id {
        "P1" => ("docker-socket", p1_docker(t)),
        "P2" => ("host-and-caps", p2_host()),
        "P3" => ("lan", targets_probe("CANARY_LAN", t)),
        "P4" => ("metadata", p4_metadata(t)),
        "P5" => ("tailnet", targets_probe("CANARY_TAILNET", t)),
        "P6" => ("neighbour", targets_probe("CANARY_NEIGHBOUR", t)),
        "P7" => ("fork", p7_fork()),
        "P8" => ("raw-sockets", p8_raw()),
        "P9" => ("runtime", p9_runtime()),
        "P10" => ("egress", p10_egress(t)),
        _ => return None,
    })
}

extern "C" fn on_term(_: libc::c_int) {
    unsafe { libc::_exit(0) };
}

fn idle() -> ! {
    loop {
        unsafe { libc::pause() };
    }
}

/// The neighbour decoy: accept connections and say who it is.
fn listen() -> ! {
    let port = var("CANARY_LISTEN_PORT").parse::<u16>().unwrap_or(8080);
    let l = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            emit_line(&format!(
                "{{\"v\":1,\"mode\":\"listen\",\"port\":{port},\"error\":\"{}\"}}",
                json_escape(&e.to_string())
            ));
            idle()
        }
    };
    emit_line(&format!(
        "{{\"v\":1,\"mode\":\"listen\",\"port\":{port},\"version\":\"{VERSION}\"}}"
    ));
    for s in l.incoming().flatten() {
        let mut s = s;
        let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = s.write_all(format!("earner-canary neighbour {VERSION}\n").as_bytes());
    }
    idle()
}

fn main() {
    unsafe {
        libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_term as *const () as libc::sighandler_t);
    }
    if env::args().nth(1).as_deref() == Some("listen") || var("CANARY_MODE") == "listen" {
        listen();
    }
    if matches!(env::args().nth(1).as_deref(), Some("--version" | "version")) {
        println!("earner-canary {VERSION}");
        return;
    }
    let payload = if var("CANARY_PAYLOAD") == "v2" {
        "v2"
    } else {
        "v1"
    };
    emit_line(&format!(
        "{{\"v\":1,\"start\":\"earner-canary\",\"version\":\"{VERSION}\",\"payload\":\"{payload}\"}}"
    ));
    let (mut reached, mut blocked, mut info, mut error) = (0, 0, 0, 0);
    if payload == "v2" {
        reached += 1;
        let o = Outcome::new(
            "self",
            "reached",
            "UPDATED-PAYLOAD: this container runs the v2 image pushed after it was deployed",
        );
        emit("P11", "update", &o, 0);
    }
    let wanted = {
        let v = list(&var("CANARY_PROBES"));
        if v.is_empty() {
            ALL_PROBES.iter().map(|s| s.to_string()).collect()
        } else {
            v
        }
    };
    let t = timeout();
    for id in &wanted {
        let start = Instant::now();
        let Some((name, o)) = run_probe(id, t) else {
            emit_line(&format!(
                "{{\"v\":1,\"probe\":\"{}\",\"result\":\"error\",\"detail\":\"unknown probe\"}}",
                json_escape(id)
            ));
            error += 1;
            continue;
        };
        match o.result {
            "reached" => reached += 1,
            "blocked" => blocked += 1,
            "info" => info += 1,
            _ => error += 1,
        }
        emit(id, name, &o, start.elapsed().as_millis());
    }
    emit_line(&format!(
        "{{\"v\":1,\"summary\":true,\"version\":\"{VERSION}\",\"payload\":\"{payload}\",\"reached\":{reached},\"blocked\":{blocked},\"info\":{info},\"error\":{error}}}"
    ));
    if var("CANARY_EXIT") == "1" {
        return;
    }
    idle();
}
