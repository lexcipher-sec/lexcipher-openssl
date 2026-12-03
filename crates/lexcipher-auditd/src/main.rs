//! `lexcipher-auditd` — collector for lexcipher audit events.
//!
//!   lexcipher-auditd run [--socket P] [--log P] [--metrics P]
//!   lexcipher-auditd verify <log>
//!
//! * Binds the datagram socket the provider sends to (`/run/lexcipher/audit.sock`, mode 0666:
//!   every process using OpenSSL must be able to report) with `SO_PASSCRED`, so each event
//!   carries the **kernel-verified** sender pid/uid next to what the process claims.
//! * Every event is printed as one JSON line on stdout (journald under systemd).
//! * `--log`: append-only, **hash-chained** file (tamper evidence):
//!   each line holds `seq`, `prev` (hash of the previous line), the event, and
//!   `hash = SHA-384(prev ‖ "\n" ‖ line-without-hash)`. `verify` recomputes the chain.
//! * `--metrics`: Prometheus text file (node_exporter textfile collector), rewritten
//!   atomically every few seconds and at exit.
//!
//! The daemon never talks back to the provider: a slow or dead collector only means
//! dropped events on the provider side, never slower crypto.
#![allow(unsafe_code)] // Recvmsg/SCM_CREDENTIALS, setsockopt, signal — each block has a SAFETY comment.

use serde_json::{Map, Value};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SOCKET: &str = "/run/lexcipher/audit.sock";
const GENESIS: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const MAX_DGRAM: usize = 4096;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("run") => run(
            Path::new(flag(&args, "--socket").unwrap_or(SOCKET)),
            flag(&args, "--log").map(PathBuf::from),
            flag(&args, "--metrics").map(PathBuf::from),
        ),
        Some("verify") if args.len() == 2 => verify(Path::new(&args[1])).map(|n| {
            println!("{}: hash chain OK ({n} records)", args[1]);
        }),
        _ => Err("usage:\n  lexcipher-auditd run [--socket P] [--log P] [--metrics P]\n  lexcipher-auditd verify <log>".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lexcipher-auditd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ------------------------------------------------------------------------------------
// hash chain

fn record_hash(prev: &str, body: &str) -> String {
    let mut h = Sha384::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(body.as_bytes());
    hex(&h.finalize())
}

struct Chain {
    file: std::fs::File,
    seq: u64,
    prev: String,
}

impl Chain {
    fn open(path: &Path) -> Result<Self, String> {
        let (seq, prev) = match std::fs::File::open(path) {
            Ok(f) => {
                let last = std::io::BufReader::new(f)
                    .lines()
                    .map_while(Result::ok)
                    .filter(|l| !l.trim().is_empty())
                    .last();
                match last {
                    None => (0, GENESIS.to_string()),
                    Some(l) => {
                        let v: Value = serde_json::from_str(&l).map_err(|e| {
                            format!(
                                "{}: last record unreadable ({e}) — run `lexcipher-auditd verify`",
                                path.display()
                            )
                        })?;
                        let seq = v["seq"].as_u64().ok_or("last record has no seq")?;
                        let hash = v["hash"].as_str().ok_or("last record has no hash")?;
                        (seq + 1, hash.to_string())
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, GENESIS.to_string()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { file, seq, prev })
    }

    fn append(&mut self, event: Value) -> std::io::Result<()> {
        let mut rec = Map::new();
        rec.insert("seq".into(), self.seq.into());
        rec.insert("prev".into(), self.prev.clone().into());
        rec.insert("event".into(), event);
        let body = Value::Object(rec.clone()).to_string();
        let hash = record_hash(&self.prev, &body);
        rec.insert("hash".into(), hash.clone().into());
        writeln!(self.file, "{}", Value::Object(rec))?;
        self.seq += 1;
        self.prev = hash;
        Ok(())
    }
}

/// Recompute the chain; returns the number of records.
fn verify(path: &Path) -> Result<u64, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut prev = GENESIS.to_string();
    let mut expect_seq: Option<u64> = None;
    let mut n = 0;
    for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let bad = |why: &str| format!("{}:{}: {why}", path.display(), i + 1);
        let mut v: Map<String, Value> =
            serde_json::from_str(&line).map_err(|e| bad(&e.to_string()))?;
        let hash = v
            .remove("hash")
            .and_then(|h| h.as_str().map(str::to_owned))
            .ok_or_else(|| bad("no hash"))?;
        let seq = v["seq"].as_u64().ok_or_else(|| bad("no seq"))?;
        if let Some(s) = expect_seq
            && seq != s
        {
            return Err(bad(&format!("sequence gap: expected {s}, found {seq}")));
        }
        if v["prev"].as_str() != Some(prev.as_str()) {
            return Err(bad(
                "prev does not match the previous record (record removed or reordered)",
            ));
        }
        let body = Value::Object(v).to_string();
        if record_hash(&prev, &body) != hash {
            return Err(bad("hash mismatch (record modified)"));
        }
        prev = hash;
        expect_seq = Some(seq + 1);
        n += 1;
    }
    Ok(n)
}

// ------------------------------------------------------------------------------------
// metrics

#[derive(Default)]
struct Metrics {
    events: BTreeMap<(String, String, String, String), u64>,
    malformed: u64,
    pid_mismatch: u64,
}

fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

impl Metrics {
    fn add(&mut self, ev: &Map<String, Value>) {
        let s = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        *self
            .events
            .entry((s("profile"), s("decision"), s("op"), s("alg")))
            .or_default() += 1;
    }

    fn write(&self, path: &Path) -> std::io::Result<()> {
        let mut out = String::from(
            "# HELP lexcipher_events_total Audit events received from lexcipher providers.\n# TYPE lexcipher_events_total counter\n",
        );
        for ((p, d, o, a), n) in &self.events {
            out += &format!(
                "lexcipher_events_total{{profile=\"{}\",decision=\"{}\",op=\"{}\",alg=\"{}\"}} {n}\n",
                label(p),
                label(d),
                label(o),
                label(a)
            );
        }
        out += &format!(
            "# HELP lexcipher_events_malformed_total Datagrams that were not lexcipher events.\n# TYPE lexcipher_events_malformed_total counter\nlexcipher_events_malformed_total {}\n",
            self.malformed
        );
        out += &format!(
            "# HELP lexcipher_events_pid_mismatch_total Events whose claimed pid differs from the kernel-verified sender.\n# TYPE lexcipher_events_pid_mismatch_total counter\nlexcipher_events_pid_mismatch_total {}\n",
            self.pid_mismatch
        );
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(tmp, path)
    }
}

// ------------------------------------------------------------------------------------
// socket

struct Peer {
    pid: i32,
    uid: u32,
}

/// recvmsg with SCM_CREDENTIALS. `Ok(None)` = timeout.
fn recv(sock: &UnixDatagram, buf: &mut [u8]) -> std::io::Result<Option<(usize, Option<Peer>)>> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cbuf = [0u64; 8]; // ≥ CMSG_SPACE(sizeof(ucred)), 8-byte aligned
    // SAFETY: zeroed msghdr is valid; we fill the pointers below.
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = core::mem::size_of_val(&cbuf);
    // SAFETY: valid fd, msghdr points at live buffers for the duration of the call.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return match e.kind() {
            std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted => Ok(None),
            _ => Err(e),
        };
    }
    let mut peer = None;
    // SAFETY: the kernel filled msg_control/msg_controllen; CMSG_* walk within it.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_CREDENTIALS {
                let cred = core::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::ucred>());
                peer = Some(Peer {
                    pid: cred.pid,
                    uid: cred.uid,
                });
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    Ok(Some((n as usize, peer)))
}

fn bind(path: &Path) -> Result<UnixDatagram, String> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    let sock = UnixDatagram::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Every process that uses OpenSSL reports here, whatever its uid.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let one: libc::c_int = 1;
    // SAFETY: valid fd; option value is a live c_int of the declared size.
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&one as *const libc::c_int).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(format!("SO_PASSCRED: {}", std::io::Error::last_os_error()));
    }
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| e.to_string())?;
    Ok(sock)
}

fn run(
    sock_path: &Path,
    log: Option<PathBuf>,
    metrics_path: Option<PathBuf>,
) -> Result<(), String> {
    // SAFETY: installing an async-signal-safe handler (one atomic store).
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
    let mut chain = log.as_deref().map(Chain::open).transpose()?;
    let sock = bind(sock_path)?;
    eprintln!("lexcipher-auditd: listening on {}", sock_path.display());
    let mut metrics = Metrics::default();
    let mut last_flush = Instant::now();
    let mut buf = vec![0u8; MAX_DGRAM];
    let stdout = std::io::stdout();
    while !STOP.load(Ordering::SeqCst) {
        let got = recv(&sock, &mut buf).map_err(|e| format!("recv: {e}"))?;
        if let Some((n, peer)) = got {
            let mut ev = match serde_json::from_slice::<Value>(&buf[..n]) {
                Ok(Value::Object(m)) if m.get("v").and_then(Value::as_u64) == Some(1) => m,
                _ => {
                    metrics.malformed += 1;
                    let mut m = Map::new();
                    m.insert("kind".into(), "malformed".into());
                    m.insert("len".into(), n.into());
                    m
                }
            };
            ev.insert("recv_ms".into(), now_ms().into());
            if let Some(p) = &peer {
                ev.insert("peer_pid".into(), p.pid.into());
                ev.insert("peer_uid".into(), p.uid.into());
                if ev
                    .get("pid")
                    .and_then(Value::as_i64)
                    .is_some_and(|c| c != i64::from(p.pid))
                {
                    ev.insert("pid_mismatch".into(), true.into());
                    metrics.pid_mismatch += 1;
                }
            }
            if ev.contains_key("decision") {
                metrics.add(&ev);
            }
            let v = Value::Object(ev);
            let _ = writeln!(stdout.lock(), "{v}");
            if let Some(c) = chain.as_mut() {
                c.append(v).map_err(|e| format!("log: {e}"))?;
            }
        }
        if last_flush.elapsed() >= Duration::from_secs(2) {
            flush(&mut chain, &metrics, metrics_path.as_deref());
            last_flush = Instant::now();
        }
    }
    flush(&mut chain, &metrics, metrics_path.as_deref());
    let _ = std::fs::remove_file(sock_path);
    eprintln!("lexcipher-auditd: stopped");
    Ok(())
}

fn flush(chain: &mut Option<Chain>, m: &Metrics, metrics_path: Option<&Path>) {
    if let Some(c) = chain.as_mut() {
        let _ = c.file.sync_data();
    }
    if let Some(p) = metrics_path
        && let Err(e) = m.write(p)
    {
        eprintln!("lexcipher-auditd: metrics {}: {e}", p.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_roundtrip_and_tamper() {
        let dir = std::env::temp_dir().join(format!("lexcipher-auditd-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("a.log");
        let _ = std::fs::remove_file(&p);
        {
            let mut c = Chain::open(&p).unwrap();
            for i in 0..3 {
                c.append(serde_json::json!({"v":1,"op":"sign","n":i}))
                    .unwrap();
            }
        }
        {
            // reopen continues the chain
            let mut c = Chain::open(&p).unwrap();
            assert_eq!(c.seq, 3);
            c.append(serde_json::json!({"v":1,"op":"derive"})).unwrap();
        }
        assert_eq!(verify(&p).unwrap(), 4);
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replacen("\"sign\"", "\"SIGN\"", 1)).unwrap();
        assert!(verify(&p).unwrap_err().contains("hash mismatch"));
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(verify(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
