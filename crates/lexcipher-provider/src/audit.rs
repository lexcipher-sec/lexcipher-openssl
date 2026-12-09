//! Audit events.
//!
//! * One JSON object per event, sent as a single datagram to `/run/lexcipher/audit.sock`
//!   (`lexcipher-auditd`). The socket is non-blocking: if nobody listens or the queue is
//!   full the event is dropped and counted — crypto never waits for telemetry.
//! * Dedup: identical (kind, op, alg, decision, violation) events are suppressed for
//!   `audit.dedup_window_sec`; at most `audit.max_events_per_min` per process minute.
//! * Dev builds (`debug-audit-stderr`) also print every emitted event to stderr.

use lexcipher_format::{Payload, Verdict, Violation};
use std::collections::HashMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const SOCKET_PATH: &str = "/run/lexcipher/audit.sock";
/// `prov` of events raised by the PKCS#11 load (`tables::HSM_NAME`; this file is also
/// compiled into lexcipher-guard, which has no `tables`).
const HSM_PROV: &str = "lexcipher-pkcs11";

pub(crate) static EMITTED: AtomicU64 = AtomicU64::new(0);
pub(crate) static DROPPED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SUPPRESSED: AtomicU64 = AtomicU64::new(0);

struct Sink {
    sock: Option<UnixDatagram>,
    seen: HashMap<String, u64>,
    minute: u64,
    in_minute: u32,
}

static SINK: Mutex<Option<Sink>> = Mutex::new(None);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn socket_path() -> String {
    #[cfg(feature = "test-policy-path")]
    if let Ok(p) = std::env::var("LEXCIPHER_TEST_AUDIT_SOCKET") {
        return p;
    }
    SOCKET_PATH.to_owned()
}

fn esc(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            c if (c as u32) < 0x20 => vec![' '],
            c => vec![c],
        })
        .collect()
}

/// What happened, for the `decision` field.
#[derive(Clone, Copy)]
pub(crate) enum Decision {
    /// Algorithm in table mode `audit` was used.
    Use,
    /// Rule in `audit` mode was violated; the operation continued.
    AuditPass,
    /// Rule in `enforce` mode was violated; the operation failed.
    EnforceDeny,
    /// Provider initialised with this policy (once per process).
    Loaded,
}

impl Decision {
    fn name(self) -> &'static str {
        match self {
            Self::Use => "audit_use",
            Self::AuditPass => "audit_pass",
            Self::EnforceDeny => "enforce_deny",
            Self::Loaded => "loaded",
        }
    }
}

fn send_datagram(sink: &mut Sink, bytes: &[u8]) {
    if sink.sock.is_none() {
        sink.sock = UnixDatagram::unbound()
            .ok()
            .filter(|s| s.set_nonblocking(true).is_ok())
            .filter(|s| s.connect(socket_path()).is_ok());
    }
    match sink.sock.as_ref().map(|s| s.send(bytes)) {
        Some(Ok(_)) => {
            EMITTED.fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            DROPPED.fetch_add(1, Ordering::Relaxed);
            sink.sock = None; // reconnect next time (auditd may start later)
        }
    }
}

/// Emit one event (subject to the policy's audit config, dedup and rate limit).
/// `hsm`: raised by the `lexcipher-pkcs11` load (the key lives in a PKCS#11 token).
pub(crate) fn event(
    policy: &Payload,
    hsm: bool,
    op: &str,
    alg: &str,
    decision: Decision,
    rule: &str,
    v: Option<&Violation>,
) {
    if policy.audit.enabled == 0 {
        return;
    }
    let vk = v.map_or(String::new(), |v| format!("{:?}", v.kind));
    let key = format!("{op}|{alg}|{}|{rule}|{vk}|{hsm}", decision.name());
    let t = now();
    let window = u64::from(policy.audit.dedup_window_sec.get());
    let max = u32::from(policy.audit.max_events_per_min.get());
    let Ok(mut guard) = SINK.lock() else { return };
    let sink = guard.get_or_insert_with(|| Sink {
        sock: None,
        seen: HashMap::new(),
        minute: 0,
        in_minute: 0,
    });
    if let Some(last) = sink.seen.get(&key)
        && t.saturating_sub(*last) < window.max(1)
    {
        SUPPRESSED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if sink.minute != t / 60 {
        sink.minute = t / 60;
        sink.in_minute = 0;
    }
    if max != 0 && sink.in_minute >= max {
        SUPPRESSED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    sink.in_minute += 1;
    if sink.seen.len() > 4096 {
        sink.seen.retain(|_, last| t.saturating_sub(*last) < window);
    }
    sink.seen.insert(key, t);

    let mut json = format!(
        "{{\"v\":1,\"ts\":{t},\"pid\":{},\"profile\":\"{}\",\"epoch\":{},\"op\":\"{}\",\"alg\":\"{}\",\"decision\":\"{}\",\"rule\":\"{}\"",
        std::process::id(),
        esc(policy.profile_id()),
        policy.header.epoch.get(),
        esc(op),
        esc(alg),
        decision.name(),
        esc(rule),
    );
    if let Some(v) = v {
        json += &format!(
            ",\"violation\":\"{:?}\",\"observed\":{},\"required\":{}",
            v.kind, v.observed, v.required
        );
    }
    if hsm {
        json += &format!(",\"prov\":\"{}\"", HSM_PROV);
    }
    if let Ok(exe) = std::env::current_exe() {
        json += &format!(",\"exe\":\"{}\"", esc(&exe.to_string_lossy()));
    }
    json.push('}');

    #[cfg(feature = "debug-audit-stderr")]
    eprintln!("lexcipher-audit: {json}");

    send_datagram(sink, json.as_bytes());
}

/// Log a rule verdict (no-op for `Allow`).
pub(crate) fn verdict(policy: &Payload, hsm: bool, op: &str, alg: &str, rule: &str, v: &Verdict) {
    match v {
        Verdict::Allow => {}
        Verdict::Audit(x) => event(policy, hsm, op, alg, Decision::AuditPass, rule, Some(x)),
        Verdict::Deny(x) => event(policy, hsm, op, alg, Decision::EnforceDeny, rule, Some(x)),
    }
}

pub(crate) fn init_failed(msg: &str) {
    let t = now();
    let mut json = format!(
        "{{\"v\":1,\"ts\":{t},\"kind\":\"init_failed\",\"pid\":{},\"op\":\"load\",\"alg\":\"policy\",\"decision\":\"init_failed\",\"reason\":\"{}\"",
        std::process::id(),
        esc(msg),
    );
    if let Ok(exe) = std::env::current_exe() {
        json += &format!(",\"exe\":\"{}\"", esc(&exe.to_string_lossy()));
    }
    json.push('}');

    #[cfg(feature = "debug-audit-stderr")]
    eprintln!("lexcipher-audit: {json}");

    if let Ok(mut guard) = SINK.lock() {
        let sink = guard.get_or_insert_with(|| Sink {
            sock: None,
            seen: HashMap::new(),
            minute: 0,
            in_minute: 0,
        });
        send_datagram(sink, json.as_bytes());
    } else {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "test-policy-path")]
    use lexcipher_format::builder::PolicyBuilder;
    #[cfg(feature = "test-policy-path")]
    use lexcipher_format::{AlgMode, Backend, ViolationKind};

    #[test]
    #[cfg(feature = "test-policy-path")]
    fn datagram_dedup_and_rate_limit() {
        let dir = std::env::temp_dir().join(format!("lexcipher-audit-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("a.sock");
        let _ = std::fs::remove_file(&path);
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        // SAFETY: single-threaded test sets the override before the first event.
        unsafe { std::env::set_var("LEXCIPHER_TEST_AUDIT_SOCKET", &path) };
        let p = *PolicyBuilder::new("t", 3, Backend::Default)
            .unwrap()
            .default_action(AlgMode::Allow)
            .audit(true, 300, 3)
            .payload();
        let v = Violation {
            kind: ViolationKind::KeyTooSmall,
            observed: 2048,
            required: 3072,
        };
        event(
            &p,
            false,
            "sign",
            "RSA",
            Decision::AuditPass,
            "rsa.sign",
            Some(&v),
        );
        event(
            &p,
            false,
            "sign",
            "RSA",
            Decision::AuditPass,
            "rsa.sign",
            Some(&v),
        ); // dedup
        // Same event from the pkcs11 load: a different key (token), not deduplicated.
        event(
            &p,
            true,
            "sign",
            "RSA",
            Decision::AuditPass,
            "rsa.sign",
            Some(&v),
        );
        event(&p, false, "digest", "SHA1", Decision::Use, "table", None);
        event(&p, false, "digest", "MD5", Decision::Use, "table", None); // rate limit (3/min)
        let mut buf = [0u8; 2048];
        let n = rx.recv(&mut buf).unwrap();
        let first = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(first.contains("\"decision\":\"audit_pass\""), "{first}");
        assert!(
            first.contains("\"violation\":\"KeyTooSmall\",\"observed\":2048"),
            "{first}"
        );
        assert!(first.contains("\"profile\":\"t\",\"epoch\":3"), "{first}");
        assert!(!first.contains("\"prov\""), "{first}");
        let n = rx.recv(&mut buf).unwrap();
        let hsm = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(hsm.contains("\"prov\":\"lexcipher-pkcs11\""), "{hsm}");
        assert!(hsm.contains("\"violation\":\"KeyTooSmall\""), "{hsm}");
        let n = rx.recv(&mut buf).unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .contains("\"alg\":\"SHA1\"")
        );
        assert!(
            rx.recv(&mut buf).is_err(),
            "dedup / rate limit must suppress the rest"
        );
        // init_failed sends directly to the audit socket even without a loaded policy.
        init_failed("cannot open /etc/lexcipher/policy.bin: Too many levels of symbolic links");
        let n = rx.recv(&mut buf).unwrap();
        let failed = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(failed.contains("\"kind\":\"init_failed\""), "{failed}");
        assert!(failed.contains("\"decision\":\"init_failed\""), "{failed}");
        assert!(
            failed.contains("Too many levels of symbolic links"),
            "{failed}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn escaping() {
        assert_eq!(esc("a\"b\\c\n"), "a\\\"b\\\\c ");
    }
}
