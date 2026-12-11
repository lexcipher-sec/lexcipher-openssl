//! `lexcipherctl guard enable|disable|status`: the legacy-API guard is switched on for
//! every process by listing it in `/etc/ld.so.preload`.
//!
//! Deprecated (ADR 0039): a global preload is flagged by endpoint security tools as
//! dynamic-linker hijacking. `lexcipherctl scan` + `guard apply` (guard_apply.rs) act
//! only on the programs that call legacy APIs.

use std::path::Path;

pub const DEFAULT_LIB: &str = "/usr/lib/lexcipher/liblexcipher_guard.so";
const PRELOAD: &str = "etc/ld.so.preload";
const POLICY: &str = "etc/lexcipher/policy.bin";

fn read(root: &Path) -> Result<Vec<String>, String> {
    let p = root.join(PRELOAD);
    match std::fs::read_to_string(&p) {
        Ok(t) => Ok(t.lines().map(str::to_owned).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// Atomic replace (write + rename): a half-written ld.so.preload breaks every exec.
fn write(root: &Path, lines: &[String]) -> Result<(), String> {
    let p = root.join(PRELOAD);
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = p.with_extension("preload.lexcipher-tmp");
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

fn is_guard(line: &str, lib: &str) -> bool {
    line.split_whitespace()
        .any(|w| w == lib || w.ends_with("/liblexcipher_guard.so"))
}

pub fn enable(root: &Path, lib: &str) -> Result<(), String> {
    if !lib.starts_with('/') {
        return Err(format!("{lib}: ld.so.preload needs an absolute path"));
    }
    let on_disk = root.join(lib.trim_start_matches('/'));
    if !on_disk.is_file() {
        return Err(format!("{}: no such file", on_disk.display()));
    }
    if !root.join(POLICY).is_file() {
        return Err(format!(
            "{}: no installed policy; run `lexcipherctl apply` first (the guard fails closed without one)",
            root.join(POLICY).display()
        ));
    }
    let mut lines = read(root)?;
    if lines.iter().any(|l| is_guard(l, lib)) {
        println!("guard already enabled ({lib})");
        return Ok(());
    }
    lines.push(lib.to_owned());
    write(root, &lines)?;
    println!("guard enabled: {lib} in /{PRELOAD} (new processes only)");
    Ok(())
}

pub fn disable(root: &Path, lib: &str) -> Result<(), String> {
    let lines = read(root)?;
    let kept: Vec<String> = lines
        .iter()
        .filter(|l| !is_guard(l, lib))
        .cloned()
        .collect();
    if kept.len() == lines.len() {
        println!("guard not enabled");
        return Ok(());
    }
    if kept.iter().all(|l| l.trim().is_empty()) {
        let p = root.join(PRELOAD);
        std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    } else {
        write(root, &kept)?;
    }
    println!("guard disabled (new processes only)");
    Ok(())
}

pub fn is_enabled(root: &Path) -> bool {
    read(root).is_ok_and(|lines| lines.iter().any(|l| is_guard(l, DEFAULT_LIB)))
}

pub fn status(root: &Path, lib: &str) -> Result<(), String> {
    let on = read(root)?.iter().any(|l| is_guard(l, lib));
    println!(
        "global preload (deprecated): {}",
        if on { "enabled" } else { "disabled" }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_disable_round_trip() {
        let root = std::env::temp_dir().join(format!("lexcipher-guard-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let lib = "/usr/lib/lexcipher/liblexcipher_guard.so";
        assert!(enable(&root, lib).is_err(), "missing library");
        std::fs::create_dir_all(root.join("usr/lib/lexcipher")).unwrap();
        std::fs::write(root.join(lib.trim_start_matches('/')), b"").unwrap();
        assert!(enable(&root, lib).is_err(), "missing policy");
        std::fs::create_dir_all(root.join("etc/lexcipher")).unwrap();
        std::fs::write(root.join(POLICY), b"").unwrap();
        std::fs::write(root.join(PRELOAD), "/opt/other.so\n").unwrap();
        enable(&root, lib).unwrap();
        enable(&root, lib).unwrap(); // idempotent
        let t = std::fs::read_to_string(root.join(PRELOAD)).unwrap();
        assert_eq!(t, format!("/opt/other.so\n{lib}\n"));
        disable(&root, lib).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join(PRELOAD)).unwrap(),
            "/opt/other.so\n"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
