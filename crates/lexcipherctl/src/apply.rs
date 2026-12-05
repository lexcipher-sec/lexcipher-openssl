//! `lexcipherctl apply | rollback | status` — installing a signed policy.
//!
//! apply:
//!  1. the signed `policy.bin` must belong to the YAML profile (id, epoch, backend);
//!  2. epoch must be higher than the installed one (same epoch + same bytes = no-op);
//!  3. **staging**: policy + a generated openssl.cnf whose lexcipher section points at the
//!     staged file (`policy = …`); `openssl` subprocesses must get SHA-256 and random
//!     bytes *from lexcipher* with it — otherwise nothing is changed;
//!  4. install: previous files kept as `*.prev`, new files written to a temp name, fsynced,
//!     renamed (atomic per file); on EL the openssl.d drop-in + `LEXCIPHER.pmod` are written
//!     and `update-crypto-policies --set <base>:LEXCIPHER` is run;
//!  5. post-check with the *system* config; on failure everything is rolled back.
//!
//! `--root DIR` installs below DIR (tests, image builds); smoke/post checks and
//! `update-crypto-policies` then only run when DIR is `/`.

use crate::guard;
use crate::native;
use crate::schema::{BackendName, Profile, RuleModeName};
use lexcipher_format::parse;
use lexcipher_format::{Backend, SigAlg};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const POLICY_DIR: &str = "etc/lexcipher";
const EL_DROPIN: &str = "etc/pki/tls/openssl.d/lexcipher.conf";
const EL_PMOD: &str = "etc/crypto-policies/policies/modules/LEXCIPHER.pmod";

pub struct Opts<'a> {
    pub root: &'a Path,
    pub module: &'a str,
    pub smoke: bool,
    pub allow_unsigned: bool,
}

struct Layout {
    root: PathBuf,
    live: bool,
}

impl Layout {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            live: root == Path::new("/"),
        }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
    fn policy(&self) -> PathBuf {
        self.p(&format!("{POLICY_DIR}/policy.bin"))
    }
    fn staging(&self) -> PathBuf {
        self.p(&format!("{POLICY_DIR}/staging"))
    }
    fn cnf(&self) -> PathBuf {
        self.p(&format!("{POLICY_DIR}/openssl.cnf"))
    }
    fn is_el(&self) -> bool {
        self.p("etc/pki/tls/openssl.d").is_dir() && self.p("etc/crypto-policies").is_dir()
    }
    /// Files `apply` may write, in install order (policy first).
    fn managed(&self) -> Vec<PathBuf> {
        let mut v = vec![self.policy(), self.cnf()];
        if self.is_el() {
            v.push(self.p(EL_DROPIN));
            v.push(self.p(EL_PMOD));
        }
        v
    }
}

fn prev(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".prev");
    PathBuf::from(s)
}

/// tmp + fsync + rename, mode 0644.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().ok_or("no parent directory")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("lexcipher")
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn backup(p: &Path) -> Result<(), String> {
    match std::fs::read(p) {
        Ok(b) => write_atomic(&prev(p), &b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Remember "did not exist" so rollback removes it.
            let _ = std::fs::remove_file(prev(p));
            Ok(())
        }
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn openssl() -> String {
    std::env::var("LEXCIPHERCTL_OPENSSL").unwrap_or_else(|_| "openssl".into())
}

/// SHA-256 and random bytes must come from lexcipher under `cnf` (None = system config).
fn smoke(cnf: Option<&Path>) -> Result<(), String> {
    let run = |args: &[&str]| -> Result<(), String> {
        let mut c = Command::new(openssl());
        c.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match cnf {
            Some(p) => c.env("OPENSSL_CONF", p),
            None => c.env_remove("OPENSSL_CONF"),
        };
        let mut ch = c.spawn().map_err(|e| format!("{}: {e}", openssl()))?;
        if let Some(mut i) = ch.stdin.take() {
            let _ = i.write_all(b"lexcipher smoke test\n");
        }
        let out = ch.wait_with_output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(format!(
                "`openssl {}` failed:\n{}",
                args.join(" "),
                err.lines()
                    .filter(|l| !l.starts_with("lexcipher-audit"))
                    .take(4)
                    .collect::<Vec<_>>()
                    .join("\n")
            ))
        }
    };
    run(&["dgst", "-sha256", "-propquery", "provider=lexcipher"])?;
    run(&["rand", "-hex", "8"])
}

struct Installed {
    profile: String,
    epoch: u64,
    bytes: Vec<u8>,
}

fn installed(l: &Layout) -> Result<Option<Installed>, String> {
    let p = l.policy();
    let bytes = match std::fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let u = parse::parse_unverified(&bytes).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Some(Installed {
        profile: u.payload_unauthenticated().profile_id().to_owned(),
        epoch: u.payload_unauthenticated().header.epoch.get(),
        bytes,
    }))
}

pub fn apply(profile: &Profile, policy_path: &str, o: &Opts) -> Result<(), String> {
    let l = Layout::new(o.root);
    let bytes = std::fs::read(policy_path).map_err(|e| format!("{policy_path}: {e}"))?;
    let u = parse::parse_unverified(&bytes).map_err(|e| format!("{policy_path}: {e}"))?;
    let pl = u.payload_unauthenticated();

    // 1. the binary belongs to this profile
    let want_backend = match profile.backend {
        BackendName::Fips => Backend::Fips,
        BackendName::Default => Backend::Default,
    };
    if pl.profile_id() != profile.profile_id
        || pl.header.epoch.get() != profile.epoch
        || Backend::from_u8(pl.header.backend) != Some(want_backend)
    {
        return Err(format!(
            "{policy_path} is profile {} epoch {}, but the YAML is {} epoch {} — rebuild the policy",
            pl.profile_id(),
            pl.header.epoch.get(),
            profile.profile_id,
            profile.epoch
        ));
    }
    if u.sig_alg == SigAlg::None && !o.allow_unsigned {
        return Err(format!(
            "{policy_path} is unsigned (release providers refuse it; --allow-unsigned for dev hosts)"
        ));
    }

    // 2. anti-rollback
    if let Some(cur) = installed(&l)? {
        if cur.epoch == pl.header.epoch.get() && cur.bytes == bytes {
            eprintln!(
                "lexcipherctl: profile {} epoch {} is already installed",
                cur.profile, cur.epoch
            );
            return Ok(());
        }
        if pl.header.epoch.get() <= cur.epoch {
            return Err(format!(
                "installed policy is {} epoch {}; refusing epoch {} (epochs only go up — use `lexcipherctl rollback` to return to the previous one)",
                cur.profile,
                cur.epoch,
                pl.header.epoch.get()
            ));
        }
    }

    // 3. staging + smoke test
    let staged = l.staging().join("policy.bin");
    let staged_abs = Path::new("/").join(staged.strip_prefix(&l.root).unwrap_or(&staged));
    write_atomic(&staged, &bytes)?;
    let staged_str = staged_abs.to_string_lossy().into_owned();
    let gopts = native::Opts {
        module: o.module,
        policy: Some(&staged_str),
    };
    let staged_cnf = l.staging().join("openssl.cnf");
    write_atomic(
        &staged_cnf,
        native::openssl_cnf(profile, &gopts)?.as_bytes(),
    )?;
    if o.smoke && l.live {
        if let Err(e) = smoke(Some(&staged_cnf)) {
            let _ = std::fs::remove_dir_all(l.staging());
            return Err(format!(
                "smoke test with the staged policy failed — nothing installed:\n{e}"
            ));
        }
        eprintln!("lexcipherctl: smoke test with the staged policy passed");
    } else if o.smoke {
        eprintln!("lexcipherctl: --root is not /: smoke test skipped");
    }

    // 4. install (backups first)
    let live_opts = native::Opts {
        module: o.module,
        policy: None,
    };
    let mut files: Vec<(PathBuf, Vec<u8>)> = vec![
        (l.policy(), bytes.clone()),
        (
            l.cnf(),
            native::openssl_cnf(profile, &live_opts)?.into_bytes(),
        ),
    ];
    if l.is_el() {
        files.push((
            l.p(EL_DROPIN),
            native::el_dropin(profile, &live_opts).into_bytes(),
        ));
        if profile.tls.is_some() {
            let (pmod, warns) = native::pmod(profile)?;
            for w in warns {
                eprintln!("lexcipherctl: warning: {w}");
            }
            files.push((l.p(EL_PMOD), pmod.into_bytes()));
        }
    }
    for f in l.managed() {
        backup(&f)?;
    }
    for (p, data) in &files {
        if let Err(e) = write_atomic(p, data) {
            let _ = restore(&l);
            return Err(format!("install failed, rolled back: {e}"));
        }
    }
    let _ = std::fs::remove_dir_all(l.staging());
    if l.is_el()
        && l.live
        && profile.tls.is_some()
        && let Err(e) = crypto_policies_set(true)
    {
        let _ = restore(&l);
        let _ = crypto_policies_set(false);
        return Err(format!("update-crypto-policies failed, rolled back: {e}"));
    }

    // 5. post-check with the system configuration
    if o.smoke && l.live {
        let cnf = (!l.is_el()).then(|| l.cnf());
        if let Err(e) = smoke(cnf.as_deref()) {
            let _ = restore(&l);
            if l.is_el() {
                let _ = crypto_policies_set(false);
            }
            return Err(format!("post-install check failed, rolled back:\n{e}"));
        }
    }
    eprintln!(
        "lexcipherctl: installed profile {} epoch {} ({})",
        pl.profile_id(),
        pl.header.epoch.get(),
        if l.is_el() {
            "EL: openssl.d drop-in + crypto-policies LEXCIPHER module"
        } else {
            "point OPENSSL_CONF at etc/lexcipher/openssl.cnf or include it"
        }
    );
    if profile
        .x509
        .as_ref()
        .and_then(|x| x.chain_signature.as_ref())
        .is_some_and(|r| r.mode != RuleModeName::Off)
        && !guard::is_enabled(o.root)
    {
        eprintln!(
            "lexcipherctl: note: x509.chain_signature is enforced by lexcipher-guard; run `lexcipherctl guard enable` for OpenSSL processes"
        );
    }
    Ok(())
}

/// Swap every managed file with its `.prev` (a missing `.prev` means "did not exist").
fn restore(l: &Layout) -> Result<(), String> {
    for f in l.managed() {
        let pv = prev(&f);
        match std::fs::read(&pv) {
            Ok(b) => {
                let cur = std::fs::read(&f).ok();
                write_atomic(&f, &b)?;
                match cur {
                    Some(c) => write_atomic(&pv, &c)?,
                    None => {
                        let _ = std::fs::remove_file(&pv);
                    }
                }
            }
            Err(_) => {
                if let Ok(c) = std::fs::read(&f) {
                    write_atomic(&pv, &c)?;
                }
                let _ = std::fs::remove_file(&f);
            }
        }
    }
    Ok(())
}

pub fn rollback(root: &Path) -> Result<(), String> {
    let l = Layout::new(root);
    if !prev(&l.policy()).exists() {
        return Err("no previous policy to roll back to".into());
    }
    // The installed file may be the broken one we are rolling back from.
    let from = installed(&l).unwrap_or(None);
    restore(&l)?;
    if l.is_el() && l.live {
        crypto_policies_set(l.p(EL_PMOD).exists())?;
    }
    let to = installed(&l).unwrap_or(None);
    eprintln!(
        "lexcipherctl: ROLLBACK {} → {}",
        from.map_or("-".into(), |i| format!("{} epoch {}", i.profile, i.epoch)),
        to.map_or("-".into(), |i| format!("{} epoch {}", i.profile, i.epoch))
    );
    Ok(())
}

pub fn status(root: &Path) -> Result<(), String> {
    let l = Layout::new(root);
    match installed(&l)? {
        None => println!("no policy installed at {}", l.policy().display()),
        Some(i) => {
            let u = parse::parse_unverified(&i.bytes).map_err(|e| e.to_string())?;
            let h = &u.payload_unauthenticated().header;
            println!("profile:   {}", i.profile);
            println!("epoch:     {}", i.epoch);
            println!("backend:   {:?}", Backend::from_u8(h.backend));
            println!("signed:    {:?}", u.sig_alg);
            println!("valid:     {} .. {}", h.not_before.get(), h.not_after.get());
            println!(
                "previous:  {}",
                if prev(&l.policy()).exists() {
                    "yes (lexcipherctl rollback)"
                } else {
                    "no"
                }
            );
        }
    }
    Ok(())
}

/// `update-crypto-policies --set <base>[:LEXCIPHER]`, keeping the admin's base policy and
/// other modules.
fn crypto_policies_set(with_lexcipher: bool) -> Result<(), String> {
    let out = Command::new("update-crypto-policies")
        .arg("--show")
        .output()
        .map_err(|e| format!("update-crypto-policies: {e}"))?;
    let cur = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let mut parts: Vec<&str> = cur
        .split(':')
        .filter(|p| *p != "LEXCIPHER" && !p.is_empty())
        .collect();
    if parts.is_empty() {
        parts.push("DEFAULT");
    }
    if with_lexcipher {
        parts.push("LEXCIPHER");
    }
    let target = parts.join(":");
    let st = Command::new("update-crypto-policies")
        .args(["--set", &target])
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("update-crypto-policies: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("update-crypto-policies --set {target} failed"))
    }
}
