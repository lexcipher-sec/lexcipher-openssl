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
use crate::schema::{BackendName, Profile, RuleModeName, Tls};
use lexcipher_format::layout::FORMAT_VERSION;
use lexcipher_format::parse;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend, Payload, SigAlg};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const POLICY_DIR: &str = "etc/lexcipher";
const EL_DROPIN: &str = "etc/pki/tls/openssl.d/lexcipher.conf";
const EL_PMOD: &str = "etc/crypto-policies/policies/modules/LEXCIPHER.pmod";
/// Appended by crypto-policies to its OpenSSL back-end, which is read after `openssl.d/`.
const EL_CP_LOCAL: &str = "etc/crypto-policies/local.d/opensslcnf-lexcipher.config";
/// The pkcs11-provider package's file. It activates raw pkcs11 for every OpenSSL program,
/// and a drop-in cannot reliably override it: OpenSSL reads `openssl.d/` in directory
/// order, so whichever file comes last wins (`EL_CP_LOCAL` is the order-proof backstop
/// if the file is put back). `apply` takes the file over while it exists
/// (it is `%config(noreplace)`, so the package keeps the admin's version on upgrade) and
/// `rollback` restores the package's original.
const EL_PKCS11_PKG: &str = "etc/pki/tls/openssl.d/pkcs11-provider.conf";

pub struct Opts<'a> {
    pub root: &'a Path,
    pub module: &'a str,
    pub pkcs11: Option<native::Pkcs11<'a>>,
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
            v.push(self.p(EL_CP_LOCAL));
            let pkg = self.p(EL_PKCS11_PKG);
            if pkg.exists() || prev(&pkg).exists() {
                v.push(pkg);
            }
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

/// Digests the smoke test may use, most common first (`openssl dgst` flag, registry name).
const SMOKE_DIGESTS: [(&str, &str); 6] = [
    ("-sha256", "SHA2-256"),
    ("-sha384", "SHA2-384"),
    ("-sha512", "SHA2-512"),
    ("-sha3-256", "SHA3-256"),
    ("-sha3-384", "SHA3-384"),
    ("-sha3-512", "SHA3-512"),
];

/// First smoke-test digest the policy does not deny. A hard-coded SHA-256 would make
/// `apply` refuse every profile that denies it (256-bit-only profiles).
fn smoke_digest(p: &Payload) -> Result<&'static str, String> {
    SMOKE_DIGESTS
        .iter()
        .find(|(_, name)| {
            p.alg_mode(
                AlgClass::Digest,
                registry::lookup(AlgClass::Digest, name).map(|a| a.idx),
            ) != AlgMode::Deny
        })
        .map(|(flag, _)| *flag)
        .ok_or_else(|| {
            "the policy denies every SHA-2/SHA-3 digest; the smoke test has nothing to run (--no-smoke to skip)".into()
        })
}

/// A digest the policy allows and random bytes must come from lexcipher under `cnf`
/// (None = system config).
fn smoke(cnf: Option<&Path>, digest: &str) -> Result<(), String> {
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
    run(&["dgst", digest, "-propquery", "provider=lexcipher"])?;
    run(&["rand", "-hex", "8"])
}

/// Raw pkcs11-provider must not be active under `cnf` (None = system config): its token-key
/// operations would bypass the policy.
fn no_raw_pkcs11(cnf: Option<&Path>) -> Result<(), String> {
    let mut c = Command::new(openssl());
    c.args(["list", "-providers"])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    match cnf {
        Some(p) => c.env("OPENSSL_CONF", p),
        None => c.env_remove("OPENSSL_CONF"),
    };
    let out = c.output().map_err(|e| format!("{}: {e}", openssl()))?;
    if raw_pkcs11_listed(&String::from_utf8_lossy(&out.stdout)) {
        return Err(
            "raw pkcs11-provider is still active in the system configuration \
                    (it bypasses the policy; something re-activates it after lexcipher's files)"
                .into(),
        );
    }
    Ok(())
}

/// `openssl list -providers` output names raw pkcs11-provider.
fn raw_pkcs11_listed(list: &str) -> bool {
    list.lines().any(|l| l.trim() == "name: PKCS#11 Provider")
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
    let u = parse::parse_header(&bytes).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Some(Installed {
        profile: u.profile_id().to_owned(),
        epoch: u.header.epoch.get(),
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
        pkcs11: o.pkcs11,
    };
    let staged_cnf = l.staging().join("openssl.cnf");
    write_atomic(
        &staged_cnf,
        native::openssl_cnf(profile, &gopts)?.as_bytes(),
    )?;
    let digest = if o.smoke && l.live {
        smoke_digest(pl)?
    } else {
        "-sha256"
    };
    if o.smoke && l.live {
        if let Err(e) = smoke(Some(&staged_cnf), digest) {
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
        pkcs11: o.pkcs11,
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
        files.push((
            l.p(EL_CP_LOCAL),
            native::EL_CP_LOCAL_CONF.as_bytes().to_vec(),
        ));
        if l.p(EL_PKCS11_PKG).exists() {
            files.push((
                l.p(EL_PKCS11_PKG),
                native::EL_PKCS11_PKG_CONF.as_bytes().to_vec(),
            ));
        }
    }
    let saved = saved_backups(&l);
    for f in l.managed() {
        backup(&f)?;
    }
    for (p, data) in &files {
        if let Err(e) = write_atomic(p, data) {
            let _ = undo(&l, &saved);
            return Err(format!("install failed, rolled back: {e}"));
        }
    }
    let _ = std::fs::remove_dir_all(l.staging());
    // Always on live EL: the local.d file reaches OpenSSL only through the regenerated
    // back-end, also for a profile without `tls:` (which drops the LEXCIPHER module).
    if l.is_el()
        && l.live
        && let Err(e) = crypto_policies_set(profile.tls.is_some())
    {
        let _ = undo(&l, &saved);
        let _ = crypto_policies_set(false);
        return Err(format!("update-crypto-policies failed, rolled back: {e}"));
    }

    // 5. post-check with the system configuration
    if o.smoke && l.live {
        let cnf = (!l.is_el()).then(|| l.cnf());
        if let Err(e) = smoke(cnf.as_deref(), digest).and_then(|()| no_raw_pkcs11(cnf.as_deref())) {
            let _ = undo(&l, &saved);
            if l.is_el() {
                let _ = crypto_policies_set(false);
            }
            return Err(format!("post-install check failed, rolled back:\n{e}"));
        }
    }
    // crypto-policies derives suites from key exchange × cipher × MAC × signature, so
    // OpenSSL on EL may offer more or fewer suites than the profile lists (#68).
    if l.is_el()
        && l.live
        && let Some(t) = &profile.tls
    {
        match effective_suites() {
            Ok((e12, e13)) => {
                for w in suite_drift(t, &e12, &e13) {
                    eprintln!("lexcipherctl: warning: {w}");
                }
            }
            Err(e) => eprintln!("lexcipherctl: note: TLS suites not compared: {e}"),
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

/// TLS 1.2 and TLS 1.3 suites OpenSSL offers with the system configuration
/// (`openssl ciphers -s`, which applies crypto-policies' `system_default`).
fn effective_suites() -> Result<(Vec<String>, Vec<String>), String> {
    let list = |proto: &str| -> Result<Vec<String>, String> {
        let out = Command::new(openssl())
            .args(["ciphers", "-s", proto])
            .env_remove("OPENSSL_CONF")
            .output()
            .map_err(|e| format!("openssl ciphers: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "openssl ciphers -s {proto}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .trim()
            .split(':')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect())
    };
    let e12 = list("-tls1_2")?
        .into_iter()
        .filter(|s| !s.starts_with("TLS_"))
        .collect();
    let e13 = list("-tls1_3")?
        .into_iter()
        .filter(|s| s.starts_with("TLS_"))
        .collect();
    Ok((e12, e13))
}

/// Differences between the profile's suite lists and what OpenSSL offers, for the
/// protocols the profile enables. CCM8 is left out: `pmod` already warns that EL cannot
/// enable it.
fn suite_drift(t: &Tls, e12: &[String], e13: &[String]) -> Vec<String> {
    let ccm8 = |s: &String| s.ends_with("-CCM8") || s == "TLS_AES_128_CCM_8_SHA256";
    let tls12 = t.min_protocol == "TLSv1.2";
    let tls13 = t.max_protocol.as_deref() != Some("TLSv1.2");
    let (mut extra, mut missing) = (Vec::new(), Vec::new());
    for (on, listed, offered) in [
        (tls12, &t.tls12_ciphers, e12),
        (tls13, &t.tls13_ciphersuites, e13),
    ] {
        if !on {
            continue;
        }
        extra.extend(offered.iter().filter(|s| !listed.contains(s)).cloned());
        missing.extend(
            listed
                .iter()
                .filter(|s| !ccm8(s) && !offered.contains(s))
                .cloned(),
        );
    }
    let mut w = Vec::new();
    if !extra.is_empty() {
        w.push(format!(
            "OpenSSL on this host also offers TLS suites the profile does not list: {} (crypto-policies builds suites from key exchange × cipher × MAC)",
            extra.join(", ")
        ));
    }
    if !missing.is_empty() {
        let why = if missing.iter().any(|s| s.contains("-RSA-")) {
            "crypto-policies keeps RSA-authenticated TLS 1.2 suites only when a DHE-RSA suite is allowed too"
        } else {
            "crypto-policies left them out"
        };
        w.push(format!(
            "TLS suites in the profile that OpenSSL on this host does not offer: {} ({why})",
            missing.join(", ")
        ));
    }
    w
}

type Saved = Vec<(PathBuf, Option<Vec<u8>>)>;

/// The `.prev` files as they were before `apply` replaced them with backups.
fn saved_backups(l: &Layout) -> Saved {
    l.managed()
        .iter()
        .map(|f| {
            let p = prev(f);
            let b = std::fs::read(&p).ok();
            (p, b)
        })
        .collect()
}

/// Undo a failed `apply`: the installed files come back and so do the backups. A bare
/// `restore` would leave the rejected files in `.prev`, and a later `rollback` would
/// install exactly what failed its checks.
fn undo(l: &Layout, saved: &Saved) -> Result<(), String> {
    restore(l)?;
    for (p, b) in saved {
        match b {
            Some(b) => write_atomic(p, b)?,
            None => {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    Ok(())
}

/// Swap every managed file with its `.prev` (a missing `.prev` means "did not exist").
fn restore(l: &Layout) -> Result<(), String> {
    for f in l.managed() {
        let pv = prev(&f);
        // A package-owned file without a backup was never touched by apply: never delete it.
        if f.ends_with(EL_PKCS11_PKG) && !pv.exists() {
            continue;
        }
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

/// Every installed lexcipher state has the pkcs11-provider package file taken over (apply
/// always writes it when the package is there). Rolling back must not put the package's
/// original back: it activates raw pkcs11, which bypasses the policy. The original stays in
/// `.prev`, so a later swap brings it back here again and is corrected again.
fn keep_pkcs11_package_off(l: &Layout) -> Result<(), String> {
    let pkg = l.p(EL_PKCS11_PKG);
    let Ok(cur) = std::fs::read(&pkg) else {
        return Ok(());
    };
    if cur == native::EL_PKCS11_PKG_CONF.as_bytes() {
        return Ok(());
    }
    write_atomic(&prev(&pkg), &cur)?;
    write_atomic(&pkg, native::EL_PKCS11_PKG_CONF.as_bytes())
}

pub fn rollback(root: &Path) -> Result<(), String> {
    let l = Layout::new(root);
    let prev_path = prev(&l.policy());
    if !prev_path.exists() {
        return Err("no previous policy to roll back to".into());
    }
    let prev_bytes =
        std::fs::read(&prev_path).map_err(|e| format!("{}: {e}", prev_path.display()))?;
    if let Err(e) = parse::parse_unverified(&prev_bytes) {
        let ver = parse::parse_header(&prev_bytes)
            .ok()
            .map(|h| format!(" (format v{})", h.header.format_version.get()))
            .unwrap_or_default();
        return Err(format!(
            "refusing rollback to {}{ver}: {e} — this runtime cannot load it; rebuild and run `lexcipherctl apply` with a v{FORMAT_VERSION} policy instead",
            prev_path.display()
        ));
    }
    // The installed file may be the broken one we are rolling back from.
    let from = installed(&l).unwrap_or(None);
    restore(&l)?;
    if l.is_el() {
        keep_pkcs11_package_off(&l)?;
    }
    if l.is_el() && l.live {
        crypto_policies_set(l.p(EL_PMOD).exists())?;
        no_raw_pkcs11(None).map_err(|e| format!("after rollback: {e}"))?;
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
            let u = parse::parse_header(&i.bytes).map_err(|e| e.to_string())?;
            let h = u.header;
            println!("profile:   {}", i.profile);
            println!("epoch:     {}", i.epoch);
            if h.format_version.get() != FORMAT_VERSION {
                println!(
                    "format:    v{} (upgrade to v{FORMAT_VERSION} with `lexcipherctl apply`)",
                    h.format_version.get()
                );
            }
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
    // Its output only matters when it fails: it is a Python program, and a profile that
    // denies MD5/SHA-1 makes hashlib print a traceback per hash on every successful run.
    let out = Command::new("update-crypto-policies")
        .args(["--set", &target])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("update-crypto-policies: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.lines().rev().take(8).collect();
        Err(format!(
            "update-crypto-policies --set {target} failed:\n{}",
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile;
    use crate::schema;
    use lexcipher_format::builder;
    use lexcipher_format::layout::{
        FORMAT_VERSION_V2, HEADER_LEN, MAX_FILE_LEN, PAYLOAD_LEN_V2, SigTrailerHeader,
        TRAILER_HEADER_LEN,
    };
    use zerocopy::IntoBytes;
    use zerocopy::little_endian::{U16, U32};

    fn yaml(epoch: u64) -> String {
        format!(
            "schema_version: 1
profile_id: migrate-test
epoch: {epoch}
validity: {{ days: 30 }}
backend: default
default_action: allow
crypto: {{}}
"
        )
    }

    fn build_v3(epoch: u64) -> (Profile, Vec<u8>) {
        let prof = schema::parse(&yaml(epoch)).unwrap();
        let compiled = compile::compile(&prof, 1_800_000_000).unwrap();
        let mut buf = vec![0u8; MAX_FILE_LEN];
        let n = builder::encode(&compiled.payload, SigAlg::None, b"", &mut buf).unwrap();
        buf.truncate(n);
        (prof, buf)
    }

    fn smoke_digest_for(digests: &str) -> Result<&'static str, String> {
        let y = format!(
            "schema_version: 1
profile_id: smoke-test
epoch: 1
validity: {{ days: 30 }}
backend: default
default_action: allow
crypto:
  algorithms:
    digests: {digests}
"
        );
        let prof = schema::parse(&y).unwrap();
        let compiled = compile::compile(&prof, 1_800_000_000).unwrap();
        smoke_digest(&compiled.payload)
    }

    #[test]
    fn smoke_digest_follows_policy() {
        assert_eq!(smoke_digest_for("{ deny: [MD5] }"), Ok("-sha256"));
        // 256-bit-only profiles deny SHA-256: apply must not fail on its own smoke test.
        assert_eq!(
            smoke_digest_for("{ deny: [SHA2-256, SHA2-224, SHA1] }"),
            Ok("-sha384")
        );
        assert_eq!(
            smoke_digest_for("{ allow: [SHA3-512], default: deny }"),
            Ok("-sha3-512")
        );
        assert!(smoke_digest_for("{ allow: [MD5], default: deny }").is_err());
    }

    fn build_v2(epoch: u64) -> Vec<u8> {
        let (_, v3) = build_v3(epoch);
        let pl = PAYLOAD_LEN_V2 as usize;
        let mut v2 = vec![0u8; pl + TRAILER_HEADER_LEN];
        v2[..HEADER_LEN as usize].copy_from_slice(&v3[..HEADER_LEN as usize]);
        v2[4..6].copy_from_slice(&FORMAT_VERSION_V2.to_le_bytes());
        v2[8..12].copy_from_slice(&PAYLOAD_LEN_V2.to_le_bytes());
        let trailer = SigTrailerHeader {
            sig_alg: U16::new(SigAlg::None as u16),
            sig_len: U16::new(0),
            reserved: U32::new(0),
        };
        v2[pl..pl + TRAILER_HEADER_LEN].copy_from_slice(trailer.as_bytes());
        v2
    }

    #[test]
    fn upgrade_from_v2_enforces_anti_rollback_and_installs_v3() {
        let root = std::env::temp_dir().join(format!("lexcipher-v2-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pol_dir = root.join(POLICY_DIR);
        std::fs::create_dir_all(&pol_dir).unwrap();

        // Pre-install a v2 policy at epoch 5.
        let v2_bytes = build_v2(5);
        let installed_path = pol_dir.join("policy.bin");
        std::fs::write(&installed_path, &v2_bytes).unwrap();
        status(&root).expect("status must read installed v2 policy");

        // Attempting to apply v3 at epoch 5 must fail anti-rollback (epoch must go up).
        let (prof5, v3_e5) = build_v3(5);
        let src5 = root.join("v3-e5.bin");
        std::fs::write(&src5, &v3_e5).unwrap();
        let opts = Opts {
            root: &root,
            module: native::DEFAULT_MODULE,
            pkcs11: None,
            smoke: false,
            allow_unsigned: true,
        };
        let err = apply(&prof5, src5.to_str().unwrap(), &opts).unwrap_err();
        assert!(err.contains("refusing epoch 5"), "{err}");

        // Applying v3 at epoch 6 upgrades cleanly and backs up the v2 policy to .prev.
        let (prof6, v3_e6) = build_v3(6);
        let src6 = root.join("v3-e6.bin");
        std::fs::write(&src6, &v3_e6).unwrap();
        apply(&prof6, src6.to_str().unwrap(), &opts).expect("v2 -> v3 upgrade succeeds");

        let live = std::fs::read(&installed_path).unwrap();
        let u = parse::parse_unverified(&live).expect("installed policy is now v3");
        assert_eq!(u.payload_unauthenticated().header.epoch.get(), 6);
        assert_eq!(std::fs::read(prev(&installed_path)).unwrap(), v2_bytes);
        status(&root).expect("status succeeds on v3");

        let _ = std::fs::remove_dir_all(&root);
    }

    fn el_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("lexcipher-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc/pki/tls/openssl.d")).unwrap();
        std::fs::create_dir_all(root.join("etc/crypto-policies/policies/modules")).unwrap();
        std::fs::create_dir_all(root.join(POLICY_DIR)).unwrap();
        root
    }

    const PKG: &str = "[provider_sect]\npkcs11 = pkcs11_sect\n\n[pkcs11_sect]\nactivate = 1\n";

    #[test]
    fn el_apply_takes_over_the_pkcs11_package_file_and_rollback_keeps_it_off() {
        let root = el_root("pkg");
        let pkg = root.join(EL_PKCS11_PKG);
        let opts = Opts {
            root: &root,
            module: native::DEFAULT_MODULE,
            pkcs11: Some(native::Pkcs11::default()),
            smoke: false,
            allow_unsigned: true,
        };
        let put = |e: u64| {
            let (prof, bin) = build_v3(e);
            let src = root.join(format!("e{e}.bin"));
            std::fs::write(&src, &bin).unwrap();
            apply(&prof, src.to_str().unwrap(), &opts).unwrap();
        };
        // Epoch 5 without the package: nothing to take over, nothing created.
        put(5);
        assert!(!pkg.exists());
        // The package gets installed, epoch 6 takes its file over.
        std::fs::write(&pkg, PKG).unwrap();
        put(6);
        let now = std::fs::read_to_string(&pkg).unwrap();
        assert_eq!(now, native::EL_PKCS11_PKG_CONF);
        assert!(!now.contains("pkcs11 = pkcs11_sect") && now.contains("activate = 0"));
        // Rollback to epoch 5 keeps it taken over (the original would re-activate raw
        // pkcs11, a bypass) and keeps the original as the backup.
        rollback(&root).unwrap();
        assert_eq!(
            std::fs::read_to_string(&pkg).unwrap(),
            native::EL_PKCS11_PKG_CONF
        );
        assert_eq!(std::fs::read_to_string(prev(&pkg)).unwrap(), PKG);
        // Rolling back again (the swap returns to epoch 6) never exposes the original either.
        rollback(&root).unwrap();
        assert_eq!(
            std::fs::read_to_string(&pkg).unwrap(),
            native::EL_PKCS11_PKG_CONF
        );
        assert_eq!(std::fs::read_to_string(prev(&pkg)).unwrap(), PKG);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn el_rollback_after_the_package_file_was_reverted_keeps_raw_pkcs11_off() {
        let root = el_root("pkgdrift");
        let pkg = root.join(EL_PKCS11_PKG);
        std::fs::write(&pkg, PKG).unwrap();
        let opts = Opts {
            root: &root,
            module: native::DEFAULT_MODULE,
            pkcs11: Some(native::Pkcs11::default()),
            smoke: false,
            allow_unsigned: true,
        };
        let put = |e: u64| {
            let (prof, bin) = build_v3(e);
            let src = root.join(format!("e{e}.bin"));
            std::fs::write(&src, &bin).unwrap();
            apply(&prof, src.to_str().unwrap(), &opts).unwrap();
        };
        put(1);
        // A package reinstall (or an admin) puts the original back between two applies.
        std::fs::write(&pkg, PKG).unwrap();
        put(2);
        assert_eq!(
            std::fs::read_to_string(&pkg).unwrap(),
            native::EL_PKCS11_PKG_CONF
        );
        rollback(&root).unwrap();
        let now = std::fs::read_to_string(&pkg).unwrap();
        assert!(
            !now.contains("pkcs11 = pkcs11_sect"),
            "rollback re-activated raw pkcs11"
        );
        assert_eq!(now, native::EL_PKCS11_PKG_CONF);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_apply_leaves_rollback_pointing_at_the_policy_before() {
        let root = el_root("undo");
        let l = Layout {
            root: root.clone(),
            live: false,
        };
        let opts = Opts {
            root: &root,
            module: native::DEFAULT_MODULE,
            pkcs11: None,
            smoke: false,
            allow_unsigned: true,
        };
        for e in [1, 2] {
            let (prof, bin) = build_v3(e);
            let src = root.join(format!("e{e}.bin"));
            std::fs::write(&src, &bin).unwrap();
            apply(&prof, src.to_str().unwrap(), &opts).unwrap();
        }
        let before: Vec<_> = l
            .managed()
            .iter()
            .flat_map(|f| [f.clone(), prev(f)])
            .map(|p| (p.clone(), std::fs::read(&p).ok()))
            .collect();
        // What apply does for epoch 3 up to a failed post-check.
        let saved = saved_backups(&l);
        for f in l.managed() {
            backup(&f).unwrap();
        }
        write_atomic(&l.policy(), &build_v3(3).1).unwrap();
        undo(&l, &saved).unwrap();
        for (p, b) in &before {
            assert_eq!(&std::fs::read(p).ok(), b, "{} changed", p.display());
        }
        rollback(&root).unwrap();
        assert_eq!(installed(&l).unwrap().unwrap().epoch, 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn el_restore_never_deletes_an_untouched_package_file() {
        let root = el_root("pkgkeep");
        let pkg = root.join(EL_PKCS11_PKG);
        std::fs::write(&pkg, PKG).unwrap();
        // State left by an older lexcipherctl: no backup of the package file.
        let l = Layout {
            root: root.clone(),
            live: false,
        };
        assert!(l.managed().contains(&pkg));
        restore(&l).unwrap();
        assert_eq!(std::fs::read_to_string(&pkg).unwrap(), PKG);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn suite_drift_names_extra_and_missing_suites() {
        const DEV: &str = include_str!("../../../examples/dev.yaml");
        let p = crate::schema::parse(DEV).unwrap();
        let t = p.tls.as_ref().unwrap();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // What EL10 offered for examples/dev.yaml plus an AES-128-CCM suite (#68).
        let mut e12 = t.tls12_ciphers.clone();
        e12.retain(|c| !c.starts_with("ECDHE-RSA-"));
        e12.push("ECDHE-ECDSA-AES256-CCM".into());
        let mut e13 = t.tls13_ciphersuites.clone();
        e13.push("TLS_AES_128_CCM_SHA256".into());
        let w = suite_drift(t, &e12, &e13);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(
            w[0].contains("ECDHE-ECDSA-AES256-CCM, TLS_AES_128_CCM_SHA256 ("),
            "{}",
            w[0]
        );
        let rsa: Vec<_> = t
            .tls12_ciphers
            .iter()
            .filter(|c| c.starts_with("ECDHE-RSA-"))
            .cloned()
            .collect();
        assert!(
            !rsa.is_empty() && w[1].contains(&rsa.join(", ")),
            "{}",
            w[1]
        );
        // Exactly the profile: nothing to say.
        assert!(suite_drift(t, &t.tls12_ciphers, &t.tls13_ciphersuites).is_empty());
        // TLS 1.3-only profile: TLS 1.2 offers are not compared.
        let p13 =
            crate::schema::parse(&DEV.replace("min_protocol: TLSv1.2", "min_protocol: TLSv1.3"))
                .unwrap();
        let t13 = p13.tls.as_ref().unwrap();
        assert_eq!(t13.min_protocol, "TLSv1.3");
        assert!(suite_drift(t13, &s(&["AES128-SHA"]), &t.tls13_ciphersuites).is_empty());
    }

    #[test]
    fn raw_pkcs11_detection() {
        let raw = "Providers:\n  lexcipher\n    name: lexcipher crypto policy provider\n  pkcs11\n    name: PKCS#11 Provider\n    status: active\n";
        assert!(raw_pkcs11_listed(raw));
        let ours = "Providers:\n  lexcipher-pkcs11\n    name: lexcipher crypto policy provider (pkcs11 keys)\n";
        assert!(!raw_pkcs11_listed(ours));
    }

    #[test]
    fn rollback_refuses_v2_prev_and_allows_v3_prev() {
        let root = std::env::temp_dir().join(format!("lexcipher-v2-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pol_dir = root.join(POLICY_DIR);
        std::fs::create_dir_all(&pol_dir).unwrap();
        let installed_path = pol_dir.join("policy.bin");
        let opts = Opts {
            root: &root,
            module: native::DEFAULT_MODULE,
            pkcs11: None,
            smoke: false,
            allow_unsigned: true,
        };

        // Start on v2 epoch 5, upgrade to v3 epoch 6 (.prev is now v2).
        let v2_bytes = build_v2(5);
        std::fs::write(&installed_path, &v2_bytes).unwrap();
        let (prof6, v3_e6) = build_v3(6);
        let src6 = root.join("v3-e6.bin");
        std::fs::write(&src6, &v3_e6).unwrap();
        apply(&prof6, src6.to_str().unwrap(), &opts).unwrap();

        // Rollback to v2 .prev must be refused so the host is not locked out.
        let err = rollback(&root).unwrap_err();
        assert!(err.contains("format v2"), "{err}");
        assert!(err.contains("lexcipherctl apply"), "{err}");
        let live = std::fs::read(&installed_path).unwrap();
        assert_eq!(
            parse::parse_unverified(&live)
                .unwrap()
                .payload_unauthenticated()
                .header
                .epoch
                .get(),
            6
        );

        // Upgrading to v3 epoch 7 makes .prev v3 epoch 6, so rollback succeeds again.
        let (prof7, v3_e7) = build_v3(7);
        let src7 = root.join("v3-e7.bin");
        std::fs::write(&src7, &v3_e7).unwrap();
        apply(&prof7, src7.to_str().unwrap(), &opts).unwrap();
        rollback(&root).expect("rollback to v3 .prev succeeds");
        let after = std::fs::read(&installed_path).unwrap();
        assert_eq!(
            parse::parse_unverified(&after)
                .unwrap()
                .payload_unauthenticated()
                .header
                .epoch
                .get(),
            6
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
