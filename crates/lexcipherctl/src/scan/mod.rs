//! `lexcipherctl scan [PATHS...] [--root DIR] [--policy FILE] [--format text|json]
//!                    [--out plan.json] [--fail-on deny|audit|any|never] [--no-owner]
//!                    [--anchors FILE | --key PEM] [--allow-unsigned]`
//!
//! Reads ELF files and reports the programs and libraries that would step around the
//! lexcipher provider. Read-only: nothing is loaded, run or changed.
//!
//! * `legacy_import`: the file imports a deprecated OpenSSL low-level function that runs a
//!   primitive without a provider (`MD5_Init`, `AES_set_encrypt_key`, `RSA_sign`, ...;
//!   the table is generated from OpenSSL's own `libcrypto.num`, see `table.rs`);
//! * `static_crypto`: the file carries its own OpenSSL / BoringSSL / LibreSSL instead of
//!   linking the system `libcrypto`;
//! * `loads_providers`: the file loads OpenSSL providers itself.
//!
//! With `--policy`, each finding gets the decision the policy would take for that
//! algorithm and a suggested action (`block` / `guard` / `relink` / `audit`), written to
//! `plan.json` for review. A static scan cannot see a function looked up by name at run
//! time (`dlsym`, Python `ctypes`) or crypto code that is not OpenSSL.

mod elf;
mod table;

use crate::{check_load, sign};
use lexcipher_format::registry::{self, AlgClass as C};
use lexcipher_format::{AlgMode, Payload};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const USAGE: &str = "usage: lexcipherctl scan [PATHS...] [--root DIR] [--policy FILE] [--format text|json] [--out plan.json] [--fail-on deny|audit|any|never] [--no-owner] [--anchors FILE | --key PEM] [--allow-unsigned]";

const DEFAULT_PATHS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib64",
    "/usr/lib",
    "/usr/libexec",
    "/opt",
];

/// What a deprecated symbol does without a provider.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum U {
    /// One registered algorithm.
    Alg(C, &'static str),
    /// Low-level key setup: the cipher family is known, the mode and key size are not.
    Cipher(&'static str),
    /// Code that runs outside every provider (engines, custom method tables).
    Outside(&'static str),
}

pub(crate) fn lookup(sym: &str) -> Option<U> {
    table::LEGACY
        .binary_search_by(|(s, _)| (*s).cmp(sym))
        .ok()
        .map(|i| table::LEGACY[i].1)
}

impl U {
    fn label(self) -> String {
        match self {
            U::Alg(c, n) => format!("{}:{n}", c.label()),
            U::Cipher(p) => format!("cipher:{}", p.trim_end_matches('-')),
            U::Outside(w) => format!("outside:{w}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Decision {
    Unknown,
    Allow,
    Audit,
    Deny,
}

fn from_mode(m: AlgMode) -> Decision {
    match m {
        AlgMode::Allow => Decision::Allow,
        AlgMode::Audit => Decision::Audit,
        AlgMode::Deny | AlgMode::Unspecified => Decision::Deny,
    }
}

/// The default action, for what the policy cannot see at all.
fn default_decision(p: &Payload) -> Decision {
    AlgMode::from_u8(p.header.default_action).map_or(Decision::Deny, from_mode)
}

/// Does the policy have a parameterised rule (key size, curve, padding, key length) for
/// this algorithm? A legacy call skips it, and a static scan cannot see the parameters.
fn has_rule(p: &Payload, name: &str) -> bool {
    match name {
        "RSA" => p.rsa.iter().any(|r| r.mode != 0),
        "EC" | "ECDSA" | "ECDH" => p.ec.iter().any(|r| r.mode != 0),
        "DH" => p.dh.iter().any(|r| r.mode != 0),
        "HMAC" => p.hmac.mode != 0,
        _ => false,
    }
}

/// What the policy decides for one use. Without a policy: `unknown`.
pub(crate) fn decide(p: Option<&Payload>, u: U) -> Decision {
    let Some(p) = p else {
        return Decision::Unknown;
    };
    match u {
        U::Alg(class, name) => {
            let idx = registry::lookup(class, name).map(|d| d.idx);
            let d = from_mode(p.alg_mode(class, idx));
            if d == Decision::Allow && has_rule(p, name) {
                Decision::Audit
            } else {
                d
            }
        }
        // Same as the guard: allowed if any registered cipher of the family is.
        U::Cipher(prefix) => registry::in_class(C::Cipher)
            .filter(|d| d.canonical().starts_with(prefix))
            .map(|d| from_mode(p.alg_mode(C::Cipher, Some(d.idx))))
            .max_by_key(|d| match d {
                Decision::Allow => 3,
                Decision::Audit => 2,
                _ => 1,
            })
            .unwrap_or_else(|| from_mode(p.alg_mode(C::Cipher, None))),
        U::Outside(_) => default_decision(p),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    LegacyImport,
    StaticCrypto,
    LoadsProviders,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Owner {
    Rpm,
    Deb,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Action {
    Block,
    Guard,
    Relink,
    Audit,
}

/// The action phase 2 (`lexcipherctl guard apply`) would take for a finding.
pub(crate) fn action(d: Decision, owner: Owner, unit: Option<&str>) -> Action {
    match (d, owner, unit) {
        (Decision::Deny, Owner::Rpm | Owner::Deb, _) => Action::Block,
        (Decision::Deny, Owner::None, Some(_)) => Action::Guard,
        (Decision::Deny, Owner::None, None) => Action::Relink,
        _ => Action::Audit,
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Finding {
    pub path: String,
    pub kind: Kind,
    pub symbols: Vec<String>,
    pub algorithms: Vec<String>,
    pub decision: Decision,
    pub owner: Owner,
    pub unit: Option<String>,
    pub action: Action,
}

#[derive(Serialize)]
struct PolicyRef {
    profile_id: String,
    epoch: u64,
}

#[derive(Serialize)]
struct Plan<'a> {
    version: u32,
    generated_at: String,
    root: String,
    policy: Option<PolicyRef>,
    findings: &'a [Finding],
}

/// Findings for one ELF file (owner / unit / action filled in later).
pub(crate) fn judge(path: &str, info: &elf::Info, p: Option<&Payload>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut new = |kind, symbols: Vec<String>, algorithms: Vec<String>, decision| {
        out.push(Finding {
            path: path.to_string(),
            kind,
            symbols,
            algorithms,
            decision,
            owner: Owner::None,
            unit: None,
            action: Action::Audit,
        });
    };
    let mut syms = BTreeSet::new();
    let mut uses: BTreeMap<String, Decision> = BTreeMap::new();
    for s in &info.imports {
        if let Some(u) = lookup(s) {
            syms.insert(s.clone());
            uses.insert(u.label(), decide(p, u));
        }
    }
    if !syms.is_empty() {
        let d = uses.values().copied().max().unwrap_or(Decision::Unknown);
        new(
            Kind::LegacyImport,
            syms.into_iter().collect(),
            uses.into_keys().collect(),
            d,
        );
    }
    if let Some(what) = &info.static_crypto {
        new(
            Kind::StaticCrypto,
            info.static_markers.clone(),
            vec![format!("outside:{what}")],
            p.map_or(Decision::Unknown, default_decision),
        );
    }
    let loads: Vec<String> = info
        .imports
        .iter()
        .filter(|s| {
            matches!(
                s.as_str(),
                "OSSL_PROVIDER_load" | "OSSL_PROVIDER_try_load" | "OSSL_PROVIDER_try_load_ex"
            )
        })
        .cloned()
        .collect();
    if !loads.is_empty() {
        new(Kind::LoadsProviders, loads, Vec::new(), Decision::Unknown);
    }
    out
}

struct Opts {
    paths: Vec<String>,
    root: PathBuf,
    policy: Option<String>,
    json: bool,
    out: Option<String>,
    fail_on: Option<String>,
    owners: bool,
    default_paths: bool,
    anchors_file: Option<String>,
    key_file: Option<String>,
    allow_unsigned: bool,
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        paths: Vec::new(),
        root: PathBuf::from("/"),
        policy: None,
        json: false,
        out: None,
        fail_on: None,
        owners: true,
        default_paths: false,
        anchors_file: None,
        key_file: None,
        allow_unsigned: false,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut val = |name: &str| -> Result<String, String> {
            it.next()
                .cloned()
                .ok_or_else(|| format!("scan: {name} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--root" => o.root = PathBuf::from(val("--root")?),
            "--policy" => o.policy = Some(val("--policy")?),
            "--out" => o.out = Some(val("--out")?),
            "--anchors" => o.anchors_file = Some(val("--anchors")?),
            "--key" => o.key_file = Some(val("--key")?),
            "--format" => match val("--format")?.as_str() {
                "json" => o.json = true,
                "text" => o.json = false,
                f => return Err(format!("scan: unknown format '{f}' (text|json)")),
            },
            "--fail-on" => {
                let v = val("--fail-on")?;
                if !matches!(v.as_str(), "deny" | "audit" | "any" | "never") {
                    return Err(format!("scan: --fail-on {v}: one of deny|audit|any|never"));
                }
                o.fail_on = Some(v);
            }
            "--no-owner" => o.owners = false,
            "--allow-unsigned" => o.allow_unsigned = true,
            a if a.starts_with('-') => return Err(format!("scan: unknown option '{a}'\n{USAGE}")),
            a => o.paths.push(a.to_string()),
        }
    }
    if o.anchors_file.is_some() && o.key_file.is_some() {
        return Err("scan: pass at most one of --anchors / --key".into());
    }
    if o.paths.is_empty() {
        o.default_paths = true;
        o.paths = DEFAULT_PATHS.iter().map(|s| s.to_string()).collect();
    }
    Ok(o)
}

/// The policy, signature-checked like `check-load` (compiled-in anchors by default).
/// The OpenSSL version check is left to the provider: the scanned files may belong to
/// another system (`--root`), so the policy's own minimum is used here.
fn load_policy(o: &Opts, path: &str) -> Result<Box<Payload>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let anchors: Vec<[u8; 97]> = if let Some(f) = &o.anchors_file {
        sign::parse_anchors_file(Path::new(f))?
    } else if let Some(k) = &o.key_file {
        vec![sign::anchor(Path::new(k))?]
    } else {
        check_load::TRUST_ANCHORS.to_vec()
    };
    let min = lexcipher_format::parse::parse_unverified(&bytes)
        .map_err(|e| format!("{path}: {e}"))?
        .payload_unauthenticated()
        .header
        .min_openssl;
    let p = check_load::verify_loaded(&bytes, path, &anchors, o.allow_unsigned, crate::now(), min)?;
    Ok(Box::new(*p))
}

/// `/bin/x` and `/usr/bin/x` are the same file on merged-/usr systems.
fn usr_merged(p: &str) -> String {
    for d in ["/bin/", "/sbin/", "/lib/", "/lib64/"] {
        if let Some(rest) = p.strip_prefix(d) {
            return format!("/usr{d}{rest}");
        }
    }
    p.to_string()
}

/// `ExecStart=` program → unit name, from the unit files under `root`.
fn units(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for dir in [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/local/lib/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
    ] {
        let Ok(rd) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let is_file = e.file_type().is_ok_and(|t| t.is_file());
            if !name.ends_with(".service") || !is_file {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(e.path()) else {
                continue;
            };
            for line in text.lines() {
                let Some(v) = line.trim().strip_prefix("ExecStart=") else {
                    continue;
                };
                let v = v.trim_start_matches(['@', '-', ':', '+', '!']);
                if let Some(prog) = v.split_whitespace().next().filter(|p| p.starts_with('/')) {
                    // Earlier directories (etc, run) override later ones (usr/lib).
                    map.entry(usr_merged(prog)).or_insert_with(|| name.clone());
                }
            }
        }
    }
    map
}

/// Package owners: dpkg's file lists are read directly (works on an unpacked image);
/// rpm's database is asked through `rpm --root`.
struct Owners {
    root: PathBuf,
    dpkg: Option<BTreeSet<String>>,
    rpm: bool,
}

impl Owners {
    fn new(root: &Path) -> Self {
        let dpkg_dir = root.join("var/lib/dpkg/info");
        let dpkg = std::fs::read_dir(&dpkg_dir).ok().map(|rd| {
            let mut files = BTreeSet::new();
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().ends_with(".list")
                    && let Ok(t) = std::fs::read_to_string(e.path())
                {
                    files.extend(t.lines().map(usr_merged));
                }
            }
            files
        });
        let rpmdb = ["var/lib/rpm", "usr/lib/sysimage/rpm"]
            .iter()
            .any(|d| root.join(d).is_dir());
        let rpm = rpmdb
            && std::process::Command::new("rpm")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success());
        if rpmdb && !rpm {
            eprintln!(
                "lexcipherctl scan: warning: an rpm database is present but `rpm` is not installed; package owners are reported as none"
            );
        }
        Owners {
            root: root.to_path_buf(),
            dpkg,
            rpm,
        }
    }

    fn owner(&self, path: &str) -> Owner {
        if self
            .dpkg
            .as_ref()
            .is_some_and(|f| f.contains(&usr_merged(path)))
        {
            return Owner::Deb;
        }
        if self.rpm {
            let ok = std::process::Command::new("rpm")
                .arg("--root")
                .arg(&self.root)
                .args(["-qf", "--quiet", path])
                .output()
                .is_ok_and(|o| o.status.success());
            if ok {
                return Owner::Rpm;
            }
        }
        Owner::None
    }
}

/// The first directory on the way to `rel` that is a symlink (it could lead out of
/// `root`); the last component is handled by `walk`.
fn symlink_in_path(root: &Path, rel: &str) -> Option<String> {
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let mut cur = root.to_path_buf();
    let mut shown = String::new();
    for p in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push(p);
        shown.push('/');
        shown.push_str(p);
        if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return Some(shown);
        }
    }
    None
}

/// Every regular file under `dir` (inside `root`), never following symlinks, skipping
/// /proc and /sys.
fn walk(root: &Path, rel: &str, default: bool, files: &mut Vec<String>, warnings: &mut usize) {
    let full = root.join(rel.trim_start_matches('/'));
    let meta = match std::fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) => {
            // A default directory that does not exist (no /opt) is not worth a warning.
            if e.kind() != std::io::ErrorKind::NotFound || !default {
                eprintln!("lexcipherctl scan: warning: {rel}: {e}");
                *warnings += 1;
            }
            return;
        }
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        files.push(rel.to_string());
        return;
    }
    if !meta.is_dir() || rel == "/proc" || rel == "/sys" {
        return;
    }
    let rd = match std::fs::read_dir(&full) {
        Ok(rd) => rd,
        Err(e) => {
            eprintln!("lexcipherctl scan: warning: {rel}: {e}");
            *warnings += 1;
            return;
        }
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for n in names {
        let child = if rel == "/" {
            format!("/{n}")
        } else {
            format!("{}/{n}", rel.trim_end_matches('/'))
        };
        walk(root, &child, false, files, warnings);
    }
}

pub fn run(args: &[String]) -> Result<std::process::ExitCode, String> {
    let o = parse_args(args)?;
    let policy = match &o.policy {
        Some(f) => Some(load_policy(&o, f)?),
        None => None,
    };
    let p = policy.as_deref();

    let mut files = Vec::new();
    let mut warnings = 0;
    for path in &o.paths {
        let rel = if path.starts_with('/') {
            path.clone()
        } else {
            format!("/{path}")
        };
        if rel.split('/').any(|c| c == "..") {
            return Err(format!("scan: {path}: '..' is not allowed in a path"));
        }
        if let Some(link) = symlink_in_path(&o.root, &rel) {
            eprintln!("lexcipherctl scan: warning: {rel}: {link} is a symlink, not followed");
            warnings += 1;
            continue;
        }
        walk(&o.root, &rel, o.default_paths, &mut files, &mut warnings);
    }
    files.sort();
    files.dedup();

    let mut elf_files = 0usize;
    let mut findings = Vec::new();
    for rel in &files {
        let full = o.root.join(rel.trim_start_matches('/'));
        match elf::read(&full) {
            Ok(None) => {}
            Ok(Some(info)) => {
                elf_files += 1;
                findings.extend(judge(rel, &info, p));
            }
            Err(e) => {
                eprintln!("lexcipherctl scan: warning: {rel}: {e}");
                warnings += 1;
            }
        }
    }

    let unit_map = units(&o.root);
    let owners = (o.owners && !findings.is_empty()).then(|| Owners::new(&o.root));
    let mut owner_cache: BTreeMap<String, Owner> = BTreeMap::new();
    for f in &mut findings {
        f.owner = match &owners {
            Some(ow) => *owner_cache
                .entry(f.path.clone())
                .or_insert_with(|| ow.owner(&f.path)),
            None => Owner::None,
        };
        f.unit = unit_map.get(&usr_merged(&f.path)).cloned();
        f.action = action(f.decision, f.owner, f.unit.as_deref());
    }

    let plan = Plan {
        version: 1,
        generated_at: crate::time::format_rfc3339_utc(crate::now()),
        root: o.root.to_string_lossy().into_owned(),
        policy: p.map(|p| PolicyRef {
            profile_id: p.profile_id().to_string(),
            epoch: p.header.epoch.get(),
        }),
        findings: &findings,
    };
    let json = serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())? + "\n";
    if let Some(out) = &o.out {
        std::fs::write(out, &json).map_err(|e| format!("{out}: {e}"))?;
    }
    if o.json {
        print!("{json}");
    } else {
        print_text(&plan, elf_files, warnings);
    }

    let fail_on = o
        .fail_on
        .as_deref()
        .unwrap_or(if p.is_some() { "deny" } else { "never" });
    let failed = findings.iter().any(|f| match fail_on {
        "deny" => f.decision == Decision::Deny,
        "audit" => f.decision >= Decision::Audit,
        "any" => true,
        _ => false,
    });
    Ok(if failed {
        std::process::ExitCode::from(1)
    } else {
        std::process::ExitCode::SUCCESS
    })
}

fn print_text(plan: &Plan, elf_files: usize, warnings: usize) {
    let policy = plan.policy.as_ref().map_or_else(
        || "no policy: decisions unknown".to_string(),
        |p| format!("policy {} epoch {}", p.profile_id, p.epoch),
    );
    println!(
        "lexcipherctl scan: {} finding(s) in {elf_files} ELF file(s), {policy}",
        plan.findings.len()
    );
    for f in plan.findings {
        let what = if f.algorithms.is_empty() {
            String::new()
        } else {
            format!(" [{}]", f.algorithms.join(" "))
        };
        println!(
            "{:<7} {:<15} {}{what}\n        symbols: {}\n        owner={} unit={} -> {}",
            format!("{:?}", f.decision).to_uppercase(),
            serde_json::to_value(f.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            f.path,
            f.symbols.join(" "),
            format!("{:?}", f.owner).to_lowercase(),
            f.unit.as_deref().unwrap_or("-"),
            format!("{:?}", f.action).to_lowercase(),
        );
    }
    if warnings > 0 {
        println!("{warnings} file(s) or directories could not be read (see warnings above)");
    }
    println!(
        "not visible to a static scan: functions looked up by name at run time (dlsym, Python ctypes) and crypto code that is not OpenSSL. Table: deprecated functions of OpenSSL {}.",
        table::OPENSSL_TAG
    );
}

#[cfg(test)]
mod tests;
