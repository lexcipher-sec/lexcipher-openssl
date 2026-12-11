//! `lexcipherctl` — crypto policy compiler.
//!
//!   lexcipherctl validate <profile.yaml>
//!   lexcipherctl build <profile.yaml> --out <policy.bin> (--sign-key <p384.pem> | --unsigned)
//!   lexcipherctl verify <policy.bin> --key <p384.pem>
//!   lexcipherctl anchor <p384.pem>
//!   lexcipherctl inspect <policy.bin>
//!   lexcipherctl registry list [class]
//!   lexcipherctl registry check <inventory.tsv>...
//!   lexcipherctl gen (openssl-cnf|el-dropin|pmod) <profile.yaml> [--module P] [--policy P] [PKCS11]
//!   lexcipherctl apply <profile.yaml> --policy <signed.bin> [--root DIR] [--module P] [--no-smoke]
//!   lexcipherctl rollback [--root DIR]
//!   lexcipherctl status [--root DIR]
//!   lexcipherctl scan [PATHS...] [--root DIR] [--policy P] [--format text|json] [--out plan.json] [--fail-on deny|audit|any|never]
//!   lexcipherctl guard plan <plan.json> [--set PATH=ACTION]... [--lib P]
//!   lexcipherctl guard apply <plan.json> [--set PATH=ACTION]... [--dry-run] [--restart] [--root DIR] [--lib P]
//!   lexcipherctl guard (status|rollback) [--root DIR] [--restart]
//!   lexcipherctl guard (enable|disable) [--root DIR] [--lib P]   (deprecated: global /etc/ld.so.preload)
//!
//! Every rule comes from the YAML profile; nothing is hard-coded here. Release provider
//! builds accept only policies signed by a compiled-in anchor; `--unsigned`
//! policies are accepted by dev builds only.

mod apply;
mod check_load;
mod compile;
mod guard;
mod guard_apply;
#[allow(unsafe_code, dead_code, unexpected_cfgs)] // exact same POSIX loader as the provider
#[path = "../../lexcipher-provider/src/loader.rs"]
mod loader;
mod native;
mod scan;
// `control` / `standard_ref` are compliance metadata: parsed and type-checked now,
// kept for reporting, not encoded into policy.bin.
#[allow(dead_code)]
mod schema;
mod sign;
mod time;

use lexcipher_format::layout::MAX_FILE_LEN;
use lexcipher_format::model::RuleMode;
use lexcipher_format::parse;
use lexcipher_format::registry::{self, AlgClass, OP_CLASSES};
use lexcipher_format::{AlgMode, Backend, Payload, SigAlg};
use std::process::ExitCode;

const USAGE: &str = "usage:
  lexcipherctl validate <profile.yaml>
  lexcipherctl build <profile.yaml> --out <policy.bin> (--sign-key <p384.pem> | --unsigned)
  lexcipherctl verify <policy.bin> --key <p384.pem>
  lexcipherctl check-load [policy.bin] [--anchors FILE | --key PEM] [--allow-unsigned]
  lexcipherctl anchor <p384.pem>            # hex line for LEXCIPHER_TRUST_ANCHORS
  lexcipherctl inspect <policy.bin>
  lexcipherctl registry list [class]
  lexcipherctl registry check <inventory.tsv>...
  lexcipherctl gen (openssl-cnf|el-dropin|pmod) <profile.yaml> [--module P] [--policy P] [PKCS11]
  lexcipherctl apply <profile.yaml> --policy <signed.bin> [--root DIR] [--module P] [PKCS11] [--no-smoke] [--allow-unsigned]
  lexcipherctl rollback [--root DIR]
  lexcipherctl status [--root DIR]
  lexcipherctl scan [PATHS...] [--root DIR] [--policy P] [--format text|json] [--out plan.json] [--fail-on deny|audit|any|never] [--no-owner]   # read-only: find binaries that bypass the provider
  lexcipherctl guard plan <plan.json> [--set PATH=ACTION]... [--lib P]          # read-only: what apply would do (ACTION: block|guard|relink|audit)
  lexcipherctl guard apply <plan.json> [--set PATH=ACTION]... [--dry-run] [--restart] [--root DIR] [--lib P]   # act on scan findings, program by program
  lexcipherctl guard status [--root DIR]                # what is applied, and drift (exit 1 on drift)
  lexcipherctl guard rollback [--root DIR] [--restart]  # undo exactly what apply did
  lexcipherctl guard (enable|disable) [--root DIR] [--lib P]   # DEPRECATED: the guard in every process via /etc/ld.so.preload
  PKCS11 = --pkcs11 [--pkcs11-module P] [--pkcs11-init-args S] [--pkcs11-pin-file P] [--pkcs11-assume-fips] [--pkcs11-quirks Q]        # token keys via lexcipher-pkcs11";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = |i: usize| args.get(i).map(String::as_str);
    let r = match (a(0), a(1)) {
        (Some("validate"), Some(f)) => validate(f),
        (Some("build"), Some(f)) => build(f, &args[2..]),
        (Some("inspect"), Some(f)) => inspect(f),
        (Some("verify"), Some(f)) => verify(f, &args[2..]),
        (Some("check-load"), _) => check_load::run(&args[1..]),
        (Some("scan"), _) => {
            return match scan::run(&args[1..]) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("lexcipherctl: {e}");
                    ExitCode::from(2)
                }
            };
        }
        (Some("anchor"), Some(k)) => {
            sign::anchor(std::path::Path::new(k)).map(|a| println!("{}", sign::hex(&a)))
        }
        (Some("registry"), Some("list")) => registry_list(a(2)),
        (Some("registry"), Some("check")) if args.len() > 2 => registry_check(&args[2..]),
        (Some("gen"), Some(what)) if args.len() > 2 => generate(what, &args[2], &args[3..]),
        (Some("apply"), Some(f)) => apply_cmd(f, &args[2..]),
        (Some("rollback"), _) => apply::rollback(&root(&args)),
        (Some("status"), _) => apply::status(&root(&args)),
        (Some("guard"), Some(what)) => {
            let lib = flag(&args, "--lib").unwrap_or(guard::DEFAULT_LIB);
            let opts = || -> Result<guard_apply::Opts, String> {
                let sets = args
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| *a == "--set")
                    .map(|(i, _)| {
                        args.get(i + 1)
                            .ok_or_else(|| "--set needs PATH=ACTION".to_string())
                            .and_then(|v| guard_apply::parse_set(v))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(guard_apply::Opts {
                    root: root(&args),
                    lib: lib.to_string(),
                    dry_run: args.iter().any(|a| a == "--dry-run"),
                    restart: args.iter().any(|a| a == "--restart"),
                    sets,
                })
            };
            let restart = args.iter().any(|a| a == "--restart");
            match (what, a(2)) {
                ("plan", Some(p)) if !p.starts_with("--") => {
                    opts().and_then(|o| guard_apply::plan_cmd(p, &o))
                }
                ("apply", Some(p)) if !p.starts_with("--") => {
                    opts().and_then(|o| guard_apply::apply(p, &o))
                }
                ("rollback", _) => guard_apply::rollback(&root(&args), restart),
                ("status", _) => guard::status(&root(&args), lib)
                    .and_then(|()| guard_apply::status(&root(&args))),
                ("enable", _) => {
                    eprintln!(
                        "lexcipherctl: warning: `guard enable` is deprecated: it preloads the guard into every \
                         process through /etc/ld.so.preload. Use `lexcipherctl scan --out plan.json` and \
                         `lexcipherctl guard apply plan.json` to act only on the programs that need it (ADR 0039)."
                    );
                    guard::enable(&root(&args), lib)
                }
                ("disable", _) => guard::disable(&root(&args), lib),
                _ => Err(USAGE.to_string()),
            }
        }
        _ => Err(USAGE.to_string()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lexcipherctl: {e}");
            ExitCode::FAILURE
        }
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn load(path: &str) -> Result<compile::Compiled, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let profile = schema::parse(&text).map_err(|e| format!("{path}: {e}"))?;
    match compile::compile(&profile, now()) {
        Ok(c) => {
            for w in &c.warnings {
                eprintln!("{path}: warning: {w}");
            }
            Ok(c)
        }
        Err(errs) => {
            for e in &errs {
                eprintln!("{path}: error: {e}");
            }
            Err(format!("{path}: {} error(s)", errs.len()))
        }
    }
}

fn root(args: &[String]) -> std::path::PathBuf {
    std::path::PathBuf::from(flag(args, "--root").unwrap_or("/"))
}

/// YAML → profile, after the full compile (all checks) succeeded.
fn load_profile(path: &str) -> Result<schema::Profile, String> {
    load(path)?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    schema::parse(&text).map_err(|e| format!("{path}: {e}"))
}

fn generate(what: &str, path: &str, args: &[String]) -> Result<(), String> {
    let p = load_profile(path)?;
    let o = native::Opts {
        module: flag(args, "--module").unwrap_or(native::DEFAULT_MODULE),
        policy: flag(args, "--policy"),
        pkcs11: pkcs11_opts(args),
    };
    if let Some(w) = native::pkcs11_warning(&p, &o) {
        eprintln!("{path}: warning: {w}");
    }
    let text = match what {
        "openssl-cnf" => native::openssl_cnf(&p, &o)?,
        "el-dropin" => {
            native::check_pkcs11(&o)?;
            native::el_dropin(&p, &o)
        }
        "pmod" => {
            let (t, warns) = native::pmod(&p)?;
            for w in warns {
                eprintln!("{path}: warning: {w}");
            }
            t
        }
        _ => return Err(USAGE.into()),
    };
    print!("{text}");
    Ok(())
}

/// `--pkcs11 [--pkcs11-module P] [--pkcs11-init-args S] [--pkcs11-pin-file P] [--pkcs11-assume-fips] [--pkcs11-quirks Q]`; the sub-flags imply `--pkcs11`.
fn pkcs11_opts(args: &[String]) -> Option<native::Pkcs11<'_>> {
    let k = native::Pkcs11 {
        module_path: flag(args, "--pkcs11-module"),
        init_args: flag(args, "--pkcs11-init-args"),
        pin_file: flag(args, "--pkcs11-pin-file"),
        assume_fips: args.iter().any(|a| a == "--pkcs11-assume-fips"),
        quirks: flag(args, "--pkcs11-quirks"),
    };
    let any = k
        .module_path
        .or(k.init_args)
        .or(k.pin_file)
        .or(k.quirks)
        .is_some()
        || k.assume_fips;
    (any || args.iter().any(|a| a == "--pkcs11")).then_some(k)
}

fn apply_cmd(path: &str, args: &[String]) -> Result<(), String> {
    let p = load_profile(path)?;
    let policy = flag(args, "--policy").ok_or(USAGE)?;
    let root = root(args);
    apply::apply(
        &p,
        policy,
        &apply::Opts {
            root: &root,
            module: flag(args, "--module").unwrap_or(native::DEFAULT_MODULE),
            pkcs11: pkcs11_opts(args),
            smoke: !args.iter().any(|a| a == "--no-smoke"),
            allow_unsigned: args.iter().any(|a| a == "--allow-unsigned"),
        },
    )
}

fn validate(path: &str) -> Result<(), String> {
    let c = load(path)?;
    eprintln!(
        "{path}: OK (profile {}, epoch {})",
        c.payload.profile_id(),
        c.payload.header.epoch.get()
    );
    Ok(())
}

fn build(path: &str, args: &[String]) -> Result<(), String> {
    use zerocopy::IntoBytes;
    let out = flag(args, "--out").ok_or(USAGE)?;
    let key = flag(args, "--sign-key");
    let unsigned = args.iter().any(|a| a == "--unsigned");
    if key.is_some() == unsigned {
        return Err("pass exactly one of --sign-key <p384.pem> / --unsigned".into());
    }
    let c = load(path)?;
    let (alg, sig) = match key {
        Some(k) => (
            SigAlg::EcdsaP384Sha384,
            sign::sign(std::path::Path::new(k), c.payload.as_bytes())?,
        ),
        None => (SigAlg::None, Vec::new()),
    };
    let mut buf = vec![0u8; MAX_FILE_LEN];
    let n = lexcipher_format::builder::encode(&c.payload, alg, &sig, &mut buf)
        .map_err(|e| format!("{e:?}"))?;
    write_0644(out, &buf[..n])?;
    match key {
        Some(_) => eprintln!("wrote {n} bytes to {out} (ECDSA P-384 signed, self-verified)"),
        None => {
            eprintln!("wrote {n} bytes to {out} (UNSIGNED — only dev provider builds accept it)")
        }
    }
    Ok(())
}

fn verify(path: &str, args: &[String]) -> Result<(), String> {
    let key = flag(args, "--key").ok_or(USAGE)?;
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let u = parse::parse_unverified(&bytes).map_err(|e| e.to_string())?;
    if u.sig_alg != SigAlg::EcdsaP384Sha384 {
        return Err(format!("{path}: not signed ({:?})", u.sig_alg));
    }
    sign::verify_with_key(std::path::Path::new(key), u.signed_bytes, u.signature)?;
    eprintln!("{path}: signature OK");
    Ok(())
}

fn write_0644(path: &str, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = format!("{path}.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| format!("{tmp}: {e}"))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{tmp}: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename to {path}: {e}"))
}

fn set_names(class: AlgClass, s: &lexcipher_format::layout::AlgSet) -> String {
    let v: Vec<_> = (1..=255u8)
        .filter(|i| s.contains(*i))
        .map(|i| {
            registry::by_idx(class, i).map_or_else(|| format!("#{i}"), |d| d.canonical().into())
        })
        .collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(" ")
    }
}

fn inspect(path: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let u = match parse::parse_unverified(&bytes) {
        Ok(u) => u,
        Err(e) => {
            if let Ok(hdr) = parse::parse_header(&bytes) {
                let h = hdr.header;
                println!("file:            {path} ({} bytes)", bytes.len());
                println!(
                    "format:          v{} (header only — rebuild with this lexcipherctl for v{})",
                    h.format_version.get(),
                    lexcipher_format::layout::FORMAT_VERSION
                );
                println!(
                    "signature:       {:?}, {} bytes  (NOT verified by inspect)",
                    hdr.sig_alg, hdr.sig_len
                );
                println!("profile_id:      {}", hdr.profile_id());
                println!("epoch:           {}", h.epoch.get());
                println!(
                    "validity:        {} .. {}",
                    h.not_before.get(),
                    h.not_after.get()
                );
                println!(
                    "backend:         {}",
                    Backend::from_u8(h.backend).map_or("INVALID", Backend::name)
                );
                return Ok(());
            }
            return Err(e.to_string());
        }
    };
    let p: &Payload = u.payload_unauthenticated();
    let h = &p.header;
    println!("file:            {path} ({} bytes)", bytes.len());
    println!(
        "signature:       {:?}, {} bytes  (NOT verified by inspect)",
        u.sig_alg,
        u.signature.len()
    );
    println!("profile_id:      {}", p.profile_id());
    println!("epoch:           {}", h.epoch.get());
    println!(
        "validity:        {} .. {}",
        h.not_before.get(),
        h.not_after.get()
    );
    println!(
        "backend:         {}",
        Backend::from_u8(h.backend).map_or("INVALID", Backend::name)
    );
    println!("default_action:  {:?}", AlgMode::from_u8(h.default_action));
    println!(
        "min OpenSSL:     {}.{}",
        h.min_openssl >> 4,
        h.min_openssl & 0xf
    );
    println!(
        "compiler:        {}",
        lexcipher_format::layout::nul_padded_str(&h.compiler_version)
    );
    for class in &AlgClass::ALL[..OP_CLASSES] {
        let mut by_mode: [Vec<&str>; 4] = Default::default();
        for d in registry::in_class(*class) {
            let m = p.alg_modes[*class as usize].get(d.idx);
            if m != 0 {
                by_mode[usize::from(m)].push(d.canonical());
            }
        }
        let def = p.class_defaults[*class as usize];
        if def == 0 && by_mode.iter().all(Vec::is_empty) {
            continue;
        }
        println!("[{}] default={:?}", class.label(), AlgMode::from_u8(def));
        for (m, names) in by_mode.iter().enumerate().skip(1) {
            if !names.is_empty() {
                println!(
                    "  {:?}: {}",
                    AlgMode::from_u8(m as u8).unwrap(),
                    names.join(" ")
                );
            }
        }
    }
    for (i, op) in ["keygen", "sign", "verify", "asym_cipher"]
        .iter()
        .enumerate()
    {
        let r = &p.rsa[i];
        if r.mode == 0 {
            continue;
        }
        println!(
            "rsa.{op:<12} {:?} min_bits={} max_bits={} min_e={} pad_mask={:#04x} digests={}",
            RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce),
            r.min_bits.get(),
            r.max_bits.get(),
            r.min_e.get(),
            r.padding_mask,
            set_names(AlgClass::Digest, &r.digests)
        );
    }
    for (i, op) in ["keygen", "sign", "verify", "keyexch"].iter().enumerate() {
        let r = &p.ec[i];
        if r.mode != 0 {
            println!(
                "ec.{op:<13} {:?} curves={} digests={}",
                RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce),
                set_names(AlgClass::Curve, &r.curves),
                set_names(AlgClass::Digest, &r.digests)
            );
        }
    }
    for (i, op) in ["keygen", "keyexch"].iter().enumerate() {
        let r = &p.dh[i];
        if r.mode != 0 {
            println!(
                "dh.{op:<13} {:?} min_bits={} max_bits={}",
                RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce),
                r.min_bits.get(),
                r.max_bits.get()
            );
        }
    }
    if p.pbkdf2.mode != 0 {
        println!(
            "pbkdf2:          {:?} min_iter={} min_salt={} digests={}",
            RuleMode::from_u8(p.pbkdf2.mode),
            p.pbkdf2.min_iterations.get(),
            p.pbkdf2.min_salt_len.get(),
            set_names(AlgClass::Digest, &p.pbkdf2.digests)
        );
    }
    if p.hmac.mode != 0 {
        println!(
            "hmac:            {:?} min_digest_bits={} min_key_len={}",
            RuleMode::from_u8(p.hmac.mode),
            p.hmac.min_digest_bits.get(),
            p.hmac.min_key_len.get()
        );
    }
    if p.tls.min_protocol != 0 || !p.tls.groups.is_empty() {
        println!(
            "tls:             {:?} min=1.{} groups={} sigalgs={}",
            RuleMode::from_u8(p.tls.mode),
            p.tls.min_protocol.saturating_sub(10),
            set_names(AlgClass::TlsGroup, &p.tls.groups),
            set_names(AlgClass::TlsSigalg, &p.tls.sigalgs)
        );
    }
    if p.x509.mode != 0 || !p.x509.chain_digests.is_empty() {
        println!(
            "x509.chain_signature {:?} digests={}",
            RuleMode::from_u8(p.x509.mode).unwrap_or(RuleMode::Enforce),
            set_names(AlgClass::Digest, &p.x509.chain_digests)
        );
    }
    println!(
        "audit:           enabled={} dedup={}s max/min={}",
        p.audit.enabled,
        p.audit.dedup_window_sec.get(),
        p.audit.max_events_per_min.get()
    );
    Ok(())
}

fn registry_list(class: Option<&str>) -> Result<(), String> {
    let classes: Vec<AlgClass> = match class {
        None => AlgClass::ALL.to_vec(),
        Some(c) => vec![AlgClass::from_label(c).ok_or_else(|| {
            let all: Vec<_> = AlgClass::ALL.iter().map(|c| c.label()).collect();
            format!("unknown class '{c}' (one of: {})", all.join(", "))
        })?],
    };
    for c in classes {
        for d in registry::in_class(c) {
            println!("{}\t{}\t{}", c.label(), d.idx, d.names.join(":"));
        }
    }
    Ok(())
}

/// Every implementation in an inventory (tools/openssl-inventory.sh) must resolve to a
/// registry entry — otherwise that algorithm could only ever be governed by defaults.
fn registry_check(files: &[String]) -> Result<(), String> {
    let mut missing = 0;
    let mut total = 0;
    for f in files {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut it = line.split('\t');
            let (Some(c), Some(prov), Some(names)) = (it.next(), it.next(), it.next()) else {
                return Err(format!("{f}: malformed line: {line}"));
            };
            let class = AlgClass::from_label(c).ok_or_else(|| format!("{f}: class {c}"))?;
            total += 1;
            if registry::lookup_names(class, names).is_none() {
                missing += 1;
                println!("MISSING\t{c}\t{prov}\t{names}");
            }
        }
    }
    if missing > 0 {
        return Err(format!(
            "{missing}/{total} implementations are not in the registry — run tools/registry-sync.py"
        ));
    }
    eprintln!("registry covers all {total} implementations");
    Ok(())
}
