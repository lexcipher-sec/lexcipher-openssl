//! `lexcipherctl guard plan|apply|status|rollback`: act on the findings of
//! `lexcipherctl scan` program by program (ADR 0039), instead of preloading the guard
//! into every process through `/etc/ld.so.preload`.
//!
//! | action | what `apply` does                                                          |
//! |--------|----------------------------------------------------------------------------|
//! | block  | one managed fapolicyd rules file denies running / loading the file        |
//! | guard  | a systemd drop-in preloads the guard into that one unit                    |
//! | relink | `patchelf --add-needed` links the guard into the file (not package files) |
//! | audit  | nothing: the finding stays in the report                                   |
//!
//! Every file written, every backup and every command run is recorded in
//! `/var/lib/lexcipher/guard/state.json`; `rollback` undoes exactly that and checks the
//! hashes. `apply` is all or nothing: a failure undoes what the run already did.
//! Commands (`systemctl`, `fagenrules`) run only when `--root` is `/`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

const STATE: &str = "var/lib/lexcipher/guard/state.json";
const BACKUPS: &str = "var/lib/lexcipher/guard/backup";
/// fapolicyd reads `rules.d/*.rules` in name order and the first match wins. 35 sorts
/// after the distribution's pattern rules (30-patterns) and before the rules that allow
/// trusted ELF files and shared objects (40-bad-elf, 41-shared-obj, 42-trusted-elf,
/// 90-deny-execute, 95-allow-open on RHEL 9/10; Debian ships the same upstream set).
const FAPOLICYD_RULES: &str = "etc/fapolicyd/rules.d/35-lexcipher.rules";
const DROPIN_NAME: &str = "50-lexcipher-guard.conf";
const POLICY: &str = "etc/lexcipher/policy.bin";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Block,
    Guard,
    Relink,
    Audit,
}

impl Action {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "block" => Ok(Self::Block),
            "guard" => Ok(Self::Guard),
            "relink" => Ok(Self::Relink),
            "audit" => Ok(Self::Audit),
            _ => Err(format!("{s}: action must be block, guard, relink or audit")),
        }
    }
}

/// One finding of `plan.json`, as written by `lexcipherctl scan`.
#[derive(Clone, Debug, Deserialize)]
pub struct Finding {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub algorithms: Vec<String>,
    pub decision: String,
    pub owner: String,
    pub unit: Option<String>,
    pub action: Action,
}

#[derive(Debug, Deserialize)]
pub struct Plan {
    pub version: u32,
    pub findings: Vec<Finding>,
}

/// What `apply` will do for one finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// A line in the managed fapolicyd rules file.
    Block { path: String },
    /// A systemd drop-in for this unit.
    Guard { unit: String, path: String },
    /// Link the guard into this file.
    Relink { path: String },
    /// Nothing to do.
    Skip { path: String, why: String },
}

/// The record `rollback` and `status` work from.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct State {
    pub version: u32,
    pub plan_sha256: String,
    pub lib: String,
    /// Files this tool created, with the hash of what it wrote.
    pub written: Vec<Written>,
    /// Files this tool changed in place, with a backup of the original.
    pub relinked: Vec<Relinked>,
    /// Commands run (for the record; `rollback` reruns the reload commands).
    pub commands: Vec<String>,
    pub units: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Written {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Relinked {
    pub path: String,
    pub backup: String,
    pub original_sha256: String,
    pub sha256: String,
}

pub struct Opts {
    pub root: PathBuf,
    pub lib: String,
    pub dry_run: bool,
    pub restart: bool,
    pub sets: Vec<(String, Action)>,
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn file_sha256(p: &Path) -> Option<String> {
    std::fs::read(p).ok().map(|b| sha256(&b))
}

fn under(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.trim_start_matches('/'))
}

fn live(root: &Path) -> bool {
    root == Path::new("/")
}

fn is_root_user() -> bool {
    use std::os::unix::fs::MetadataExt;
    // /proc/self belongs to the effective uid of this process.
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

fn on_path(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
}

/// `--set PATH=ACTION`
pub fn parse_set(s: &str) -> Result<(String, Action), String> {
    let (p, a) = s
        .rsplit_once('=')
        .ok_or_else(|| format!("--set {s}: expected PATH=ACTION"))?;
    Ok((p.to_string(), Action::parse(a)?))
}

pub fn read_plan(path: &str) -> Result<(Plan, String), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let plan: Plan = serde_json::from_slice(&bytes).map_err(|e| format!("{path}: {e}"))?;
    if plan.version != 1 {
        return Err(format!(
            "{path}: plan version {} (expected 1)",
            plan.version
        ));
    }
    Ok((plan, sha256(&bytes)))
}

/// The steps for a plan, after `--set` overrides. Pure: reads nothing but the plan.
pub fn steps(plan: &Plan, sets: &[(String, Action)]) -> Vec<Step> {
    plan.findings
        .iter()
        .map(|f| {
            let action = sets
                .iter()
                .rev()
                .find(|(p, _)| *p == f.path)
                .map_or(f.action, |(_, a)| *a);
            let skip = |why: &str| Step::Skip {
                path: f.path.clone(),
                why: why.to_string(),
            };
            if f.decision != "deny" && f.decision != "audit" {
                return skip(&format!("decision {}", f.decision));
            }
            match action {
                Action::Audit => skip("action audit: report only"),
                Action::Block => Step::Block {
                    path: f.path.clone(),
                },
                Action::Guard => match &f.unit {
                    Some(u) => Step::Guard {
                        unit: u.clone(),
                        path: f.path.clone(),
                    },
                    None => skip("action guard needs a systemd unit; none runs this file"),
                },
                Action::Relink if f.owner == "rpm" || f.owner == "deb" => skip(&format!(
                    "relink refused: file belongs to a {} package (a package update would undo it; use block)",
                    f.owner
                )),
                Action::Relink => Step::Relink {
                    path: f.path.clone(),
                },
            }
        })
        .collect()
}

fn dropin_path(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}.d/{DROPIN_NAME}")
}

fn dropin_text(lib: &str, plan_sha: &str) -> String {
    format!(
        "# Managed by `lexcipherctl guard apply` (plan sha256 {plan_sha}).\n\
         # The lexcipher guard for this unit only. Remove with `lexcipherctl guard rollback`.\n\
         [Service]\n\
         Environment=LD_PRELOAD={lib}\n"
    )
}

fn rules_text(paths: &[&str], plan_sha: &str) -> String {
    let mut t = format!(
        "# Managed by `lexcipherctl guard apply` (plan sha256 {plan_sha}).\n\
         # Programs and libraries that call OpenSSL's legacy APIs, which the lexcipher\n\
         # provider cannot see: running or loading them is denied and audited.\n\
         # Remove with `lexcipherctl guard rollback`.\n"
    );
    for p in paths {
        t.push_str(&format!("deny_audit perm=any all : path={p}\n"));
    }
    t
}

/// `guard plan`: what `apply` would do, read-only.
pub fn plan_cmd(plan_file: &str, o: &Opts) -> Result<(), String> {
    let (plan, sha) = read_plan(plan_file)?;
    let st = steps(&plan, &o.sets);
    println!(
        "plan {plan_file} (sha256 {sha}), {} finding(s)",
        plan.findings.len()
    );
    let blocks: Vec<&str> = st
        .iter()
        .filter_map(|s| match s {
            Step::Block { path } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    for (f, s) in plan.findings.iter().zip(&st) {
        let mut found = f.kind.clone();
        if !f.algorithms.is_empty() {
            found += &format!(" {}", f.algorithms.join(" "));
        }
        if !f.symbols.is_empty() {
            found += &format!(" ({})", f.symbols.join(" "));
        }
        match s {
            Step::Block { path } => {
                println!("block   {path}\n        {found}\n        rule in /{FAPOLICYD_RULES}")
            }
            Step::Guard { unit, path } => println!(
                "guard   {path}\n        {found}\n        drop-in {} (LD_PRELOAD={} for {unit} only)",
                dropin_path(unit),
                o.lib
            ),
            Step::Relink { path } => println!(
                "relink  {path}\n        {found}\n        patchelf --add-needed {} (original backed up)",
                o.lib
            ),
            Step::Skip { path, why } => println!("skip    {path}\n        {found}\n        {why}"),
        }
    }
    if !blocks.is_empty() {
        println!("then: fagenrules --load");
    }
    if st.iter().any(|s| matches!(s, Step::Guard { .. })) {
        println!("then: systemctl daemon-reload (units restart only with --restart)");
    }
    Ok(())
}

/// Undo log for one `apply` run.
#[derive(Default)]
struct Undo {
    created: Vec<PathBuf>,
    restored: Vec<(PathBuf, PathBuf)>, // (target, backup)
}

impl Undo {
    /// Restores first: the backups are among the created files.
    fn run(self) -> Vec<String> {
        let mut problems = Vec::new();
        for (target, backup) in self.restored.iter().rev() {
            if let Err(e) = std::fs::copy(backup, target) {
                problems.push(format!(
                    "{}: not restored from {}: {e}",
                    target.display(),
                    backup.display()
                ));
                // Keep the backup: it is the only copy of the original.
                return problems;
            }
        }
        for p in self.created.iter().rev() {
            let _ = std::fs::remove_file(p);
        }
        problems
    }
}

fn write_new(p: &Path, data: &[u8]) -> Result<(), String> {
    if p.exists() {
        return Err(format!(
            "{}: exists and is not managed by lexcipherctl; refusing to overwrite",
            p.display()
        ));
    }
    let dir = p.parent().ok_or("no parent directory")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.lexcipher-tmp",
        p.file_name().and_then(|n| n.to_str()).unwrap_or("f")
    ));
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))
}

fn run_cmd(root: &Path, args: &[&str], log: &mut Vec<String>) -> Result<(), String> {
    let line = args.join(" ");
    if !live(root) {
        log.push(format!("{line} (skipped: --root is not /)"));
        return Ok(());
    }
    let st = Command::new(args[0])
        .args(&args[1..])
        .status()
        .map_err(|e| format!("{line}: {e}"))?;
    log.push(line.clone());
    if st.success() {
        Ok(())
    } else {
        Err(format!("{line}: {st}"))
    }
}

/// `fagenrules --load` compiles the rules and sends SIGHUP; fapolicyd picks them up in
/// its update thread, which wakes at least once a second. Waiting here makes the change
/// effective when the command returns.
fn reload_fapolicyd(root: &Path, log: &mut Vec<String>) -> Result<(), String> {
    run_cmd(root, &["fagenrules", "--load"], log)?;
    if live(root) {
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    Ok(())
}

fn fapolicyd_installed(root: &Path) -> bool {
    root.join("etc/fapolicyd").is_dir()
        && (root.join("usr/sbin/fapolicyd").is_file() || root.join("sbin/fapolicyd").is_file())
}

pub fn load_state(root: &Path) -> Result<Option<State>, String> {
    let p = root.join(STATE);
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("{}: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn save_state(root: &Path, s: &State) -> Result<(), String> {
    let p = root.join(STATE);
    let dir = p.parent().ok_or("no parent directory")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = p.with_extension("json.tmp");
    let text = serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

/// `guard apply`.
pub fn apply(plan_file: &str, o: &Opts) -> Result<(), String> {
    let (plan, sha) = read_plan(plan_file)?;
    let st = steps(&plan, &o.sets);
    let root = o.root.as_path();

    if let Some(prev) = load_state(root)? {
        if prev.plan_sha256 == sha && prev.lib == o.lib && drift(root, &prev).is_empty() {
            println!("plan already applied (sha256 {sha}); nothing to do");
            return Ok(());
        }
        return Err(format!(
            "another plan is applied (sha256 {}); run `lexcipherctl guard rollback` first",
            prev.plan_sha256
        ));
    }

    // Preconditions, checked before anything is written.
    let blocks: Vec<&str> = st
        .iter()
        .filter_map(|s| match s {
            Step::Block { path } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    let guards: Vec<(&str, &str)> = st
        .iter()
        .filter_map(|s| match s {
            Step::Guard { unit, path } => Some((unit.as_str(), path.as_str())),
            _ => None,
        })
        .collect();
    let relinks: Vec<&str> = st
        .iter()
        .filter_map(|s| match s {
            Step::Relink { path } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    for s in &st {
        if let Step::Skip { path, why } = s {
            println!("skip    {path}: {why}");
        }
    }
    if blocks.is_empty() && guards.is_empty() && relinks.is_empty() {
        println!("nothing to apply");
        return Ok(());
    }
    if !blocks.is_empty() && !fapolicyd_installed(root) {
        return Err(format!(
            "block: fapolicyd is not installed (no /etc/fapolicyd or fapolicyd binary); \
             install it or change the action of: {}",
            blocks.join(", ")
        ));
    }
    if !guards.is_empty() || !relinks.is_empty() {
        if !o.lib.starts_with('/') {
            return Err(format!(
                "{}: the guard library needs an absolute path",
                o.lib
            ));
        }
        if !under(root, &o.lib).is_file() {
            return Err(format!(
                "{}: no such file (install lexcipher-guard)",
                under(root, &o.lib).display()
            ));
        }
        if !root.join(POLICY).is_file() {
            return Err(format!(
                "{}: no installed policy; run `lexcipherctl apply` first (the guard fails closed without one)",
                root.join(POLICY).display()
            ));
        }
    }
    for p in &relinks {
        let t = under(root, p);
        let mut magic = [0u8; 4];
        let elf = std::fs::File::open(&t)
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
            .is_ok()
            && magic == *b"\x7fELF";
        if !elf {
            return Err(format!(
                "relink: {}: not an ELF file (use block or guard)",
                t.display()
            ));
        }
    }

    if !relinks.is_empty() && !on_path("patchelf") {
        return Err(format!(
            "relink: patchelf is not installed (needed for: {})",
            relinks.join(", ")
        ));
    }

    if o.dry_run {
        println!("dry run: nothing written");
        return plan_cmd(plan_file, o);
    }
    if live(root) && !is_root_user() {
        return Err("guard apply changes the system: run it as root (or use --dry-run)".into());
    }

    let mut state = State {
        version: 1,
        plan_sha256: sha.clone(),
        lib: o.lib.clone(),
        ..State::default()
    };
    let mut undo = Undo::default();
    let r = (|| -> Result<(), String> {
        if !blocks.is_empty() {
            let text = rules_text(&blocks, &sha);
            let p = root.join(FAPOLICYD_RULES);
            write_new(&p, text.as_bytes())?;
            undo.created.push(p);
            state.written.push(Written {
                path: format!("/{FAPOLICYD_RULES}"),
                sha256: sha256(text.as_bytes()),
            });
            println!("block   {} file(s) in /{FAPOLICYD_RULES}", blocks.len());
        }
        let mut units: Vec<&str> = guards.iter().map(|(u, _)| *u).collect();
        units.sort_unstable();
        units.dedup();
        for unit in &units {
            let abs = dropin_path(unit);
            let text = dropin_text(&o.lib, &sha);
            let p = under(root, &abs);
            write_new(&p, text.as_bytes())?;
            undo.created.push(p);
            state.written.push(Written {
                path: abs.clone(),
                sha256: sha256(text.as_bytes()),
            });
            state.units.push((*unit).to_string());
            println!("guard   {unit}: {abs}");
        }
        for path in &relinks {
            let target = under(root, path);
            let original =
                std::fs::read(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            let original_sha = sha256(&original);
            let backup = format!("/{BACKUPS}/{}", sha256(path.as_bytes()));
            let bp = under(root, &backup);
            if let Some(dir) = bp.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            // copy keeps the mode bits, so a restore gives back an executable.
            std::fs::copy(&target, &bp).map_err(|e| format!("{}: {e}", bp.display()))?;
            undo.created.push(bp.clone());
            undo.restored.push((target.clone(), bp.clone()));
            let tp = target.to_string_lossy().into_owned();
            let out = Command::new("patchelf")
                .args(["--add-needed", &o.lib, &tp])
                .output()
                .map_err(|e| format!("patchelf: {e}"))?;
            state
                .commands
                .push(format!("patchelf --add-needed {} {path}", o.lib));
            if !out.status.success() {
                return Err(format!(
                    "patchelf {path}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let new_sha = file_sha256(&target)
                .ok_or_else(|| format!("{}: unreadable after patchelf", target.display()))?;
            state.relinked.push(Relinked {
                path: (*path).to_string(),
                backup,
                original_sha256: original_sha,
                sha256: new_sha,
            });
            println!("relink  {path}");
        }
        if !blocks.is_empty() {
            reload_fapolicyd(root, &mut state.commands)?;
        }
        if !units.is_empty() {
            run_cmd(root, &["systemctl", "daemon-reload"], &mut state.commands)?;
            if o.restart {
                for u in &units {
                    run_cmd(root, &["systemctl", "try-restart", u], &mut state.commands)?;
                }
            }
        }
        save_state(root, &state)
    })();
    if let Err(e) = r {
        let undo_problems = undo.run();
        // The reloads see the restored files again.
        let mut log = Vec::new();
        if !blocks.is_empty() {
            let _ = reload_fapolicyd(root, &mut log);
        }
        if !guards.is_empty() {
            let _ = run_cmd(root, &["systemctl", "daemon-reload"], &mut log);
        }
        if !undo_problems.is_empty() {
            return Err(format!(
                "{e}\nundo incomplete:\n  {}",
                undo_problems.join("\n  ")
            ));
        }
        return Err(format!(
            "{e}\nnothing applied: every change of this run was undone"
        ));
    }
    if !guards.is_empty() && !o.restart {
        println!("units take the guard at their next start (or rerun with --restart)");
    }
    println!("applied; state in /{STATE}");
    Ok(())
}

/// Managed files that no longer match what was written or relinked.
pub fn drift(root: &Path, s: &State) -> Vec<String> {
    let mut out = Vec::new();
    for w in &s.written {
        match file_sha256(&under(root, &w.path)) {
            None => out.push(format!("{}: removed", w.path)),
            Some(h) if h != w.sha256 => out.push(format!("{}: edited", w.path)),
            _ => {}
        }
    }
    for r in &s.relinked {
        match file_sha256(&under(root, &r.path)) {
            None => out.push(format!("{}: removed", r.path)),
            Some(h) if h == r.original_sha256 => out.push(format!(
                "{}: replaced by the original (package update?); relink again",
                r.path
            )),
            Some(h) if h != r.sha256 => out.push(format!("{}: replaced", r.path)),
            _ => {}
        }
    }
    out
}

/// `guard status` for the per-program part. Err on drift.
pub fn status(root: &Path) -> Result<(), String> {
    let Some(s) = load_state(root)? else {
        println!("per-program guard: no plan applied");
        return Ok(());
    };
    println!("per-program guard: plan sha256 {}", s.plan_sha256);
    for w in &s.written {
        println!("  managed  {}", w.path);
    }
    for r in &s.relinked {
        println!("  relinked {}", r.path);
    }
    let d = drift(root, &s);
    if d.is_empty() {
        println!("  no drift");
        Ok(())
    } else {
        for x in &d {
            println!("  DRIFT    {x}");
        }
        Err(format!("{} managed file(s) drifted", d.len()))
    }
}

/// `guard rollback`: undo exactly what `apply` recorded, then check the hashes.
pub fn rollback(root: &Path, restart: bool) -> Result<(), String> {
    let Some(s) = load_state(root)? else {
        println!("no plan applied");
        return Ok(());
    };
    if live(root) && !is_root_user() {
        return Err("guard rollback changes the system: run it as root".into());
    }
    let mut problems = Vec::new();
    let mut log = Vec::new();
    for w in s.written.iter().rev() {
        let p = under(root, &w.path);
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{}: {e}", p.display())),
        }
        // An emptied `<unit>.d` drop-in directory goes too.
        if let Some(dir) = p.parent()
            && dir.extension().is_some_and(|e| e == "d")
            && dir.to_string_lossy().contains("/systemd/system/")
        {
            let _ = std::fs::remove_dir(dir);
        }
    }
    for r in s.relinked.iter().rev() {
        let target = under(root, &r.path);
        let bp = under(root, &r.backup);
        match std::fs::copy(&bp, &target) {
            Ok(_) if file_sha256(&target).as_deref() == Some(r.original_sha256.as_str()) => {
                let _ = std::fs::remove_file(&bp);
            }
            Ok(_) => problems.push(format!(
                "{}: restored copy does not match the original hash",
                r.path
            )),
            Err(e) => problems.push(format!("{}: {e}", bp.display())),
        }
    }
    if s.written.iter().any(|w| w.path.contains("/fapolicyd/"))
        && let Err(e) = reload_fapolicyd(root, &mut log)
    {
        problems.push(e);
    }
    if !s.units.is_empty() {
        if let Err(e) = run_cmd(root, &["systemctl", "daemon-reload"], &mut log) {
            problems.push(e);
        }
        if restart {
            for u in &s.units {
                if let Err(e) = run_cmd(root, &["systemctl", "try-restart", u], &mut log) {
                    problems.push(e);
                }
            }
        }
    }
    for w in &s.written {
        if under(root, &w.path).exists() {
            problems.push(format!("{}: still present", w.path));
        }
    }
    if !problems.is_empty() {
        return Err(format!(
            "rollback incomplete; state kept:\n  {}",
            problems.join("\n  ")
        ));
    }
    let p = root.join(STATE);
    std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    println!("rolled back plan sha256 {}", s.plan_sha256);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "lexcipher-guard-apply-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const PLAN: &str = r#"{"version":1,"generated_at":"2026-12-11T00:00:00Z","root":"/","policy":null,"findings":[
      {"path":"/usr/bin/md5tool","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["digest:MD5"],"decision":"deny","owner":"rpm","unit":null,"action":"block"},
      {"path":"/opt/app/bin/legacyd","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["digest:MD5"],"decision":"deny","owner":"none","unit":"legacyd.service","action":"guard"},
      {"path":"/opt/app/bin/own","kind":"legacy_import","symbols":["RC4_set_key"],"algorithms":["cipher:RC4"],"decision":"deny","owner":"none","unit":null,"action":"relink"},
      {"path":"/usr/bin/aes","kind":"legacy_import","symbols":["AES_encrypt"],"algorithms":["cipher:AES"],"decision":"allow","owner":"none","unit":null,"action":"audit"},
      {"path":"/usr/bin/pkg","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["digest:MD5"],"decision":"deny","owner":"deb","unit":null,"action":"relink"}
    ]}"#;

    fn plan() -> Plan {
        serde_json::from_str(PLAN).unwrap()
    }

    fn opts(root: &Path) -> Opts {
        Opts {
            root: root.to_path_buf(),
            lib: "/usr/lib/lexcipher/liblexcipher_guard.so".into(),
            dry_run: false,
            restart: false,
            sets: Vec::new(),
        }
    }

    #[test]
    fn steps_follow_actions_and_refuse_package_relinks() {
        let st = steps(&plan(), &[]);
        assert_eq!(
            st[0],
            Step::Block {
                path: "/usr/bin/md5tool".into()
            }
        );
        assert_eq!(
            st[1],
            Step::Guard {
                unit: "legacyd.service".into(),
                path: "/opt/app/bin/legacyd".into()
            }
        );
        assert_eq!(
            st[2],
            Step::Relink {
                path: "/opt/app/bin/own".into()
            }
        );
        assert!(matches!(&st[3], Step::Skip { why, .. } if why.contains("allow")));
        assert!(matches!(&st[4], Step::Skip { why, .. } if why.contains("deb package")));
    }

    #[test]
    fn set_overrides_an_action() {
        let sets = vec![parse_set("/opt/app/bin/own=audit").unwrap()];
        assert!(matches!(&steps(&plan(), &sets)[2], Step::Skip { .. }));
        assert!(parse_set("nope").is_err());
        assert!(parse_set("/x=maybe").is_err());
        let sets = vec![parse_set("/opt/app/bin/own=guard").unwrap()];
        assert!(
            matches!(&steps(&plan(), &sets)[2], Step::Skip { why, .. } if why.contains("unit"))
        );
    }

    fn setup(root: &Path, findings: &str) -> String {
        std::fs::create_dir_all(root.join("etc/fapolicyd/rules.d")).unwrap();
        std::fs::create_dir_all(root.join("usr/sbin")).unwrap();
        std::fs::write(root.join("usr/sbin/fapolicyd"), b"").unwrap();
        std::fs::create_dir_all(root.join("usr/lib/lexcipher")).unwrap();
        std::fs::write(root.join("usr/lib/lexcipher/liblexcipher_guard.so"), b"").unwrap();
        std::fs::create_dir_all(root.join("etc/lexcipher")).unwrap();
        std::fs::write(root.join(POLICY), b"").unwrap();
        let p = root.join("plan.json");
        std::fs::write(
            &p,
            format!(r#"{{"version":1,"generated_at":"x","root":"/","policy":null,"findings":[{findings}]}}"#),
        )
        .unwrap();
        p.to_string_lossy().into_owned()
    }

    const BLOCK_AND_GUARD: &str = r#"
      {"path":"/usr/bin/md5tool","kind":"legacy_import","decision":"deny","owner":"rpm","unit":null,"action":"block"},
      {"path":"/opt/app/bin/legacyd","kind":"legacy_import","decision":"deny","owner":"none","unit":"legacyd.service","action":"guard"}"#;

    #[test]
    fn apply_is_idempotent_and_rollback_is_exact() {
        let root = tmp("roundtrip");
        let plan = setup(&root, BLOCK_AND_GUARD);
        let before = snapshot(&root);
        let o = opts(&root);
        apply(&plan, &o).unwrap();
        let rules = std::fs::read_to_string(root.join(FAPOLICYD_RULES)).unwrap();
        assert!(rules.contains("deny_audit perm=any all : path=/usr/bin/md5tool\n"));
        let dropin = std::fs::read_to_string(
            root.join("etc/systemd/system/legacyd.service.d")
                .join(DROPIN_NAME),
        )
        .unwrap();
        assert!(dropin.contains(
            "[Service]\nEnvironment=LD_PRELOAD=/usr/lib/lexcipher/liblexcipher_guard.so\n"
        ));
        let s = load_state(&root).unwrap().unwrap();
        assert_eq!(s.written.len(), 2);
        assert!(s.commands.iter().all(|c| c.contains("skipped")));
        status(&root).unwrap();

        // Same plan again: nothing changes.
        let after = snapshot(&root);
        apply(&plan, &o).unwrap();
        assert_eq!(after, snapshot(&root));

        rollback(&root, false).unwrap();
        assert_eq!(
            before,
            snapshot(&root),
            "rollback restores the tree exactly"
        );
        assert!(load_state(&root).unwrap().is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn drift_is_reported() {
        let root = tmp("drift");
        let plan = setup(&root, BLOCK_AND_GUARD);
        apply(&plan, &opts(&root)).unwrap();
        std::fs::write(root.join(FAPOLICYD_RULES), b"edited\n").unwrap();
        assert!(status(&root).is_err());
        let s = load_state(&root).unwrap().unwrap();
        assert_eq!(
            drift(&root, &s),
            vec![format!("/{FAPOLICYD_RULES}: edited")]
        );
        // A different plan is refused while one is applied.
        let other = root.join("other.json");
        std::fs::write(&other, r#"{"version":1,"findings":[]}"#).unwrap();
        assert!(apply(other.to_str().unwrap(), &opts(&root)).is_err());
        rollback(&root, false).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn preconditions_leave_nothing_behind() {
        let root = tmp("pre");
        let plan = setup(&root, BLOCK_AND_GUARD);
        std::fs::remove_file(root.join("usr/sbin/fapolicyd")).unwrap();
        let before = snapshot(&root);
        let e = apply(&plan, &opts(&root)).unwrap_err();
        assert!(e.contains("fapolicyd is not installed"), "{e}");
        assert_eq!(before, snapshot(&root));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_failure_undoes_the_run() {
        let root = tmp("undo");
        let plan = setup(&root, BLOCK_AND_GUARD);
        // The drop-in already exists and is not ours: apply must stop and undo the rules file.
        let d = root.join("etc/systemd/system/legacyd.service.d");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(DROPIN_NAME), b"foreign\n").unwrap();
        let before = snapshot(&root);
        let e = apply(&plan, &opts(&root)).unwrap_err();
        assert!(e.contains("not managed"), "{e}");
        assert_eq!(before, snapshot(&root));
        assert!(load_state(&root).unwrap().is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn undo_restores_before_removing_backups() {
        let root = tmp("undo-order");
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("bin");
        let backup = root.join("bin.backup");
        std::fs::write(&backup, b"original").unwrap();
        std::fs::write(&target, b"half-patched").unwrap();
        let undo = Undo {
            created: vec![backup.clone()],
            restored: vec![(target.clone(), backup.clone())],
        };
        assert!(undo.run().is_empty());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        assert!(!backup.exists());
    }

    #[test]
    fn relink_refuses_a_non_elf_file() {
        let root = tmp("notelf");
        let plan = setup(
            &root,
            r#"{"path":"/opt/s.sh","kind":"legacy_import","decision":"deny","owner":"none","unit":null,"action":"relink"}"#,
        );
        std::fs::create_dir_all(root.join("opt")).unwrap();
        std::fs::write(root.join("opt/s.sh"), b"#!/bin/sh\n").unwrap();
        let e = apply(&plan, &opts(&root)).unwrap_err();
        assert!(e.contains("not an ELF file"), "{e}");
        assert!(load_state(&root).unwrap().is_none());
    }

    #[test]
    fn dry_run_writes_nothing() {
        let root = tmp("dry");
        let plan = setup(&root, BLOCK_AND_GUARD);
        let before = snapshot(&root);
        let mut o = opts(&root);
        o.dry_run = true;
        apply(&plan, &o).unwrap();
        assert_eq!(before, snapshot(&root));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Every file under root with its hash (directories that hold files show up through them).
    fn snapshot(root: &Path) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push((
                        p.strip_prefix(root).unwrap().to_string_lossy().into_owned(),
                        file_sha256(&p).unwrap(),
                    ));
                }
            }
        }
        out.sort();
        out
    }
}
