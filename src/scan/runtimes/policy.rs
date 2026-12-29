//! Shell picking (including explicit shim handling), global Bun package
//! protection, running-process checks, and the single guarded removal policy
//! shared by both scanning and cleanup preflight.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::config::{Paths, ToolsConfig};
use crate::model::{Guard, Remedy, RemedyCommand, Severity};
use crate::scan::global_tools::launchers;
use crate::scan::shell_probe::ShellProbes;
use crate::scan::sizing::SharedSize;
use crate::scan::usage::InUse;

use super::discover::{ManagerEnv, RuntimeCopy};
use super::pins::MatchedPin;

#[derive(Clone, Debug, Default)]
pub(crate) struct ShellPickInfo {
    /// All shells picking this copy (directly or via a manager shim).
    pub picked_by: Vec<String>,
    /// Shells resolving directly into `copy.root` (not via a shim).
    pub direct_picked_by: Vec<String>,
    /// Whether any shell reached this copy through a manager shim.
    pub via_shim: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct RemovalDecision {
    pub severity: Severity,
    pub remedy: Option<Remedy>,
    pub kept_because: Option<String>,
}

fn path_under(path: &Path, root: &Path) -> bool {
    if path.starts_with(root) {
        return true;
    }
    if let (Ok(real_p), Ok(real_r)) = (std::fs::canonicalize(path), std::fs::canonicalize(root)) {
        return real_p.starts_with(&real_r);
    }
    false
}

/// Collect every hop along a symlink chain starting at `hit` (including `hit`
/// itself and its canonical target if resolvable).
fn link_hops(hit: &Path) -> Vec<PathBuf> {
    let mut hops = Vec::new();
    let mut cur = hit.to_path_buf();
    for _ in 0..40 {
        hops.push(cur.clone());
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            break;
        };
        if !meta.file_type().is_symlink() {
            break;
        }
        let Some(next) = launchers::read_link_abs(&cur) else {
            break;
        };
        if hops.iter().any(|h| h == &next) {
            break;
        }
        cur = next;
    }
    if let Ok(real) = std::fs::canonicalize(hit) {
        if !hops.iter().any(|h| h == &real) {
            hops.push(real);
        }
    }
    hops
}

/// If `hit` is a shim or proxy belonging to a version manager (`mise`, `asdf`,
/// `volta`, `pyenv`, or `rustup`), return that manager's slug.
pub(crate) fn shim_manager_for_hit(
    hit: &Path,
    command: &str,
    paths: &Paths,
    config: &ToolsConfig,
    env: &ManagerEnv,
) -> Option<&'static str> {
    let mise_shims_env = env.mise_shims_dir(paths);
    let mise_shims_local = paths.expand("~/.local/share/mise/shims");
    let mise_shims_legacy = paths.expand("~/.mise/shims");
    let asdf_shims = paths.expand("~/.asdf/shims");
    let volta_bin = paths.expand("~/.volta/bin");
    let pyenv_shims = paths.expand("~/.pyenv/shims");
    let cargo_bin = paths.expand(&config.cargo_home).join("bin");

    let hops = link_hops(hit);
    for hop in &hops {
        if path_under(hop, &mise_shims_env)
            || path_under(hop, &mise_shims_local)
            || path_under(hop, &mise_shims_legacy)
        {
            return Some("mise");
        }
        if path_under(hop, &asdf_shims) {
            return Some("asdf");
        }
        if path_under(hop, &volta_bin) {
            return Some("volta");
        }
        if path_under(hop, &pyenv_shims) {
            return Some("pyenv");
        }
        if command == "rustc"
            && (path_under(hop, &cargo_bin)
                || hop
                    .components()
                    .any(|c| c.as_os_str() == std::ffi::OsStr::new("rustup")))
        {
            return Some("rustup");
        }
    }

    // Check resolved executable basename (e.g. a mise shim symlink pointing
    // directly to `/opt/homebrew/bin/mise`, or rustup proxy pointing to
    // `rustup`, or volta shim pointing to `volta-shim`).
    if let Some(last) = hops.last() {
        if let Some(name) = last.file_name().and_then(|n| n.to_str()) {
            match name {
                "mise" | "mise-shim" => return Some("mise"),
                "volta-shim" => return Some("volta"),
                "rustup" if command == "rustc" => return Some("rustup"),
                _ => {}
            }
        }
    }

    None
}

/// Determine which probed shells pick `copy`, handling both direct install
/// resolution (`ShellProbes::picking`) and shim resolution (mise, asdf, volta,
/// pyenv, rustup proxies).
pub(crate) fn evaluate_shell_picks(
    copy: &RuntimeCopy,
    probes: &ShellProbes,
    paths: &Paths,
    config: &ToolsConfig,
    env: &ManagerEnv,
) -> ShellPickInfo {
    let mut picked: BTreeSet<String> = BTreeSet::new();
    let mut direct: BTreeSet<String> = BTreeSet::new();
    let mut via_shim = false;

    for probe in probes.picking(&copy.command, &copy.root) {
        let label = probe.label();
        picked.insert(label.clone());
        direct.insert(label);
    }

    for probe in &probes.probes {
        let hit = probe.resolve(&copy.command).or_else(|| {
            // Pyenv/asdf/mise shims may expose `python` alongside `python3`.
            (copy.command == "python3")
                .then(|| probe.resolve("python"))
                .flatten()
        });
        let Some(hit) = hit else {
            continue;
        };
        let Some(shim_mgr) = shim_manager_for_hit(&hit, &copy.command, paths, config, env) else {
            continue;
        };
        if shim_mgr != copy.manager {
            continue;
        }
        if copy.manager == "rustup" {
            // For rustup, the proxy invokes the active or default toolchain
            // (overrides/pins are handled separately).
            let rustup_active_or_default = copy
                .rustup
                .as_ref()
                .is_some_and(|r| r.is_default == Some(true) || r.is_active == Some(true));
            if rustup_active_or_default {
                picked.insert(probe.label());
                via_shim = true;
            }
        } else {
            // For mise/asdf/volta/pyenv shims, every version that manager
            // holds for this runtime is treated as picked.
            picked.insert(probe.label());
            via_shim = true;
        }
    }

    ShellPickInfo {
        picked_by: picked.into_iter().collect(),
        direct_picked_by: direct.into_iter().collect(),
        via_shim,
    }
}

/// Check `~/.bun/install/global/package.json` for globally installed Bun
/// packages whose launchers depend on standalone Bun. Fails closed if the file
/// exists but cannot be read or parsed.
pub(crate) fn check_bun_global_packages(bun_home: &Path) -> Result<Vec<String>, String> {
    let pkg_json = bun_home.join("install/global/package.json");
    let text = match crate::scan::global_tools::util::read_regular_text(&pkg_json) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!("could not read {} ({e})", pkg_json.display()));
        }
    };
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("could not parse {} ({e})", pkg_json.display()))?;
    let mut deps = BTreeSet::new();
    for section in ["dependencies", "optionalDependencies", "devDependencies"] {
        if let Some(obj) = parsed.get(section).and_then(|v| v.as_object()) {
            for k in obj.keys() {
                deps.insert(k.clone());
            }
        }
    }
    Ok(deps.into_iter().collect())
}

/// Inputs to the single shared removal policy used by both scanning and
/// cleanup preflight.
pub(crate) struct RemovalInputs<'a> {
    pub copy: &'a RuntimeCopy,
    pub held: Option<String>,
    pub walk_blocking_reason: Option<&'a str>,
    pub pins_incomplete: Option<&'a str>,
    pub pick: &'a ShellPickInfo,
    pub probes_complete: bool,
    pub matched_pins: &'a [MatchedPin],
    pub in_use: Result<&'a InUse, &'a str>,
    /// `Some` at scan time (required for sizing and reclaimable bytes); `None`
    /// at cleanup preflight (already sized during scan).
    pub measurement: Option<SharedSize>,
    pub bun_globals: &'a Result<Vec<String>, String>,
    /// Checked project directories recorded into `Guard::UnusedRuntime`.
    pub checked_projects: &'a [PathBuf],
    /// At cleanup preflight for `mise` and `rustup`: result of querying the
    /// manager itself (`mise where` / `rustup which`).
    pub manager_verified: Option<&'a Result<(), String>>,
}

/// Decide whether `copy` is eligible for a guarded removal action or must be
/// kept (with every reason recorded in `kept_because`).
pub(crate) fn evaluate_removal(inputs: RemovalInputs<'_>) -> RemovalDecision {
    let copy = inputs.copy;
    let mut reasons: Vec<String> = Vec::new();

    if copy.manager == "homebrew" {
        return RemovalDecision {
            severity: Severity::Info,
            remedy: None,
            kept_because: Some("managed by Homebrew (use the Brew section to manage)".into()),
        };
    }

    if let Some(relocated) = &copy.relocated_reason {
        reasons.push(relocated.clone());
    }

    if let Some(mismatch) = &copy.env_mismatch_reason {
        reasons.push(mismatch.clone());
    }

    if let Some(Err(err)) = inputs.manager_verified {
        reasons.push(err.clone());
    }

    if !inputs.probes_complete {
        reasons.push("shell PATH probes were incomplete".into());
    }

    if let Some(reason) = inputs.walk_blocking_reason {
        reasons.push(reason.to_string());
    }

    if let Some(reason) = inputs.pins_incomplete {
        reasons.push(reason.to_string());
    }

    if copy.manager == "rustup" {
        let rustup = copy.rustup.as_ref();
        if rustup.is_some_and(|r| r.settings_unreadable) {
            reasons.push("could not read ~/.rustup/settings.toml".into());
        }
        let is_default = rustup.and_then(|r| r.is_default);
        let is_active = rustup.and_then(|r| r.is_active);
        match (is_active, is_default) {
            (Some(true), Some(true)) => reasons.push("active default rustup toolchain".into()),
            (Some(true), _) => reasons.push("active rustup toolchain".into()),
            (_, Some(true)) => reasons.push("default rustup toolchain".into()),
            _ => {}
        }
        if is_default.is_none() {
            reasons.push("could not confirm default rustup toolchain".into());
        }
        if is_active.is_none() {
            reasons.push("could not confirm active rustup toolchain".into());
        }
        if is_default == Some(false)
            && is_active == Some(false)
            && !inputs.pick.direct_picked_by.is_empty()
        {
            reasons.push(format!(
                "picked by {}",
                inputs.pick.direct_picked_by.join(", ")
            ));
        }
        if let Some(r) = rustup {
            if !r.overrides.is_empty() {
                reasons.push(format!(
                    "rustup directory override ({})",
                    r.overrides.join(", ")
                ));
            }
        }
    } else if !inputs.pick.picked_by.is_empty() {
        if inputs.pick.via_shim {
            reasons.push(format!(
                "picked by {} (via {} shim)",
                inputs.pick.picked_by.join(", "),
                copy.manager
            ));
        } else {
            reasons.push(format!("picked by {}", inputs.pick.picked_by.join(", ")));
        }
    }

    if let Some(held) = inputs.held {
        // Keep reference/incompleteness reasons even if a shell pick was
        // absent, and avoid duplicating a shell pick message already recorded.
        if inputs.pick.picked_by.is_empty() || !held.contains("through ") {
            reasons.push(held);
        }
    }

    if !inputs.matched_pins.is_empty() {
        let labels: Vec<String> = inputs.matched_pins.iter().map(MatchedPin::label).collect();
        reasons.push(format!("pinned by project {}", labels.join(", ")));
    }

    if copy.manager == "standalone" && copy.runtime == "bun" {
        match inputs.bun_globals {
            Err(err) => reasons.push(err.clone()),
            Ok(pkgs) if !pkgs.is_empty() => {
                reasons.push(format!(
                    "needed by global Bun packages ({})",
                    pkgs.join(", ")
                ));
            }
            Ok(_) => {}
        }
    }

    match inputs.in_use {
        Err(err) => reasons.push(format!("could not check open files ({err})")),
        Ok(used) => {
            if let Some(held) = used.holder(&copy.root) {
                reasons.push(format!("in use by a running process ({})", held.display()));
            }
        }
    }

    if let Some(measurement) = inputs.measurement {
        if !measurement.complete {
            reasons.push("incomplete directory measurement".into());
        }
    }

    if !reasons.is_empty() {
        return RemovalDecision {
            severity: Severity::Info,
            remedy: None,
            kept_because: Some(reasons.join("; ")),
        };
    }

    let reclaims = inputs
        .measurement
        .map(|m| m.bytes.saturating_sub(m.externally_linked));
    let guard = Guard::UnusedRuntime {
        root: copy.root.clone(),
        command: copy.command.clone(),
        manager: Some(copy.manager.clone()),
        runtime: Some(copy.runtime.clone()),
        raw_tool: Some(copy.raw_tool.clone()),
        version: Some(copy.version.clone()),
        aliases: copy.aliases.clone(),
        checked_projects: inputs.checked_projects.to_vec(),
    };
    let remedy = match copy.manager.as_str() {
        "mise" => Remedy::new(
            "Uninstall via mise",
            RemedyCommand::Shell {
                program: "mise".into(),
                args: vec![
                    "uninstall".into(),
                    format!("{}@{}", copy.raw_tool, copy.version),
                ],
            },
        ),
        "rustup" => Remedy::new(
            "Uninstall toolchain",
            RemedyCommand::Shell {
                program: "rustup".into(),
                args: vec!["toolchain".into(), "uninstall".into(), copy.version.clone()],
            },
        ),
        _ => Remedy::new(
            "Move to Trash",
            RemedyCommand::Trash {
                path: copy.root.clone(),
            },
        ),
    }
    .destructive()
    .reclaims(reclaims)
    .guard(guard);

    RemovalDecision {
        severity: Severity::Reclaimable,
        remedy: Some(remedy),
        kept_because: None,
    }
}
