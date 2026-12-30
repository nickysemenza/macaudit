//! RuntimesScanner — review-only inventory of installed language runtimes
//! across version managers (nvm, fnm, Volta, mise, asdf, pyenv, uv, rustup),
//! standalone Bun, and Homebrew.
//!
//! macaudit never removes language runtimes. Each row lists a discovered copy,
//! its on-disk size, which shells pick it, matching project pins or manager
//! defaults, and cross-manager duplicates. When nothing is found using a copy,
//! the row says which checks found no use, never that it is safe to remove.

mod discover;
mod pins;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::config::{Paths, ToolsConfig};
use crate::model::{Finding, FindingKind, ScannerId, Severity};
use crate::scan::global_tools::launchers;
use crate::scan::shell_probe::{self, ShellProbes};
use crate::scan::{ScanCtx, Scanner};

use discover::{discover_all, measure_copy, ManagerEnv, RuntimeCopy};
use pins::{discover_project_pins, MatchedPin};

#[derive(Default)]
pub struct RuntimesScanner {
    env_override: Option<ManagerEnv>,
}

impl RuntimesScanner {
    #[cfg(test)]
    pub(crate) fn with_env(mut self, env: ManagerEnv) -> Self {
        self.env_override = Some(env);
        self
    }
}

#[derive(Clone, Debug, Default)]
struct ShellPickInfo {
    /// Shells whose `PATH` runs this copy.
    picked_by: Vec<String>,
    /// Shells that reach the copy's manager through a shim. The project or the
    /// manager's default decides the version, so this copy may not be the one.
    shim_shells: Vec<String>,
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

fn shim_manager_for_hit(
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

    if let Some(name) = hops
        .last()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        match name {
            "mise" | "mise-shim" => return Some("mise"),
            "volta-shim" => return Some("volta"),
            "rustup" if command == "rustc" => return Some("rustup"),
            _ => {}
        }
    }
    None
}

fn evaluate_shell_picks(
    copy: &RuntimeCopy,
    probes: &ShellProbes,
    paths: &Paths,
    config: &ToolsConfig,
    env: &ManagerEnv,
) -> ShellPickInfo {
    let mut picked: BTreeSet<String> = BTreeSet::new();
    let mut shim: BTreeSet<String> = BTreeSet::new();

    for probe in probes.picking(&copy.command, &copy.root) {
        picked.insert(probe.label());
    }

    for probe in &probes.probes {
        let hit = probe.resolve(&copy.command).or_else(|| {
            (copy.command == "python3")
                .then(|| probe.resolve("python"))
                .flatten()
        });
        let Some(hit) = hit else {
            continue;
        };
        if shim_manager_for_hit(&hit, &copy.command, paths, config, env)
            != Some(copy.manager.as_str())
        {
            continue;
        }
        if copy.manager == "rustup" {
            let active_or_default = copy
                .rustup
                .as_ref()
                .is_some_and(|r| r.is_default == Some(true) || r.is_active == Some(true));
            if active_or_default {
                picked.insert(probe.label());
            }
        } else if !picked.contains(&probe.label()) {
            shim.insert(probe.label());
        }
    }

    ShellPickInfo {
        picked_by: picked.into_iter().collect(),
        shim_shells: shim.into_iter().collect(),
    }
}

struct EvaluatedCopy {
    copy: RuntimeCopy,
    pick: ShellPickInfo,
}

#[async_trait]
impl Scanner for RuntimesScanner {
    fn id(&self) -> ScannerId {
        ScannerId::Runtimes
    }

    async fn scan(&self, ctx: ScanCtx) -> anyhow::Result<()> {
        let scan_started = std::time::Instant::now();
        let env = self
            .env_override
            .clone()
            .unwrap_or_else(|| ManagerEnv::for_runner(ctx.runner.is_real()));
        let copies = discover_all(&ctx, &env).await;
        if copies.is_empty() || ctx.cancelled() {
            return Ok(());
        }

        let (probes, project_pins) = tokio::join!(
            shell_probe::shared(&ctx.runner, &ctx.paths, &ctx.token),
            discover_project_pins(&ctx, &env),
        );
        if ctx.cancelled() {
            return Ok(());
        }

        let probes_complete = probes.complete();
        let mut by_runtime: BTreeMap<String, Vec<EvaluatedCopy>> = BTreeMap::new();

        for copy in copies {
            if ctx.cancelled() {
                break;
            }
            let size_bytes = measure_copy(&ctx, &copy.root).await;
            let pick = evaluate_shell_picks(&copy, &probes, &ctx.paths, &ctx.config.tools, &env);
            let matched_pins =
                project_pins.matching(&copy.manager, &copy.runtime, &copy.version, &copy.aliases);
            let pins_incomplete = project_pins.incompleteness_for(&copy.runtime);

            let (used_by, unchecked) = summarize_usage(
                &copy,
                &pick,
                &matched_pins,
                probes_complete,
                pins_incomplete.as_deref(),
                size_bytes.is_some(),
            );

            let key = copy.root.to_string_lossy().to_string();
            let display_name = if copy.manager == "standalone" && copy.raw_tool == "bunx" {
                "bunx"
            } else {
                copy.runtime.as_str()
            };
            let title = format!("{} {} {}", copy.manager, display_name, copy.version);
            let detail = build_detail(&copy, &used_by, &unchecked, size_bytes);

            let mut meta = serde_json::Map::new();
            meta.insert("manager".into(), json!(copy.manager));
            meta.insert("runtime".into(), json!(copy.runtime));
            meta.insert("command".into(), json!(copy.command));
            meta.insert("version".into(), json!(copy.version));
            meta.insert("aliases".into(), json!(copy.aliases));
            meta.insert("picked_by".into(), json!(pick.picked_by));
            if !pick.shim_shells.is_empty() {
                meta.insert("shim_shells".into(), json!(pick.shim_shells));
            }
            meta.insert("size_bytes".into(), json!(size_bytes));
            meta.insert("complete".into(), json!(size_bytes.is_some()));

            if copy.manager == "homebrew" {
                meta.insert("formula".into(), json!(copy.raw_tool));
            }
            if !matched_pins.is_empty() {
                let pin_labels: Vec<String> = matched_pins.iter().map(MatchedPin::label).collect();
                meta.insert("pinned_by".into(), json!(pin_labels));
            }
            if !used_by.is_empty() {
                meta.insert("used_by".into(), json!(used_by));
            }
            if !unchecked.is_empty() {
                meta.insert("unchecked".into(), json!(unchecked));
            }
            if let Some(r) = &copy.rustup {
                meta.insert("is_default".into(), json!(r.is_default));
                meta.insert("is_active".into(), json!(r.is_active));
                if !r.overrides.is_empty() {
                    meta.insert("overridden_by".into(), json!(r.overrides));
                }
            }

            let mut finding = Finding::new(FindingKind::RuntimeVersion, &key, title)
                .detail(detail)
                .path(copy.root.clone())
                .severity(Severity::Info)
                .meta(Value::Object(meta));

            if let Some(bytes) = size_bytes {
                finding = finding.size(bytes);
            }
            if !unchecked.is_empty() {
                finding = finding.coverage(format!("Not checked: {}.", unchecked.join("; ")));
            }

            ctx.emit(finding).await;

            if copy.primary_copy {
                by_runtime
                    .entry(copy.runtime.clone())
                    .or_default()
                    .push(EvaluatedCopy { copy, pick });
            }
        }

        // Flag runtimes installed across more than one manager.
        for (runtime, copies) in by_runtime {
            if ctx.cancelled() {
                break;
            }
            let managers: BTreeSet<&str> = copies.iter().map(|c| c.copy.manager.as_str()).collect();
            if managers.len() <= 1 {
                continue;
            }
            let mgr_list: Vec<&str> = managers.into_iter().collect();
            let copy_descriptions: Vec<String> = copies
                .iter()
                .map(|c| {
                    let who = if let Some(text) = shell_text(&c.copy, &c.pick) {
                        text
                    } else if probes_complete {
                        "not picked by any shell".to_string()
                    } else {
                        "shell probes incomplete".to_string()
                    };
                    format!("{} {} ({who})", c.copy.manager, c.copy.version)
                })
                .collect();
            let copies_meta: Vec<Value> = copies
                .iter()
                .map(|c| {
                    json!({
                        "manager": c.copy.manager,
                        "version": c.copy.version,
                        "path": c.copy.root,
                        "picked_by": c.pick.picked_by,
                        "shim_shells": c.pick.shim_shells,
                    })
                })
                .collect();

            let key = format!("conflict:{runtime}");
            let finding = Finding::new(
                FindingKind::RuntimeVersion,
                &key,
                format!("Multiple copies of {runtime}"),
            )
            .detail(format!(
                "{runtime} exists across multiple managers ({}): {}.",
                mgr_list.join(", "),
                copy_descriptions.join("; "),
            ))
            .severity(Severity::Attention)
            .meta(json!({
                "runtime": runtime,
                "managers": mgr_list,
                "copies": copies_meta,
            }));
            ctx.emit(finding).await;
        }

        tracing::debug!(
            elapsed_ms = scan_started.elapsed().as_millis() as u64,
            "runtimes scan finished"
        );
        Ok(())
    }
}

fn shell_text(copy: &RuntimeCopy, pick: &ShellPickInfo) -> Option<String> {
    let mut parts = Vec::new();
    if !pick.picked_by.is_empty() {
        parts.push(format!("picked by {}", pick.picked_by.join(", ")));
    }
    if !pick.shim_shells.is_empty() {
        parts.push(format!(
            "{} may pick it through the {} shim",
            pick.shim_shells.join(", "),
            copy.manager
        ));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn summarize_usage(
    copy: &RuntimeCopy,
    pick: &ShellPickInfo,
    matched_pins: &[MatchedPin],
    probes_complete: bool,
    pins_incomplete: Option<&str>,
    size_complete: bool,
) -> (Vec<String>, Vec<String>) {
    let mut used_by = Vec::new();
    let mut unchecked = Vec::new();

    if !probes_complete {
        unchecked.push("shell PATH probes incomplete".into());
    }
    if let Some(reason) = pins_incomplete {
        unchecked.push(reason.to_string());
    }
    if !size_complete {
        unchecked.push("incomplete directory measurement".into());
    }

    if copy.manager == "rustup" {
        if let Some(r) = &copy.rustup {
            if r.settings_unreadable {
                unchecked.push("could not read ~/.rustup/settings.toml".into());
            }
            match (r.is_active, r.is_default) {
                (Some(true), Some(true)) => used_by.push("active default rustup toolchain".into()),
                (Some(true), _) => used_by.push("active rustup toolchain".into()),
                (_, Some(true)) => used_by.push("default rustup toolchain".into()),
                _ => {}
            }
            if r.is_default.is_none() || r.is_active.is_none() {
                unchecked.push("could not confirm active/default rustup toolchain".into());
            }
            if r.is_default == Some(false)
                && r.is_active == Some(false)
                && !pick.picked_by.is_empty()
            {
                used_by.push(format!("picked by {}", pick.picked_by.join(", ")));
            }
            if !r.overrides.is_empty() {
                used_by.push(format!("rustup override ({})", r.overrides.join(", ")));
            }
        }
    } else {
        used_by.extend(shell_text(copy, pick));
    }

    let defaults: Vec<String> = matched_pins
        .iter()
        .filter(|p| p.is_default)
        .map(MatchedPin::label)
        .collect();
    if !defaults.is_empty() {
        used_by.push(defaults.join(", "));
    }

    let project_pins: Vec<String> = matched_pins
        .iter()
        .filter(|p| !p.is_default)
        .map(MatchedPin::label)
        .collect();
    if !project_pins.is_empty() {
        if project_pins.len() <= 3 {
            used_by.push(format!("pinned by project {}", project_pins.join(", ")));
        } else {
            used_by.push(format!(
                "pinned by project {} (+{} more)",
                project_pins[..3].join(", "),
                project_pins.len() - 3
            ));
        }
    }

    (used_by, unchecked)
}

/// Names what was checked, so the row does not read as proof of no use.
const NO_USE_FOUND: &str = "No use found in shells or version files; \
     virtual environments and running programs are not checked";

fn build_detail(
    copy: &RuntimeCopy,
    used_by: &[String],
    unchecked: &[String],
    size_bytes: Option<u64>,
) -> String {
    let mut parts = Vec::new();
    parts.push(copy.version.clone());
    if !copy.aliases.is_empty() {
        parts.push(format!("aliases: {}", copy.aliases.join(", ")));
    }
    if !used_by.is_empty() {
        parts.push(used_by.join("; "));
    } else {
        parts.push(NO_USE_FOUND.into());
    }
    if !unchecked.is_empty() {
        parts.push(format!("not checked: {}", unchecked.join("; ")));
    }
    if let Some(bytes) = size_bytes {
        parts.push(format!("{bytes} bytes on disk"));
    }
    parts.join(" — ")
}

#[cfg(test)]
mod tests;
