//! RuntimesScanner — detects installed language runtimes across version
//! managers (nvm, fnm, volta, mise, asdf, pyenv, uv, rustup), standalone Bun,
//! and Homebrew Cellar/opt.
//!
//! Only real manager-owned installs are listed (symlink aliases are recorded in
//! `meta.aliases`, and symlinked/relocated manager roots are kept as
//! review-only). Every copy records which probed shells pick it
//! (`meta.picked_by`), cross-manager duplicates emit an Attention finding
//! detailing each copy and which shells pick it, and removal remedies share one
//! policy between scan and cleanup (`Guard::UnusedRuntime`).

mod discover;
mod pins;
mod policy;
mod references;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::attribution::bus::ScanBus;
use crate::config::{Paths, ToolsConfig};
use crate::model::{Finding, FindingKind, ScannerId, Severity};
use crate::runner::CommandRunner;
use crate::scan::shell_probe;
use crate::scan::usage;
use crate::scan::walk::DirTree;
use crate::scan::{ScanCtx, Scanner};

use discover::{
    discover_all, inspect_rustup_toolchain, measure_copy, sibling_aliases_for,
    validate_install_for_cleanup, verify_manager_owns_root, ManagerEnv, RuntimeCopy,
};
use pins::{collect_pins_for_cleanup, discover_project_pins};
use policy::{check_bun_global_packages, evaluate_removal, evaluate_shell_picks, RemovalInputs};
use references::{project_venv_candidates, scan_home_links_and_venvs, References};

#[derive(Default)]
pub struct RuntimesScanner {
    bus: Option<Arc<ScanBus>>,
    env_override: Option<ManagerEnv>,
}

impl RuntimesScanner {
    pub fn with_bus(bus: Arc<ScanBus>) -> Self {
        Self {
            bus: Some(bus),
            env_override: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_env(mut self, env: ManagerEnv) -> Self {
        self.env_override = Some(env);
        self
    }

    async fn fs_trees(&self, ctx: &ScanCtx) -> Vec<Arc<DirTree>> {
        let Some(bus) = &self.bus else {
            return Vec::new();
        };
        let snapshots = bus.wait_for(&[ScannerId::Fs], ctx.gen, &ctx.token).await;
        snapshots
            .get(&ScannerId::Fs)
            .map(|snap| snap.dir_trees.clone())
            .unwrap_or_default()
    }
}

/// Data unpacked from `Guard::UnusedRuntime` and passed into `still_unused`.
#[derive(Clone, Debug)]
pub(crate) struct RuntimeGuardTarget {
    pub root: PathBuf,
    pub command: String,
    pub manager: Option<String>,
    pub runtime: Option<String>,
    pub raw_tool: Option<String>,
    pub version: Option<String>,
    pub aliases: Vec<String>,
    pub checked_projects: Vec<PathBuf>,
}

/// Why a guarded runtime copy may not be removed after all, checked right
/// before cleanup by rebuilding fresh evidence and calling the exact same
/// removal policy the scan uses. `Ok` when nothing depends on it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn still_unused(
    target: &RuntimeGuardTarget,
    in_use: Result<&usage::InUse, &str>,
    probes: &shell_probe::ShellProbes,
    paths: &Paths,
    config: &ToolsConfig,
    runner: &dyn CommandRunner,
    token: &CancellationToken,
) -> Result<(), String> {
    let env = ManagerEnv::for_runner(runner.is_real());
    still_unused_with_env(target, in_use, probes, paths, config, runner, token, &env).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn still_unused_with_env(
    target: &RuntimeGuardTarget,
    in_use: Result<&usage::InUse, &str>,
    probes: &shell_probe::ShellProbes,
    paths: &Paths,
    config: &ToolsConfig,
    runner: &dyn CommandRunner,
    token: &CancellationToken,
    env: &ManagerEnv,
) -> Result<(), String> {
    // Old saved plans omit runtime identity fields: fail closed rather than
    // panicking or skipping policy checks.
    let (Some(manager), Some(runtime), Some(raw_tool), Some(version)) = (
        target.manager.as_deref().filter(|s| !s.is_empty()),
        target.runtime.as_deref().filter(|s| !s.is_empty()),
        target.raw_tool.as_deref().filter(|s| !s.is_empty()),
        target.version.as_deref().filter(|s| !s.is_empty()),
    ) else {
        return Err(
            "runtime guard is missing identity fields (from an older plan); rescan before removing"
                .into(),
        );
    };

    if !probes.complete() {
        return Err("could not check every shell's PATH".into());
    }

    let bun_home = paths.expand(&config.bun_home);

    // 1. Re-validate install identity, expected executable, non-symlinked
    //    manager root below Home, and manager env root resolution.
    validate_install_for_cleanup(
        manager,
        runtime,
        raw_tool,
        &target.command,
        version,
        &target.root,
        paths,
        &bun_home,
        env,
    )?;

    // 2. For mise and rustup, ask the manager itself which root it would act
    //    on and refuse unless it answers with the exact guarded root.
    let manager_verified = if matches!(manager, "mise" | "rustup") {
        Some(
            verify_manager_owns_root(manager, raw_tool, version, &target.root, runner, token).await,
        )
    } else {
        None
    };

    // 3. Refresh rustup metadata (settings.toml + `rustup toolchain list`).
    let rustup_meta = if manager == "rustup" {
        Some(inspect_rustup_toolchain(version, paths, env, runner, token).await)
    } else {
        None
    };

    // 4. Rebuild fresh manager defaults, recorded project pins, project venvs,
    //    Bun globals, sibling aliases, and references in a blocking task.
    let probes_owned = probes.clone();
    let paths_owned = paths.clone();
    let config_owned = config.clone();
    let env_owned = env.clone();
    let root_owned = target.root.clone();
    let checked_projects = target.checked_projects.clone();
    let saved_aliases = target.aliases.clone();
    let is_standalone_bun = manager == "standalone" && runtime == "bun";

    let (aliases, pins, references, bun_globals) = tokio::task::spawn_blocking(move || {
        let mut all_aliases: BTreeSet<String> = saved_aliases.into_iter().collect();
        all_aliases.extend(sibling_aliases_for(&root_owned));
        let aliases: Vec<String> = all_aliases.into_iter().collect();

        let budget = Duration::from_secs(config_owned.project_time_budget_secs);
        let pins = collect_pins_for_cleanup(
            &paths_owned,
            &env_owned,
            &checked_projects,
            &config_owned.project_roots,
            config_owned.project_max_depth,
            budget,
        );
        let project_venvs = project_venv_candidates(&pins.checked_projects);
        let references = References::collect(
            &probes_owned,
            &paths_owned,
            &config_owned,
            &project_venvs,
            Vec::new(),
            Vec::new(),
        );
        let bun_globals = if is_standalone_bun {
            check_bun_global_packages(&paths_owned.expand(&config_owned.bun_home))
        } else {
            Ok(Vec::new())
        };
        (aliases, pins, references, bun_globals)
    })
    .await
    .map_err(|e| format!("could not refresh runtime usage evidence ({e})"))?;

    let copy = RuntimeCopy {
        manager: manager.to_string(),
        runtime: runtime.to_string(),
        raw_tool: raw_tool.to_string(),
        command: target.command.clone(),
        version: version.to_string(),
        root: target.root.clone(),
        aliases,
        primary_copy: true,
        rustup: rustup_meta,
        relocated_reason: None,
        env_mismatch_reason: env.env_mismatch_for(manager, &target.root, paths),
    };

    let pick = evaluate_shell_picks(&copy, probes, paths, config, env);
    let matched_pins = pins.matching(&copy.runtime, &copy.version, &copy.aliases);
    let pins_incomplete = pins.incompleteness_for(&copy.runtime);
    let held = references.holding(
        &copy.root,
        &copy.runtime,
        &copy.aliases,
        probes,
        paths,
        config,
        env,
    );

    let decision = evaluate_removal(RemovalInputs {
        copy: &copy,
        held,
        walk_blocking_reason: None,
        pins_incomplete: pins_incomplete.as_deref(),
        pick: &pick,
        probes_complete: probes.complete(),
        matched_pins: &matched_pins,
        in_use,
        measurement: None,
        bun_globals: &bun_globals,
        checked_projects: &target.checked_projects,
        manager_verified: manager_verified.as_ref(),
    });

    match decision.kept_because {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}

struct EvaluatedCopy {
    copy: RuntimeCopy,
    picked_by: Vec<String>,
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

        let (fs_trees, probes, in_use_res) = tokio::join!(
            self.fs_trees(&ctx),
            shell_probe::shared(&ctx.runner, &ctx.paths, &ctx.token),
            usage::capture_in_use(ctx.runner.as_ref(), &ctx.token),
        );
        if ctx.cancelled() {
            return Ok(());
        }

        let in_use = in_use_res.map_err(|e| format!("{e:#}"));
        let bun_home = ctx.paths.expand(&ctx.config.tools.bun_home);
        let bun_globals = check_bun_global_packages(&bun_home);
        let probes_complete = probes.complete();

        let target_roots: Vec<PathBuf> = copies
            .iter()
            .filter(|c| c.manager != "homebrew")
            .map(|c| c.root.clone())
            .collect();
        let has_bus = self.bus.is_some();

        let refs_started = std::time::Instant::now();
        let (references, walk_coverage, pin_dirs) = {
            let (probes, paths, config) = (probes.clone(), ctx.paths.clone(), ctx.config.clone());
            let trees = fs_trees.clone();
            let token = ctx.token.clone();
            tokio::task::spawn_blocking(move || {
                let link_started = std::time::Instant::now();
                let home_extra =
                    scan_home_links_and_venvs(&trees, has_bus, &paths.home, &target_roots, &|| {
                        token.is_cancelled()
                    });
                tracing::debug!(
                    elapsed_ms = link_started.elapsed().as_millis() as u64,
                    links = home_extra.links.len(),
                    venvs = home_extra.venvs.len(),
                    covered = home_extra.coverage.covered,
                    blocking = ?home_extra.coverage.blocking_reason,
                    coverage_note = ?home_extra.coverage.coverage_note,
                    "runtimes home links and venvs scanned"
                );
                let refs = References::collect(
                    &probes,
                    &paths,
                    &config.tools,
                    &home_extra.venvs,
                    home_extra.links,
                    home_extra.incomplete,
                );
                (refs, home_extra.coverage, home_extra.pin_dirs)
            })
            .await?
        };
        tracing::debug!(
            elapsed_ms = refs_started.elapsed().as_millis() as u64,
            "runtimes references collected"
        );

        let pins_started = std::time::Instant::now();
        let project_pins = discover_project_pins(&ctx, &fs_trees, pin_dirs, &env).await;
        tracing::debug!(
            elapsed_ms = pins_started.elapsed().as_millis() as u64,
            checked_projects = project_pins.checked_projects.len(),
            "runtimes project pins collected"
        );
        if ctx.cancelled() {
            return Ok(());
        }

        let mut by_runtime: BTreeMap<String, Vec<EvaluatedCopy>> = BTreeMap::new();

        for copy in copies {
            if ctx.cancelled() {
                break;
            }
            let measurement = measure_copy(&ctx, &copy.root).await;
            let pick = evaluate_shell_picks(&copy, &probes, &ctx.paths, &ctx.config.tools, &env);
            let matched_pins = project_pins.matching(&copy.runtime, &copy.version, &copy.aliases);
            let pins_incomplete = project_pins.incompleteness_for(&copy.runtime);
            let held = references.holding(
                &copy.root,
                &copy.runtime,
                &copy.aliases,
                &probes,
                &ctx.paths,
                &ctx.config.tools,
                &env,
            );
            let in_use_ref = match &in_use {
                Ok(u) => Ok(u),
                Err(e) => Err(e.as_str()),
            };
            let decision = evaluate_removal(RemovalInputs {
                copy: &copy,
                held,
                walk_blocking_reason: walk_coverage.blocking_reason.as_deref(),
                pins_incomplete: pins_incomplete.as_deref(),
                pick: &pick,
                probes_complete,
                matched_pins: &matched_pins,
                in_use: in_use_ref,
                measurement: Some(measurement),
                bun_globals: &bun_globals,
                checked_projects: &project_pins.checked_projects,
                manager_verified: None,
            });

            let freeable_bytes = measurement
                .bytes
                .saturating_sub(measurement.externally_linked);

            let key = copy.root.to_string_lossy().to_string();
            let display_name = if copy.manager == "standalone" && copy.raw_tool == "bunx" {
                "bunx"
            } else {
                copy.runtime.as_str()
            };
            let title = format!("{} {} {}", copy.manager, display_name, copy.version);
            let detail = build_detail(&copy, &pick.picked_by, &decision, measurement);

            let mut meta = serde_json::Map::new();
            meta.insert("manager".into(), json!(copy.manager));
            meta.insert("runtime".into(), json!(copy.runtime));
            meta.insert("command".into(), json!(copy.command));
            meta.insert("version".into(), json!(copy.version));
            meta.insert("aliases".into(), json!(copy.aliases));
            meta.insert("picked_by".into(), json!(pick.picked_by));
            meta.insert(
                "size_bytes".into(),
                json!(measurement.complete.then_some(freeable_bytes)),
            );
            meta.insert(
                "total_bytes".into(),
                json!(measurement.complete.then_some(measurement.bytes)),
            );
            if measurement.complete && measurement.externally_linked > 0 {
                meta.insert(
                    "externally_linked_bytes".into(),
                    json!(measurement.externally_linked),
                );
            }
            meta.insert("complete".into(), json!(measurement.complete));

            if copy.manager == "homebrew" {
                meta.insert("formula".into(), json!(copy.raw_tool));
            }
            if !matched_pins.is_empty() {
                let pin_labels: Vec<String> = matched_pins.iter().map(|p| p.label()).collect();
                meta.insert("pinned_by".into(), json!(pin_labels));
            }
            if let Some(r) = &copy.rustup {
                meta.insert("is_default".into(), json!(r.is_default));
                meta.insert("is_active".into(), json!(r.is_active));
                if !r.overrides.is_empty() {
                    meta.insert("overridden_by".into(), json!(r.overrides));
                }
            }
            if let Some(reason) = &decision.kept_because {
                meta.insert("kept_because".into(), json!(reason));
            }

            let mut finding = Finding::new(FindingKind::RuntimeVersion, &key, title)
                .detail(detail)
                .path(copy.root.clone())
                .severity(decision.severity)
                .meta(Value::Object(meta));

            if let Some(remedy) = decision.remedy {
                finding = finding.remedy(remedy);
            }

            let mut coverage_parts = Vec::new();
            if measurement.complete {
                // `size_bytes` holds what removal actually frees (full
                // allocation lives in `meta.total_bytes`).
                finding = finding.size(freeable_bytes);
            } else {
                coverage_parts.push(
                    "Incomplete directory measurement; allocation and reclaimability are unavailable."
                        .to_string(),
                );
            }
            if let Some(note) = &walk_coverage.coverage_note {
                coverage_parts.push(note.clone());
            }
            if !coverage_parts.is_empty() {
                finding = finding.coverage(coverage_parts.join(" "));
            }

            ctx.emit(finding).await;

            if copy.primary_copy {
                by_runtime
                    .entry(copy.runtime.clone())
                    .or_default()
                    .push(EvaluatedCopy {
                        copy,
                        picked_by: pick.picked_by,
                    });
            }
        }

        // Flag runtimes that exist across more than one manager, naming every
        // copy, its version, and which shells pick it.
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
                    let who = if !c.picked_by.is_empty() {
                        format!("picked by {}", c.picked_by.join(", "))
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
                        "picked_by": c.picked_by,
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

fn build_detail(
    copy: &RuntimeCopy,
    picked_by: &[String],
    decision: &policy::RemovalDecision,
    measurement: crate::scan::sizing::SharedSize,
) -> String {
    let mut parts = Vec::new();
    parts.push(copy.version.clone());
    if !copy.aliases.is_empty() {
        parts.push(format!("aliases: {}", copy.aliases.join(", ")));
    }
    if !picked_by.is_empty() {
        parts.push(format!("picked by {}", picked_by.join(", ")));
    }
    if let Some(reason) = &decision.kept_because {
        parts.push(format!("kept: {reason}"));
    } else if decision.remedy.is_some() {
        parts.push("unused (no shell picks it, unpinned, not open)".into());
    }
    if measurement.complete {
        let freeable = measurement
            .bytes
            .saturating_sub(measurement.externally_linked);
        if measurement.externally_linked > 0 {
            parts.push(format!(
                "{freeable} bytes freeable ({} bytes total, {} hard-linked outside)",
                measurement.bytes, measurement.externally_linked
            ));
        } else {
            parts.push(format!("{} bytes on disk", measurement.bytes));
        }
    } else {
        parts.push("incomplete directory measurement".into());
    }
    parts.join(" — ")
}

#[cfg(test)]
mod tests;
