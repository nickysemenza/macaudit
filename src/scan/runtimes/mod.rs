//! RuntimesScanner — detects installed language runtimes across version
//! managers (nvm, fnm, volta, mise, asdf, pyenv, uv, rustup), standalone Bun,
//! and Homebrew Cellar/opt.
//!
//! Only real directories are listed (symlink aliases are recorded in
//! `meta.aliases`). Every copy records which probed shells pick it
//! (`meta.picked_by`), cross-manager duplicates emit an Attention finding
//! detailing each copy and which shells pick it, and removal remedies are
//! gated behind `Guard::UnusedRuntime` plus complete shell probes, open-file
//! checks, project-pin checks, and complete sizing.

mod discover;
mod pins;
mod policy;
mod references;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::attribution::bus::ScanBus;
use crate::model::{Finding, FindingKind, ScannerId, Severity};
use crate::scan::shell_probe;
use crate::scan::usage;
use crate::scan::walk::DirTree;
use crate::scan::{ScanCtx, Scanner};

use discover::{discover_all, measure_copy, RuntimeCopy};
use pins::discover_project_pins;
use policy::{check_bun_global_packages, evaluate_removal, evaluate_shell_picks};
use references::{venv_candidates, References};

#[derive(Default)]
pub struct RuntimesScanner {
    bus: Option<Arc<ScanBus>>,
}

impl RuntimesScanner {
    pub fn with_bus(bus: Arc<ScanBus>) -> Self {
        Self { bus: Some(bus) }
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

/// Why `root` may not be removed after all, checked right before cleanup with
/// fresh shell probes. `Ok` when nothing depends on it. Blocking.
pub(crate) fn still_unused(
    root: &std::path::Path,
    command: &str,
    probes: &shell_probe::ShellProbes,
    paths: &crate::config::Paths,
    config: &crate::config::ToolsConfig,
) -> Result<(), String> {
    if !probes.complete() {
        return Err("could not check every shell's PATH".into());
    }
    if let Some(shell) = probes.picking(command, root).first() {
        return Err(format!("{} now runs this copy", shell.label()));
    }
    match References::collect(probes, paths, config, &[]).holding(root, &[], probes, paths, config)
    {
        Some(why) => Err(why),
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
        let copies = discover_all(&ctx).await;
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
        let project_pins = discover_project_pins(&ctx, &fs_trees).await;
        if ctx.cancelled() {
            return Ok(());
        }

        let bun_home = ctx.paths.expand(&ctx.config.tools.bun_home);
        let bun_globals = check_bun_global_packages(&bun_home);
        let probes_complete = probes.complete();

        let (references, venvs_known) = {
            let (probes, paths, config) = (probes.clone(), ctx.paths.clone(), ctx.config.clone());
            let trees = fs_trees.clone();
            tokio::task::spawn_blocking(move || {
                let venvs = venv_candidates(&trees, &paths.home);
                let known = venvs.is_some();
                let dirs = venvs.unwrap_or_default();
                (
                    References::collect(&probes, &paths, &config.tools, &dirs),
                    known,
                )
            })
            .await?
        };

        let mut by_runtime: BTreeMap<String, Vec<EvaluatedCopy>> = BTreeMap::new();

        for copy in copies {
            if ctx.cancelled() {
                break;
            }
            let measurement = measure_copy(&ctx, &copy.root, &fs_trees).await;
            let pick = evaluate_shell_picks(&copy, &probes, &ctx.paths, &ctx.config.tools);
            let matched_pins = project_pins.matching(&copy.runtime, &copy.version, &copy.aliases);
            let held = references
                .holding(
                    &copy.root,
                    &copy.aliases,
                    &probes,
                    &ctx.paths,
                    &ctx.config.tools,
                )
                .or_else(|| {
                    (copy.runtime == "python" && !venvs_known).then(|| {
                        "this scan did not cover Home, where virtual environments may use it"
                            .to_string()
                    })
                });
            let decision = evaluate_removal(
                &copy,
                held,
                &pick,
                probes_complete,
                &matched_pins,
                &in_use,
                measurement,
                &bun_globals,
            );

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
                json!(measurement.complete.then_some(measurement.bytes)),
            );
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
            if measurement.complete {
                finding = finding.size(measurement.bytes);
            } else {
                finding = finding.coverage(
                    "Incomplete directory measurement; allocation and reclaimability are unavailable.",
                );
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
        parts.push(format!("{} bytes on disk", measurement.bytes));
    } else {
        parts.push("incomplete directory measurement".into());
    }
    parts.join(" — ")
}

#[cfg(test)]
mod tests;
