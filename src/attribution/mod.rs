//! Attribution axes: two lenses over the whole-disk walk that answer "what
//! is `<project>` costing me" and "what is `<app>` costing me" instead of
//! "what is on my disk".
//!
//! - `model.rs` — the domain types (`Claim`, `Footprint`, `FootprintSet`,
//!   `ResolveEnv`, ...).
//! - `bus.rs` — `ScanBus`, letting the two scanners below wait on other
//!   sections' latest results without the engine's `plan()` knowing about it.
//! - `paths.rs` / `accounting.rs` — pure path/byte-accounting logic.
//! - `lsof.rs` — one cached `lsof` snapshot shared by both axes' live-process
//!   joins.
//! - `projects/` — project discovery, naming, and one resolver per resource
//!   kind.
//! - `apps/` — app-axis owner discovery, entitlements, candidates, linker
//!   tiers, and the curated tables.
//! - `testutil.rs` (test-only) — a shared `ResolveEnv` fixture for resolver/
//!   accounting/model unit tests.

pub mod accounting;
pub mod apps;
pub mod bus;
pub mod lsof;
pub mod model;
pub mod paths;
pub mod projects;
#[cfg(test)]
pub(crate) mod testutil;

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;

use crate::model::{Finding, ScanEvent, ScannerId};
use crate::scan::{ScanCtx, Scanner};

use bus::ScanBus;
use model::{Axis, Claim, Footprint, FootprintEntry, FootprintSet, Owner, OwnerKind, ResolveEnv};

/// Sections the Projects axis waits on before resolving.
pub const PROJECT_DEPS: &[ScannerId] = &[
    ScannerId::Fs,
    ScannerId::Git,
    ScannerId::Docker,
    ScannerId::Simulator,
    ScannerId::Ports,
    ScannerId::Tools,
    ScannerId::Brew,
    ScannerId::Apps,
];

/// Sections the App Storage axis waits on before resolving.
pub const APP_STORAGE_DEPS: &[ScannerId] = &[
    ScannerId::Fs,
    ScannerId::Apps,
    ScannerId::Brew,
    ScannerId::Tools,
];

/// The dependency sections one attribution scanner waits on — empty for
/// every non-attribution section. Used by headless dep expansion
/// (`engine::expand_deps`) so `macaudit scan --section projects` fetches its
/// dependencies without the TUI/FFI ever auto-adding sections.
pub fn deps_of(id: ScannerId) -> &'static [ScannerId] {
    match id {
        ScannerId::Projects => PROJECT_DEPS,
        ScannerId::AppStorage => APP_STORAGE_DEPS,
        _ => &[],
    }
}

/// The Projects axis scanner: one row per discovered project.
pub struct ProjectsScanner {
    bus: Arc<ScanBus>,
}

impl ProjectsScanner {
    pub fn new(bus: Arc<ScanBus>) -> Self {
        ProjectsScanner { bus }
    }
}

#[async_trait]
impl Scanner for ProjectsScanner {
    fn id(&self) -> ScannerId {
        ScannerId::Projects
    }

    async fn scan(&self, ctx: ScanCtx) -> anyhow::Result<()> {
        run(&ctx, &self.bus, Axis::Projects, PROJECT_DEPS).await
    }
}

/// The App Storage axis scanner: one row per app/formula/tool owner.
pub struct AppStorageScanner {
    bus: Arc<ScanBus>,
}

impl AppStorageScanner {
    pub fn new(bus: Arc<ScanBus>) -> Self {
        AppStorageScanner { bus }
    }
}

#[async_trait]
impl Scanner for AppStorageScanner {
    fn id(&self) -> ScannerId {
        ScannerId::AppStorage
    }

    async fn scan(&self, ctx: ScanCtx) -> anyhow::Result<()> {
        run(&ctx, &self.bus, Axis::AppStorage, APP_STORAGE_DEPS).await
    }
}

/// Shared body for both axis scanners: wait on dependencies, build the
/// `ResolveEnv`, discover owners, resolve claims, account for them, emit one
/// Finding per owner plus the three bucket rows, then publish the
/// `FootprintSet` itself as a `ScanEvent::Footprints`.
async fn run(
    ctx: &ScanCtx,
    bus: &Arc<ScanBus>,
    axis: Axis,
    deps: &'static [ScannerId],
) -> anyhow::Result<()> {
    let snapshots = bus.wait_for(deps, ctx.gen, &ctx.token).await;
    let missing_deps: Vec<ScannerId> = deps
        .iter()
        .copied()
        .filter(|d| !snapshots.contains_key(d))
        .collect();
    // Everything below is synchronous CPU + small-file I/O over the
    // snapshots (lockfile parsing, plist reads, `lsof`), so it runs off the
    // async runtime. The snapshots are moved in; the ctx handles are Arcs.
    let (paths, config, runner, token) = (
        ctx.paths.clone(),
        ctx.config.clone(),
        ctx.runner.clone(),
        ctx.token.clone(),
    );
    let gen = ctx.gen;
    let (set, installed) = tokio::task::spawn_blocking(
        move || -> anyhow::Result<(FootprintSet, Option<apps::orphans::InstalledContext>)> {
            let _materialization =
                crate::scan::walk::listing::MaterializationGuard::enter().map_err(|error| {
                    anyhow::anyhow!(
                        "attribution filesystem pass unavailable: no-materialization policy failed: {error}"
                    )
                })?;
            let trees: Vec<Arc<crate::scan::walk::DirTree>> = snapshots
                .values()
                .flat_map(|s| s.dir_trees.iter().cloned())
                .collect();
            let env = ResolveEnv::new(&paths, &config, &trees, &snapshots, runner.as_ref())
                .with_token(token);
            Ok(resolve_axis(axis, &env))
        },
    )
    .await??;
    // `resolve_axis`'s resolve pass has no way to know this scan's
    // generation or which dependency sections came back missing — both are
    // only known here, before the pass even starts. Reconstructed rather
    // than assigned in place, so there is exactly one place that ever sets
    // them, not a mutation bolted on after the fact.
    let set = FootprintSet {
        gen,
        missing_deps,
        ..set
    };

    emit_set(ctx, &set).await;
    // Orphaned app data rows are emitted only when every App Storage
    // dependency reported (`missing_deps` is empty): without Apps/Brew/Tools/
    // Disk, "no owner" means nothing.
    if axis == Axis::AppStorage && set.missing_deps.is_empty() {
        if let Some(installed) = installed {
            let orphans = apps::orphans::detect(
                &set.unattributed,
                &installed,
                &ctx.paths,
                ctx.runner.clone(),
                &ctx.token,
                crate::scan::usage::ORPHAN_IDLE,
            )
            .await;
            for f in orphans {
                ctx.emit(f).await;
            }
        }
    }
    let _ = ctx
        .tx
        .send(ScanEvent::Footprints {
            scanner: ctx.current,
            gen: ctx.gen,
            set: Arc::new(set),
        })
        .await;
    Ok(())
}

/// One axis's whole resolve pass: discover owners, collect every claim
/// (per-owner resolvers plus the once-per-scan ecosystem/baseline pass),
/// account for them, then attach the non-byte facts (worktrees, live
/// processes, listening ports) that accounting doesn't model.
fn resolve_axis(
    axis: Axis,
    env: &ResolveEnv<'_>,
) -> (FootprintSet, Option<apps::orphans::InstalledContext>) {
    match axis {
        Axis::Projects => {
            let index = projects::discovery::discover(env);
            let owners: Vec<Owner> = index.projects().iter().map(project_owner).collect();
            let mut claims: Vec<Claim> = {
                use rayon::prelude::*;
                crate::scan::walk::aux_walk_pool().install(|| {
                    index
                        .projects()
                        .par_iter()
                        .flat_map(|p| projects::resolvers::all(p, env))
                        .collect()
                })
            };
            claims.extend(projects::resolvers::all_baseline(env, &index));
            let mut set = accounting::account(claims, &owners, env, axis);
            let proc_snapshot = projects::resolvers::ProcessSnapshot::capture(env);
            let mut by_key: std::collections::HashMap<String, usize> = set
                .footprints
                .iter()
                .enumerate()
                .map(|(idx, fp)| (fp.owner.key.clone(), idx))
                .collect();
            for project in index.projects() {
                let key = project_owner(project).key;
                let Some(&idx) = by_key.get(&key) else {
                    continue;
                };
                let fp = &mut set.footprints[idx];
                fp.worktrees = project.worktrees.clone();
                let (processes, ports) = proc_snapshot.for_project(project);
                fp.processes = processes;
                fp.ports = ports;
            }
            let _ = &mut by_key;
            (set, None)
        }
        Axis::AppStorage => {
            let (owners, claims, installed) = apps::resolve_with_installed(env);
            (
                accounting::account(claims, &owners, env, axis),
                Some(installed),
            )
        }
    }
}

/// A project's owner identity: keyed by its root path (what every project
/// resolver uses as the claim owner), named after the directory.
fn project_owner(project: &projects::Project) -> Owner {
    Owner {
        key: project.root.to_string_lossy().into_owned(),
        kind: OwnerKind::Project,
        name: project.name.clone(),
        path: Some(project.root.clone()),
    }
}

/// Turn a `FootprintSet` into its Finding representations: one per owner
/// (`Project`/`AppOwner`) plus the three synthetic bucket rows (baseline,
/// unattributed, coverage).
async fn emit_set(ctx: &ScanCtx, set: &FootprintSet) {
    for fp in &set.footprints {
        ctx.emit(footprint_finding(set.axis, fp)).await;
    }
    for f in bucket_findings(set) {
        ctx.emit(f).await;
    }
}

/// One `Footprint`'s Finding representation. `pub(crate)` so `fake.rs` can
/// build its fixtures from the exact same code path as the real emitter —
/// the fake `Footprints` event and the fake `Project`/`AppOwner` findings
/// must carry identical ids.
pub(crate) fn footprint_finding(axis: Axis, fp: &Footprint) -> Finding {
    let kind = axis.finding_kind();
    let by_kind: Vec<serde_json::Value> = fp
        .groups
        .iter()
        .map(|g| json!({"kind": g.kind.label(), "bytes": g.bytes}))
        .collect();
    let top_tier = fp
        .groups
        .iter()
        .flat_map(|g| &g.entries)
        .map(|e| e.tier)
        .min()
        .map(|t| t.label());
    // No `owner_key` (Swift sorts Name by title, not this) and no `group`
    // (this axis is a `ViewKind::Table`, never grouped — see
    // `present::attribution_owner_detail`'s doc for the detail-pane side of
    // this; Swift stops reading `Finding.group` for these two kinds too).
    let mut finding = Finding::new(kind, &fp.owner.key, fp.owner.name.clone())
        .size(fp.exclusive + fp.shared)
        .meta(json!({
            "owner_kind": fp.owner.kind.label(),
            "exclusive": fp.exclusive,
            "shared": fp.shared,
            "reach": fp.reach,
            "baseline_share": fp.baseline_share,
            "by_kind": by_kind,
            "worktrees": fp.worktrees.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "process_count": fp.processes.len(),
            "ports": fp.ports,
            "top_tier": top_tier,
            "clone_note": fp.clone_note,
        }));
    if let Some(path) = &fp.owner.path {
        finding = finding.path(path.clone());
    }
    finding
}

/// The three synthetic bucket rows (baseline, unattributed, coverage) for
/// one `FootprintSet`. `pub(crate)` for the same reason as
/// `footprint_finding` — `fake.rs` reuses it verbatim.
pub(crate) fn bucket_findings(set: &FootprintSet) -> [Finding; 3] {
    let kind = set.axis.bucket_kind();
    let prefix = set.axis.scanner().slug();

    let baseline = Finding::new(kind, &format!("{prefix}:baseline"), "Baseline")
        .detail(
            "Ecosystem-wide resources shared by every project/app of that \
             kind — never counted in anyone's exclusive total.",
        )
        .size(entries_total(&set.baseline))
        .meta(json!({ "entry_count": set.baseline.len(), "group": "Coverage" }));

    let unattributed = Finding::new(kind, &format!("{prefix}:unattributed"), "Unattributed")
        .detail("Disk usage this axis could not link to an owner.")
        .size(entries_total(&set.unattributed))
        .meta(json!({ "entry_count": set.unattributed.len(), "group": "Coverage" }));

    let coverage = Finding::new(kind, &format!("{prefix}:coverage"), "Coverage")
        .detail("How much of the disk this axis accounts for.")
        .meta(json!({
            "disk_total": set.disk_total,
            "attributed_total": set.attributed_total,
            "missing_deps": set.missing_deps.iter().map(|d| d.slug()).collect::<Vec<_>>(),
            "group": "Coverage",
        }));

    [baseline, unattributed, coverage]
}

fn entries_total(entries: &[FootprintEntry]) -> u64 {
    entries.iter().map(|e| e.bytes).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deps_of_only_the_two_attribution_scanners_are_non_empty() {
        for id in ScannerId::ALL {
            match id {
                ScannerId::Projects => assert_eq!(deps_of(*id), PROJECT_DEPS),
                ScannerId::AppStorage => assert_eq!(deps_of(*id), APP_STORAGE_DEPS),
                _ => assert!(deps_of(*id).is_empty(), "{id:?} should have no deps"),
            }
        }
    }

    #[tokio::test]
    async fn missing_dependency_emits_no_orphan_rows() {
        use crate::config::{Config, Paths};
        use crate::model::FindingKind;
        use crate::runner::MockCommandRunner;
        use crate::scan::walk::DirNode;
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        let tmp = tempfile::tempdir().unwrap();
        let orphan_dir = tmp.path().join("Library/Caches/com.example.orphan");
        std::fs::create_dir_all(&orphan_dir).unwrap();
        std::fs::write(orphan_dir.join("data"), vec![1u8; 4096]).unwrap();

        let root_node = DirNode {
            name: tmp.path().to_string_lossy().into(),
            alloc: 4096,
            apparent: 4096,
            files: 1,
            dirs: 3,
            children: vec![DirNode {
                name: "Library".into(),
                alloc: 4096,
                apparent: 4096,
                files: 1,
                dirs: 2,
                children: vec![DirNode {
                    name: "Caches".into(),
                    alloc: 4096,
                    apparent: 4096,
                    files: 1,
                    dirs: 1,
                    children: vec![DirNode {
                        name: "com.example.orphan".into(),
                        alloc: 4096,
                        apparent: 4096,
                        files: 1,
                        dirs: 0,
                        ..DirNode::default()
                    }]
                    .into_boxed_slice(),
                    ..DirNode::default()
                }]
                .into_boxed_slice(),
                ..DirNode::default()
            }]
            .into_boxed_slice(),
            ..DirNode::default()
        };
        let tree = testutil::tree_fixture(tmp.path(), &root_node);

        // Register Fs, Brew, Tools as finished, but omit Apps so `missing_deps`
        // contains `ScannerId::Apps`.
        let bus = ScanBus::new();
        let tok = CancellationToken::new();
        bus.begin(
            1,
            &[
                (ScannerId::Fs, tok.clone()),
                (ScannerId::Brew, tok.clone()),
                (ScannerId::Tools, tok.clone()),
            ],
        );
        bus.observe(&ScanEvent::DirTree {
            scanner: ScannerId::Fs,
            gen: 1,
            tree,
        });
        for dep in [ScannerId::Fs, ScannerId::Brew, ScannerId::Tools] {
            bus.observe(&ScanEvent::Finished {
                scanner: dep,
                gen: 1,
                duration: Duration::from_millis(1),
            });
        }

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let ctx = ScanCtx {
            tx,
            token: CancellationToken::new(),
            gen: 1,
            config: Arc::new(Config::default()),
            paths: Arc::new(Paths::from_home(tmp.path())),
            runner: Arc::new(MockCommandRunner::new()),
            current: ScannerId::AppStorage,
            repo_tx: None,
            repo_rx: None,
            fs_discovery_only: false,
        };

        AppStorageScanner::new(bus).scan(ctx).await.unwrap();

        let mut orphan_count = 0;
        let mut saw_missing_apps = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanEvent::Finding { finding, .. }
                    if finding.kind == FindingKind::OrphanedAppData =>
                {
                    orphan_count += 1;
                }
                ScanEvent::Footprints { set, .. } => {
                    saw_missing_apps = set.missing_deps.contains(&ScannerId::Apps);
                }
                _ => {}
            }
        }
        assert!(saw_missing_apps, "expected Apps in missing_deps");
        assert_eq!(
            orphan_count, 0,
            "missing dependency must emit no OrphanedAppData rows"
        );
    }

    #[tokio::test]
    async fn failed_apps_inventory_keeps_orphan_rows_review_only() {
        use crate::config::{Config, Paths};
        use crate::model::{FindingKind, RemedyCommand, Severity};
        use crate::runner::MockCommandRunner;
        use crate::scan::usage;
        use crate::scan::walk::DirNode;
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        let tmp = tempfile::tempdir().unwrap();
        let orphan_dir = tmp.path().join("Library/Caches/com.example.unindexed");
        std::fs::create_dir_all(&orphan_dir).unwrap();
        std::fs::write(orphan_dir.join("data"), vec![1u8; 4096]).unwrap();

        let root_node = DirNode {
            name: tmp.path().to_string_lossy().into(),
            alloc: 4096,
            apparent: 4096,
            files: 1,
            dirs: 3,
            children: vec![DirNode {
                name: "Library".into(),
                alloc: 4096,
                apparent: 4096,
                files: 1,
                dirs: 2,
                children: vec![DirNode {
                    name: "Caches".into(),
                    alloc: 4096,
                    apparent: 4096,
                    files: 1,
                    dirs: 1,
                    children: vec![DirNode {
                        name: "com.example.unindexed".into(),
                        alloc: 4096,
                        apparent: 4096,
                        files: 1,
                        dirs: 0,
                        ..DirNode::default()
                    }]
                    .into_boxed_slice(),
                    ..DirNode::default()
                }]
                .into_boxed_slice(),
                ..DirNode::default()
            }]
            .into_boxed_slice(),
            ..DirNode::default()
        };
        let tree = testutil::tree_fixture(tmp.path(), &root_node);

        let bus = ScanBus::new();
        let tok = CancellationToken::new();
        bus.begin(
            1,
            &[
                (ScannerId::Fs, tok.clone()),
                (ScannerId::Apps, tok.clone()),
                (ScannerId::Brew, tok.clone()),
                (ScannerId::Tools, tok.clone()),
            ],
        );
        bus.observe(&ScanEvent::DirTree {
            scanner: ScannerId::Fs,
            gen: 1,
            tree,
        });
        // Simulate AppsScanner returning Ok after system_profiler failure.
        let app_err = Finding::new(
            FindingKind::App,
            "system_profiler-error",
            "system_profiler failed",
        )
        .detail("boom")
        .severity(Severity::Attention);
        bus.observe(&ScanEvent::Finding {
            scanner: ScannerId::Apps,
            gen: 1,
            finding: Box::new(app_err),
        });
        for dep in [
            ScannerId::Fs,
            ScannerId::Apps,
            ScannerId::Brew,
            ScannerId::Tools,
        ] {
            bus.observe(&ScanEvent::Finished {
                scanner: dep,
                gen: 1,
                duration: Duration::from_millis(1),
            });
        }

        let lsof_args = usage::lsof_args(usage::current_uid());
        let lsof_refs: Vec<&str> = lsof_args.iter().map(String::as_str).collect();
        let finder_q = usage::spotlight_query("com.apple.finder");
        let app_q = usage::spotlight_query("com.example.unindexed");
        let mock = MockCommandRunner::new()
            .on("lsof", &lsof_refs, "p1\nf0\nn/dev/null\n")
            .on(
                "mdfind",
                &[&finder_q],
                "/System/Library/CoreServices/Finder.app\n",
            )
            .on("mdfind", &[&app_q], "");

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let ctx = ScanCtx {
            tx,
            token: CancellationToken::new(),
            gen: 1,
            config: Arc::new(Config::default()),
            paths: Arc::new(Paths::from_home(tmp.path())),
            runner: Arc::new(mock),
            current: ScannerId::AppStorage,
            repo_tx: None,
            repo_rx: None,
            fs_discovery_only: false,
        };

        AppStorageScanner::new(bus).scan(ctx).await.unwrap();

        let mut orphans = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ScanEvent::Finding { finding, .. } = ev {
                if finding.kind == FindingKind::OrphanedAppData {
                    orphans.push(*finding);
                }
            }
        }
        let target = orphans
            .iter()
            .find(|f| f.meta_str("bundle_id") == Some("com.example.unindexed"))
            .unwrap_or_else(|| panic!("expected com.example.unindexed orphan row in {orphans:?}"));
        assert_eq!(target.severity, Severity::Info);
        assert!(target
            .remedies
            .iter()
            .all(|r| !matches!(r.command, RemedyCommand::Trash { .. })));
        let reason = target.meta_str("review_reason").unwrap_or("");
        assert!(
            reason.contains("inventory") || reason.contains("system_profiler"),
            "expected inventory error reason, got: {reason:?}"
        );
    }
}
