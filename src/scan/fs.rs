//! FsScanner — the single-pass filesystem index (lane S2).
//!
//! One `walk::walk` over the configured roots (getattrlistbulk listing,
//! rayon recursion) builds a bounded-memory directory tree and feeds *many*
//! cheap detectors on the way: build-artifact dirs (each gated on a project
//! marker), `.git` roots (piped to GitScanner), data-library packages, large
//! loose files. Artifact hits are emitted immediately with `size_bytes: None`
//! and re-emitted (same canonical key ⇒ same `FindingId`) the moment their
//! subtree is rolled up. Disk categories and the fixed cache/backup targets
//! are read off the finished tree, so they are exact, and the tree itself is
//! published as `ScanEvent::DirTree` for drill-down views.
//!
//! Concurrency contract (spec §1): the sync walk runs inside
//! `spawn_blocking`; rayon threads bridge back with cancellation-aware sends for
//! events and a non-blocking `send` on the bounded repo pipe (see
//! `scan::pipe` for why it must never block). The
//! visitor (and with it `repo_tx`) is dropped the instant the walk finishes
//! so GitScanner's channel closes before the post-walk derivations.

use std::collections::{HashMap, HashSet};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::json;

#[cfg(test)]
use crate::inventory::MemoryBudget;
use crate::inventory::Reservation;
use crate::model::{Finding, FindingKind, Remedy, RemedyCommand, ScanEvent, ScannerId, Severity};
use crate::scan::pipe::{RepoDiscovery, RepoSender};
use crate::scan::sizing::du_blocks_shared;
use crate::scan::walk::{
    self, DirAction, DirNode, DirTree, Entry, Flags, Kind, Visitor, WalkOptions, WalkStats,
};
use crate::scan::{ScanCtx, Scanner};

#[derive(Default)]
pub struct FsScanner;

/// Project markers that justify treating a generic `build`/`dist` dir as an
/// artifact (rather than a hand-authored source directory).
const PROJECT_MARKERS: &[&str] = &[
    "package.json",
    "Cargo.toml",
    "pyproject.toml",
    "setup.py",
    "go.mod",
    "CMakeLists.txt",
    "Makefile",
    "pom.xml",
    "build.gradle",
];

/// How often the walk reports its live counters.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
/// The "Largest files" group: this many, regardless of the threshold.
const LARGEST_FILES: usize = 25;
/// An artifact directory awaiting its rolled-up size.
struct Hit {
    label: String,
    last_used: Option<SystemTime>,
    stale: bool,
    ctx: ArtifactCtx,
}

/// What we know about an artifact beyond its path: which marker justified
/// it, the git worktree it lives in, and (pnpm) the store it shares files
/// with.
#[derive(Clone, Debug, Default, PartialEq)]
struct ArtifactCtx {
    marker: Option<String>,
    /// `(main repo root, worktree name)` when the enclosing repo is a linked
    /// worktree (`.git` is a file pointing into `<main>/.git/worktrees/<name>`).
    worktree: Option<(PathBuf, String)>,
    /// Nearest enclosing repository root (worktree or main).
    repo_root: Option<PathBuf>,
    /// pnpm-linked `node_modules`: the store dir from `.modules.yaml`.
    pnpm_store: Option<PathBuf>,
    pnpm_import_method: Option<String>,
}

/// Inspect an artifact's surroundings (cheap: a few `exists`/reads).
fn artifact_ctx(name: &str, path: &Path, siblings: &[Entry]) -> ArtifactCtx {
    let sibling = |file: &str| has_sibling(siblings, file);
    let inside = |file: &str| path.join(file).exists();
    let marker = match name {
        "target" if sibling("Cargo.toml") => Some("Cargo.toml".to_string()),
        "target" if inside(".rustc_info.json") => Some("target/.rustc_info.json".to_string()),
        "target" if inside("CACHEDIR.TAG") => Some("target/CACHEDIR.TAG".to_string()),
        "node_modules" => Some("package.json".to_string()),
        _ => None,
    };
    let (repo_root, worktree) = enclosing_repo(path);
    let (pnpm_store, pnpm_import_method) = if name == "node_modules" && path.join(".pnpm").is_dir()
    {
        let scalars = crate::scan::read_head(&path.join(".modules.yaml"), 64 * 1024)
            .map(|t| crate::scan::global_tools::flatyaml::top_level_scalars(&t))
            .unwrap_or_default();
        (
            Some(
                scalars
                    .get("storeDir")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("(pnpm store)")),
            ),
            scalars
                .get("packageImportMethod")
                .cloned()
                .or(Some("auto (clone/hardlink)".into())),
        )
    } else {
        (None, None)
    };
    ArtifactCtx {
        marker,
        worktree,
        repo_root,
        pnpm_store,
        pnpm_import_method,
    }
}

/// Is there a non-directory entry called `file` in this listing?
fn has_sibling(siblings: &[Entry], file: &str) -> bool {
    siblings
        .iter()
        .any(|e| e.kind != Kind::Dir && e.name == file)
}

/// Walk up from `path` to the nearest `.git`; a `.git` *file* names a linked
/// worktree (`gitdir: <main>/.git/worktrees/<name>`).
fn enclosing_repo(path: &Path) -> (Option<PathBuf>, Option<(PathBuf, String)>) {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        let git = dir.join(".git");
        if git.is_dir() {
            return (Some(dir.to_path_buf()), None);
        }
        if git.is_file() {
            let worktree = crate::scan::read_head(&git, 64 * 1024).and_then(|t| {
                let gitdir = t.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
                let gitdir = if Path::new(gitdir).is_absolute() {
                    PathBuf::from(gitdir)
                } else {
                    dir.join(gitdir)
                };
                let s = gitdir.to_string_lossy();
                let idx = s.find("/.git/worktrees/")?;
                let main = PathBuf::from(&s[..idx]);
                let name = s[idx + "/.git/worktrees/".len()..]
                    .trim_end_matches('/')
                    .to_string();
                Some((main, name))
            });
            return (Some(dir.to_path_buf()), worktree);
        }
        cur = dir.parent();
    }
    (None, None)
}

/// Private walk flags: what kind of subtree we are inside. Below any of
/// these no artifact, package or repository classification happens.
const IN_LIBRARY: Flags = Flags(1 << 8);
const IN_PACKAGE: Flags = Flags(1 << 9);
const IN_GIT: Flags = Flags(1 << 10);
const IN_ARTIFACT: Flags = Flags(1 << 11);
const IN_TRASH: Flags = Flags(1 << 12);
/// Outside the user's own trees — `/System`, `/Applications`, `/Library`,
/// `/private`, other accounts — sized for the categories and the Folders
/// browser, never mined: Homebrew's taps are git repositories and system
/// frameworks contain `node_modules`, none of which are the user's to clean.
const IN_SYSTEM: Flags = Flags(1 << 13);
/// Inside a tree that is the user's: the home directory, or any configured
/// root that is not an ancestor of it. Classification happens only here.
const IN_USER: Flags = Flags(1 << 14);
const CLASSIFIED: Flags =
    Flags(IN_LIBRARY.0 | IN_PACKAGE.0 | IN_GIT.0 | IN_ARTIFACT.0 | IN_TRASH.0 | IN_SYSTEM.0);

/// The flags a walk root's children start with: `NONE` while the walk is
/// still above the home directory (`/`, `/Users`), so the visitor can sort
/// its children into user and system trees; `IN_USER` for the home
/// directory itself, anything beneath it, and unrelated roots the user chose.
fn root_flags(root: &Path, home: &Path) -> Flags {
    if home.starts_with(root) && root != home {
        Flags::NONE
    } else {
        IN_USER
    }
}

/// The walk's per-directory classifier. Shared by every rayon worker; the
/// last clone to drop releases `repo_tx` and closes the fs→git pipe.
struct FsVisitor {
    tx: tokio::sync::mpsc::Sender<ScanEvent>,
    runtime: tokio::runtime::Handle,
    gen: u64,
    token: tokio_util::sync::CancellationToken,
    config: Arc<crate::config::Config>,
    repo_tx: Option<RepoSender>,
    home: PathBuf,
    /// `~/Library` — sized into the tree, never classified.
    library: PathBuf,
    stale_after_days: u64,
    /// git-only scan: feed `repo_tx`, emit only discovery coverage.
    discovery_only: bool,
    /// Artifacts found so far, awaiting their rolled-up size.
    hits: Mutex<HashMap<PathBuf, Hit>>,
    /// Data-library packages found so far (path → label).
    packages: Mutex<HashMap<PathBuf, &'static str>>,
    memory: Mutex<Reservation>,
    resource_limited: std::sync::atomic::AtomicBool,
}

struct DetectedPaths {
    artifacts: Vec<(PathBuf, Hit)>,
    packages: HashMap<PathBuf, &'static str>,
    _memory: Reservation,
}

async fn deliver_event(
    tx: &tokio::sync::mpsc::Sender<ScanEvent>,
    token: &tokio_util::sync::CancellationToken,
    event: ScanEvent,
) -> bool {
    tokio::select! {
        biased;
        _ = token.cancelled() => false,
        result = tx.send(event) => result.is_ok(),
    }
}

impl FsVisitor {
    fn reserve_detection(&self, path: &Path) -> bool {
        if self
            .memory
            .lock()
            .unwrap()
            .grow(4096 + path.as_os_str().len() * 8)
            .is_ok()
        {
            true
        } else {
            self.resource_limited
                .store(true, std::sync::atomic::Ordering::Relaxed);
            false
        }
    }

    fn send_repo(&self, root: PathBuf, git_dir_size: Option<u64>) {
        if let Some(tx) = self.repo_tx.as_ref() {
            if tx.send(RepoDiscovery { root, git_dir_size }).is_err() && !self.token.is_cancelled()
            {
                self.resource_limited
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    fn emit(&self, f: Finding) {
        let _ = self.runtime.block_on(deliver_event(
            &self.tx,
            &self.token,
            ScanEvent::Finding {
                scanner: ScannerId::Fs,
                gen: self.gen,
                finding: Box::new(f),
            },
        ));
    }
}

impl Visitor for FsVisitor {
    fn inventory_publisher(&self, root: &Path) -> Option<walk::InventoryPublisher> {
        if self.discovery_only {
            return None;
        }
        let tx = self.tx.clone();
        let token = self.token.clone();
        let gen = self.gen;
        let root = root.to_path_buf();
        let started = Instant::now();
        Some(Arc::new(move |inventory| {
            if token.is_cancelled() {
                return;
            }
            let Ok(node) = inventory.bounded_copy(2048) else {
                return;
            };
            let tree = Arc::new(DirTree {
                root: root.clone(),
                files: node.files,
                entries: None,
                externally_linked: None,
                dirs: node.dirs,
                bytes: node.alloc,
                errors: node.errors,
                node,
                top_files: Vec::new(),
                complete: false,
                coverage: walk::WalkCoverage::default(),
                memory: None,
                scanned_at: SystemTime::now(),
                elapsed: started.elapsed(),
            });
            let _ = tx.try_send(ScanEvent::DirTree {
                scanner: ScannerId::Fs,
                gen,
                tree,
            });
        }))
    }
    fn on_child_dir(
        &self,
        parent: &Path,
        child: &Entry,
        siblings: &[Entry],
        flags: Flags,
    ) -> DirAction {
        let Some(name) = child.name.to_str() else {
            return DirAction::Descend(flags);
        };
        // Inside a classified subtree nothing below is a project of ours.
        if flags.0 & CLASSIFIED.0 != 0 {
            return DirAction::Descend(flags);
        }
        let path = parent.join(name);
        // Above the home directory (a whole-disk walk): the home directory
        // is the user's tree, its ancestors (`/Users`) are transit, and every
        // other branch is the system's.
        if !flags.contains(IN_USER) {
            if path == self.home {
                return DirAction::Descend(flags | IN_USER);
            }
            if self.home.starts_with(&path) {
                return DirAction::Descend(flags | Flags::NOT_LOOSE);
            }
            return if self.discovery_only {
                DirAction::Skip
            } else {
                DirAction::Descend(flags | IN_SYSTEM | Flags::NOT_LOOSE)
            };
        }
        // ~/Library is measured (categories live there) but never mined for
        // artifacts or repositories.
        if path == self.library {
            return if self.discovery_only {
                DirAction::Skip
            } else {
                DirAction::Descend(flags | IN_LIBRARY | Flags::NOT_LOOSE)
            };
        }
        // Trash is already slated for deletion: measure it, report nothing
        // in it, pipe none of its repos to GitScanner.
        if name == ".Trash" {
            return if self.discovery_only {
                DirAction::Skip
            } else {
                DirAction::Descend(flags | IN_TRASH | Flags::NOT_LOOSE | Flags::NO_TOP)
            };
        }
        // A repository root — feed GitScanner. Its internals count toward
        // sizes (packfiles are real bytes) but are never loose large files.
        // In full walks we defer the `RepoDiscovery` send to `on_dir_done` so
        // it carries `.git`'s exact allocated size and GitScanner avoids a
        // duplicate walk; in discovery-only mode `.git` is skipped so we send
        // immediately.
        if name == ".git" {
            if self.discovery_only {
                self.send_repo(parent.to_path_buf(), None);
                return DirAction::Skip;
            }
            return DirAction::Descend(flags | IN_GIT | Flags::NOT_LOOSE);
        }
        // A macOS package (app, project, Photos/Music library, VM bundle) is
        // opaque: nothing inside it is a loose file or a project of its own.
        // Data libraries are surfaced as one large item once sized.
        if let Some(ext) = package_extension(name) {
            if self.discovery_only {
                return DirAction::Skip;
            }
            if let Some(label) = data_library_label(ext) {
                if self.reserve_detection(&path) {
                    self.packages.lock().unwrap().insert(path, label);
                }
            }
            return DirAction::Descend(flags | IN_PACKAGE | Flags::NOT_LOOSE | Flags::NO_TOP);
        }
        // Installed commands, npm itself included, not a project's build output.
        if is_global_packages(name, parent, siblings, &self.home) {
            return DirAction::Descend(flags | IN_PACKAGE);
        }
        if is_artifact(name, &path, siblings, &self.config) {
            if self.discovery_only {
                return DirAction::Skip;
            }
            if !self.reserve_detection(&path) {
                return DirAction::Descend(flags | IN_ARTIFACT | Flags::NOT_LOOSE | Flags::NO_TOP);
            }
            let last_used = siblings_max_mtime(siblings);
            let stale = is_stale(last_used, self.stale_after_days);
            let ctx = artifact_ctx(name, &path, siblings);
            self.emit(artifact_finding(
                &path, name, last_used, stale, None, &ctx, None,
            ));
            self.hits.lock().unwrap().insert(
                path,
                Hit {
                    label: name.to_string(),
                    last_used,
                    stale,
                    ctx,
                },
            );
            return DirAction::Descend(flags | IN_ARTIFACT | Flags::NOT_LOOSE | Flags::NO_TOP);
        }
        DirAction::Descend(flags)
    }

    fn on_dir_done(&self, dir: &Path, node: &DirNode, flags: Flags) {
        if self.token.is_cancelled() {
            return;
        }
        if flags.contains(IN_GIT)
            && !self.discovery_only
            && dir.file_name().is_some_and(|n| n == ".git")
            && dir
                .parent()
                .is_some_and(|p| !p.components().any(|c| c.as_os_str() == ".git"))
        {
            if let Some(repo_root) = dir.parent() {
                let git_dir_size =
                    (node.errors == 0 && node.partial_flags == 0).then_some(node.alloc);
                self.send_repo(repo_root.to_path_buf(), git_dir_size);
            }
        }
        // pnpm-linked node_modules are re-measured after the walk (per-tree
        // hard-link accounting); everything else streams out right here.
        let hit = self.hits.lock().unwrap();
        if let Some(h) = hit.get(dir) {
            if h.ctx.pnpm_store.is_none() {
                self.emit(artifact_finding(
                    dir,
                    &h.label,
                    h.last_used,
                    h.stale,
                    None,
                    &h.ctx,
                    None,
                ));
            }
        }
    }
}

#[async_trait]
impl Scanner for FsScanner {
    fn id(&self) -> ScannerId {
        ScannerId::Fs
    }

    async fn scan(&self, ctx: ScanCtx) -> anyhow::Result<()> {
        // A fixture home must not pull in this Mac's real temp folders.
        let fixture_home = cfg!(test) || std::env::var_os("MACAUDIT_HOME").is_some();
        let temp_roots = if fixture_home {
            Vec::new()
        } else {
            crate::scan::scratch::default_temp_roots()
        };
        self.scan_with_temp_roots(ctx, &temp_roots, crate::scan::usage::SCRATCH_IDLE)
            .await
    }
}

impl FsScanner {
    async fn scan_with_temp_roots(
        &self,
        mut ctx: ScanCtx,
        temp_roots: &[PathBuf],
        scratch_idle: Duration,
    ) -> anyhow::Result<()> {
        // Resolve roots (tilde-expanded) or fall back to the home dir.
        let roots: Vec<PathBuf> = if ctx.config.scan.roots.is_empty() {
            vec![ctx.paths.home.clone()]
        } else {
            ctx.config
                .scan
                .roots
                .iter()
                .map(|r| ctx.paths.expand(r))
                .collect()
        };
        anyhow::ensure!(
            roots.len() == 1,
            "disk exploration requires exactly one root"
        );
        let ignore_paths: Vec<PathBuf> = ctx
            .config
            .scan
            .ignore
            .iter()
            .map(|p| ctx.paths.expand(p))
            .collect();

        let tx = ctx.tx.clone();
        let token = ctx.token.clone();
        let gen = ctx.gen;
        let paths = ctx.paths.clone();
        let config = ctx.config.clone();
        let discovery_only = ctx.fs_discovery_only;

        let scratch_roots = if discovery_only {
            Vec::new()
        } else {
            crate::scan::scratch::select_temp_roots(&roots, &paths.home, temp_roots)
        };
        let runner = ctx.runner.clone();

        // The engine handed us `repo_tx` inside the ctx; TAKE it (not clone) so
        // the only surviving sender lives in the visitor. Otherwise a leftover
        // sender in `ctx` keeps the fs→git pipe open through the post-walk
        // work, delaying GitScanner's completion until this scan returns.
        let repo_tx = ctx.repo_tx.take();

        let visitor = Arc::new(FsVisitor {
            tx: tx.clone(),
            runtime: tokio::runtime::Handle::current(),
            gen,
            token: token.clone(),
            config: config.clone(),
            repo_tx,
            home: paths.home.clone(),
            library: paths.home.join("Library"),
            stale_after_days: config.behavior.stale_after_days,
            discovery_only,
            hits: Mutex::new(HashMap::new()),
            packages: Mutex::new(HashMap::new()),
            memory: Mutex::new(
                paths
                    .size_cache
                    .memory_budget()
                    .reserve(0)
                    .expect("zero-byte reservation"),
            ),
            resource_limited: std::sync::atomic::AtomicBool::new(false),
        });
        let stats = Arc::new(WalkStats::default());

        // Live progress from the walk's counters, until the walk is done.
        let progress_stop = token.child_token();
        let progress = if discovery_only {
            None
        } else {
            Some(tokio::spawn(report_progress(
                tx.clone(),
                gen,
                stats.clone(),
                progress_stop.clone(),
                roots.first().cloned().unwrap_or_default(),
            )))
        };

        // The sync walk must run off the async runtime (spec §1).
        let walk_visitor = visitor.clone();
        let walk_stats = stats.clone();
        let walk_token = token.clone();
        let opts = WalkOptions {
            excludes: ignore_paths,
            same_device: true,
            deadline: None,
            max_entries: None,
            // Discovery-only reproduces the cheap git-root sweep: no tree, no
            // largest-file bookkeeping, and the visitor skips everything else.
            keep_tree: false,
            keep_inventory: !discovery_only,
            root_flags: Flags::NONE,
            top_n: if discovery_only { 0 } else { LARGEST_FILES * 4 },
            threshold: if discovery_only {
                None
            } else {
                Some(config.large_file_threshold_bytes())
            },
        };
        let mut results = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            for root in roots {
                if walk_token.is_cancelled() {
                    break;
                }
                let started = Instant::now();
                let opts = WalkOptions {
                    root_flags: root_flags(&root, &walk_visitor.home),
                    ..opts.clone()
                };
                let r = walk::walk(
                    &root,
                    opts,
                    walk_visitor.as_ref(),
                    Some(&walk_stats),
                    &|| walk_token.is_cancelled(),
                );
                out.push((root, r, started));
            }
            out
        })
        .await?;

        progress_stop.cancel();
        if let Some(p) = progress {
            let _ = p.await;
        }

        // The walk is over: hand the remaining state to the post-walk pass
        // and drop the visitor so `repo_tx` closes and GitScanner can finish.
        let detected = DetectedPaths {
            artifacts: std::mem::take(&mut *visitor.hits.lock().unwrap())
                .into_iter()
                .collect(),
            packages: std::mem::take(&mut *visitor.packages.lock().unwrap()),
            _memory: std::mem::replace(
                &mut *visitor.memory.lock().unwrap(),
                paths
                    .size_cache
                    .memory_budget()
                    .reserve(0)
                    .expect("zero-byte reservation"),
            ),
        };
        if visitor
            .resource_limited
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            for (_, result, _) in &mut results {
                result.complete = false;
                result.resource_limited = true;
                result.coverage.resource_limited = true;
            }
        }
        drop(visitor);

        if discovery_only {
            let mut coverage = walk::WalkCoverage::default();
            let mut complete = !results.is_empty();
            for (_, result, _) in &results {
                let observed = &result.coverage;
                coverage.unreadable = coverage.unreadable.saturating_add(observed.unreadable);
                coverage.excluded = coverage.excluded.saturating_add(observed.excluded);
                coverage.dataless = coverage.dataless.saturating_add(observed.dataless);
                coverage.aliases = coverage.aliases.saturating_add(observed.aliases);
                coverage.mounts = coverage.mounts.saturating_add(observed.mounts);
                coverage.cancelled |= observed.cancelled;
                coverage.resource_limited |= observed.resource_limited || result.resource_limited;
                coverage.summaries_truncated |= observed.summaries_truncated;
                coverage.deadline |= observed.deadline;
                coverage.entry_limit |= observed.entry_limit;
                complete &= result.complete && result.errors == 0 && !result.resource_limited;
            }
            coverage.cancelled |= token.is_cancelled();
            complete &= !coverage.cancelled && !coverage.resource_limited;
            let event = ScanEvent::Finding {
                scanner: ScannerId::Fs,
                gen,
                finding: Box::new(
                    Finding::new(
                        FindingKind::ToolCoverage,
                        "fs:host-discovery-coverage",
                        "Host filesystem discovery coverage",
                    )
                    .severity(Severity::Info)
                    .meta(json!({
                        "context": "audit_host",
                        "host_discovery": true,
                        "complete": complete,
                        "walk_coverage": coverage,
                    })),
                ),
            };
            if token.is_cancelled() {
                let _ = tx.try_send(event);
            } else {
                let _ = deliver_event(&tx, &token, event).await;
            }
            return Ok(());
        }

        if token.is_cancelled() {
            return Ok(());
        }

        let files: u64 = stats.files.load(std::sync::atomic::Ordering::Relaxed);
        let dirs: u64 = stats.dirs.load(std::sync::atomic::Ordering::Relaxed);
        let bytes: u64 = stats.bytes.load(std::sync::atomic::Ordering::Relaxed);
        let elapsed: Duration = results
            .iter()
            .map(|(_, _, s)| s.elapsed())
            .max()
            .unwrap_or_default();
        if !deliver_event(
            &tx,
            &token,
            ScanEvent::Progress {
                scanner: ScannerId::Fs,
                gen,
                msg: format!(
                    "Indexed {} files in {} folders ({}) in {:.1}s",
                    files,
                    dirs,
                    humansize::format_size(bytes, humansize::BINARY),
                    elapsed.as_secs_f64()
                ),
                done: files,
                total: None,
            },
        )
        .await
        {
            return Ok(());
        }

        let tx2 = tx.clone();
        let token2 = token.clone();
        let paths2 = paths.clone();
        let threshold = config.large_file_threshold_bytes();
        tokio::task::spawn_blocking(move || {
            derive_from_trees(&paths2, &tx2, gen, &token2, results, detected, threshold)
        })
        .await?;

        if !token.is_cancelled() && !scratch_roots.is_empty() {
            let scratch_started = Instant::now();
            let in_use = crate::scan::usage::capture_in_use(runner.as_ref(), &token)
                .await
                .map_err(|e| format!("could not check open files: {e:#}"));
            if !token.is_cancelled() {
                let scratch_token = token.clone();
                let scratch_findings = tokio::task::spawn_blocking(move || {
                    crate::scan::scratch::scan_roots_with_idle(
                        &scratch_roots,
                        &in_use,
                        scratch_idle,
                        &|| scratch_token.is_cancelled(),
                    )
                })
                .await?;
                tracing::debug!(
                    findings = scratch_findings.len(),
                    elapsed_ms = scratch_started.elapsed().as_millis() as u64,
                    "scratch temp folder scan finished"
                );
                for f in scratch_findings {
                    if !deliver_event(
                        &tx,
                        &token,
                        ScanEvent::Finding {
                            scanner: ScannerId::Fs,
                            gen,
                            finding: Box::new(f),
                        },
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Emit `Progress` from the live counters every `PROGRESS_INTERVAL`.
async fn report_progress(
    tx: tokio::sync::mpsc::Sender<ScanEvent>,
    gen: u64,
    stats: Arc<WalkStats>,
    stop: tokio_util::sync::CancellationToken,
    root: PathBuf,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let label = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(PROGRESS_INTERVAL) => {}
        }
        let files = stats.files.load(Relaxed);
        let msg = format!(
            "Indexing {label} — {} files, {} folders, {}",
            files,
            stats.dirs.load(Relaxed),
            humansize::format_size(stats.bytes.load(Relaxed), humansize::BINARY)
        );
        if !deliver_event(
            &tx,
            &stop,
            ScanEvent::Progress {
                scanner: ScannerId::Fs,
                gen,
                msg,
                done: files,
                total: None,
            },
        )
        .await
        {
            return;
        }
    }
}

/// Everything that reads off the finished trees: pnpm re-measurement, large
/// and largest files, the fixed cache/backup targets, the disk categories,
/// and finally the trees themselves.
fn derive_from_trees(
    paths: &crate::config::Paths,
    tx: &tokio::sync::mpsc::Sender<ScanEvent>,
    gen: u64,
    token: &tokio_util::sync::CancellationToken,
    results: Vec<(PathBuf, walk::WalkResult, Instant)>,
    detected: DetectedPaths,
    threshold: u64,
) {
    let runtime = tokio::runtime::Handle::current();
    let send = |f: Finding| {
        let _ = runtime.block_on(deliver_event(
            tx,
            token,
            ScanEvent::Finding {
                scanner: ScannerId::Fs,
                gen,
                finding: Box::new(f),
            },
        ));
    };
    let cancelled = || token.is_cancelled();

    let trees: Vec<Arc<DirTree>> = results
        .into_iter()
        .map(|(root, mut r, started)| {
            let mut threshold_files = std::mem::take(&mut r.threshold_files);
            let mut top_files = r.top_files.clone();
            let tree = Arc::new(DirTree::from_result(root, r, started));
            let _ = runtime.block_on(deliver_event(
                tx,
                token,
                ScanEvent::DirTree {
                    scanner: ScannerId::Fs,
                    gen,
                    tree: tree.clone(),
                },
            ));
            if cancelled() {
                return tree;
            }
            // Loose files over the threshold: Attention, trashable.
            threshold_files.sort_by_key(|f| std::cmp::Reverse(f.alloc));
            let over: HashSet<&Path> = threshold_files.iter().map(|f| f.path.as_path()).collect();
            for f in &threshold_files {
                if f.alloc > threshold {
                    send(large_file_finding(&f.path, f.alloc));
                }
            }
            // The largest files regardless of threshold: context only.
            top_files.retain(|f| !over.contains(f.path.as_path()));
            for (rank, f) in top_files.iter().take(LARGEST_FILES).enumerate() {
                send(largest_file_finding(&f.path, f.alloc, rank + 1));
            }
            tree
        })
        .collect();
    if cancelled() {
        return;
    }

    let mut pnpm_artifacts: Vec<(&PathBuf, &Hit)> = Vec::new();
    for (path, hit) in &detected.artifacts {
        if cancelled() {
            return;
        }
        if hit.ctx.pnpm_store.is_some() {
            pnpm_artifacts.push((path, hit));
        } else if let Some(node) = find_node(&trees, path) {
            let complete = find_complete_node(&trees, path).is_some();
            send(artifact_finding(
                path,
                &hit.label,
                hit.last_used,
                hit.stale,
                complete.then_some(node.alloc),
                &hit.ctx,
                None,
            ));
        }
    }
    if !pnpm_artifacts.is_empty() && !cancelled() {
        use rayon::prelude::*;
        let measured: Vec<_> = walk::filesystem_pool().install(|| {
            pnpm_artifacts
                .into_par_iter()
                .filter_map(|(path, hit)| {
                    if cancelled() {
                        return None;
                    }
                    let size = du_blocks_shared(path, &cancelled);
                    if cancelled() {
                        return None;
                    }
                    Some((path, hit, size))
                })
                .collect()
        });
        for (path, hit, size) in measured {
            if cancelled() {
                return;
            }
            send(artifact_finding(
                path,
                &hit.label,
                hit.last_used,
                hit.stale,
                size.complete.then_some(size.bytes),
                &hit.ctx,
                Some(size.externally_linked),
            ));
        }
    }

    for (path, label) in &detected.packages {
        if cancelled() {
            return;
        }
        if let Some(node) = find_node(&trees, path) {
            if node.alloc > threshold {
                let complete = find_complete_node(&trees, path).is_some();
                send(large_package_finding(
                    path,
                    label,
                    complete.then_some(node.alloc),
                ));
            }
        }
    }

    size_fixed_paths(paths, &send, &cancelled, &trees);
    size_disk_categories(paths, &send, &cancelled, &trees);
}

/// The node for `path` in whichever tree contains it.
fn find_node<'a>(
    trees: &'a [Arc<DirTree>],
    path: &Path,
) -> Option<crate::inventory::DirectoryRef<'a>> {
    trees
        .iter()
        .find(|t| path.starts_with(&t.root))
        .and_then(|t| t.node.find(&t.root, path))
}

/// The node for `path` only when its owning walk finished cleanly and this
/// specific subtree had no errors, exclusions, or dataless stubs.
fn find_complete_node<'a>(
    trees: &'a [Arc<DirTree>],
    path: &Path,
) -> Option<crate::inventory::DirectoryRef<'a>> {
    trees
        .iter()
        .find(|t| path.starts_with(&t.root))
        .and_then(|t| t.complete_node(path))
}

/// Why a category's folders can be unreadable — decides the coverage hint.
#[derive(Clone, Copy)]
enum Unreadable {
    /// TCC-protected user data (Mail, Messages, Safari…): Full Disk Access.
    FullDiskAccess,
    /// Root-owned system folders: nothing the user can grant.
    RootOnly,
}

struct DiskCategory {
    title: &'static str,
    /// Primary folder — the finding's key and path.
    rel: &'static str,
    /// Further folders summed into the same category.
    extra: &'static [&'static str],
    unreadable: Unreadable,
}

const fn home_category(title: &'static str, rel: &'static str) -> DiskCategory {
    DiskCategory {
        title,
        rel,
        extra: &[],
        unreadable: Unreadable::FullDiskAccess,
    }
}

/// Non-overlapping, so the Storage overview can stack them. Everything in
/// the walked roots but outside these is "other scanned"; Homebrew has no
/// category because the brew section already accounts for `/opt/homebrew`.
const DISK_CATEGORIES: &[DiskCategory] = &[
    home_category("Development", "~/dev"),
    home_category("Trash", "~/.Trash"),
    DiskCategory {
        title: "Agent worktrees",
        rel: "~/.codex/worktrees",
        extra: &["~/.t3/worktrees", "~/.claude/worktrees"],
        unreadable: Unreadable::FullDiskAccess,
    },
    home_category("Developer caches", "~/.cache"),
    DiskCategory {
        title: "Package caches",
        rel: "~/Library/pnpm",
        extra: &["~/.npm", "~/.cargo", "~/.rustup", "~/go", "~/.bun", "~/.nx"],
        unreadable: Unreadable::FullDiskAccess,
    },
    home_category("App caches", "~/Library/Caches"),
    home_category("Application Support", "~/Library/Application Support"),
    home_category("iCloud Drive", "~/Library/Mobile Documents"),
    home_category("Documents", "~/Documents"),
    home_category("Pictures", "~/Pictures"),
    home_category("Apple developer data", "~/Library/Developer"),
    DiskCategory {
        title: "Applications",
        rel: "/Applications",
        extra: &[],
        unreadable: Unreadable::RootOnly,
    },
    DiskCategory {
        title: "macOS",
        rel: "/System",
        extra: &["/usr", "/bin", "/sbin"],
        unreadable: Unreadable::RootOnly,
    },
    DiskCategory {
        title: "System Library",
        rel: "/Library",
        extra: &[],
        unreadable: Unreadable::RootOnly,
    },
    DiskCategory {
        title: "System data",
        rel: "/private",
        extra: &[],
        unreadable: Unreadable::RootOnly,
    },
];

/// Unreadable directories a category may contain before it is flagged
/// `Attention`. Every Mac without Full Disk Access has a handful of
/// TCC-protected folders under `~/Library` (Mail, Messages, Safari…); that
/// is a coverage note, not a warning.
const PARTIAL_ATTENTION_DIRS: u64 = 25;

/// Measure a deliberately narrow, non-overlapping set of roots, exactly,
/// off the finished trees. A category none of the walked roots covers
/// (custom `scan.roots`) is simply absent — the roots mean "only these".
fn size_disk_categories(
    paths: &crate::config::Paths,
    send: &dyn Fn(Finding),
    cancelled: &(dyn Fn() -> bool + Sync),
    trees: &[Arc<DirTree>],
) {
    for category in DISK_CATEGORIES {
        if cancelled() {
            return;
        }
        let mut covered_roots = Vec::new();
        let (mut bytes, mut files, mut dirs, mut errors) = (0u64, 0u64, 0u64, 0u64);
        for rel in std::iter::once(&category.rel).chain(category.extra) {
            let expanded = paths.expand(rel);
            if let Some(n) = find_node(trees, &expanded) {
                covered_roots.push(expanded);
                bytes += n.alloc;
                files += n.files;
                dirs += n.dirs;
                errors += n.errors;
            }
        }
        if covered_roots.is_empty() {
            continue;
        }
        let root = covered_roots
            .first()
            .cloned()
            .unwrap_or_else(|| paths.expand(category.rel));
        let entries = files + dirs;
        let complete = errors == 0
            && covered_roots
                .iter()
                .all(|covered_root| find_complete_node(trees, covered_root).is_some());
        let coverage = if complete {
            format!("Measured allocation: {files} unique files in {dirs} folders; APFS shared extents are not deduplicated.")
        } else {
            let hint = match category.unreadable {
                Unreadable::FullDiskAccess => "grant Full Disk Access to include them",
                Unreadable::RootOnly => "they are readable only by root",
            };
            format!(
                "{errors} folders could not be read — {hint}. Measured {files} files in {dirs} folders."
            )
        };
        let attention = errors > PARTIAL_ATTENTION_DIRS || errors.saturating_mul(100) > entries;
        let roots_meta: Vec<String> = covered_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let f = Finding::new(FindingKind::DiskCategory, category.rel, category.title)
            .path(root)
            .size(bytes)
            .detail(format!("{} on disk", humansize::format_size(bytes, humansize::BINARY)))
            .severity(if attention { Severity::Attention } else { Severity::Info })
            .provenance("exact directory walk; symlinks skipped, hard links deduplicated, mount points not crossed")
            .coverage(coverage.clone())
            .meta(json!({ "group": "Disk allocation", "category": category.title, "roots": roots_meta, "entries": entries, "files": files, "dirs": dirs, "errors": errors, "complete": complete, "coverage": coverage }));
        send(f);
    }
}

/// Directory extensions macOS treats as packages. The walk never descends
/// into one: a file inside a package is part of the package, never a "loose"
/// large file (deleting `Photos.sqlite` out of a Photos library corrupts it),
/// and a project inside an `.xcodeproj` or `.app` is not a project of ours.
const PACKAGE_EXTENSIONS: &[&str] = &[
    // apps & code
    "app",
    "appex",
    "framework",
    "bundle",
    "plugin",
    "kext",
    "xpc",
    "prefpane",
    "qlgenerator",
    "mdimporter",
    "saver",
    "xcodeproj",
    "xcworkspace",
    "playground",
    "docset",
    "dsym",
    "pkg",
    "mpkg",
    // user data libraries — see `data_library_label`
    "photoslibrary",
    "migratedphotolibrary",
    "aplibrary",
    "musiclibrary",
    "tvlibrary",
    "imovielibrary",
    "fcpbundle",
    "logicx",
    "band",
    "abbu",
    "lrlibrary",
    "vmwarevm",
    "pvm",
    "utm",
    "sparsebundle",
    "rtfd",
    "scriv",
    "keynote",
    "pages",
    "numbers",
];

/// The package extension of a directory name (lower-cased), if it is one.
fn package_extension(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    let ext = ext.to_ascii_lowercase();
    PACKAGE_EXTENSIONS.iter().copied().find(|e| *e == ext)
}

/// Packages worth surfacing as one opaque large item: user data that grows
/// (the Storage pane's "Photos 63 GB"), as opposed to apps and projects.
fn data_library_label(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "photoslibrary" | "migratedphotolibrary" => "Photos library",
        "aplibrary" => "Aperture library",
        "musiclibrary" => "Music library",
        "tvlibrary" => "TV library",
        "imovielibrary" => "iMovie library",
        "fcpbundle" => "Final Cut Pro library",
        "logicx" => "Logic Pro project",
        "band" => "GarageBand project",
        "lrlibrary" => "Lightroom library",
        "vmwarevm" => "VMware virtual machine",
        "pvm" => "Parallels virtual machine",
        "utm" => "UTM virtual machine",
        "sparsebundle" => "sparse bundle disk image",
        _ => return None,
    })
}

/// A large data-library package, sized whole by the sizing pool. `Info`, in
/// its own group, Reveal only: it is context for where the disk went, never
/// a cleanup candidate — a library is managed by its app.
fn large_package_finding(path: &Path, label: &str, size: Option<u64>) -> Finding {
    let key = path.to_string_lossy();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = package_extension(&name).unwrap_or("");
    let measured = size
        .map(|bytes| humansize::format_size(bytes, humansize::BINARY))
        .unwrap_or_else(|| "allocation incomplete".into());
    let mut finding = Finding::new(
        FindingKind::LargeFile,
        &key,
        format!("Large package — {name}"),
    )
    .path(path.to_path_buf())
    .detail(format!(
        "{label} ({}); a macOS package managed by its app — shown for size only, not a cleanup candidate",
        measured
    ))
    .severity(Severity::Info)
    .provenance("selected-root inventory allocation; package contents never exposed individually")
    .meta(json!({ "group": "Data libraries", "package": ext, "package_label": label, "complete": size.is_some() }))
    .remedy(Remedy {
        label: "Reveal in Finder".into(),
        command: RemedyCommand::RevealInFinder {
            path: path.to_path_buf(),
        },
        reclaims_bytes: None,
        destructive: false,
        alternative: false,
        guard: None,
    });
    if let Some(size) = size {
        finding = finding.size(size);
    } else {
        finding = finding
            .coverage("Allocation is incomplete; no exact size or reclaim estimate is reported.");
    }
    finding
}

/// Is this the `node_modules` holding a Node copy's global packages
/// (`<prefix>/lib/node_modules`, npm and corepack included) or Bun's?
fn is_global_packages(name: &str, parent: &Path, siblings: &[Entry], home: &Path) -> bool {
    name == "node_modules"
        && (parent == home.join(".bun/install/global")
            || (parent.ends_with("lib") && !has_sibling(siblings, "package.json")))
}

/// Is `name` (a directory) a recognized build artifact, given its marker?
/// `siblings` is the parent's listing, so marker files next to the candidate
/// cost no syscall; only the probes *inside* `target`/`.venv` still touch
/// the disk, and only for directories with exactly those names.
fn is_artifact(
    name: &str,
    path: &Path,
    siblings: &[Entry],
    config: &crate::config::Config,
) -> bool {
    let sibling = |file: &str| has_sibling(siblings, file);
    let inside = |file: &str| path.join(file).exists();

    match name {
        "node_modules" => sibling("package.json"),
        // A cargo target dir is recognised by its parent manifest or, when
        // CARGO_TARGET_DIR points elsewhere / the manifest is a workspace
        // level up, by what cargo itself writes into it.
        "target" => sibling("Cargo.toml") || inside(".rustc_info.json") || inside("CACHEDIR.TAG"),
        ".venv" | "venv" => inside("pyvenv.cfg"),
        "__pycache__" => true,
        "build" | "dist" => PROJECT_MARKERS.iter().any(|m| sibling(m)),
        ".next" | ".turbo" | ".wrangler" => sibling("package.json"),
        "Pods" => sibling("Podfile"),
        other => config
            .artifacts
            .extra
            .iter()
            .any(|rule| rule.dir == other && sibling(&rule.marker)),
    }
}

/// Build an artifact finding. `None` size marks the initial (pending) emit; the
/// re-emit passes `Some` — same `(kind, key)` ⇒ same `FindingId`.
fn artifact_finding(
    path: &Path,
    label: &str,
    last_used: Option<SystemTime>,
    stale: bool,
    size: Option<u64>,
    ctx: &ArtifactCtx,
    shared_bytes: Option<u64>,
) -> Finding {
    let key = path.to_string_lossy();
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let title = match &ctx.worktree {
        Some((_, wt)) => format!("{label} — {parent_name} (worktree {wt})"),
        None => format!("{label} — {parent_name}"),
    };

    let mut meta = json!({
        "stale": stale,
        "artifact": label,
        "group": label,
        "marker": ctx.marker,
        "repo_root": ctx.repo_root,
        "worktree_of": ctx.worktree.as_ref().map(|(m, _)| m.clone()),
        "worktree_name": ctx.worktree.as_ref().map(|(_, n)| n.clone()),
    });
    // What trashing actually reclaims: pnpm links package files from its
    // store, so the store keeps most of these bytes alive.
    let reclaim = match (size, shared_bytes) {
        (Some(s), Some(shared)) => Some(s.saturating_sub(shared)),
        (s, _) => s,
    };
    let mut coverage: Option<String> = None;
    if let Some(store) = &ctx.pnpm_store {
        meta["layout"] = json!("pnpm");
        meta["store_dir"] = json!(store);
        meta["import_method"] = json!(ctx.pnpm_import_method);
        meta["shared_hardlink_bytes"] = json!(shared_bytes);
        meta["estimated_reclaim_bytes"] = json!(reclaim);
        coverage = Some(match shared_bytes {
            Some(b) => format!(
                "pnpm links package files from {}: {} of this size is hard-linked from the store and reclaims nothing while the store keeps it; APFS clones (pnpm's default import method) are not detectable and may make the real reclaim smaller still. Run `pnpm store prune` afterwards.",
                store.display(),
                humansize::format_size(b, humansize::BINARY)
            ),
            None => format!(
                "pnpm links package files from {}; the hard-linked and cloned share is not measured yet, so the real reclaim is at most this size.",
                store.display()
            ),
        });
    }

    let mut f = Finding::new(FindingKind::BuildArtifact, &key, title)
        .path(path.to_path_buf())
        .detail(match (&ctx.worktree, &ctx.pnpm_store) {
            (Some((main, _)), _) => format!(
                "Build artifact ({label}) in a worktree of {}",
                main.display()
            ),
            (_, Some(_)) => format!("Build artifact ({label}, pnpm-linked)"),
            _ => format!("Build artifact ({label})"),
        })
        .severity(Severity::Reclaimable)
        .meta(meta);
    if let Some(sz) = size {
        f = f.size(sz);
    }
    if let Some(lu) = last_used {
        f = f.last_used(lu);
    }
    if let Some(c) = coverage {
        f = f.coverage(c);
    }
    let trash = Remedy::new(
        "Move to Trash",
        RemedyCommand::Trash {
            path: path.to_path_buf(),
        },
    )
    .destructive()
    .reclaims(reclaim);
    // cargo's own cleanup respects its layout and reclaims immediately; Trash
    // stays available as the alternative (and is the primary action when the
    // manifest is missing).
    let manifest = path
        .parent()
        .map(|p| p.join("Cargo.toml"))
        .filter(|m| m.exists());
    match (label, manifest) {
        ("target", Some(manifest)) => {
            f = f
                .remedy(
                    Remedy::new(
                        "cargo clean",
                        RemedyCommand::Shell {
                            program: "cargo".into(),
                            args: vec![
                                "clean".into(),
                                "--manifest-path".into(),
                                manifest.display().to_string(),
                            ],
                        },
                    )
                    .destructive()
                    .reclaims(reclaim),
                )
                .remedy(trash.alternative());
        }
        _ => f = f.remedy(trash),
    }
    if ctx.pnpm_store.is_some() {
        f = f.remedy(
            Remedy::new(
                "pnpm store prune (after trashing)",
                RemedyCommand::Shell {
                    program: "pnpm".into(),
                    args: vec!["store".into(), "prune".into()],
                },
            )
            .destructive()
            .alternative(),
        );
    }
    f
}

/// A large loose file: sized inline (we already have its metadata). Severity
/// stays `Attention` rather than `Reclaimable` — a big file may well be wanted
/// (a Photos library, a video) — but we offer a reversible Trash remedy so the
/// user can act, plus reveal-in-Finder to inspect first.
fn large_file_finding(path: &Path, size: u64) -> Finding {
    let key = path.to_string_lossy();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Finding::new(FindingKind::LargeFile, &key, format!("Large file — {name}"))
        .path(path.to_path_buf())
        .detail("Large loose file over the size threshold".to_string())
        .size(size)
        .severity(Severity::Attention)
        .coverage("Measured allocation is not assured reclaim: hardlinks and APFS shared extents may retain data, and moving a file to Trash does not immediately free space.")
        .meta(json!({ "group": "Large files" }))
        .remedy(Remedy {
            label: "Move to Trash".into(),
            command: RemedyCommand::Trash {
                path: path.to_path_buf(),
            },
            reclaims_bytes: None,
            destructive: true,
            alternative: false,
            guard: None,
        })
        .remedy(Remedy {
            label: "Reveal in Finder".into(),
            command: RemedyCommand::RevealInFinder {
                path: path.to_path_buf(),
            },
            reclaims_bytes: None,
            destructive: false,
            alternative: false,
            guard: None,
        })
}

/// One of the largest files on the walked roots, threshold or not. `Info`,
/// in its own group, Reveal only: context for where the disk went, not a
/// cleanup candidate (files over the threshold are reported separately as
/// trashable "Large files" and excluded from this group).
fn largest_file_finding(path: &Path, size: u64, rank: usize) -> Finding {
    let key = format!("top:{}", path.to_string_lossy());
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Finding::new(FindingKind::LargeFile, &key, format!("Largest — {name}"))
        .path(path.to_path_buf())
        .detail(format!("#{rank} largest file on the scanned roots"))
        .size(size)
        .severity(Severity::Info)
        .meta(json!({ "group": "Largest files", "rank": rank }))
        .remedy(Remedy {
            label: "Reveal in Finder".into(),
            command: RemedyCommand::RevealInFinder {
                path: path.to_path_buf(),
            },
            reclaims_bytes: None,
            destructive: false,
            alternative: false,
            guard: None,
        })
}

/// Cheap staleness heuristic: max mtime of the *files* directly next to an
/// artifact, straight from the parent's listing.
fn siblings_max_mtime(siblings: &[Entry]) -> Option<SystemTime> {
    siblings
        .iter()
        .filter(|e| e.kind == Kind::File)
        .map(|e| e.mtime_secs)
        .max()
        .map(|secs| UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64))
}

fn is_stale(last_used: Option<SystemTime>, stale_after_days: u64) -> bool {
    match last_used {
        Some(t) => t
            .elapsed()
            .map(|e| e > Duration::from_secs(stale_after_days.saturating_mul(86_400)))
            .unwrap_or(false),
        None => false,
    }
}

/// A fixed well-known cache/backup path to size directly.
struct FixedTarget {
    rel: &'static str,
    kind: FindingKind,
    /// Emit one finding per immediate subdir instead of one for the whole dir.
    per_subdir: bool,
    /// What action to offer for this target.
    remedy: FixedRemedy,
}

/// Remedy shape for a fixed target. Most caches are safely trashable; some
/// need a tool-specific cleanup command instead (trashing `~/Library/pnpm`
/// would also nuke pnpm's global bin shims, so `pnpm store prune` is the
/// correct action there); backups get reveal-only.
enum FixedRemedy {
    Trash,
    Reveal,
    /// Permanently empty a directory whose contents are already discarded
    /// (only `~/.Trash`): `find <path> -mindepth 1 -delete`.
    EmptyTrash,
    Shell {
        label: &'static str,
        program: &'static str,
        args: &'static [&'static str],
    },
}

const FIXED_TARGETS: &[FixedTarget] = &[
    FixedTarget {
        // The cleanup thread's single biggest win: 30 GB sat in Trash while
        // the walk measured it but reported nothing. `find -delete` is
        // permanent deletion, so the remedy label and detail say so.
        rel: "~/.Trash",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::EmptyTrash,
    },
    FixedTarget {
        rel: "~/Library/Developer/Xcode/DerivedData",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/Library/Developer/Xcode/iOS DeviceSupport",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/Library/Developer/CoreSimulator/Caches",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.npm",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.pnpm-store",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        // Modern pnpm's default home on macOS: content-addressable store plus
        // global bin shims — do NOT offer Trash; prune is the correct cleanup.
        rel: "~/Library/pnpm",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Shell {
            label: "Prune unreferenced packages (pnpm store prune)",
            program: "pnpm",
            args: &["store", "prune"],
        },
    },
    FixedTarget {
        rel: "~/.cargo/registry",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        // Trashing this wholesale would delete the ACTIVE toolchain and break
        // the user's Rust install. The Runtimes section lists toolchains
        // for review.
        rel: "~/.rustup/toolchains",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Reveal,
    },
    FixedTarget {
        rel: "~/go/pkg/mod",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/Library/Caches",
        kind: FindingKind::CacheDir,
        per_subdir: true,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/Library/Application Support/MobileSync/Backup",
        kind: FindingKind::IosBackup,
        per_subdir: true,
        remedy: FixedRemedy::Reveal,
    },
    // Tool caches found by the dotfile cleanup outside ~/Library/Caches.
    // Each is regenerated by its tool and safe to trash; app-linked caches
    // such as ~/.cache/huggingface are deliberately not listed (deleting one
    // breaks an installed app that owns it).
    FixedTarget {
        rel: "~/.cache/gh",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.cache/codex-runtimes",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.cache/pre-commit",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.bundle/cache",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.xcodegen/cache",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.config/sentry/cache",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
    FixedTarget {
        rel: "~/.grok/marketplace-cache",
        kind: FindingKind::CacheDir,
        per_subdir: false,
        remedy: FixedRemedy::Trash,
    },
];

/// Size the fixed cache/backup targets that exist and emit a finding for each,
/// from the tree where possible (a target outside every walked root is
/// walked directly).
fn size_fixed_paths(
    paths: &crate::config::Paths,
    send: &dyn Fn(Finding),
    cancelled: &(dyn Fn() -> bool + Sync),
    trees: &[Arc<DirTree>],
) {
    size_fixed_paths_guarded(
        paths,
        send,
        cancelled,
        trees,
        crate::scan::walk::listing::MaterializationGuard::enter(),
        2048,
    );
}

fn size_fixed_paths_guarded(
    paths: &crate::config::Paths,
    send: &dyn Fn(Finding),
    cancelled: &(dyn Fn() -> bool + Sync),
    trees: &[Arc<DirTree>],
    policy: std::io::Result<crate::scan::walk::listing::MaterializationGuard>,
    entry_limit: usize,
) {
    const MAX_SELECTION_BYTES: usize = 32 * 1024 * 1024;
    const DIRECTORY_BUFFER_BYTES: usize = 64 * 1024;
    let budget = paths.size_cache.memory_budget();
    let resource_error = || std::io::Error::from_raw_os_error(libc::ENOMEM);
    fn child_path(root: &Path, name: &[u8]) -> std::io::Result<PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        let resource_error = || std::io::Error::from_raw_os_error(libc::ENOMEM);
        let bytes = root
            .as_os_str()
            .len()
            .checked_add(name.len())
            .and_then(|bytes| bytes.checked_add(1))
            .ok_or_else(resource_error)?;
        let mut raw_path = Vec::new();
        raw_path
            .try_reserve_exact(bytes)
            .map_err(|_| resource_error())?;
        raw_path.extend_from_slice(root.as_os_str().as_bytes());
        raw_path.push(b'/');
        raw_path.extend_from_slice(name);
        Ok(PathBuf::from(std::ffi::OsString::from_vec(raw_path)))
    }
    fn charge_selection(
        memory: &mut Reservation,
        selected: &mut usize,
        entry_limit: usize,
        bytes: usize,
    ) -> std::io::Result<()> {
        let resource_error = || std::io::Error::from_raw_os_error(libc::ENOMEM);
        let charged = bytes.checked_mul(4).ok_or_else(resource_error)?;
        if *selected >= entry_limit || memory.bytes().saturating_add(charged) > MAX_SELECTION_BYTES
        {
            return Err(resource_error());
        }
        memory.grow(charged).map_err(|_| resource_error())?;
        *selected += 1;
        Ok(())
    }
    for target in FIXED_TARGETS {
        if cancelled() {
            return;
        }
        let root_bytes = paths
            .home
            .as_os_str()
            .len()
            .saturating_add(target.rel.len())
            .saturating_add(1);
        let root_memory = budget.reserve(
            root_bytes
                .saturating_mul(4)
                .saturating_add(DIRECTORY_BUFFER_BYTES),
        );
        if root_memory.is_err() {
            send(fixed_finding(
                Path::new(target.rel),
                target.kind,
                &target.remedy,
                None,
            ).coverage("Fixed-path inspection stopped at the shared memory limit; allocation and child coverage are incomplete."));
            return;
        }
        let _root_memory = root_memory.unwrap();
        let root = paths.expand(target.rel);
        let inspect = || -> std::io::Result<()> {
            if let Err(error) = &policy {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!("no-materialization policy failed: {error}"),
                ));
            }
            let metadata = match std::fs::symlink_metadata(&root) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            if metadata.file_type().is_symlink() {
                return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
            }
            #[cfg(target_os = "macos")]
            {
                use std::os::macos::fs::MetadataExt;
                if metadata.is_dir() && metadata.st_flags() & 0x4000_0000 != 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EDEADLK));
                }
            }
            if target.per_subdir {
                let mut selection_memory = budget.reserve(0).map_err(|_| resource_error())?;
                let mut selected = 0usize;
                if let Some(node) = find_node(trees, &root) {
                    let complete = find_complete_node(trees, &root).is_some();
                    for child in node.children() {
                        if cancelled() {
                            return Ok(());
                        }
                        let bytes = root
                            .as_os_str()
                            .len()
                            .checked_add(child.raw_name().len())
                            .and_then(|bytes| bytes.checked_add(1))
                            .ok_or_else(resource_error)?;
                        charge_selection(&mut selection_memory, &mut selected, entry_limit, bytes)?;
                        let child_path = child_path(&root, child.raw_name())?;
                        let child_complete =
                            complete || find_complete_node(trees, &child_path).is_some();
                        send(fixed_finding(
                            &child_path,
                            target.kind,
                            &target.remedy,
                            child_complete.then_some(child.alloc),
                        ));
                    }
                    if !complete {
                        return Err(std::io::Error::other(
                            "retained directory coverage is incomplete",
                        ));
                    }
                } else {
                    let mut read = std::fs::read_dir(&root)?;
                    loop {
                        if cancelled() {
                            return Ok(());
                        }
                        let name_bytes = std::mem::size_of::<libc::dirent>();
                        let bytes = root
                            .as_os_str()
                            .len()
                            .checked_add(name_bytes)
                            .and_then(|bytes| bytes.checked_add(1))
                            .ok_or_else(resource_error)?;
                        charge_selection(&mut selection_memory, &mut selected, entry_limit, bytes)?;
                        let Some(entry) = read.next() else { break };
                        let entry = entry?;
                        if !entry.file_type()?.is_dir() {
                            continue;
                        }
                        let name = entry.file_name();
                        if name.len() > name_bytes {
                            return Err(resource_error());
                        }
                        let child_path = child_path(&root, name.as_bytes())?;
                        let size = du_blocks_shared(&child_path, cancelled);
                        send(fixed_finding(
                            &child_path,
                            target.kind,
                            &target.remedy,
                            size.complete.then_some(size.bytes),
                        ));
                    }
                }
            } else {
                let size = match find_node(trees, &root) {
                    Some(node) => find_complete_node(trees, &root).map(|_| node.alloc),
                    None => {
                        let size = du_blocks_shared(&root, cancelled);
                        size.complete.then_some(size.bytes)
                    }
                };
                send(fixed_finding(&root, target.kind, &target.remedy, size));
            }
            Ok(())
        };
        if let Err(error) = inspect() {
            send(fixed_finding(&root, target.kind, &target.remedy, None).coverage(format!(
                "Fixed-path inspection is incomplete: {error}; no exact allocation or complete child coverage is reported."
            )));
        }
    }
}

#[cfg(test)]
mod fixed_path_tests {
    use super::*;
    use crate::scan::walk::listing::MaterializationGuard;
    use std::cell::RefCell;

    fn collect(
        paths: &crate::config::Paths,
        policy: std::io::Result<MaterializationGuard>,
        entry_limit: usize,
    ) -> Vec<Finding> {
        let findings = RefCell::new(Vec::new());
        size_fixed_paths_guarded(
            paths,
            &|finding| findings.borrow_mut().push(finding),
            &|| false,
            &[],
            policy,
            entry_limit,
        );
        findings.into_inner()
    }

    #[test]
    fn guard_failure_is_partial_even_when_no_targets_exist() {
        let home = tempfile::tempdir().unwrap();
        let paths = crate::config::Paths::from_home(home.path());
        let findings = collect(
            &paths,
            Err(std::io::Error::from_raw_os_error(libc::EPERM)),
            2048,
        );
        assert_eq!(findings.len(), FIXED_TARGETS.len());
        for finding in findings {
            assert_eq!(finding.size_bytes, None);
            assert_eq!(finding.meta["complete"], false);
            assert!(finding
                .coverage
                .unwrap()
                .contains("no-materialization policy failed"));
            assert!(finding
                .remedies
                .iter()
                .all(|remedy| remedy.reclaims_bytes.is_none()));
        }
    }

    #[test]
    fn fallback_streams_children_and_refuses_symlinks() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let caches = home.path().join("Library/Caches");
        std::fs::create_dir_all(caches.join("actual")).unwrap();
        std::fs::write(caches.join("file"), b"not a directory").unwrap();
        std::os::unix::fs::symlink(outside.path(), caches.join("link")).unwrap();
        let findings = collect(
            &crate::config::Paths::from_home(home.path()),
            MaterializationGuard::enter(),
            2048,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].path.as_deref(),
            Some(caches.join("actual").as_path())
        );
        assert!(findings[0].size_bytes.is_some());
    }

    #[test]
    fn selection_limit_reports_the_unmeasured_hub() {
        let home = tempfile::tempdir().unwrap();
        let caches = home.path().join("Library/Caches");
        for name in ["a", "b", "c"] {
            std::fs::create_dir_all(caches.join(name)).unwrap();
        }
        let findings = collect(
            &crate::config::Paths::from_home(home.path()),
            MaterializationGuard::enter(),
            2,
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.size_bytes.is_some())
                .count(),
            2
        );
        let hub = findings
            .iter()
            .find(|finding| finding.path.as_deref() == Some(caches.as_path()))
            .unwrap();
        assert_eq!(hub.size_bytes, None);
        assert_eq!(hub.meta["complete"], false);
        assert!(hub.coverage.as_deref().unwrap().contains("child coverage"));
    }

    #[test]
    fn shared_selection_budget_is_held_then_released() {
        let home = tempfile::tempdir().unwrap();
        let caches = home.path().join("Library/Caches");
        for name in ["a", "b", "c"] {
            std::fs::create_dir_all(caches.join(name)).unwrap();
        }
        let budget = MemoryBudget::new(256 * 1024);
        let paths = crate::config::Paths::with_memory_budget(home.path(), budget.clone());
        let root_bytes = paths.home.as_os_str().len() + "~/Library/Caches".len() + 1;
        let root_charge = root_bytes * 4 + 64 * 1024;
        let selection_charge =
            (caches.as_os_str().len() + std::mem::size_of::<libc::dirent>() + 1) * 4;
        let _pressure = budget
            .reserve(budget.limit() - budget.used() - root_charge - selection_charge - 1)
            .unwrap();
        let baseline = budget.used();
        let findings = RefCell::new(Vec::new());
        size_fixed_paths_guarded(
            &paths,
            &|finding| {
                if finding.size_bytes.is_some() {
                    assert!(budget.used() > baseline + 64 * 1024);
                }
                findings.borrow_mut().push(finding);
            },
            &|| false,
            &[],
            MaterializationGuard::enter(),
            2048,
        );
        let findings = findings.into_inner();
        let hub = findings
            .iter()
            .find(|finding| finding.path.as_deref() == Some(caches.as_path()))
            .unwrap();
        assert_eq!(hub.size_bytes, None);
        assert_eq!(hub.meta["complete"], false);
        assert_eq!(budget.used(), baseline);
        assert!(budget.peak() <= budget.limit());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn fixed_path_callbacks_run_with_materialization_disabled_and_restore_policy() {
        extern "C" {
            fn getiopolicy_np(policy_type: libc::c_int, scope: libc::c_int) -> libc::c_int;
        }
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join("Library/Caches/actual")).unwrap();
        let paths = crate::config::Paths::from_home(home.path());
        let previous = unsafe { getiopolicy_np(3, 1) };
        let callbacks = std::cell::Cell::new(0);
        size_fixed_paths(
            &paths,
            &|_| {
                assert_eq!(unsafe { getiopolicy_np(3, 1) }, 1);
                callbacks.set(callbacks.get() + 1);
            },
            &|| false,
            &[],
        );
        assert_eq!(callbacks.get(), 1);
        assert_eq!(unsafe { getiopolicy_np(3, 1) }, previous);
    }

    #[test]
    fn root_reservation_failure_never_reports_exact_zero() {
        let home = tempfile::tempdir().unwrap();
        let paths = crate::config::Paths::with_memory_budget(home.path(), MemoryBudget::new(0));
        let findings = collect(&paths, MaterializationGuard::enter(), 2048);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].size_bytes, None);
        assert_eq!(findings[0].meta["complete"], false);
        assert!(findings[0]
            .coverage
            .as_deref()
            .unwrap()
            .contains("shared memory limit"));
    }

    #[test]
    fn directory_open_failure_is_partial_not_empty() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join("Library")).unwrap();
        std::fs::write(home.path().join("Library/Caches"), b"not a directory").unwrap();
        let findings = collect(
            &crate::config::Paths::from_home(home.path()),
            MaterializationGuard::enter(),
            2048,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].size_bytes, None);
        assert_eq!(findings[0].meta["complete"], false);
    }
}
fn fixed_finding(
    path: &Path,
    kind: FindingKind,
    fixed_remedy: &FixedRemedy,
    size: Option<u64>,
) -> Finding {
    let key = path.to_string_lossy();
    let mut name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| key.to_string());
    let (severity, remedy) = match fixed_remedy {
        FixedRemedy::Trash => (
            Severity::Reclaimable,
            Remedy {
                label: "Move to Trash".into(),
                command: RemedyCommand::Trash {
                    path: path.to_path_buf(),
                },
                reclaims_bytes: size,
                destructive: true,
                alternative: false,
                guard: None,
            },
        ),
        FixedRemedy::Reveal => (
            Severity::Attention,
            Remedy {
                label: "Reveal in Finder".into(),
                command: RemedyCommand::RevealInFinder {
                    path: path.to_path_buf(),
                },
                reclaims_bytes: None,
                destructive: false,
                alternative: false,
                guard: None,
            },
        ),
        FixedRemedy::EmptyTrash => {
            name = "Trash".to_string();
            (
                Severity::Reclaimable,
                Remedy {
                    label: "Empty Trash (permanent)".into(),
                    command: RemedyCommand::Shell {
                        program: "find".into(),
                        args: vec![
                            path.display().to_string(),
                            "-mindepth".into(),
                            "1".into(),
                            "-delete".into(),
                        ],
                    },
                    reclaims_bytes: size,
                    destructive: true,
                    alternative: false,
                    guard: None,
                },
            )
        }
        FixedRemedy::Shell {
            label,
            program,
            args,
        } => (
            Severity::Reclaimable,
            Remedy {
                label: (*label).into(),
                command: RemedyCommand::Shell {
                    program: (*program).into(),
                    args: args.iter().map(|a| (*a).to_string()).collect(),
                },
                // The tool decides what's actually reclaimable (e.g. prune only
                // removes unreferenced packages) — don't promise the full size.
                reclaims_bytes: None,
                destructive: true,
                alternative: false,
                guard: None,
            },
        ),
    };
    let group = match (kind, fixed_remedy) {
        (FindingKind::IosBackup, _) => "iOS Backups",
        (_, FixedRemedy::EmptyTrash) => "Trash",
        _ => "Caches",
    };
    let mut finding = Finding::new(kind, &key, name)
        .path(path.to_path_buf())
        .severity(severity)
        .meta(json!({ "group": group, "context": "audit_host", "complete": size.is_some() }))
        .remedy(remedy);
    if let Some(size) = size {
        finding = finding.size(size);
        if matches!(fixed_remedy, FixedRemedy::EmptyTrash) {
            finding = finding.coverage(
                "Emptying ~/.Trash permanently deletes what is already in Trash (it is not moved to Trash again). Size is measured allocation.",
            );
        }
    } else {
        finding = finding.coverage("Allocation is unavailable or incomplete; no exact size or reclaim estimate is reported.");
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ArtifactRule, Config, Paths};
    use crate::model::FindingId;
    use crate::runner::MockCommandRunner;
    use crate::scan::pipe::repo_channel;
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    /// Build a ctx pointed at `home`, with roots = [home]. Returns the ctx plus
    /// the event receiver. `repo_tx`/`repo_rx` wired if `with_repo`.
    fn ctx_for(
        home: &Path,
        with_repo: bool,
        discovery_only: bool,
        extra: Vec<ArtifactRule>,
    ) -> (
        ScanCtx,
        mpsc::Receiver<ScanEvent>,
        Option<crate::scan::pipe::RepoReceiver>,
    ) {
        let mut config = Config::default();
        config.scan.roots = vec![home.to_string_lossy().into_owned()];
        config.artifacts.extra = extra;
        let (tx, rx) = mpsc::channel(1024);
        let (repo_tx, repo_rx) = if with_repo {
            let (t, r) = repo_channel();
            (Some(t), Some(r))
        } else {
            (None, None)
        };
        let ctx = ScanCtx {
            tx,
            token: CancellationToken::new(),
            gen: 1,
            config: Arc::new(config),
            paths: Arc::new(Paths::from_home(home)),
            runner: Arc::new(MockCommandRunner::new()),
            current: ScannerId::Fs,
            repo_tx,
            repo_rx: None,
            fs_discovery_only: discovery_only,
        };
        (ctx, rx, repo_rx)
    }

    /// Collect all findings from the receiver into path→findings.
    fn drain(mut rx: mpsc::Receiver<ScanEvent>) -> Vec<Finding> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ScanEvent::Finding { finding, .. } = ev {
                out.push(*finding);
            }
        }
        out
    }

    #[tokio::test]
    async fn standalone_scan_defaults_to_home() {
        let home = tempfile::tempdir().unwrap();
        let repository = home.path().join("repository");
        fs::create_dir_all(repository.join(".git")).unwrap();
        let (mut ctx, _events, discoveries) = ctx_for(home.path(), true, true, vec![]);
        Arc::make_mut(&mut ctx.config).scan.roots.clear();
        FsScanner.scan(ctx).await.unwrap();
        let discovery = discoveries.unwrap().try_recv().unwrap();
        assert_eq!(discovery.root, repository);
    }

    #[tokio::test]
    async fn standalone_scan_rejects_multiple_roots() {
        let home = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let (mut ctx, mut events, _) = ctx_for(home.path(), false, false, vec![]);
        Arc::make_mut(&mut ctx.config)
            .scan
            .roots
            .push(second.path().to_string_lossy().into_owned());
        let error = FsScanner.scan(ctx).await.unwrap_err();
        assert!(error.to_string().contains("exactly one root"));
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn finds_node_modules_next_to_package_json() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("code/app");
        fs::create_dir_all(proj.join("node_modules/some_pkg")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();
        fs::write(proj.join("node_modules/some_pkg/index.js"), "x").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let findings = drain(rx);
        assert!(
            findings
                .iter()
                .any(|f| f.path.as_deref() == Some(proj.join("node_modules").as_path())),
            "expected node_modules finding, got {findings:?}"
        );
    }

    #[tokio::test]
    async fn global_node_packages_are_not_build_artifacts() {
        let home = tempfile::tempdir().unwrap();
        let npm = home
            .path()
            .join(".nvm/versions/node/v20.11.0/lib/node_modules/npm");
        let corepack = npm.with_file_name("corepack");
        let bun = home.path().join(".bun/install/global");
        let project = home.path().join("code/app/lib");
        for dir in [&npm, &bun, &project] {
            fs::create_dir_all(dir.join("node_modules/dep")).unwrap();
            fs::write(dir.join("package.json"), "{}").unwrap();
        }
        fs::create_dir_all(corepack.join("dist")).unwrap();
        fs::write(corepack.join("package.json"), "{}").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let found: BTreeSet<PathBuf> = drain(rx)
            .into_iter()
            .filter(|f| f.meta_str("artifact").is_some())
            .filter_map(|f| f.path)
            .collect();
        assert_eq!(found, BTreeSet::from([project.join("node_modules")]));
    }

    #[tokio::test]
    async fn finds_target_next_to_cargo_toml() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("rustproj");
        fs::create_dir_all(proj.join("target/debug")).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]").unwrap();
        fs::write(proj.join("target/debug/bin"), "x").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        assert!(drain(rx)
            .iter()
            .any(|f| f.path.as_deref() == Some(proj.join("target").as_path())));
    }

    #[tokio::test]
    async fn target_recognised_by_contents_without_manifest_and_cargo_clean_primary() {
        let home = tempfile::tempdir().unwrap();
        // A workspace: manifest at the root, target beside it → cargo clean
        // with that manifest is primary, Trash the alternative.
        let ws = home.path().join("ws");
        fs::create_dir_all(ws.join("target/debug")).unwrap();
        fs::write(ws.join("Cargo.toml"), "[workspace]").unwrap();
        fs::write(ws.join("target/debug/bin"), "x").unwrap();
        // A relocated target dir with only cargo's own markers inside.
        let reloc = home.path().join("cache/target");
        fs::create_dir_all(reloc.join("release")).unwrap();
        fs::write(reloc.join(".rustc_info.json"), "{}").unwrap();
        fs::write(reloc.join("release/bin"), "x").unwrap();
        // A plain dir named target with neither: not an artifact.
        let decoy = home.path().join("docs/target");
        fs::create_dir_all(&decoy).unwrap();
        fs::write(decoy.join("goal.md"), "x").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        let by_path = |p: &Path| {
            findings
                .iter()
                .rfind(|f| f.path.as_deref() == Some(p))
                .cloned()
        };
        let ws_target = by_path(&ws.join("target")).expect("workspace target");
        assert_eq!(ws_target.meta["marker"], "Cargo.toml");
        assert_eq!(
            ws_target.remedies[0].command.rendered(),
            format!(
                "cargo clean --manifest-path {}",
                ws.join("Cargo.toml").display()
            )
        );
        assert!(!ws_target.remedies[0].alternative);
        assert!(matches!(
            ws_target.remedies[1].command,
            RemedyCommand::Trash { .. }
        ));
        assert!(ws_target.remedies[1].alternative);
        let reloc_target = by_path(&reloc).expect("relocated target");
        assert_eq!(reloc_target.meta["marker"], "target/.rustc_info.json");
        assert!(matches!(
            reloc_target.remedies[0].command,
            RemedyCommand::Trash { .. }
        ));
        assert!(by_path(&decoy).is_none());
    }

    #[tokio::test]
    async fn worktree_artifacts_name_their_main_repo() {
        let home = tempfile::tempdir().unwrap();
        let main = home.path().join("dev/cubby");
        fs::create_dir_all(main.join(".git/worktrees/native-api")).unwrap();
        let wt = main.join(".claude/worktrees/native-api/cubby-ffi");
        fs::create_dir_all(wt.join("target/debug")).unwrap();
        fs::write(wt.join("Cargo.toml"), "[package]").unwrap();
        fs::write(wt.join("target/debug/bin"), "x").unwrap();
        fs::write(
            main.join(".claude/worktrees/native-api/.git"),
            format!(
                "gitdir: {}\n",
                main.join(".git/worktrees/native-api").display()
            ),
        )
        .unwrap();
        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let f = drain(rx)
            .into_iter()
            .rfind(|f| f.path.as_deref() == Some(wt.join("target").as_path()))
            .expect("worktree target");
        assert_eq!(f.meta["worktree_of"], main.display().to_string());
        assert_eq!(f.meta["worktree_name"], "native-api");
        assert!(f.title.contains("(worktree native-api)"));
        assert_eq!(
            f.meta["repo_root"],
            main.join(".claude/worktrees/native-api")
                .display()
                .to_string()
        );
    }

    #[tokio::test]
    async fn pnpm_node_modules_reports_store_shared_bytes_honestly() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("code/app");
        let nm = proj.join("node_modules");
        fs::create_dir_all(nm.join(".pnpm/pkg@1/node_modules/pkg")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();
        let store = home.path().join("store/v10/files");
        fs::create_dir_all(&store).unwrap();
        fs::write(store.join("blob"), vec![b'x'; 8192]).unwrap();
        fs::hard_link(
            store.join("blob"),
            nm.join(".pnpm/pkg@1/node_modules/pkg/index.js"),
        )
        .unwrap();
        fs::write(
            nm.join(".pnpm/pkg@1/node_modules/pkg/own.js"),
            vec![b'y'; 4096],
        )
        .unwrap();
        fs::write(
            nm.join(".modules.yaml"),
            format!(
                "layoutVersion: 5\nstoreDir: {}\npackageImportMethod: clone-or-copy\n",
                home.path().join("store/v10").display()
            ),
        )
        .unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let f = drain(rx)
            .into_iter()
            .rfind(|f| f.path.as_deref() == Some(nm.as_path()) && f.size_bytes.is_some())
            .expect("sized node_modules");
        assert_eq!(f.meta["layout"], "pnpm");
        let shared = f.meta["shared_hardlink_bytes"].as_u64().unwrap();
        let size = f.size_bytes.unwrap();
        assert!(shared > 0 && shared < size, "shared={shared} size={size}");
        assert_eq!(
            f.meta["estimated_reclaim_bytes"].as_u64().unwrap(),
            size - shared
        );
        assert_eq!(f.remedies[0].reclaims_bytes, Some(size - shared));
        assert!(f.coverage.as_deref().unwrap().contains("pnpm store prune"));
        assert!(f
            .remedies
            .iter()
            .any(|r| r.command.rendered() == "pnpm store prune" && r.alternative));
    }

    #[tokio::test]
    async fn decoy_build_without_marker_is_not_flagged() {
        let home = tempfile::tempdir().unwrap();
        let decoy = home.path().join("docs/build");
        fs::create_dir_all(&decoy).unwrap();
        fs::write(decoy.join("page.html"), "x").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        assert!(
            !drain(rx)
                .iter()
                .any(|f| f.path.as_deref() == Some(decoy.as_path())),
            "a build/ with no project marker must not be flagged"
        );
    }

    #[tokio::test]
    async fn build_with_marker_is_flagged() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("pyproj");
        fs::create_dir_all(proj.join("build/lib")).unwrap();
        fs::write(proj.join("pyproject.toml"), "").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        assert!(drain(rx)
            .iter()
            .any(|f| f.path.as_deref() == Some(proj.join("build").as_path())));
    }

    #[tokio::test]
    async fn does_not_descend_into_artifact_dirs() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("app");
        // Nested node_modules — only the OUTER one should be reported.
        fs::create_dir_all(proj.join("node_modules/inner/node_modules")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();
        fs::write(proj.join("node_modules/inner/package.json"), "{}").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let nm: Vec<_> = drain(rx)
            .into_iter()
            .filter(|f| {
                f.path
                    .as_deref()
                    .map(|p| p.ends_with("node_modules"))
                    .unwrap_or(false)
            })
            .collect();
        // Each finding is emitted twice (unsized + sized); dedupe by id.
        let ids: std::collections::HashSet<FindingId> = nm.iter().map(|f| f.id).collect();
        assert_eq!(ids.len(), 1, "only the outer node_modules should be found");
    }

    #[tokio::test]
    async fn git_dir_yields_repo_discovery() {
        let home = tempfile::tempdir().unwrap();
        let repo = home.path().join("myrepo");
        fs::create_dir_all(repo.join(".git")).unwrap();

        let (ctx, _rx, repo_rx) = ctx_for(home.path(), true, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        // The walk dropped repo_tx, so draining to close is clean.
        let mut repo_rx = repo_rx.unwrap();
        let mut roots = Vec::new();
        while let Ok(d) = repo_rx.try_recv() {
            roots.push(d.root);
        }
        assert_eq!(roots, vec![repo]);
    }

    #[tokio::test]
    async fn artifact_emitted_unsized_then_sized_same_id() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("app");
        fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();
        fs::write(proj.join("node_modules/pkg/blob.bin"), vec![7u8; 4096]).unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        // Group node_modules emits by id; expect one None then one Some(_).
        let mut by_id: HashMap<FindingId, Vec<Option<u64>>> = HashMap::new();
        for f in drain(rx) {
            if f.path
                .as_deref()
                .map(|p| p.ends_with("node_modules"))
                .unwrap_or(false)
            {
                by_id.entry(f.id).or_default().push(f.size_bytes);
            }
        }
        assert_eq!(by_id.len(), 1);
        let sizes = by_id.into_values().next().unwrap();
        assert!(sizes.contains(&None), "expected an initial unsized emit");
        assert!(
            sizes.iter().any(|s| s.is_some_and(|v| v > 0)),
            "expected a re-emit with a real size, got {sizes:?}"
        );
    }

    #[tokio::test]
    async fn discovery_only_pipes_git_and_emits_only_host_coverage() {
        let home = tempfile::tempdir().unwrap();
        let repo = home.path().join("r");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let proj = home.path().join("app");
        fs::create_dir_all(proj.join("node_modules")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();

        let (ctx, rx, repo_rx) = ctx_for(home.path(), true, true, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let findings = drain(rx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].meta["context"], "audit_host");
        assert_eq!(findings[0].meta["host_discovery"], true);
        assert!(findings[0].meta["complete"].is_boolean());
        assert!(findings[0].meta["walk_coverage"].is_object());
        assert!(findings[0].path.is_none());
        assert!(findings[0].size_bytes.is_none());
        assert!(findings[0].remedies.is_empty());
        let mut repo_rx = repo_rx.unwrap();
        assert!(repo_rx.try_recv().is_ok(), "still feeds the git pipe");
    }

    #[tokio::test]
    async fn extra_artifact_rule_from_config() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("proj");
        fs::create_dir_all(proj.join("mycache")).unwrap();
        fs::write(proj.join("MARKER"), "").unwrap();

        let rule = ArtifactRule {
            dir: "mycache".into(),
            marker: "MARKER".into(),
        };
        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![rule]);
        FsScanner.scan(ctx).await.unwrap();

        assert!(drain(rx)
            .iter()
            .any(|f| f.path.as_deref() == Some(proj.join("mycache").as_path())));
    }

    #[tokio::test]
    async fn library_yields_no_artifact_findings() {
        let home = tempfile::tempdir().unwrap();
        // A node_modules buried in ~/Library is sized but never classified.
        let lib = home.path().join("Library/weird");
        fs::create_dir_all(lib.join("node_modules")).unwrap();
        fs::write(lib.join("package.json"), "{}").unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        assert!(
            !drain(rx)
                .iter()
                .any(|f| f.path.as_deref() == Some(lib.join("node_modules").as_path())),
            "nothing under ~/Library may become an artifact finding"
        );
    }

    /// Regression: trashed projects were being re-reported — a node_modules
    /// sitting in ~/.Trash is already slated for deletion and must be ignored
    /// (and its .git must not be piped to GitScanner).
    #[tokio::test]
    async fn trash_is_not_descended() {
        let home = tempfile::tempdir().unwrap();
        let trashed = home.path().join(".Trash/old-project");
        fs::create_dir_all(trashed.join("node_modules/x")).unwrap();
        fs::write(trashed.join("package.json"), "{}").unwrap();
        fs::create_dir_all(trashed.join(".git")).unwrap();

        let (ctx, rx, repo_rx) = ctx_for(home.path(), true, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let trash_root = home.path().join(".Trash");
        let findings = drain(rx);
        assert!(
            findings.iter().all(|f| f
                .path
                .as_deref()
                .is_none_or(|p| !p.starts_with(&trash_root) || p == trash_root)),
            "nothing inside ~/.Trash may produce findings: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.kind == FindingKind::CacheDir
                && f.path.as_deref() == Some(trash_root.as_path())
                && f.title == "Trash"),
            "~/.Trash itself is surfaced as one reclaimable row"
        );
        let mut repo_rx = repo_rx.unwrap();
        assert!(
            repo_rx.try_recv().is_err(),
            "trashed repos must not reach GitScanner"
        );
    }

    /// `ctx_for` with a tiny large-file threshold so small fixtures count as
    /// "large" without multi-GB files. 16 KiB: well below `big_file`'s 64 KiB
    /// (still triggers every existing "is this reported as large" check) but
    /// above a single filesystem block (4 KiB on APFS), so a one- or
    /// two-block loose file can sit *below* it — see
    /// `largest_files_group_excludes_threshold_files`.
    fn ctx_tiny_threshold(home: &Path) -> (ScanCtx, mpsc::Receiver<ScanEvent>) {
        let (mut ctx, rx, _) = ctx_for(home, false, false, vec![]);
        let mut config = (*ctx.config).clone();
        config.scan.large_file_threshold_gb = 16384.0 / (1024.0 * 1024.0 * 1024.0);
        ctx.config = Arc::new(config);
        (ctx, rx)
    }

    fn big_file(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0u8; 64 * 1024]).unwrap();
    }

    #[tokio::test]
    async fn files_inside_packages_are_never_loose_large_files() {
        let home = tempfile::tempdir().unwrap();
        let sqlite = home
            .path()
            .join("Pictures/Photos Library.photoslibrary/database/Photos.sqlite");
        big_file(&sqlite);
        let app_bin = home.path().join("Applications/Foo.app/Contents/MacOS/Foo");
        big_file(&app_bin);
        let loose = home.path().join("Movies/huge.mkv");
        big_file(&loose);

        let (ctx, rx) = ctx_tiny_threshold(home.path());
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        let large: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.kind == FindingKind::LargeFile)
            .collect();
        assert!(
            !large
                .iter()
                .any(|f| f.path.as_deref() == Some(sqlite.as_path())),
            "Photos.sqlite must not be a loose large file: {large:?}"
        );
        assert!(!large
            .iter()
            .any(|f| f.path.as_deref() == Some(app_bin.as_path())));
        assert!(large
            .iter()
            .any(|f| f.path.as_deref() == Some(loose.as_path())));
    }

    #[tokio::test]
    async fn data_library_package_is_one_opaque_reveal_only_item() {
        let home = tempfile::tempdir().unwrap();
        let lib = home.path().join("Pictures/Photos Library.photoslibrary");
        big_file(&lib.join("database/Photos.sqlite"));
        big_file(&lib.join("originals/1/IMG_0001.HEIC"));

        let (ctx, rx) = ctx_tiny_threshold(home.path());
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        // (The tiny threshold also catches the scanner's own size cache under
        // the temp home; only Pictures matters here.)
        let pictures = home.path().join("Pictures");
        let pkgs: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.kind == FindingKind::LargeFile)
            .filter(|f| f.path.as_ref().unwrap().starts_with(&pictures))
            .collect();
        assert_eq!(pkgs.len(), 1, "{pkgs:?}");
        let f = pkgs[0];
        assert_eq!(f.path.as_deref(), Some(lib.as_path()));
        assert_eq!(f.title, "Large package — Photos Library.photoslibrary");
        assert_eq!(f.meta["package_label"], "Photos library");
        assert_eq!(f.meta["group"], "Data libraries");
        // Context, not a cleanup candidate.
        assert_eq!(f.severity, Severity::Info);
        assert!(f.size_bytes.unwrap() >= 2 * 64 * 1024);
        assert_eq!(f.remedies.len(), 1);
        assert!(matches!(
            f.remedies[0].command,
            RemedyCommand::RevealInFinder { .. }
        ));
        assert!(!f.remedies[0].destructive);
    }

    #[test]
    fn incomplete_package_never_claims_an_exact_allocation() {
        let finding = large_package_finding(
            Path::new("/fixture/Photos.photoslibrary"),
            "Photos library",
            None,
        );
        assert_eq!(finding.size_bytes, None);
        assert_eq!(finding.meta["complete"], false);
        assert!(finding.coverage.unwrap().contains("incomplete"));
        assert!(finding.remedies.iter().all(|remedy| !remedy.destructive));
    }

    #[tokio::test]
    async fn package_allocation_uses_final_hardlink_ownership() {
        let home = tempfile::tempdir().unwrap();
        let library = home.path().join("Pictures/Photos.photoslibrary");
        big_file(&library.join("shared.bin"));
        big_file(&library.join("unique.bin"));
        fs::hard_link(library.join("shared.bin"), home.path().join("aaa.bin")).unwrap();
        let (ctx, mut receiver) = ctx_tiny_threshold(home.path());
        FsScanner.scan(ctx).await.unwrap();
        let mut finding = None;
        let mut inventory = None;
        while let Ok(event) = receiver.try_recv() {
            match event {
                ScanEvent::Finding {
                    finding: observed, ..
                } if observed.path.as_deref() == Some(library.as_path()) => {
                    assert!(finding.is_none());
                    finding = Some(observed);
                }
                ScanEvent::DirTree { tree, .. } if tree.complete => inventory = Some(tree),
                _ => {}
            }
        }
        let tree = inventory.unwrap();
        let measured = tree.node.find(home.path(), &library).unwrap();
        assert_eq!(finding.unwrap().size_bytes, Some(measured.alloc));
    }

    #[tokio::test]
    async fn code_packages_are_skipped_silently() {
        let home = tempfile::tempdir().unwrap();
        let app = home.path().join("Applications/Foo.APP");
        big_file(&app.join("Contents/MacOS/Foo"));
        let proj = home.path().join("code/Foo.xcodeproj");
        fs::create_dir_all(proj.join("node_modules/x")).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();

        let (ctx, rx) = ctx_tiny_threshold(home.path());
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        assert!(
            findings
                .iter()
                .all(|f| !f.path.as_ref().unwrap().starts_with(&app)
                    && !f.path.as_ref().unwrap().starts_with(&proj)),
            "nothing inside a code package may be reported: {findings:?}"
        );
    }

    #[test]
    fn package_extension_matches_case_insensitively_and_exactly() {
        assert_eq!(package_extension("Foo.app"), Some("app"));
        assert_eq!(package_extension("Foo.APP"), Some("app"));
        assert_eq!(
            package_extension("Photos Library.photoslibrary"),
            Some("photoslibrary")
        );
        assert_eq!(package_extension("foo.appdata"), None);
        assert_eq!(package_extension("app"), None);
        assert_eq!(data_library_label("app"), None);
        assert_eq!(
            data_library_label("vmwarevm"),
            Some("VMware virtual machine")
        );
    }

    #[test]
    fn large_file_offers_trash_then_reveal() {
        let f = large_file_finding(Path::new("/Users/x/Movies/huge.mkv"), 5_000_000_000);
        assert_eq!(f.kind, FindingKind::LargeFile);
        // A big file may be wanted, so it's flagged for attention, not auto-reclaimable.
        assert_eq!(f.severity, Severity::Attention);
        assert!(matches!(
            &f.remedies[0].command,
            RemedyCommand::Trash { path } if path == Path::new("/Users/x/Movies/huge.mkv")
        ));
        assert!(f.remedies[0].destructive);
        assert_eq!(f.remedies[0].reclaims_bytes, None);
        // Secondary: inspect before deleting.
        assert!(matches!(
            f.remedies[1].command,
            RemedyCommand::RevealInFinder { .. }
        ));
    }

    /// Restores a set of paths' permissions to `0o755` on drop, including on
    /// panic/unwind, so a failed assertion never leaves a chmod-000 directory
    /// behind for the rest of the test suite (or a later `tempdir` cleanup)
    /// to trip over.
    struct PermRestoreGuard(Vec<PathBuf>);
    impl Drop for PermRestoreGuard {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
            }
        }
    }

    #[tokio::test]
    async fn categories_report_complete_allocation_with_shared_extent_caveat() {
        let home = tempfile::tempdir().unwrap();
        let docs = home.path().join("Documents");
        fs::create_dir_all(docs.join("a/b")).unwrap();
        fs::create_dir_all(docs.join("c")).unwrap();
        fs::write(docs.join("a/b/f1"), vec![0u8; 4096]).unwrap();
        fs::write(docs.join("c/f2"), vec![0u8; 4096]).unwrap();
        fs::write(docs.join("f3"), vec![0u8; 4096]).unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        let cats: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.kind == FindingKind::DiskCategory && f.title == "Documents")
            .collect();
        assert_eq!(cats.len(), 1, "{cats:?}");
        let f = cats[0];
        let expected = crate::scan::sizing::du_blocks(&docs, &|| false);
        assert_eq!(f.size_bytes, Some(expected));
        assert_eq!(f.meta["complete"], true);
        assert_eq!(f.meta["errors"], 0);
        assert_eq!(f.meta["files"], 3);
        assert_eq!(f.severity, Severity::Info);
        assert!(f
            .coverage
            .as_deref()
            .unwrap()
            .starts_with("Measured allocation"));
        assert!(f
            .coverage
            .as_deref()
            .unwrap()
            .contains("APFS shared extents"));
    }

    #[tokio::test]
    async fn category_with_unreadable_subdir_is_flagged_partial() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything; the permission bits are moot.
        }
        let home = tempfile::tempdir().unwrap();
        let docs = home.path().join("Documents");
        fs::create_dir_all(&docs).unwrap();
        // Plenty of readable entries: one unreadable folder among ~150
        // entries is under the 1%-of-entries tolerance, not just under the
        // absolute `PARTIAL_ATTENTION_DIRS` cap.
        for i in 0..150 {
            fs::write(docs.join(format!("f{i}")), vec![0u8; 128]).unwrap();
        }
        let locked = docs.join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("secret"), vec![0u8; 4096]).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let _guard = PermRestoreGuard(vec![locked.clone()]);

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        let f = findings
            .iter()
            .find(|f| f.kind == FindingKind::DiskCategory && f.title == "Documents")
            .expect("Documents category");
        assert_eq!(f.meta["complete"], false);
        assert_eq!(f.meta["errors"], 1);
        // One unreadable folder is under the tolerant threshold.
        assert_eq!(f.severity, Severity::Info);
        assert!(f.coverage.as_deref().unwrap().contains("Full Disk Access"));
    }

    #[tokio::test]
    async fn category_flagged_attention_when_many_dirs_unreadable() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything; the permission bits are moot.
        }
        let home = tempfile::tempdir().unwrap();
        let docs = home.path().join("Documents");
        fs::create_dir_all(&docs).unwrap();
        let mut locked_dirs = Vec::new();
        for i in 0..30 {
            let d = docs.join(format!("locked{i}"));
            fs::create_dir_all(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
            locked_dirs.push(d);
        }
        let _guard = PermRestoreGuard(locked_dirs);

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        let f = findings
            .iter()
            .find(|f| f.kind == FindingKind::DiskCategory && f.title == "Documents")
            .expect("Documents category");
        assert_eq!(f.severity, Severity::Attention);
    }

    #[tokio::test]
    async fn library_contents_are_sized_but_yield_no_artifacts() {
        let home = tempfile::tempdir().unwrap();
        let weird = home.path().join("Library/Caches/weird");
        fs::create_dir_all(weird.join("node_modules")).unwrap();
        fs::write(weird.join("package.json"), "{}").unwrap();
        fs::write(weird.join("blob"), vec![0u8; 8192]).unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        assert!(
            !findings.iter().any(|f| f.kind == FindingKind::BuildArtifact
                && f.path.as_deref() == Some(weird.join("node_modules").as_path())),
            "nothing under ~/Library may become an artifact finding: {findings:?}"
        );
        let cache = findings
            .iter()
            .find(|f| f.kind == FindingKind::DiskCategory && f.title == "App caches")
            .expect("App caches category");
        assert!(cache.size_bytes.unwrap() >= 8192);
        assert_eq!(cache.meta["complete"], true);
    }

    #[tokio::test]
    async fn discovery_only_skips_library_and_artifacts() {
        let home = tempfile::tempdir().unwrap();
        let proj = home.path().join("proj");
        fs::create_dir_all(proj.join(".git")).unwrap();
        let proj2 = home.path().join("proj2");
        fs::create_dir_all(proj2.join("node_modules")).unwrap();
        fs::write(proj2.join("package.json"), "{}").unwrap();
        fs::create_dir_all(home.path().join("Library/x/.git")).unwrap();

        let (ctx, mut rx, repo_rx) = ctx_for(home.path(), true, true, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let mut repo_rx = repo_rx.unwrap();
        let mut roots = Vec::new();
        while let Ok(d) = repo_rx.try_recv() {
            roots.push(d.root);
        }
        assert_eq!(roots, vec![proj]);

        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], ScanEvent::Finding { finding, .. }
            if finding.meta["host_discovery"] == true));
    }

    #[tokio::test]
    async fn largest_files_group_excludes_threshold_files() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("stuff");
        // Above the (tiny) threshold: a real "Large files" candidate.
        let huge = dir.join("huge.bin");
        big_file(&huge);
        // Below the threshold: one and two filesystem blocks respectively,
        // both non-zero, neither ever offered as a "large" file.
        let medium = dir.join("medium.bin");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&medium, vec![0u8; 8192]).unwrap();
        let small = dir.join("small.bin");
        fs::write(&small, vec![0u8; 4096]).unwrap();

        let (ctx, rx) = ctx_tiny_threshold(home.path());
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        let large: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.kind == FindingKind::LargeFile && f.meta["group"] == "Large files")
            .collect();
        assert_eq!(
            large
                .iter()
                .filter(|f| f.path.as_deref() == Some(huge.as_path()))
                .count(),
            1,
            "{large:?}"
        );
        assert_eq!(large[0].severity, Severity::Attention);
        assert!(matches!(
            large[0].remedies[0].command,
            RemedyCommand::Trash { .. }
        ));
        assert!(!findings.iter().any(
            |f| f.meta["group"] == "Largest files" && f.path.as_deref() == Some(huge.as_path())
        ));

        let largest: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.meta["group"] == "Largest files")
            .collect();
        assert!(
            largest
                .iter()
                .all(|f| f.id != FindingId::new(FindingKind::LargeFile, &huge.to_string_lossy())),
            "the over-threshold file must never appear in Largest files: {largest:?}"
        );
        let medium_f = largest
            .iter()
            .find(|f| f.path.as_deref() == Some(medium.as_path()))
            .expect("medium file in Largest files");
        let small_f = largest
            .iter()
            .find(|f| f.path.as_deref() == Some(small.as_path()))
            .expect("small file in Largest files");
        assert_eq!(medium_f.severity, Severity::Info);
        assert_eq!(small_f.severity, Severity::Info);
        assert!(medium_f.title.starts_with("Largest — "));
        assert!(small_f.title.starts_with("Largest — "));
        assert_eq!(medium_f.meta["rank"], 1);
        assert_eq!(small_f.meta["rank"], 2);
        assert_eq!(medium_f.remedies.len(), 1);
        assert_eq!(small_f.remedies.len(), 1);
        assert!(matches!(
            medium_f.remedies[0].command,
            RemedyCommand::RevealInFinder { .. }
        ));
        assert!(matches!(
            small_f.remedies[0].command,
            RemedyCommand::RevealInFinder { .. }
        ));
    }

    #[tokio::test]
    async fn git_internals_are_not_loose_large_files_but_count_in_categories() {
        let home = tempfile::tempdir().unwrap();
        let pack = home
            .path()
            .join("Documents/repo/.git/objects/pack/big.pack");
        big_file(&pack);

        let (ctx, rx) = ctx_tiny_threshold(home.path());
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        // `.git` internals are NOT_LOOSE (never a threshold "Large files"
        // finding) but not NO_TOP, so the pack may still legitimately show up
        // in the unrelated "Largest files" context group — only the
        // threshold-based classification is excluded here.
        assert!(
            !findings.iter().any(|f| f.kind == FindingKind::LargeFile
                && f.meta["group"] == "Large files"
                && f.path.as_deref() == Some(pack.as_path())),
            "git pack internals must never be a loose large file: {findings:?}"
        );
        let docs = findings
            .iter()
            .find(|f| f.kind == FindingKind::DiskCategory && f.title == "Documents")
            .expect("Documents category");
        assert!(docs.size_bytes.unwrap() >= 64 * 1024);
    }

    #[tokio::test]
    async fn progress_events_are_emitted_for_fs() {
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join("f"), vec![0u8; 4096]).unwrap();

        let (ctx, mut rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let mut found = false;
        while let Ok(ev) = rx.try_recv() {
            if let ScanEvent::Progress { scanner, msg, .. } = &ev {
                if *scanner == ScannerId::Fs && msg.starts_with("Indexed ") {
                    found = true;
                }
            }
        }
        assert!(found, "expected a final 'Indexed ...' progress summary");
    }

    #[tokio::test]
    async fn dir_tree_event_carries_root_totals() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join("Documents")).unwrap();
        fs::write(home.path().join("Documents/f"), vec![0u8; 4096]).unwrap();

        let (ctx, mut rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();

        let mut trees = Vec::new();
        let mut findings = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanEvent::DirTree { tree, .. } => trees.push(tree),
                ScanEvent::Finding { finding, .. } => findings.push(*finding),
                _ => {}
            }
        }
        assert_eq!(trees.len(), 1, "{trees:?}");
        let tree = &trees[0];
        let cat_sum: u64 = findings
            .iter()
            .filter(|f| f.kind == FindingKind::DiskCategory)
            .map(|f| f.size_bytes.unwrap_or(0))
            .sum();
        assert!(tree.node.alloc >= cat_sum);
        assert!(tree.complete);
        assert!(tree
            .node
            .find(&tree.root, &home.path().join("Documents"))
            .is_some());
    }

    /// A whole-disk layout: `root` stands in for `/`, `root/Users/dev` is the
    /// home directory, and `root/opt` is a system tree. Both halves get the
    /// same project + repository so the difference in treatment is the only
    /// variable.
    fn whole_disk_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("Users/dev");
        let user_proj = home.join("proj");
        let sys_proj = root.path().join("opt/proj");
        for proj in [&user_proj, &sys_proj] {
            fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
            fs::write(proj.join("package.json"), "{}").unwrap();
            fs::write(proj.join("node_modules/pkg/index.js"), vec![0u8; 4096]).unwrap();
            fs::create_dir_all(proj.join(".git")).unwrap();
            fs::write(proj.join(".git/HEAD"), "ref: refs/heads/main").unwrap();
        }
        (root, home, user_proj, sys_proj)
    }

    /// `ctx_for` with the walk rooted at `root` rather than at `home`.
    fn whole_disk_ctx(
        root: &Path,
        home: &Path,
        discovery_only: bool,
    ) -> (
        ScanCtx,
        mpsc::Receiver<ScanEvent>,
        Option<crate::scan::pipe::RepoReceiver>,
    ) {
        let (mut ctx, rx, repo_rx) = ctx_for(home, true, discovery_only, vec![]);
        let mut config = (*ctx.config).clone();
        config.scan.roots = vec![root.to_string_lossy().into_owned()];
        ctx.config = Arc::new(config);
        (ctx, rx, repo_rx)
    }

    #[tokio::test]
    async fn system_dirs_are_sized_but_never_classified() {
        let (root, home, user_proj, sys_proj) = whole_disk_fixture();
        let (ctx, mut rx, repo_rx) = whole_disk_ctx(root.path(), &home, false);
        FsScanner.scan(ctx).await.unwrap();

        let mut findings = Vec::new();
        let mut trees = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanEvent::Finding { finding, .. } => findings.push(*finding),
                ScanEvent::DirTree { tree, .. } => trees.push(tree),
                _ => {}
            }
        }
        // Emitted twice (unsized, then sized) under the same id.
        let artifacts: BTreeSet<&Path> = findings
            .iter()
            .filter(|f| f.kind == FindingKind::BuildArtifact)
            .filter_map(|f| f.path.as_deref())
            .collect();
        assert_eq!(
            artifacts,
            BTreeSet::from([user_proj.join("node_modules").as_path()]),
            "only the user's project is an artifact: {findings:?}"
        );

        let mut repos = Vec::new();
        let mut repo_rx = repo_rx.unwrap();
        while let Ok(d) = repo_rx.try_recv() {
            repos.push(d.root);
        }
        assert_eq!(
            repos,
            vec![user_proj.clone()],
            "system repos never reach git"
        );

        // Both halves are in the tree with their bytes.
        let tree = &trees[0];
        let sys = tree
            .node
            .find(&tree.root, &sys_proj)
            .expect("system project in tree");
        let user = tree
            .node
            .find(&tree.root, &user_proj)
            .expect("user project in tree");
        assert_eq!(sys.files, user.files);
        assert_eq!(sys.alloc, user.alloc);
    }

    #[tokio::test]
    async fn discovery_only_skips_system_dirs() {
        let (root, home, user_proj, sys_proj) = whole_disk_fixture();
        let (ctx, rx, repo_rx) = whole_disk_ctx(root.path(), &home, true);
        FsScanner.scan(ctx).await.unwrap();

        let findings = drain(rx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].meta["host_discovery"], true);
        let mut repos = Vec::new();
        let mut repo_rx = repo_rx.unwrap();
        while let Ok(d) = repo_rx.try_recv() {
            repos.push(d.root);
        }
        assert_eq!(repos, vec![user_proj]);
        let _ = sys_proj;
    }

    #[tokio::test]
    async fn trash_row_is_sized_and_offers_permanent_empty() {
        let home = tempfile::tempdir().unwrap();
        let trash = home.path().join(".Trash");
        fs::create_dir_all(trash.join("old")).unwrap();
        fs::write(trash.join("old/file"), vec![0u8; 8192]).unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        let row = findings
            .iter()
            .find(|f| f.kind == FindingKind::CacheDir && f.path.as_deref() == Some(trash.as_path()))
            .expect("Trash cache row");
        assert_eq!(row.title, "Trash");
        assert_eq!(row.meta["group"], "Trash");
        assert!(row.size_bytes.unwrap() >= 8192);
        let remedy = row.remedies.first().expect("empty trash remedy");
        assert!(remedy.destructive);
        assert_eq!(
            remedy.command.rendered(),
            format!("find {} -mindepth 1 -delete", trash.display())
        );
        assert_eq!(remedy.reclaims_bytes, row.size_bytes);

        let category = findings
            .iter()
            .find(|f| f.kind == FindingKind::DiskCategory && f.title == "Trash")
            .expect("Trash disk category");
        assert_eq!(category.size_bytes, row.size_bytes);
    }

    #[tokio::test]
    async fn tool_cache_targets_are_surfaced_with_trash_remedies() {
        let home = tempfile::tempdir().unwrap();
        for rel in [
            ".cache/gh",
            ".cache/codex-runtimes",
            ".cache/pre-commit",
            ".bundle/cache",
            ".xcodegen/cache",
            ".config/sentry/cache",
            ".grok/marketplace-cache",
        ] {
            let dir = home.path().join(rel);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("f"), vec![0u8; 4096]).unwrap();
        }
        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        for rel in [
            "~/.cache/gh",
            "~/.cache/codex-runtimes",
            "~/.cache/pre-commit",
            "~/.bundle/cache",
            "~/.xcodegen/cache",
            "~/.config/sentry/cache",
            "~/.grok/marketplace-cache",
        ] {
            let path = Paths::from_home(home.path()).expand(rel);
            let row = findings
                .iter()
                .find(|f| {
                    f.kind == FindingKind::CacheDir && f.path.as_deref() == Some(path.as_path())
                })
                .unwrap_or_else(|| panic!("missing cache row for {rel}"));
            assert!(row.size_bytes.unwrap() >= 4096);
            assert!(matches!(
                row.remedies[0].command,
                RemedyCommand::Trash { .. }
            ));
        }
    }

    #[tokio::test]
    async fn categories_sum_extra_roots() {
        let home = tempfile::tempdir().unwrap();
        // "Package caches" = ~/Library/pnpm + ~/.npm + ~/.cargo + …
        for (dir, size) in [("Library/pnpm", 4096), (".npm", 8192), (".cargo", 4096)] {
            fs::create_dir_all(home.path().join(dir)).unwrap();
            fs::write(home.path().join(dir).join("f"), vec![0u8; size]).unwrap();
        }

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        let cats: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.kind == FindingKind::DiskCategory)
            .collect();
        let pkg = cats
            .iter()
            .find(|f| f.title == "Package caches")
            .unwrap_or_else(|| panic!("Package caches present: {cats:?}"));
        assert_eq!(pkg.meta["files"], 3);
        assert_eq!(pkg.size_bytes, Some(4096 + 8192 + 4096));
        assert_eq!(
            pkg.path.as_deref(),
            Some(home.path().join("Library/pnpm").as_path())
        );
        assert!(
            cats.iter()
                .all(|f| f.title != "Applications" && f.title != "macOS"),
            "categories outside the walked roots are absent: {cats:?}"
        );
    }

    #[tokio::test]
    async fn agent_worktrees_category_aggregates_all_roots_and_handles_missing_primary() {
        // Case 1: primary (`~/.codex/worktrees`) is absent; only `~/.t3/worktrees` exists.
        let t3_only_home = tempfile::tempdir().unwrap();
        let t3 = t3_only_home.path().join(".t3/worktrees");
        fs::create_dir_all(&t3).unwrap();
        fs::write(t3.join("a"), vec![0u8; 4096]).unwrap();

        let (ctx, rx, _) = ctx_for(t3_only_home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        let cat = findings
            .iter()
            .find(|f| f.kind == FindingKind::DiskCategory && f.title == "Agent worktrees")
            .expect("Agent worktrees present when only ~/.t3/worktrees exists");
        assert_eq!(
            cat.id,
            FindingId::new(FindingKind::DiskCategory, "~/.codex/worktrees")
        );
        assert_eq!(cat.path.as_deref(), Some(t3.as_path()));
        assert_eq!(cat.meta_strs("roots"), vec![t3.display().to_string()]);
        assert_eq!(cat.meta["files"], 1);
        assert_eq!(cat.meta["complete"], true);
        assert_eq!(
            cat.size_bytes,
            Some(crate::scan::sizing::du_blocks(&t3, &|| false))
        );

        // Case 2: all three agent worktree roots exist and are summed together.
        let all_home = tempfile::tempdir().unwrap();
        let codex = all_home.path().join(".codex/worktrees");
        let t3 = all_home.path().join(".t3/worktrees");
        let claude = all_home.path().join(".claude/worktrees");
        for (dir, size) in [(&codex, 4096), (&t3, 8192), (&claude, 4096)] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("f"), vec![0u8; size]).unwrap();
        }

        let (ctx, rx, _) = ctx_for(all_home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        let cat = findings
            .iter()
            .find(|f| f.kind == FindingKind::DiskCategory && f.title == "Agent worktrees")
            .expect("Agent worktrees present when all three roots exist");
        assert_eq!(
            cat.id,
            FindingId::new(FindingKind::DiskCategory, "~/.codex/worktrees")
        );
        assert_eq!(cat.path.as_deref(), Some(codex.as_path()));
        assert_eq!(
            cat.meta_strs("roots"),
            vec![
                codex.display().to_string(),
                t3.display().to_string(),
                claude.display().to_string(),
            ]
        );
        assert_eq!(cat.meta["files"], 3);
        assert_eq!(cat.meta["complete"], true);
        let expected = crate::scan::sizing::du_blocks(&codex, &|| false)
            + crate::scan::sizing::du_blocks(&t3, &|| false)
            + crate::scan::sizing::du_blocks(&claude, &|| false);
        assert_eq!(cat.size_bytes, Some(expected));
    }

    #[tokio::test]
    async fn fixed_target_per_subdir_reads_children_from_tree() {
        let home = tempfile::tempdir().unwrap();
        let caches = home.path().join("Library/Caches");
        fs::create_dir_all(caches.join("a")).unwrap();
        fs::create_dir_all(caches.join("b")).unwrap();
        fs::write(caches.join("a/f1"), vec![0u8; 4096]).unwrap();
        fs::write(caches.join("b/f2"), vec![0u8; 8192]).unwrap();

        let (ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);

        let cache_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.kind == FindingKind::CacheDir)
            .collect();
        let a = cache_findings
            .iter()
            .find(|f| f.path.as_deref() == Some(caches.join("a").as_path()))
            .expect("a cache dir");
        let b = cache_findings
            .iter()
            .find(|f| f.path.as_deref() == Some(caches.join("b").as_path()))
            .expect("b cache dir");
        assert_eq!(
            a.size_bytes,
            Some(crate::scan::sizing::du_blocks(&caches.join("a"), &|| false))
        );
        assert_eq!(
            b.size_bytes,
            Some(crate::scan::sizing::du_blocks(&caches.join("b"), &|| false))
        );
    }

    fn saturated_event_channel() -> (mpsc::Sender<ScanEvent>, mpsc::Receiver<ScanEvent>) {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(ScanEvent::Progress {
            scanner: ScannerId::Fs,
            gen: 1,
            msg: "fixture saturation".into(),
            done: 0,
            total: None,
        })
        .unwrap();
        (tx, rx)
    }

    #[tokio::test]
    async fn saturated_progress_delivery_observes_cancellation_with_receiver_alive() {
        use std::future::Future;
        use std::task::Poll;

        let home = tempfile::tempdir().unwrap();
        let (tx, mut rx) = saturated_event_channel();
        let stop = CancellationToken::new();
        let mut progress = Box::pin(report_progress(
            tx,
            1,
            Arc::new(WalkStats::default()),
            stop.clone(),
            home.path().to_path_buf(),
        ));
        std::future::poll_fn(|context| {
            assert!(progress.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::time::sleep(PROGRESS_INTERVAL + Duration::from_millis(5)).await;
        std::future::poll_fn(|context| {
            assert!(progress.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;

        stop.cancel();
        tokio::time::timeout(Duration::from_secs(1), progress)
            .await
            .expect("cancellation interrupts the pending progress send");
        assert!(matches!(rx.try_recv(), Ok(ScanEvent::Progress { msg, .. })
            if msg == "fixture saturation"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn saturated_finding_delivery_cancels_and_closes_repository_pipe() {
        let home = tempfile::tempdir().unwrap();
        let (tx, mut rx) = saturated_event_channel();
        let token = CancellationToken::new();
        let (repo_tx, mut repo_rx) = repo_channel();
        let visitor = FsVisitor {
            tx,
            runtime: tokio::runtime::Handle::current(),
            gen: 1,
            token: token.clone(),
            config: Arc::new(Config::default()),
            repo_tx: Some(repo_tx),
            home: home.path().to_path_buf(),
            library: home.path().join("Library"),
            stale_after_days: 30,
            discovery_only: false,
            hits: Mutex::new(HashMap::new()),
            packages: Mutex::new(HashMap::new()),
            memory: Mutex::new(MemoryBudget::new(4096).reserve(0).unwrap()),
            resource_limited: std::sync::atomic::AtomicBool::new(false),
        };
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let mut worker = tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            visitor.emit(Finding::new(
                FindingKind::ToolCoverage,
                "fixture",
                "Fixture",
            ));
        });
        started_rx.await.unwrap();
        token.cancel();
        let completed = tokio::time::timeout(Duration::from_secs(1), &mut worker).await;
        if completed.is_err() {
            drop(rx);
            worker.await.unwrap();
            panic!("finding delivery ignored cancellation with a live receiver");
        }
        completed.unwrap().unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), repo_rx.recv())
            .await
            .unwrap()
            .is_none());
        assert!(matches!(rx.try_recv(), Ok(ScanEvent::Progress { .. })));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn saturated_scan_cancellation_finishes_and_closes_repository_pipe() {
        let home = tempfile::tempdir().unwrap();
        let repository = home.path().join("repository");
        fs::create_dir_all(repository.join(".git")).unwrap();
        fs::create_dir_all(repository.join("target")).unwrap();
        fs::write(repository.join("Cargo.toml"), "[package]\nname='fixture'\n").unwrap();
        let (mut ctx, original_rx, repo_rx) = ctx_for(home.path(), true, false, vec![]);
        drop(original_rx);
        let (tx, mut rx) = saturated_event_channel();
        ctx.tx = tx;
        let token = ctx.token.clone();
        let mut repo_rx = repo_rx.unwrap();
        let mut scanner = tokio::spawn(async move { FsScanner.scan(ctx).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut scanner)
                .await
                .is_err()
        );
        token.cancel();
        let completed = tokio::time::timeout(Duration::from_secs(2), &mut scanner).await;
        if completed.is_err() {
            drop(rx);
            scanner.await.unwrap().unwrap();
            panic!("scan cancellation hung on a saturated, live event receiver");
        }
        completed.unwrap().unwrap().unwrap();
        if let Some(discovered) = tokio::time::timeout(Duration::from_secs(1), repo_rx.recv())
            .await
            .unwrap()
        {
            assert_eq!(discovered.root, repository);
        }
        assert!(tokio::time::timeout(Duration::from_secs(1), repo_rx.recv())
            .await
            .unwrap()
            .is_none());
        assert!(matches!(rx.try_recv(), Ok(ScanEvent::Progress { .. })));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn aborted_scan_retains_detection_memory_until_derivation_worker_exits() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(
            home.path().join("Cargo.toml"),
            "[package]\nname='fixture'\n",
        )
        .unwrap();
        big_file(&home.path().join("loose.bin"));
        let budget = MemoryBudget::new(4 * 1024 * 1024);
        let paths = Arc::new(Paths::with_memory_budget(home.path(), budget.clone()));
        let baseline = budget.used();
        let detection_bytes = 4096 + target.as_os_str().len() * 8;
        let (mut ctx, original_rx, _) = ctx_for(home.path(), false, false, vec![]);
        drop(original_rx);
        let (tx, mut rx) = mpsc::channel(1);
        let observer = tx.clone();
        ctx.tx = tx;
        ctx.paths = paths.clone();
        let token = ctx.token.clone();
        let mut scanner = tokio::spawn(async move { FsScanner.scan(ctx).await });

        let indexed = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(event) = rx.recv().await {
                if matches!(event, ScanEvent::Progress { msg, .. } if msg.starts_with("Indexed ")) {
                    return true;
                }
            }
            false
        })
        .await;
        let blocked = tokio::time::timeout(Duration::from_secs(2), async {
            while observer.capacity() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        if !matches!(indexed, Ok(true)) || blocked.is_err() {
            token.cancel();
            drop(rx);
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut scanner).await;
            scanner.abort();
            panic!("derivation did not reach the saturated event delivery");
        }

        scanner.abort();
        let aborted = scanner.await.unwrap_err();
        let retained_after_abort = budget.used();
        token.cancel();
        let released = tokio::time::timeout(Duration::from_secs(2), async {
            while budget.used() != baseline {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(aborted.is_cancelled());
        assert!(
            retained_after_abort >= baseline + detection_bytes,
            "worker-owned detections lost their charge after abort: {retained_after_abort}"
        );
        released.expect("worker exit releases detection memory without dropping the receiver");
        assert!(matches!(rx.try_recv(), Ok(ScanEvent::DirTree { .. })));
    }

    #[tokio::test]
    async fn cancelled_discovery_reports_partial_coverage_and_closes_repository_pipe() {
        let home = tempfile::tempdir().unwrap();
        let (ctx, rx, repo_rx) = ctx_for(home.path(), true, true, vec![]);
        ctx.token.cancel();
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].meta["host_discovery"], true);
        assert_eq!(findings[0].meta["complete"], false);
        assert_eq!(findings[0].meta["walk_coverage"]["cancelled"], true);
        assert!(repo_rx.unwrap().recv().await.is_none());
    }

    #[tokio::test]
    async fn unreadable_discovery_root_reports_partial_coverage() {
        let home = tempfile::tempdir().unwrap();
        let (mut ctx, rx, repo_rx) = ctx_for(home.path(), true, true, vec![]);
        let mut config = (*ctx.config).clone();
        config.scan.roots = vec![home.path().join("missing").to_string_lossy().into_owned()];
        ctx.config = Arc::new(config);
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].meta["host_discovery"], true);
        assert_eq!(findings[0].meta["complete"], false);
        assert!(
            findings[0].meta["walk_coverage"]["unreadable"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(repo_rx.unwrap().recv().await.is_none());
    }

    #[tokio::test]
    async fn protected_hardlink_alias_keeps_safe_loose_candidate_without_assured_reclaim() {
        let home = tempfile::tempdir().unwrap();
        let loose = home.path().join("z-visible.bin");
        let protected = home.path().join(".Trash/a-protected.bin");
        big_file(&loose);
        fs::create_dir_all(protected.parent().unwrap()).unwrap();
        fs::hard_link(&loose, &protected).unwrap();

        let (ctx, rx) = ctx_tiny_threshold(home.path());
        FsScanner.scan(ctx).await.unwrap();
        let findings = drain(rx);
        let candidate = findings
            .iter()
            .find(|finding| {
                finding.kind == FindingKind::LargeFile
                    && finding.meta["group"] == "Large files"
                    && finding.path.as_deref() == Some(loose.as_path())
            })
            .expect("the safe loose alias remains a threshold candidate");
        assert!(candidate.size_bytes.unwrap() > 16 * 1024);
        let trash = candidate
            .remedies
            .iter()
            .find(
                |remedy| matches!(&remedy.command, RemedyCommand::Trash { path } if path == &loose),
            )
            .expect("only the loose alias is offered for Trash");
        assert_eq!(trash.reclaims_bytes, None);
        let coverage = candidate.coverage.as_deref().unwrap();
        assert!(
            coverage.contains("hardlinks")
                && coverage.contains("APFS")
                && coverage.contains("Trash")
        );
        assert!(!findings
            .iter()
            .any(|finding| finding.kind == FindingKind::LargeFile
                && finding.path.as_deref() == Some(protected.as_path())));
    }

    #[tokio::test]
    async fn cancelled_scan_emits_nothing_after_the_walk() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join("Documents")).unwrap();
        fs::write(home.path().join("Documents/f"), vec![0u8; 4096]).unwrap();

        let (ctx, mut rx, _) = ctx_for(home.path(), false, false, vec![]);
        ctx.token.cancel();
        FsScanner.scan(ctx).await.unwrap();

        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ScanEvent::DirTree { .. })),
            "cancelled scan must not emit DirTree: {events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(
                e,
                ScanEvent::Finding { finding, .. } if finding.kind == FindingKind::DiskCategory
            )),
            "cancelled scan must not emit DiskCategory findings: {events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(
                e,
                ScanEvent::Finding { finding, .. } if finding.meta["group"] == "Largest files"
            )),
            "cancelled scan must not emit Largest files findings: {events:?}"
        );
    }

    #[tokio::test]
    async fn custom_root_skips_scratch_while_default_home_includes_it() {
        let home = tempfile::tempdir().unwrap();
        let custom = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let leftover = scratch.path().join("old-run");
        fs::create_dir_all(&leftover).unwrap();
        fs::write(leftover.join("data.bin"), vec![b'x'; 2 * 1024 * 1024]).unwrap();

        let lsof_args = crate::scan::usage::lsof_args(crate::scan::usage::current_uid());
        let lsof_refs: Vec<&str> = lsof_args.iter().map(String::as_str).collect();
        let lsof_ok =
            || Arc::new(MockCommandRunner::new().on("lsof", &lsof_refs, "p1\nf1\nn/dev/null\n"));

        // Default Home scan (roots == [home], matching the engine): includes scratch.
        let (mut ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        ctx.runner = lsof_ok();
        FsScanner
            .scan_with_temp_roots(ctx, &[scratch.path().to_path_buf()], Duration::ZERO)
            .await
            .unwrap();
        let findings = drain(rx);
        let canon_leftover = leftover.canonicalize().unwrap();
        assert!(findings.iter().any(|f| {
            f.kind == FindingKind::CacheDir
                && f.meta["group"] == crate::scan::scratch::GROUP
                && f.path.as_deref() == Some(canon_leftover.as_path())
                && f.severity == Severity::Reclaimable
        }));

        // Custom root that does not contain scratch: skips scratch completely.
        let (mut ctx, rx, _) = ctx_for(home.path(), false, false, vec![]);
        Arc::make_mut(&mut ctx.config).scan.roots =
            vec![custom.path().to_string_lossy().into_owned()];
        ctx.runner = lsof_ok();
        FsScanner
            .scan_with_temp_roots(ctx, &[scratch.path().to_path_buf()], Duration::ZERO)
            .await
            .unwrap();
        let findings = drain(rx);
        assert!(findings
            .iter()
            .all(|f| f.meta["group"] != crate::scan::scratch::GROUP));

        // Discovery-only scan (git without disk): skips scratch completely.
        let (mut ctx, rx, _) = ctx_for(home.path(), false, true, vec![]);
        ctx.runner = lsof_ok();
        FsScanner
            .scan_with_temp_roots(ctx, &[scratch.path().to_path_buf()], Duration::ZERO)
            .await
            .unwrap();
        let findings = drain(rx);
        assert!(findings
            .iter()
            .all(|f| f.meta["group"] != crate::scan::scratch::GROUP));
    }
}
