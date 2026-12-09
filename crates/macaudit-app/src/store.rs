use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use macaudit::attribution::model::{Axis, Footprint, FootprintEntry, FootprintSet};
use macaudit::brewgraph::{BrewGraph, Direction as BrewDirection};
use macaudit::cleanup::{self, CleanupReport, ExecDeps, ExecEvent, PreflightReport, Refused};
use macaudit::config::{Config, DeleteMode, Paths};
use macaudit::correlate;
use macaudit::engine::{
    context_of_finding, Mode, RunContext, RunId, RunOptions, RunRequest, ScannerManager,
};
use macaudit::model::{
    group_key, Finding, FindingId, FindingKind, Remedy, RemedyCommand, ScanEvent, ScannerId,
    Severity,
};
use macaudit::registry;
use macaudit::remedy::{execution_remedies, PlannedAction, RealClipboard, RealTrash, RemedyEngine};
use macaudit::runner::{CommandRunner, RealCommandRunner};
use macaudit::scan::tcc;
use macaudit::scan::walk::{top_files_in, BigFile, DirNodeSummary, DirTree};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NavItem {
    Explore,
    Overview,
    Projects,
    AppStorage,
    Section(ScannerId),
}

#[derive(Clone, Debug, PartialEq)]
pub enum SectionStatus {
    Scanning {
        msg: String,
        done: u64,
        total: Option<u64>,
    },
    Done {
        duration: Duration,
    },
    Failed(String),
}

impl SectionStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self, SectionStatus::Done { .. } | SectionStatus::Failed(_))
    }

    pub fn is_scanning(&self) -> bool {
        matches!(self, SectionStatus::Scanning { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortCol {
    Size,
    Name,
    Severity,
    LastUsed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExploreSortCol {
    Alloc,
    Name,
    Files,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LensSortCol {
    Exclusive,
    Reach,
    Shared,
    Name,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewMode {
    Table,
    Treemap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrewViewMode {
    List,
    Deps,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditScope {
    SelectedRoot,
    GlobalAudit,
}

impl AuditScope {
    pub fn label(self) -> &'static str {
        match self {
            AuditScope::SelectedRoot => "Selected root",
            AuditScope::GlobalAudit => "Global audit",
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiskMetric {
    pub capacity: u64,
    pub used: u64,
    pub apfs_free: u64,
    pub macos_available: Option<u64>,
    pub purgeable: Option<u64>,
    pub tm_snapshots: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct CategoryStat {
    pub name: String,
    pub bytes: u64,
    pub reclaimable: u64,
    pub section: ScannerId,
    pub path: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct Recommendation {
    pub title: &'static str,
    pub detail: String,
    pub section: ScannerId,
    pub finding_ids: Vec<FindingId>,
    pub bytes: u64,
    pub markable: bool,
}

#[derive(Clone, Debug)]
pub struct ConfirmState {
    pub preflight: PreflightReport,
    pub affected: Vec<ScannerId>,
    pub extra_findings: BTreeMap<FindingId, Finding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanupPhase {
    Preflight,
    Executing { idx: usize, total: usize },
    Verifying,
    Done,
}

#[derive(Clone, Debug)]
pub struct CleanupRun {
    pub phase: CleanupPhase,
    pub actions: Vec<PlannedAction>,
    pub refused: Vec<Refused>,
    pub results: BTreeMap<usize, Result<String, String>>,
    pub cancelled: Vec<PlannedAction>,
    pub cancel_requested: bool,
    pub report: Option<CleanupReport>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModalKind {
    Confirm,
    CleanupProgress,
    CleanupReport,
    CustomRoot,
}

#[derive(Clone, Debug)]
pub struct ExploreSelection {
    pub path: PathBuf,
    pub is_file: bool,
    pub alloc: u64,
    pub apparent: Option<u64>,
    pub files: Option<u64>,
    pub dirs: Option<u64>,
}

pub struct AppOptions {
    pub home_override: Option<PathBuf>,
    pub initial_root: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub fake: bool,
    pub offline: bool,
    pub rm_mode: bool,
}

pub struct AuditStore {
    pub rt: Arc<tokio::runtime::Runtime>,
    pub manager: Arc<ScannerManager>,
    pub paths: Arc<Paths>,
    pub config: Arc<Config>,
    pub fake: bool,
    pub offline: bool,
    pub delete_mode: DeleteMode,
    pub has_full_disk_access: bool,

    // Current run
    pub run_id: RunId,
    pub selected_root: PathBuf,
    pub root_error: Option<String>,
    pub scan_cancelled: bool,
    scan_rx: Option<mpsc::Receiver<ScanEvent>>,
    rescan_rx: Option<mpsc::Receiver<ScanEvent>>,
    rescan_token: Option<CancellationToken>,
    rescan_gen: u64,
    rescan_active: Option<(ScannerId, u64)>,
    superseded_main_sections: BTreeSet<ScannerId>,
    needs_correlation: bool,

    // Full in-memory scan data (no loaded-page truncation!)
    pub findings: BTreeMap<ScannerId, BTreeMap<FindingId, Finding>>,
    pub status: BTreeMap<ScannerId, SectionStatus>,
    pub dir_tree: Option<Arc<DirTree>>,
    pub footprints: BTreeMap<Axis, Arc<FootprintSet>>,
    pub brew_graph: BrewGraph,
    pub activity: Vec<String>,

    // Navigation & selection
    pub nav: NavItem,
    pub show_inspector: bool,
    pub selected_finding: Option<FindingId>,
    pub section_search: String,
    pub section_sort: SortCol,
    pub section_sort_asc: bool,
    pub collapsed_groups: HashSet<String>,
    pub location_filter: Option<PathBuf>,

    // Brew explorer
    pub brew_view: BrewViewMode,
    pub brew_dir: BrewDirection,
    pub brew_expanded: HashSet<String>,

    // Explore state
    pub current_dir: Option<PathBuf>,
    pub back_stack: Vec<PathBuf>,
    pub explore_search: String,
    pub explore_sort: ExploreSortCol,
    pub explore_sort_asc: bool,
    pub selected_explore: Option<ExploreSelection>,
    pub hovered_tile: Option<String>,
    pub live_files_dir: Option<PathBuf>,
    pub live_files: Vec<BigFile>,
    live_files_rx: Option<mpsc::Receiver<(PathBuf, Vec<BigFile>)>>,

    // Lens state
    pub lens_view: ViewMode,
    pub lens_sort: LensSortCol,
    pub lens_sort_asc: bool,
    pub selected_owner: HashMap<Axis, String>,
    pub selected_entry: Option<FootprintEntry>,

    // Marking & cleanup
    pub marked: BTreeSet<FindingId>,
    pub remedy_choice: BTreeMap<FindingId, usize>,
    pub confirm: Option<ConfirmState>,
    pub cleanup: Option<CleanupRun>,
    pub last_report: Option<CleanupReport>,
    pub modal: Option<ModalKind>,
    pub custom_root_input: String,
    exec_rx: Option<mpsc::Receiver<ExecEvent>>,
    exec_stop: Option<CancellationToken>,
    exec_affected: Vec<ScannerId>,
}

impl AuditStore {
    pub fn new(opts: AppOptions) -> anyhow::Result<Self> {
        std::env::set_var("HOMEBREW_NO_AUTO_UPDATE", "1");

        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?,
        );

        let paths = match opts.home_override {
            Some(home) => Arc::new(Paths::from_home(home)),
            None => Arc::new(Paths::resolve()?),
        };
        let mut config = match opts.config_path {
            Some(ref p) => Config::load(p)?,
            None => Config::default(),
        };
        if opts.rm_mode {
            config.behavior.delete_mode = DeleteMode::Rm;
        }
        if opts.offline {
            config.network.offline = true;
        }
        let delete_mode = config.behavior.delete_mode;
        let offline = config.network.offline;
        let config = Arc::new(config);
        let runner: Arc<dyn CommandRunner> = Arc::new(RealCommandRunner);
        let mode = if opts.fake { Mode::Fake } else { Mode::Real };

        let initial_root = opts.initial_root.unwrap_or_else(|| paths.home.clone());
        let mut manager = ScannerManager::new(config.clone(), paths.clone(), runner, mode);
        if !offline && mode == Mode::Real {
            manager = manager.with_fetcher(Arc::new(macaudit::net::ReqwestFetcher::new()));
        }
        let manager = Arc::new(manager);

        let has_full_disk_access = if opts.fake {
            true
        } else {
            tcc::full_disk_access(&paths)
        };

        let mut store = Self {
            rt,
            manager,
            paths,
            config,
            fake: opts.fake,
            offline,
            delete_mode,
            has_full_disk_access,
            run_id: RunId(0),
            selected_root: initial_root.clone(),
            root_error: None,
            scan_cancelled: false,
            scan_rx: None,
            rescan_rx: None,
            rescan_token: None,
            rescan_gen: 0,
            rescan_active: None,
            superseded_main_sections: BTreeSet::new(),
            needs_correlation: false,
            findings: BTreeMap::new(),
            status: BTreeMap::new(),
            dir_tree: None,
            footprints: BTreeMap::new(),
            brew_graph: BrewGraph::default(),
            activity: Vec::new(),
            nav: NavItem::Explore,
            show_inspector: true,
            selected_finding: None,
            section_search: String::new(),
            section_sort: SortCol::Size,
            section_sort_asc: false,
            collapsed_groups: HashSet::new(),
            location_filter: None,
            brew_view: BrewViewMode::List,
            brew_dir: BrewDirection::Forward,
            brew_expanded: HashSet::new(),
            current_dir: None,
            back_stack: Vec::new(),
            explore_search: String::new(),
            explore_sort: ExploreSortCol::Alloc,
            explore_sort_asc: false,
            selected_explore: None,
            hovered_tile: None,
            live_files_dir: None,
            live_files: Vec::new(),
            live_files_rx: None,
            lens_view: ViewMode::Table,
            lens_sort: LensSortCol::Exclusive,
            lens_sort_asc: false,
            selected_owner: HashMap::new(),
            selected_entry: None,
            marked: BTreeSet::new(),
            remedy_choice: BTreeMap::new(),
            confirm: None,
            cleanup: None,
            last_report: None,
            modal: None,
            custom_root_input: initial_root.display().to_string(),
            exec_rx: None,
            exec_stop: None,
            exec_affected: Vec::new(),
        };

        store.start_run(initial_root);
        Ok(store)
    }

    pub fn home(&self) -> &Path {
        &self.paths.home
    }

    pub fn can_refresh(&self) -> bool {
        self.cleanup.is_none() && self.confirm.is_none()
    }

    pub fn is_scanning(&self) -> bool {
        self.status.values().any(SectionStatus::is_scanning)
    }

    pub fn can_cancel_scan(&self) -> bool {
        self.is_scanning() && !self.scan_cancelled && self.cleanup.is_none()
    }

    pub fn start_run(&mut self, root: PathBuf) {
        if !self.can_refresh() {
            return;
        }
        if let Some(tok) = self.rescan_token.take() {
            tok.cancel();
        }
        self.rescan_rx = None;
        self.rescan_active = None;
        self.superseded_main_sections.clear();
        let expanded = expand_input_root(&root.display().to_string(), &self.paths.home);
        let request = RunRequest {
            selected_root: expanded.clone(),
            options: RunOptions {
                offline: self.offline,
            },
        };
        let (tx, rx) = mpsc::channel::<ScanEvent>(256);
        let _guard = self.rt.enter();
        match self.manager.start_run(&tx, request) {
            Ok(run_id) => {
                let resolved_root = self
                    .manager
                    .current_run()
                    .map(|r| r.request.selected_root)
                    .unwrap_or(expanded);
                self.run_id = run_id;
                self.selected_root = resolved_root.clone();
                self.custom_root_input = resolved_root.display().to_string();
                self.root_error = None;
                self.scan_cancelled = false;
                self.scan_rx = Some(rx);
                self.needs_correlation = true;
                self.findings.clear();
                self.dir_tree = None;
                self.footprints.clear();
                self.brew_graph = BrewGraph::default();
                self.status.clear();
                for s in registry::REGISTRY {
                    self.status.insert(
                        s.id,
                        SectionStatus::Scanning {
                            msg: "Starting...".into(),
                            done: 0,
                            total: None,
                        },
                    );
                }
                self.selected_finding = None;
                self.selected_explore = None;
                self.current_dir = Some(resolved_root.clone());
                self.back_stack.clear();
                self.live_files.clear();
                self.live_files_dir = None;
                self.selected_owner.clear();
                self.selected_entry = None;
                self.marked.clear();
                self.remedy_choice.clear();
                self.push_activity(format!("Scanning {}", resolved_root.display()));
                self.refresh_live_files_for(resolved_root);
            }
            Err(err) => {
                self.root_error = Some(err.to_string());
                self.push_activity(format!("Root error: {err}"));
            }
        }
    }

    pub fn refresh_all(&mut self) {
        let root = self.selected_root.clone();
        self.start_run(root);
    }

    pub fn rescan_section(&mut self, section: ScannerId) {
        if !self.can_refresh() {
            return;
        }
        // Coupled pipeline sections feed the ScanBus / repo pipe; run a full refresh for them.
        if matches!(
            section,
            ScannerId::Fs | ScannerId::Git | ScannerId::Projects | ScannerId::AppStorage
        ) {
            self.refresh_all();
            return;
        }
        if let Some(tok) = self.rescan_token.take() {
            tok.cancel();
        }
        if let Some((prev_section, _)) = self.rescan_active.take() {
            if prev_section != section
                && self
                    .status
                    .get(&prev_section)
                    .is_some_and(|st| !st.is_terminal())
            {
                self.status.insert(
                    prev_section,
                    SectionStatus::Failed("Rescan interrupted".into()),
                );
            }
        }
        self.rescan_gen = self.rescan_gen.wrapping_add(1);
        let gen = self.rescan_gen;
        self.rescan_active = Some((section, gen));
        self.superseded_main_sections.insert(section);
        self.scan_cancelled = false;
        self.needs_correlation = true;
        self.findings.remove(&section);
        if section == ScannerId::Brew {
            self.brew_graph = BrewGraph::default();
        }
        self.status.insert(
            section,
            SectionStatus::Scanning {
                msg: "Rescanning...".into(),
                done: 0,
                total: None,
            },
        );
        self.push_activity(format!("Rescanning {}", registry::section(section).title));

        let (tx, rx) = mpsc::channel::<ScanEvent>(128);
        let token = CancellationToken::new();
        self.rescan_rx = Some(rx);
        self.rescan_token = Some(token.clone());

        let fake = self.fake;
        let paths = Arc::new(self.paths.with_fresh_measurements());
        let mut cfg = (*self.config).clone();
        cfg.network.offline |= self.offline;
        let ctx = macaudit::scan::ScanCtx {
            tx: tx.clone(),
            token: token.clone(),
            gen,
            config: Arc::new(cfg),
            paths,
            runner: self.manager.runner(),
            current: section,
            repo_tx: None,
            repo_rx: None,
            fs_discovery_only: false,
        };
        let scanner: Box<dyn macaudit::scan::Scanner> = if fake {
            Box::new(macaudit::fake::FakeScanner::for_section(section))
        } else {
            (registry::section(section).build)()
        };

        self.rt.spawn(async move {
            let started = std::time::Instant::now();
            let _ = tx
                .send(ScanEvent::Started {
                    scanner: section,
                    gen,
                })
                .await;
            let res = scanner.scan(ctx).await;
            match res {
                Ok(()) => {
                    let _ = tx
                        .send(ScanEvent::Finished {
                            scanner: section,
                            gen,
                            duration: started.elapsed(),
                        })
                        .await;
                }
                Err(err) => {
                    let _ = tx
                        .send(ScanEvent::Failed {
                            scanner: section,
                            gen,
                            error: err.to_string(),
                        })
                        .await;
                }
            }
        });
    }

    pub fn cancel_scan(&mut self) {
        if !self.can_cancel_scan() {
            return;
        }
        self.scan_cancelled = true;
        if let Some(tok) = self.rescan_token.take() {
            tok.cancel();
        }
        self.scan_rx = None;
        self.rescan_rx = None;
        self.rescan_active = None;
        self.manager.cancel();
        for status in self.status.values_mut() {
            if !status.is_terminal() {
                *status = SectionStatus::Failed("Cancelled (partial results retained)".into());
            }
        }
        self.push_activity("Scan cancelled; partial results retained".into());
    }

    pub fn refresh_full_disk_access(&mut self) {
        if !self.fake {
            self.has_full_disk_access = tcc::full_disk_access(&self.paths);
        }
    }

    /// Drain pending scan, live-file, and cleanup events. Returns true if state changed.
    pub fn drain_events(&mut self) -> bool {
        let mut changed = false;

        // 1. Live files updates
        let mut live_update = None;
        if let Some(rx) = &mut self.live_files_rx {
            while let Ok(item) = rx.try_recv() {
                live_update = Some(item);
            }
        }
        if let Some((dir, files)) = live_update {
            if self.current_dir.as_ref() == Some(&dir) {
                self.live_files_dir = Some(dir);
                self.live_files = files;
                changed = true;
            }
        }

        // 2. Scan events (bounded batch per frame so UI stays responsive)
        let mut drained = Vec::new();
        let mut disconnected = false;
        if let Some(rx) = &mut self.scan_rx {
            for _ in 0..512 {
                match rx.try_recv() {
                    Ok(ev) => {
                        if !self.scan_cancelled
                            && ev.generation() == self.run_id.0
                            && !event_scanner(&ev)
                                .is_some_and(|s| self.superseded_main_sections.contains(&s))
                        {
                            drained.push(ev);
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.scan_rx = None;
        }
        let mut rescan_disconnected = false;
        if let Some(rx) = &mut self.rescan_rx {
            for _ in 0..256 {
                match rx.try_recv() {
                    Ok(ev) => {
                        if !self.scan_cancelled
                            && self.rescan_active
                                == event_scanner(&ev).map(|s| (s, ev.generation()))
                        {
                            drained.push(ev);
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        rescan_disconnected = true;
                        break;
                    }
                }
            }
        }
        if rescan_disconnected {
            self.rescan_rx = None;
            self.rescan_token = None;
            self.rescan_active = None;
        }
        if !drained.is_empty() {
            let mut brew_dirty = false;
            for ev in drained {
                changed = true;
                match ev {
                    ScanEvent::Started { scanner, .. } => {
                        self.status.insert(
                            scanner,
                            SectionStatus::Scanning {
                                msg: String::new(),
                                done: 0,
                                total: None,
                            },
                        );
                    }
                    ScanEvent::Progress {
                        scanner,
                        msg,
                        done,
                        total,
                        ..
                    } => {
                        self.status
                            .insert(scanner, SectionStatus::Scanning { msg, done, total });
                    }
                    ScanEvent::Finding {
                        scanner, finding, ..
                    } => {
                        if scanner == ScannerId::Brew {
                            brew_dirty = true;
                        }
                        self.findings
                            .entry(scanner)
                            .or_default()
                            .insert(finding.id, *finding);
                    }
                    ScanEvent::Finished {
                        scanner, duration, ..
                    } => {
                        self.status
                            .insert(scanner, SectionStatus::Done { duration });
                        if scanner == ScannerId::Brew {
                            brew_dirty = true;
                        }
                        if scanner == ScannerId::Fs {
                            self.refresh_full_disk_access();
                        }
                    }
                    ScanEvent::Failed { scanner, error, .. } => {
                        self.push_activity(format!("{}: {error}", scanner.slug()));
                        self.status.insert(scanner, SectionStatus::Failed(error));
                    }
                    ScanEvent::DirTree { tree, .. } => {
                        // Prefer the tree rooted at the selected root.
                        let is_selected = tree.root == self.selected_root;
                        if is_selected || self.dir_tree.is_none() {
                            let root = tree.root.clone();
                            self.dir_tree = Some(tree);
                            if self.current_dir.is_none() {
                                self.current_dir = Some(root.clone());
                                self.refresh_live_files_for(root);
                            }
                        }
                    }
                    ScanEvent::Footprints { set, .. } => {
                        self.footprints.insert(set.axis, set);
                    }
                }
            }
            if brew_dirty {
                if let Some(brew_map) = self.findings.get(&ScannerId::Brew) {
                    self.brew_graph = BrewGraph::from_findings(brew_map.values());
                }
            }
        }

        // Run correlation once all scanners reach terminal state for this run/rescan.
        if self.needs_correlation
            && !self.status.is_empty()
            && self.status.values().all(SectionStatus::is_terminal)
        {
            self.needs_correlation = false;
            let mut flat: BTreeMap<FindingId, Finding> = BTreeMap::new();
            for map in self.findings.values() {
                for (id, f) in map {
                    flat.insert(*id, f.clone());
                }
            }
            correlate::correlate(&mut flat);
            for f in flat.into_values() {
                let sec = f.kind.scanner();
                self.findings.entry(sec).or_default().insert(f.id, f);
            }
            if let Some(brew_map) = self.findings.get(&ScannerId::Brew) {
                self.brew_graph = BrewGraph::from_findings(brew_map.values());
            }
            self.push_activity(format!(
                "Scan finished: {} reclaimable",
                crate::fmt::bytes(self.total_reclaimable_bytes())
            ));
            changed = true;
        }

        // 3. Cleanup execution events
        let mut exec_events = Vec::new();
        let mut exec_done = false;
        if let Some(rx) = &mut self.exec_rx {
            while let Ok(ev) = rx.try_recv() {
                if matches!(ev, ExecEvent::Finished(_)) {
                    exec_done = true;
                }
                exec_events.push(ev);
            }
        }
        if exec_done {
            self.exec_rx = None;
            self.exec_stop = None;
        }
        for ev in exec_events {
            changed = true;
            self.apply_exec_event(ev);
        }

        changed
    }

    fn apply_exec_event(&mut self, ev: ExecEvent) {
        let Some(run) = self.cleanup.as_mut() else {
            return;
        };
        match ev {
            ExecEvent::PreflightDone(report) => {
                let total = report.ok.len();
                run.actions = report.ok;
                run.refused.extend(report.refused);
                run.phase = CleanupPhase::Executing { idx: 0, total };
            }
            ExecEvent::ActionStarted(idx) => {
                let total = run.actions.len();
                run.phase = CleanupPhase::Executing { idx, total };
            }
            ExecEvent::ActionDone(idx, res) => {
                if let Ok(msg) = &res {
                    self.activity.push(msg.clone());
                } else if let Err(err) = &res {
                    self.activity.push(format!("Cleanup error: {err}"));
                }
                run.results.insert(idx, res);
            }
            ExecEvent::Executed { cancelled } => {
                run.cancelled = cancelled;
                run.phase = CleanupPhase::Verifying;
            }
            ExecEvent::Verifying => {
                run.phase = CleanupPhase::Verifying;
            }
            ExecEvent::Finished(report) => {
                let summary = report.summary();
                run.phase = CleanupPhase::Done;
                run.report = Some((*report).clone());
                self.last_report = Some(*report);
                self.push_activity(summary);
                let should_rescan = !self.exec_affected.is_empty();
                self.exec_affected.clear();
                if should_rescan {
                    // Refresh findings after cleanup completes (user can inspect finished modal first).
                }
            }
        }
    }

    pub fn push_activity(&mut self, line: String) {
        self.activity.push(line);
        if self.activity.len() > 200 {
            self.activity.remove(0);
        }
    }

    // ---- Queries & Whole-Scan Analytics ----

    pub fn finding(&self, id: FindingId) -> Option<&Finding> {
        self.findings.values().find_map(|m| m.get(&id))
    }

    pub fn section_count(&self, section: ScannerId) -> usize {
        self.findings.get(&section).map_or(0, BTreeMap::len)
    }

    pub fn section_reclaimable_bytes(&self, section: ScannerId) -> u64 {
        self.findings
            .get(&section)
            .map(|m| {
                m.values()
                    .filter(|f| f.severity == Severity::Reclaimable && !is_brew_summary_row(f))
                    .filter_map(|f| f.size_bytes)
                    .sum()
            })
            .unwrap_or(0)
    }

    pub fn total_reclaimable_bytes(&self) -> u64 {
        ScannerId::ALL
            .iter()
            .filter(|s| !matches!(s, ScannerId::Projects | ScannerId::AppStorage))
            .map(|s| self.section_reclaimable_bytes(*s))
            .sum()
    }

    pub fn audit_scope(&self, finding: &Finding) -> AuditScope {
        match context_of_finding(finding, &self.selected_root, &self.paths.home) {
            RunContext::Disk { .. } => AuditScope::SelectedRoot,
            RunContext::AuditHost { .. } => AuditScope::GlobalAudit,
        }
    }

    pub fn disk_metric(&self) -> Option<DiskMetric> {
        let sys = self.findings.get(&ScannerId::System)?;
        let f = sys
            .values()
            .find(|f| f.kind == FindingKind::SystemMetric && f.meta_str("role") == Some("disk"))?;
        let capacity = f.meta_u64("capacity_bytes")?;
        let used = f.meta_u64("used_bytes")?;
        let apfs_free = f
            .meta_u64("apfs_free_bytes")
            .or_else(|| f.meta_u64("free_bytes"))?;
        Some(DiskMetric {
            capacity,
            used,
            apfs_free,
            macos_available: f.meta_u64("macos_available_bytes"),
            purgeable: f.meta_u64("purgeable_bytes"),
            tm_snapshots: f.meta_u64("tm_local_snapshots"),
        })
    }

    pub fn storage_categories(&self) -> Vec<CategoryStat> {
        let mut out = Vec::new();
        if let Some(fs) = self.findings.get(&ScannerId::Fs) {
            let reclaimable_fs: Vec<&Finding> = fs
                .values()
                .filter(|f| {
                    f.severity == Severity::Reclaimable && f.kind != FindingKind::DiskCategory
                })
                .collect();
            for f in fs.values() {
                if f.kind != FindingKind::DiskCategory {
                    continue;
                }
                let name = f.meta_str("category").unwrap_or(&f.title).to_string();
                let reclaimable = if let Some(root) = &f.path {
                    reclaimable_fs
                        .iter()
                        .filter(|r| r.path.as_ref().is_some_and(|p| p.starts_with(root)))
                        .filter_map(|r| r.size_bytes)
                        .sum()
                } else {
                    0
                };
                out.push(CategoryStat {
                    name,
                    bytes: f.size_bytes.unwrap_or(0),
                    reclaimable,
                    section: ScannerId::Fs,
                    path: f.path.clone(),
                });
            }
        }

        let mut add_whole = |name: &str, section: ScannerId| {
            let Some(map) = self.findings.get(&section) else {
                return;
            };
            let items: Vec<&Finding> = map.values().filter(|f| !is_brew_summary_row(f)).collect();
            let bytes: u64 = items.iter().filter_map(|f| f.size_bytes).sum();
            if bytes == 0 {
                return;
            }
            let rec: u64 = items
                .iter()
                .filter(|f| f.severity == Severity::Reclaimable)
                .filter_map(|f| f.size_bytes)
                .sum();
            out.push(CategoryStat {
                name: name.into(),
                bytes,
                reclaimable: rec,
                section,
                path: None,
            });
        };
        add_whole("Homebrew", ScannerId::Brew);
        add_whole("Docker", ScannerId::Docker);
        add_whole("Simulators", ScannerId::Simulator);

        out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
        out
    }

    pub fn reclaimable_breakdown(&self) -> Vec<(String, u64)> {
        let mut buckets: BTreeMap<&'static str, u64> = BTreeMap::new();
        for (sec, map) in &self.findings {
            if matches!(sec, ScannerId::Projects | ScannerId::AppStorage) {
                continue;
            }
            for f in map.values() {
                if f.severity != Severity::Reclaimable || is_brew_summary_row(f) {
                    continue;
                }
                let Some(sz) = f.size_bytes.filter(|&b| b > 0) else {
                    continue;
                };
                let label = match f.kind {
                    FindingKind::BuildArtifact => {
                        if is_stale_artifact(f) {
                            "Stale build artifacts"
                        } else {
                            "Recent build artifacts"
                        }
                    }
                    FindingKind::CacheDir => "Developer caches",
                    FindingKind::BrewFormula => "Homebrew",
                    FindingKind::DockerObject => "Docker",
                    FindingKind::Simulator => "Simulators",
                    FindingKind::LocalSnapshot => "Time Machine snapshots",
                    FindingKind::GlobalTool => "Orphaned tools",
                    FindingKind::RuntimeVersion => "Toolchains",
                    _ => "Other",
                };
                *buckets.entry(label).or_default() += sz;
            }
        }
        let mut out: Vec<(String, u64)> = buckets
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.1));
        out
    }

    pub fn recommendations(&self) -> Vec<Recommendation> {
        let mut out = Vec::new();
        let fs_all: Vec<&Finding> = self
            .findings
            .get(&ScannerId::Fs)
            .map(|m| m.values().collect())
            .unwrap_or_default();
        let brew_all: Vec<&Finding> = self
            .findings
            .get(&ScannerId::Brew)
            .map(|m| m.values().filter(|f| !is_brew_summary_row(f)).collect())
            .unwrap_or_default();

        let mut push_rec = |_id: &'static str,
                            title: &'static str,
                            detail: String,
                            section: ScannerId,
                            items: Vec<&Finding>,
                            markable: bool| {
            if items.is_empty() {
                return;
            }
            let bytes = items.iter().filter_map(|f| f.size_bytes).sum();
            let finding_ids = items.iter().map(|f| f.id).collect();
            out.push(Recommendation {
                title,
                detail,
                section,
                finding_ids,
                bytes,
                markable,
            });
        };

        let stale: Vec<&Finding> = fs_all
            .iter()
            .copied()
            .filter(|f| is_stale_artifact(f))
            .collect();
        push_rec(
            "stale-artifacts",
            "Stale build artifacts",
            format!(
                "{} build directories untouched past the staleness window. Rebuilds recreate them.",
                stale.len()
            ),
            ScannerId::Fs,
            stale,
            true,
        );

        let fresh: Vec<&Finding> = fs_all
            .iter()
            .copied()
            .filter(|f| f.kind == FindingKind::BuildArtifact && !is_stale_artifact(f))
            .collect();
        push_rec(
            "fresh-artifacts",
            "Recent build artifacts",
            format!(
                "{} build directories in active projects. Next build recreates them.",
                fresh.len()
            ),
            ScannerId::Fs,
            fresh,
            true,
        );

        let caches: Vec<&Finding> = fs_all
            .iter()
            .copied()
            .filter(|f| f.kind == FindingKind::CacheDir && f.severity == Severity::Reclaimable)
            .collect();
        push_rec(
            "caches",
            "Developer caches",
            "Package-manager and tool caches rebuilt on demand.".into(),
            ScannerId::Fs,
            caches,
            true,
        );

        let autoremove: Vec<&Finding> = brew_all
            .iter()
            .copied()
            .filter(|f| f.meta.get("autoremove_candidate").and_then(|v| v.as_bool()) == Some(true))
            .collect();
        push_rec(
            "brew-autoremove",
            "Homebrew autoremove candidates",
            "Dependencies installed for packages you no longer have.".into(),
            ScannerId::Brew,
            autoremove,
            true,
        );

        let docker: Vec<&Finding> = self
            .findings
            .get(&ScannerId::Docker)
            .map(|m| {
                m.values()
                    .filter(|f| f.severity == Severity::Reclaimable)
                    .collect()
            })
            .unwrap_or_default();
        push_rec(
            "docker",
            "Docker leftovers",
            "Unused images, stopped containers, volumes, and build cache.".into(),
            ScannerId::Docker,
            docker,
            true,
        );

        let sims: Vec<&Finding> = self
            .findings
            .get(&ScannerId::Simulator)
            .map(|m| {
                m.values()
                    .filter(|f| f.severity == Severity::Reclaimable)
                    .collect()
            })
            .unwrap_or_default();
        push_rec(
            "simulators",
            "Unused simulators",
            "Unavailable iOS simulator devices and runtimes.".into(),
            ScannerId::Simulator,
            sims,
            true,
        );

        let tm: Vec<&Finding> = self
            .findings
            .get(&ScannerId::TimeMachine)
            .map(|m| {
                m.values()
                    .filter(|f| f.severity == Severity::Reclaimable)
                    .collect()
            })
            .unwrap_or_default();
        push_rec(
            "time-machine",
            "Local Time Machine snapshots",
            "APFS snapshots held on the internal disk between backups.".into(),
            ScannerId::TimeMachine,
            tm,
            true,
        );

        let ios_backups: Vec<&Finding> = fs_all
            .iter()
            .copied()
            .filter(|f| f.kind == FindingKind::IosBackup)
            .collect();
        push_rec(
            "ios-backups",
            "iOS backups",
            "Finder device backups on disk. Review before deleting.".into(),
            ScannerId::Fs,
            ios_backups,
            false,
        );

        let large_files: Vec<&Finding> = fs_all
            .iter()
            .copied()
            .filter(|f| {
                f.kind == FindingKind::LargeFile
                    && f.meta.get("data_library").and_then(|v| v.as_bool()) != Some(true)
            })
            .collect();
        push_rec(
            "large-files",
            "Large files",
            "Loose files above the size threshold. Review before removing.".into(),
            ScannerId::Fs,
            large_files,
            false,
        );

        let outdated: Vec<&Finding> = brew_all
            .iter()
            .copied()
            .filter(|f| f.meta.get("outdated").and_then(|v| v.as_bool()) == Some(true))
            .collect();
        push_rec(
            "brew-outdated",
            "Outdated Homebrew packages",
            "Newer versions are available via brew upgrade.".into(),
            ScannerId::Brew,
            outdated,
            false,
        );

        let intel_apps: Vec<&Finding> = self
            .findings
            .get(&ScannerId::Apps)
            .map(|m| {
                m.values()
                    .filter(|f| f.kind == FindingKind::App && f.meta_str("arch") == Some("x86_64"))
                    .collect()
            })
            .unwrap_or_default();
        push_rec(
            "intel-apps",
            "Intel-only apps",
            "Apps running under Rosetta on Apple silicon.".into(),
            ScannerId::Apps,
            intel_apps,
            false,
        );

        out
    }

    pub fn largest_owners(&self, axis: Axis, limit: usize) -> Vec<&Footprint> {
        let Some(set) = self.footprints.get(&axis) else {
            return Vec::new();
        };
        let mut list: Vec<&Footprint> = set.footprints.iter().collect();
        list.sort_by(|a, b| {
            b.exclusive
                .cmp(&a.exclusive)
                .then_with(|| a.owner.name.cmp(&b.owner.name))
        });
        list.truncate(limit);
        list
    }

    pub fn visible_section_findings(&self, section: ScannerId) -> Vec<&Finding> {
        let Some(map) = self.findings.get(&section) else {
            return Vec::new();
        };
        let query = self.section_search.trim().to_ascii_lowercase();
        let loc = self.location_filter.as_deref();
        let mut rows: Vec<&Finding> = map
            .values()
            .filter(|f| {
                if let Some(prefix) = loc {
                    if section == ScannerId::Fs {
                        match &f.path {
                            Some(p) if p.starts_with(prefix) => {}
                            _ => return false,
                        }
                    }
                }
                if query.is_empty() {
                    return true;
                }
                f.title.to_ascii_lowercase().contains(&query)
                    || f.detail.to_ascii_lowercase().contains(&query)
                    || group_key(f).to_ascii_lowercase().contains(&query)
                    || f.path
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains(&query))
            })
            .collect();

        rows.sort_by(|a, b| {
            let ord = match self.section_sort {
                SortCol::Size => a
                    .size_bytes
                    .unwrap_or(0)
                    .cmp(&b.size_bytes.unwrap_or(0))
                    .then_with(|| b.title.cmp(&a.title)),
                SortCol::Name => a
                    .title
                    .to_ascii_lowercase()
                    .cmp(&b.title.to_ascii_lowercase()),
                SortCol::Severity => a
                    .severity
                    .cmp(&b.severity)
                    .then_with(|| a.size_bytes.unwrap_or(0).cmp(&b.size_bytes.unwrap_or(0))),
                SortCol::LastUsed => a.last_used.cmp(&b.last_used),
            };
            if self.section_sort_asc {
                ord
            } else {
                ord.reverse()
            }
        });
        rows
    }

    // ---- Explore Navigation & Search ----

    pub fn current_dir_summary(&self) -> Option<DirNodeSummary> {
        let tree = self.dir_tree.as_ref()?;
        let target = self.current_dir.as_deref().unwrap_or(&tree.root);
        tree.summary_at(target, 1)
    }

    pub fn explore_children_sorted(&self) -> Vec<DirNodeSummary> {
        let Some(summary) = self.current_dir_summary() else {
            return Vec::new();
        };
        let mut children = summary.children;
        children.sort_by(|a, b| {
            let ord = match self.explore_sort {
                ExploreSortCol::Alloc => a.alloc.cmp(&b.alloc).then_with(|| b.name.cmp(&a.name)),
                ExploreSortCol::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase()),
                ExploreSortCol::Files => a.files.cmp(&b.files).then_with(|| a.alloc.cmp(&b.alloc)),
            };
            if self.explore_sort_asc {
                ord
            } else {
                ord.reverse()
            }
        });
        children
    }

    pub fn explore_search_matches(&self) -> (Vec<DirNodeSummary>, Vec<BigFile>) {
        let q = self.explore_search.trim().to_ascii_lowercase();
        if q.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let Some(tree) = self.dir_tree.as_ref() else {
            return (Vec::new(), Vec::new());
        };
        let mut dirs = Vec::new();
        if let Some(root_ref) = tree.node.find(&tree.root, &tree.root) {
            let mut stack = vec![(root_ref, tree.root.clone())];
            while let Some((node, path)) = stack.pop() {
                if dirs.len() >= 500 {
                    break;
                }
                let name = node.name();
                if path != tree.root
                    && (name.to_ascii_lowercase().contains(&q)
                        || path.to_string_lossy().to_ascii_lowercase().contains(&q))
                {
                    dirs.push(DirNodeSummary {
                        name: name.into_owned(),
                        path: path.clone(),
                        alloc: node.alloc,
                        apparent: node.apparent,
                        files: node.files,
                        dirs: node.dirs,
                        errors: node.errors,
                        child_count: node.children().count() as u64,
                        children: Vec::new(),
                    });
                }
                for child in node.children() {
                    let child_path = path.join(child.name().as_ref());
                    stack.push((child, child_path));
                }
            }
        }
        dirs.sort_by_key(|a| std::cmp::Reverse(a.alloc));

        let files: Vec<BigFile> = tree
            .top_files
            .iter()
            .filter(|f| f.path.to_string_lossy().to_ascii_lowercase().contains(&q))
            .take(200)
            .cloned()
            .collect();

        (dirs, files)
    }

    pub fn navigate_explore(&mut self, path: PathBuf, record_back: bool) {
        if let Some(tree) = &self.dir_tree {
            if !path.starts_with(&tree.root) {
                crate::fmt::reveal_in_finder(&path);
                return;
            }
        }
        if record_back {
            if let Some(curr) = self.current_dir.clone() {
                if curr != path {
                    self.back_stack.push(curr);
                    if self.back_stack.len() > 64 {
                        self.back_stack.remove(0);
                    }
                }
            }
        }
        self.nav = NavItem::Explore;
        self.current_dir = Some(path.clone());
        self.selected_explore = None;
        self.hovered_tile = None;
        self.explore_search.clear();
        self.refresh_live_files_for(path);
    }

    pub fn explore_up(&mut self) {
        let Some(curr) = self.current_dir.clone() else {
            return;
        };
        if curr == self.selected_root {
            return;
        }
        if let Some(parent) = curr.parent() {
            self.navigate_explore(parent.to_path_buf(), true);
        }
    }

    pub fn explore_back(&mut self) {
        if let Some(prev) = self.back_stack.pop() {
            self.navigate_explore(prev, false);
        }
    }

    pub fn can_explore_up(&self) -> bool {
        self.current_dir
            .as_ref()
            .is_some_and(|p| p != &self.selected_root)
    }

    pub fn can_explore_back(&self) -> bool {
        !self.back_stack.is_empty()
    }

    fn refresh_live_files_for(&mut self, dir: PathBuf) {
        self.live_files.clear();
        self.live_files_dir = None;
        self.live_files_rx = None;
        if self.fake {
            self.live_files_dir = Some(dir);
            self.live_files = self
                .dir_tree
                .as_ref()
                .map(|t| t.top_files.iter().take(20).cloned().collect())
                .unwrap_or_default();
            return;
        }
        let (tx, rx) = mpsc::channel(2);
        self.live_files_rx = Some(rx);
        self.rt.spawn_blocking(move || {
            let files = top_files_in(&dir, 64);
            let _ = tx.blocking_send((dir, files));
        });
    }

    pub fn show_fs_findings_under(&mut self, path: PathBuf) {
        self.nav = NavItem::Section(ScannerId::Fs);
        self.location_filter = Some(path);
        self.section_search.clear();
        self.selected_finding = None;
    }

    // ---- Navigation Helpers ----

    pub fn select_nav(&mut self, item: NavItem) {
        if self.nav != item {
            self.nav = item;
            self.selected_finding = None;
            self.selected_entry = None;
            self.section_search.clear();
            self.location_filter = None;
        }
    }

    pub fn open_owner(&mut self, axis: Axis, owner_key: String) {
        self.nav = match axis {
            Axis::Projects => NavItem::Projects,
            Axis::AppStorage => NavItem::AppStorage,
        };
        self.selected_owner.insert(axis, owner_key);
        self.selected_entry = None;
    }

    pub fn close_owner(&mut self, axis: Axis) {
        self.selected_owner.remove(&axis);
        self.selected_entry = None;
    }

    pub fn current_owner(&self, axis: Axis) -> Option<&Footprint> {
        let key = self.selected_owner.get(&axis)?;
        let set = self.footprints.get(&axis)?;
        set.footprints.iter().find(|f| &f.owner.key == key)
    }

    // ---- Marking & Cleanup ----

    pub fn toggle_mark(&mut self, id: FindingId) {
        if !self.marked.remove(&id) {
            if self.marked.len() < 256 && self.finding(id).is_some() {
                self.marked.insert(id);
            }
        } else {
            self.remedy_choice.remove(&id);
        }
    }

    pub fn choose_remedy(&mut self, id: FindingId, idx: usize) {
        if self.finding(id).is_some() {
            self.remedy_choice.insert(id, idx);
            self.marked.insert(id);
        }
    }

    pub fn mark_recommendation(&mut self, rec: &Recommendation) {
        for &id in &rec.finding_ids {
            if self.marked.len() >= 256 {
                break;
            }
            if let Some(f) = self.finding(id) {
                if f.remedies.iter().any(|r| !r.alternative) {
                    self.marked.insert(id);
                }
            }
        }
    }

    pub fn marked_reclaimable_bytes(&self) -> u64 {
        self.marked
            .iter()
            .filter_map(|id| self.finding(*id))
            .filter_map(|f| {
                let choice = self.remedy_choice.get(&f.id).copied();
                let rems = execution_remedies(f, choice);
                let bytes: u64 = rems.iter().filter_map(|r| r.reclaims_bytes).sum();
                if bytes > 0 {
                    Some(bytes)
                } else {
                    f.size_bytes
                }
            })
            .sum()
    }

    pub fn open_confirm_marked(&mut self) {
        if !self.can_refresh() || self.marked.is_empty() {
            return;
        }
        let remedy_engine = RemedyEngine::new(self.delete_mode);
        let mut pairs: Vec<(FindingId, Remedy)> = Vec::new();
        let mut affected = Vec::new();
        for &id in &self.marked {
            if let Some(f) = self.finding(id) {
                let sec = f.kind.scanner();
                if !affected.contains(&sec) {
                    affected.push(sec);
                }
                let choice = self.remedy_choice.get(&id).copied();
                for r in execution_remedies(f, choice) {
                    pairs.push((id, r.clone()));
                }
            }
        }
        let planned = remedy_engine.plan(&pairs);
        let all_findings = self.all_findings_flat();
        let preflight = cleanup::preflight_static(&planned, &all_findings);
        self.confirm = Some(ConfirmState {
            preflight,
            affected,
            extra_findings: BTreeMap::new(),
        });
        self.modal = Some(ModalKind::Confirm);
    }

    /// Guarded Move-to-Trash (or rm -rf in --rm mode) for a selected Explore directory or file.
    pub fn open_confirm_explore_trash(&mut self, sel: &ExploreSelection) {
        if !self.can_refresh() {
            return;
        }
        let path = sel.path.clone();
        if path == Path::new("/") || path == self.paths.home {
            self.push_activity("Refusing to trash root or Home directory".into());
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let key = path.to_string_lossy().into_owned();
        let remedy = Remedy::new("Move to Trash", RemedyCommand::Trash { path: path.clone() })
            .destructive()
            .reclaims(Some(sel.alloc));
        let synthetic = Finding::new(FindingKind::LargeFile, &key, name)
            .detail("Selected in Explore")
            .path(path)
            .size(sel.alloc)
            .severity(Severity::Reclaimable)
            .remedy(remedy.clone());
        let id = synthetic.id;
        let remedy_engine = RemedyEngine::new(self.delete_mode);
        let planned = vec![remedy_engine.plan_one(id, &remedy)];
        let mut flat = self.all_findings_flat();
        flat.insert(id, synthetic.clone());
        let preflight = cleanup::preflight_static(&planned, &flat);
        let mut extra = BTreeMap::new();
        extra.insert(id, synthetic);
        self.confirm = Some(ConfirmState {
            preflight,
            affected: vec![ScannerId::Fs],
            extra_findings: extra,
        });
        self.modal = Some(ModalKind::Confirm);
    }

    pub fn dismiss_modal(&mut self) {
        if matches!(self.modal, Some(ModalKind::CleanupProgress)) {
            if let Some(run) = &self.cleanup {
                if run.phase != CleanupPhase::Done {
                    return;
                }
            }
            let was_done = self
                .cleanup
                .as_ref()
                .is_some_and(|c| c.phase == CleanupPhase::Done);
            self.cleanup = None;
            self.modal = None;
            if was_done && !self.fake {
                self.refresh_all();
            }
            return;
        }
        self.confirm = None;
        self.modal = None;
    }

    pub fn execute_confirmed_plan(&mut self) {
        let Some(confirm) = self.confirm.take() else {
            return;
        };
        if self.fake {
            let mut refused = confirm.preflight.refused;
            for a in confirm.preflight.ok {
                refused.push(Refused {
                    action: a,
                    reason: "Fake mode refuses physical cleanup side effects".into(),
                });
            }
            let report = CleanupReport {
                refused: refused.clone(),
                note: "Fake mode: no files or packages were modified.".into(),
                ..Default::default()
            };
            self.cleanup = Some(CleanupRun {
                phase: CleanupPhase::Done,
                actions: Vec::new(),
                refused,
                results: BTreeMap::new(),
                cancelled: Vec::new(),
                cancel_requested: false,
                report: Some(report.clone()),
            });
            self.last_report = Some(report);
            self.modal = Some(ModalKind::CleanupProgress);
            return;
        }

        for a in &confirm.preflight.ok {
            self.marked.remove(&a.finding_id);
            self.remedy_choice.remove(&a.finding_id);
        }

        let actions = confirm.preflight.ok.clone();
        let refused = confirm.preflight.refused.clone();
        self.cleanup = Some(CleanupRun {
            phase: CleanupPhase::Preflight,
            actions,
            refused,
            results: BTreeMap::new(),
            cancelled: Vec::new(),
            cancel_requested: false,
            report: None,
        });
        self.modal = Some(ModalKind::CleanupProgress);
        self.exec_affected = confirm.affected;

        let mut current = self.all_findings_flat();
        current.extend(confirm.extra_findings);

        let deps = ExecDeps {
            paths: self.paths.clone(),
            config: self.config.clone(),
            runner: self.manager.runner(),
            trash: Arc::new(RealTrash),
            clipboard: Arc::new(RealClipboard),
            delete_mode: self.delete_mode,
        };
        let (tx, rx) = mpsc::channel(64);
        let stop = CancellationToken::new();
        self.exec_rx = Some(rx);
        self.exec_stop = Some(stop.clone());
        let preflight = confirm.preflight;

        self.rt.spawn(async move {
            let _ = cleanup::run_confirmed_batch(preflight, current, deps, tx, stop).await;
        });
    }

    pub fn cancel_cleanup(&mut self) {
        if let Some(run) = &mut self.cleanup {
            run.cancel_requested = true;
        }
        if let Some(stop) = &self.exec_stop {
            stop.cancel();
        }
    }

    fn all_findings_flat(&self) -> BTreeMap<FindingId, Finding> {
        let mut flat = BTreeMap::new();
        for map in self.findings.values() {
            for (id, f) in map {
                flat.insert(*id, f.clone());
            }
        }
        flat
    }
}

pub fn expand_input_root(input: &str, home: &Path) -> PathBuf {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home.join(rest);
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        p
    } else {
        home.join(p)
    }
}

fn event_scanner(ev: &ScanEvent) -> Option<ScannerId> {
    match ev {
        ScanEvent::Started { scanner, .. }
        | ScanEvent::Progress { scanner, .. }
        | ScanEvent::Finding { scanner, .. }
        | ScanEvent::Finished { scanner, .. }
        | ScanEvent::Failed { scanner, .. } => Some(*scanner),
        ScanEvent::DirTree { .. } | ScanEvent::Footprints { .. } => None,
    }
}

pub fn is_brew_summary_row(f: &Finding) -> bool {
    f.kind == FindingKind::BrewFormula
        && f.meta.get("summary_row").and_then(|v| v.as_bool()) == Some(true)
}

pub fn is_stale_artifact(f: &Finding) -> bool {
    f.kind == FindingKind::BuildArtifact
        && f.meta.get("stale").and_then(|v| v.as_bool()) == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn drain_until_done(store: &mut AuditStore) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            store.drain_events();
            if !store.is_scanning() && !store.needs_correlation {
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!("fake scan did not complete within 10s");
    }

    #[test]
    fn fake_scan_populates_whole_scan_overview_and_explore() {
        let mut store = AuditStore::new(AppOptions {
            home_override: None,
            initial_root: None,
            config_path: None,
            fake: true,
            offline: true,
            rm_mode: false,
        })
        .expect("init store");
        drain_until_done(&mut store);

        assert!(store.total_reclaimable_bytes() > 0);
        assert!(store.disk_metric().is_some());
        assert!(!store.storage_categories().is_empty());
        assert!(!store.recommendations().is_empty());
        assert!(store.dir_tree.is_some());
        assert!(!store.brew_graph.is_empty());

        // Instant full-section search filters findings without truncation.
        let all_brew = store.visible_section_findings(ScannerId::Brew).len();
        assert!(all_brew > 0);
        store.section_search = "zzzz-nonexistent-term".into();
        assert_eq!(store.visible_section_findings(ScannerId::Brew).len(), 0);
        store.section_search.clear();

        // Guarded Explore Trash refuses Home and Boot Volume.
        store.open_confirm_explore_trash(&ExploreSelection {
            path: store.home().to_path_buf(),
            is_file: false,
            alloc: 1024,
            apparent: None,
            files: None,
            dirs: None,
        });
        assert!(store.confirm.is_none());

        // Fake-mode cleanup refuses physical mutations and produces a CleanupReport.
        let rec = store
            .recommendations()
            .into_iter()
            .find(|r| r.markable)
            .expect("markable recommendation");
        store.mark_recommendation(&rec);
        assert!(!store.marked.is_empty());
        store.open_confirm_marked();
        assert!(store.confirm.is_some());
        store.execute_confirmed_plan();
        assert!(store.last_report.is_some());
        assert_eq!(
            store.cleanup.as_ref().map(|c| c.phase.clone()),
            Some(CleanupPhase::Done)
        );
    }

    #[test]
    fn rescan_section_updates_only_target_section() {
        let mut store = AuditStore::new(AppOptions {
            home_override: None,
            initial_root: None,
            config_path: None,
            fake: true,
            offline: true,
            rm_mode: false,
        })
        .expect("init store");
        drain_until_done(&mut store);

        let before_apps = store.section_count(ScannerId::Apps);
        let run_before = store.run_id;
        store.rescan_section(ScannerId::Brew);
        assert_eq!(store.run_id, run_before);
        assert!(store.needs_correlation);
        assert_eq!(store.section_count(ScannerId::Apps), before_apps);

        // Inject a stale main-channel event for Brew and verify it is ignored.
        let (stale_tx, stale_rx) = mpsc::channel(4);
        let stale_finding = Finding::new(FindingKind::BrewFormula, "stale-formula", "stale");
        let stale_id = stale_finding.id;
        let _ = stale_tx.try_send(ScanEvent::Finding {
            scanner: ScannerId::Brew,
            gen: run_before.0,
            finding: Box::new(stale_finding),
        });
        store.scan_rx = Some(stale_rx);

        drain_until_done(&mut store);
        assert!(store.section_count(ScannerId::Brew) > 0);
        assert!(store.finding(stale_id).is_none());
        assert!(!store.needs_correlation);
        assert_eq!(store.section_count(ScannerId::Apps), before_apps);
    }

    #[test]
    fn cancel_scan_drops_late_events_and_sticks() {
        let mut store = AuditStore::new(AppOptions {
            home_override: None,
            initial_root: None,
            config_path: None,
            fake: true,
            offline: true,
            rm_mode: false,
        })
        .expect("init store");

        // Replace scan_rx with a controlled channel carrying queued post-cancel events.
        let (tx, rx) = mpsc::channel(8);
        let gen = store.run_id.0;
        let late = Finding::new(FindingKind::BrewFormula, "late-after-cancel", "late");
        let late_id = late.id;
        let _ = tx.try_send(ScanEvent::Finding {
            scanner: ScannerId::Brew,
            gen,
            finding: Box::new(late),
        });
        let _ = tx.try_send(ScanEvent::Finished {
            scanner: ScannerId::Brew,
            gen,
            duration: Duration::from_millis(5),
        });
        store.scan_rx = Some(rx);

        store.cancel_scan();
        store.drain_events();

        assert!(store.scan_cancelled);
        assert!(store.finding(late_id).is_none());
        assert!(matches!(
            store.status.get(&ScannerId::Brew),
            Some(SectionStatus::Failed(_))
        ));
    }

    #[test]
    fn navigate_explore_clears_previous_live_files_immediately() {
        let mut store = AuditStore::new(AppOptions {
            home_override: None,
            initial_root: None,
            config_path: None,
            fake: true,
            offline: true,
            rm_mode: false,
        })
        .expect("init store");
        drain_until_done(&mut store);

        // Simulate real-mode folder switch with pre-existing live_files from an earlier folder.
        store.fake = false;
        let root = store.selected_root.clone();
        store.live_files_dir = Some(root.join("old"));
        store.live_files = vec![BigFile {
            path: root.join("old/huge.bin"),
            alloc: 1024 * 1024,
        }];
        store.navigate_explore(root.join("nonexistent-subdir"), true);
        assert!(store.live_files.is_empty());
        assert!(store.live_files_dir.is_none());
    }
}
