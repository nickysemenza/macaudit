use std::cell::RefCell;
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
    pub roots: Vec<PathBuf>,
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrainOutcome {
    /// Any store state changed during this drain.
    pub changed: bool,
    /// A terminal, interactive, or async-result event arrived that should
    /// trigger an immediate UI repaint instead of coalescing.
    pub immediate: bool,
}

#[derive(Clone, Debug, Default)]
pub struct OverviewSnapshot {
    pub total_reclaimable: u64,
    pub disk_metric: Option<DiskMetric>,
    pub categories: Vec<CategoryStat>,
    pub breakdown: Vec<(String, u64)>,
    pub recommendations: Vec<Recommendation>,
}

pub const EXPLORE_TREEMAP_W: f32 = 1000.0;
pub const EXPLORE_TREEMAP_H: f32 = 300.0;

#[derive(Clone, Debug)]
pub struct ExploreViewSnapshot {
    pub summary: DirNodeSummary,
    pub children: Vec<DirNodeSummary>,
    pub tiles: Vec<crate::squarify::TreemapTile>,
    pub tile_color_by_path: HashMap<PathBuf, usize>,
}

#[derive(Clone, Debug)]
pub enum SectionListRow {
    GroupHeader {
        name: String,
        collapse_key: String,
        count: usize,
        bytes: u64,
        collapsed: bool,
    },
    Finding(FindingId),
}

#[derive(Clone, Debug)]
pub enum BrewDepRow {
    Node {
        node_id: String,
        name: String,
        explicit: bool,
        edge_count: usize,
        orphan_count: usize,
        size_bytes: Option<u64>,
        expanded: bool,
        finding_id: Option<FindingId>,
    },
    Edge {
        label: String,
        size_bytes: Option<u64>,
        finding_id: Option<FindingId>,
    },
}

#[derive(Default)]
struct BrewGraphBuild {
    graph: BrewGraph,
    orphan_counts: HashMap<String, usize>,
    finding_ids: HashMap<String, FindingId>,
}

type CorrelateResult = (u64, BTreeMap<FindingId, Finding>, BrewGraphBuild);
type ExploreSearchResult = (u64, Vec<DirNodeSummary>, Vec<BigFile>);

#[derive(Default)]
struct ReclaimableCache {
    version: u64,
    initialized: bool,
    by_section: HashMap<ScannerId, u64>,
    total: u64,
}

struct ExploreViewCacheKey {
    dir_tree_version: u64,
    current_dir: Option<PathBuf>,
    sort: ExploreSortCol,
    sort_asc: bool,
}

struct SectionIdsCacheKey {
    version: u64,
    section: ScannerId,
    search: String,
    sort: SortCol,
    sort_asc: bool,
    location_filter: Vec<PathBuf>,
}

struct SectionRowsCacheKey {
    version: u64,
    section: ScannerId,
    grouped: bool,
    search: String,
    sort: SortCol,
    sort_asc: bool,
    location_filter: Vec<PathBuf>,
    collapsed_groups: HashSet<String>,
}

struct BrewDepRowsCacheKey {
    version: u64,
    dir: BrewDirection,
    search: String,
    expanded: HashSet<String>,
}

struct LensOwnersCacheKey {
    version: u64,
    axis: Axis,
    sort: LensSortCol,
    sort_asc: bool,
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
    tcc_rx: Option<mpsc::Receiver<bool>>,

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
    correlate_gen: u64,
    correlate_rx: Option<mpsc::Receiver<CorrelateResult>>,
    brew_graph_gen: u64,
    brew_graph_rx: Option<mpsc::Receiver<(u64, BrewGraphBuild)>>,

    // Monotonic version counters for derived view caches
    findings_version: u64,
    dir_tree_version: u64,
    footprints_version: u64,
    brew_graph_version: u64,

    // Full in-memory scan data (no loaded-page truncation!)
    pub findings: BTreeMap<ScannerId, BTreeMap<FindingId, Finding>>,
    pub status: BTreeMap<ScannerId, SectionStatus>,
    pub dir_tree: Option<Arc<DirTree>>,
    pub footprints: BTreeMap<Axis, Arc<FootprintSet>>,
    pub brew_graph: BrewGraph,
    pub brew_orphan_counts: HashMap<String, usize>,
    pub brew_finding_ids: HashMap<String, FindingId>,
    pub activity: Vec<String>,

    // Navigation & selection
    pub nav: NavItem,
    pub show_inspector: bool,
    pub selected_finding: Option<FindingId>,
    pub section_search: String,
    pub section_sort: SortCol,
    pub section_sort_asc: bool,
    pub collapsed_groups: HashSet<String>,
    pub location_filter: Vec<PathBuf>,

    // Brew explorer
    pub brew_view: BrewViewMode,
    pub brew_dir: BrewDirection,
    pub brew_expanded: HashSet<String>,

    // Explore state
    pub current_dir: Option<PathBuf>,
    pub back_stack: Vec<PathBuf>,
    pub explore_search: String,
    pub explore_search_dirs: Vec<DirNodeSummary>,
    pub explore_search_files: Vec<BigFile>,
    pub explore_search_pending: bool,
    explore_search_gen: u64,
    explore_search_rx: Option<mpsc::Receiver<ExploreSearchResult>>,
    pub explore_sort: ExploreSortCol,
    pub explore_sort_asc: bool,
    pub selected_explore: Option<ExploreSelection>,
    pub hovered_tile: Option<String>,
    pub live_files_dir: Option<PathBuf>,
    pub live_files: Vec<BigFile>,
    live_files_rx: Option<mpsc::Receiver<(PathBuf, Vec<BigFile>)>>,

    // Lens state
    pub lens_view: ViewMode,
    /// App Storage only: show orphaned app data instead of the owner lens.
    pub app_storage_leftovers: bool,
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

    // Derived view caches (RefCell so &self render methods stay ergonomic)
    reclaimable_cache: RefCell<ReclaimableCache>,
    overview_cache: RefCell<Option<(u64, Arc<OverviewSnapshot>)>>,
    explore_view_cache: RefCell<Option<(ExploreViewCacheKey, Option<Arc<ExploreViewSnapshot>>)>>,
    section_ids_cache: RefCell<Option<(SectionIdsCacheKey, Arc<Vec<FindingId>>)>>,
    section_rows_cache: RefCell<Option<(SectionRowsCacheKey, Arc<Vec<SectionListRow>>)>>,
    brew_dep_rows_cache: RefCell<Option<(BrewDepRowsCacheKey, Arc<Vec<BrewDepRow>>)>>,
    lens_owners_cache: RefCell<Option<(LensOwnersCacheKey, Arc<Vec<usize>>)>>,
}

impl AuditStore {
    pub fn new(opts: AppOptions) -> anyhow::Result<Self> {
        std::env::set_var("HOMEBREW_NO_AUTO_UPDATE", "1");

        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .max_blocking_threads(8)
                .on_thread_start(|| {
                    macaudit::platform::qos::set_utility_qos();
                })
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

        // Default to true until the background TCC check completes so the
        // warning banner never flashes on startup or blocks the main thread.
        let mut store = Self {
            rt,
            manager,
            paths,
            config,
            fake: opts.fake,
            offline,
            delete_mode,
            has_full_disk_access: true,
            tcc_rx: None,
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
            correlate_gen: 0,
            correlate_rx: None,
            brew_graph_gen: 0,
            brew_graph_rx: None,
            findings_version: 0,
            dir_tree_version: 0,
            footprints_version: 0,
            brew_graph_version: 0,
            findings: BTreeMap::new(),
            status: BTreeMap::new(),
            dir_tree: None,
            footprints: BTreeMap::new(),
            brew_graph: BrewGraph::default(),
            brew_orphan_counts: HashMap::new(),
            brew_finding_ids: HashMap::new(),
            activity: Vec::new(),
            nav: NavItem::Explore,
            show_inspector: true,
            selected_finding: None,
            section_search: String::new(),
            section_sort: SortCol::Size,
            section_sort_asc: false,
            collapsed_groups: HashSet::new(),
            location_filter: Vec::new(),
            brew_view: BrewViewMode::List,
            brew_dir: BrewDirection::Forward,
            brew_expanded: HashSet::new(),
            current_dir: None,
            back_stack: Vec::new(),
            explore_search: String::new(),
            explore_search_dirs: Vec::new(),
            explore_search_files: Vec::new(),
            explore_search_pending: false,
            explore_search_gen: 0,
            explore_search_rx: None,
            explore_sort: ExploreSortCol::Alloc,
            explore_sort_asc: false,
            selected_explore: None,
            hovered_tile: None,
            live_files_dir: None,
            live_files: Vec::new(),
            live_files_rx: None,
            lens_view: ViewMode::Table,
            app_storage_leftovers: false,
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
            reclaimable_cache: RefCell::new(ReclaimableCache::default()),
            overview_cache: RefCell::new(None),
            explore_view_cache: RefCell::new(None),
            section_ids_cache: RefCell::new(None),
            section_rows_cache: RefCell::new(None),
            brew_dep_rows_cache: RefCell::new(None),
            lens_owners_cache: RefCell::new(None),
        };

        store.refresh_full_disk_access();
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

    #[allow(dead_code)]
    pub fn is_correlating(&self) -> bool {
        self.correlate_rx.is_some() || self.needs_correlation
    }

    #[allow(dead_code)]
    pub fn is_building_brew_graph(&self) -> bool {
        self.brew_graph_rx.is_some()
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
                self.correlate_gen = self.correlate_gen.wrapping_add(1);
                self.correlate_rx = None;
                self.brew_graph_gen = self.brew_graph_gen.wrapping_add(1);
                self.brew_graph_rx = None;
                self.explore_search_gen = self.explore_search_gen.wrapping_add(1);
                self.explore_search_rx = None;
                self.explore_search_dirs.clear();
                self.explore_search_files.clear();
                self.explore_search_pending = !self.explore_search.trim().is_empty();
                self.findings.clear();
                self.dir_tree = None;
                self.footprints.clear();
                self.brew_graph = BrewGraph::default();
                self.brew_orphan_counts.clear();
                self.brew_finding_ids.clear();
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
                self.findings_version = self.findings_version.wrapping_add(1);
                self.dir_tree_version = self.dir_tree_version.wrapping_add(1);
                self.footprints_version = self.footprints_version.wrapping_add(1);
                self.brew_graph_version = self.brew_graph_version.wrapping_add(1);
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
        self.correlate_gen = self.correlate_gen.wrapping_add(1);
        self.correlate_rx = None;
        self.findings.remove(&section);
        if section == ScannerId::Brew {
            self.brew_graph_gen = self.brew_graph_gen.wrapping_add(1);
            self.brew_graph_rx = None;
            self.brew_graph = BrewGraph::default();
            self.brew_orphan_counts.clear();
            self.brew_finding_ids.clear();
            self.brew_graph_version = self.brew_graph_version.wrapping_add(1);
        }
        self.status.insert(
            section,
            SectionStatus::Scanning {
                msg: "Rescanning...".into(),
                done: 0,
                total: None,
            },
        );
        self.findings_version = self.findings_version.wrapping_add(1);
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
                            error: format!("{err:#}"),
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
        self.needs_correlation = false;
        self.correlate_gen = self.correlate_gen.wrapping_add(1);
        self.correlate_rx = None;
        self.brew_graph_gen = self.brew_graph_gen.wrapping_add(1);
        self.brew_graph_rx = None;
        if self.dir_tree.is_none() {
            self.explore_search_pending = false;
        }
        self.manager.cancel();
        for status in self.status.values_mut() {
            if !status.is_terminal() {
                *status = SectionStatus::Failed("Cancelled (partial results retained)".into());
            }
        }
        self.push_activity("Scan cancelled; partial results retained".into());
    }

    pub fn refresh_full_disk_access(&mut self) {
        if self.fake {
            self.has_full_disk_access = true;
            self.tcc_rx = None;
            return;
        }
        let (tx, rx) = mpsc::channel::<bool>(1);
        self.tcc_rx = Some(rx);
        let paths = self.paths.clone();
        self.rt.spawn_blocking(move || {
            let has_access = tcc::full_disk_access(&paths);
            let _ = tx.blocking_send(has_access);
        });
    }

    fn spawn_brew_graph_build(&mut self) {
        self.brew_graph_gen = self.brew_graph_gen.wrapping_add(1);
        let gen = self.brew_graph_gen;
        let brew_findings: Vec<Finding> = self
            .findings
            .get(&ScannerId::Brew)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        if brew_findings.is_empty() {
            self.brew_graph_rx = None;
            self.brew_graph = BrewGraph::default();
            self.brew_orphan_counts.clear();
            self.brew_finding_ids.clear();
            self.brew_graph_version = self.brew_graph_version.wrapping_add(1);
            return;
        }
        let (tx, rx) = mpsc::channel(1);
        self.brew_graph_rx = Some(rx);
        self.rt.spawn_blocking(move || {
            let built = build_brew_graph_artifacts(brew_findings.iter());
            let _ = tx.blocking_send((gen, built));
        });
    }

    fn spawn_correlation(&mut self) {
        self.needs_correlation = false;
        self.correlate_gen = self.correlate_gen.wrapping_add(1);
        let gen = self.correlate_gen;
        // Supersede any standalone brew graph build so the post-correlation graph wins.
        self.brew_graph_gen = self.brew_graph_gen.wrapping_add(1);
        self.brew_graph_rx = None;

        let mut flat: BTreeMap<FindingId, Finding> = BTreeMap::new();
        for &sec in correlate::CORRELATED_SECTIONS {
            if let Some(map) = self.findings.get(&sec) {
                for (id, f) in map {
                    flat.insert(*id, f.clone());
                }
            }
        }

        let (tx, rx) = mpsc::channel(1);
        self.correlate_rx = Some(rx);
        self.rt.spawn_blocking(move || {
            correlate::correlate(&mut flat);
            let brew_built = build_brew_graph_artifacts(
                flat.values()
                    .filter(|f| f.kind.scanner() == ScannerId::Brew),
            );
            let _ = tx.blocking_send((gen, flat, brew_built));
        });
    }

    fn spawn_explore_search(&mut self) {
        self.explore_search_gen = self.explore_search_gen.wrapping_add(1);
        let gen = self.explore_search_gen;
        let query = self.explore_search.trim().to_ascii_lowercase();
        if query.is_empty() {
            self.explore_search_rx = None;
            self.explore_search_dirs.clear();
            self.explore_search_files.clear();
            self.explore_search_pending = false;
            return;
        }
        let Some(tree) = self.dir_tree.clone() else {
            // Wait for ScanEvent::DirTree to arrive before resolving the search
            // so the UI shows a pending/indexing state rather than empty results.
            self.explore_search_rx = None;
            self.explore_search_dirs.clear();
            self.explore_search_files.clear();
            self.explore_search_pending = self.is_scanning();
            return;
        };
        self.explore_search_pending = true;
        let (tx, rx) = mpsc::channel(1);
        self.explore_search_rx = Some(rx);
        self.rt.spawn_blocking(move || {
            let (dirs, files) = search_dir_tree(&tree, &query);
            let _ = tx.blocking_send((gen, dirs, files));
        });
    }

    /// Drain pending scan, live-file, async-compute, and cleanup events.
    /// Returns true if any store state changed.
    #[allow(dead_code)]
    pub fn drain_events(&mut self) -> bool {
        self.drain_events_detailed().changed
    }

    /// Drain pending queues and indicate whether any high-priority / terminal
    /// event requires an immediate UI repaint instead of coalescing.
    pub fn drain_events_detailed(&mut self) -> DrainOutcome {
        let mut outcome = DrainOutcome::default();

        // 1. Async TCC / Full Disk Access check
        let mut tcc_update = None;
        let mut tcc_done = false;
        if let Some(rx) = &mut self.tcc_rx {
            match rx.try_recv() {
                Ok(val) => {
                    tcc_update = Some(val);
                    tcc_done = true;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    tcc_done = true;
                }
            }
        }
        if tcc_done {
            self.tcc_rx = None;
        }
        if let Some(val) = tcc_update {
            if self.has_full_disk_access != val {
                self.has_full_disk_access = val;
                outcome.changed = true;
                outcome.immediate = true;
            }
        }

        // 2. Live files updates
        let mut live_update = None;
        let mut live_disconnected = false;
        if let Some(rx) = &mut self.live_files_rx {
            loop {
                match rx.try_recv() {
                    Ok(item) => live_update = Some(item),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        live_disconnected = true;
                        break;
                    }
                }
            }
        }
        if live_disconnected {
            self.live_files_rx = None;
        }
        if let Some((dir, files)) = live_update {
            if self.current_dir.as_ref() == Some(&dir) {
                self.live_files_dir = Some(dir);
                self.live_files = files;
                outcome.changed = true;
                outcome.immediate = true;
            }
        }

        // 3. Async Explore search results
        let mut search_update = None;
        let mut search_done = false;
        if let Some(rx) = &mut self.explore_search_rx {
            match rx.try_recv() {
                Ok(res) => {
                    search_update = Some(res);
                    search_done = true;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    search_done = true;
                }
            }
        }
        if search_done {
            self.explore_search_rx = None;
            if search_update.is_none() {
                self.explore_search_pending = false;
            }
        }
        if let Some((gen, dirs, files)) = search_update {
            if gen == self.explore_search_gen {
                self.explore_search_dirs = dirs;
                self.explore_search_files = files;
                self.explore_search_pending = false;
                outcome.changed = true;
                outcome.immediate = true;
            }
        }

        // 4. Async BrewGraph build results
        let mut brew_update = None;
        let mut brew_done = false;
        if let Some(rx) = &mut self.brew_graph_rx {
            match rx.try_recv() {
                Ok(res) => {
                    brew_update = Some(res);
                    brew_done = true;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    brew_done = true;
                }
            }
        }
        if brew_done {
            self.brew_graph_rx = None;
        }
        if let Some((gen, built)) = brew_update {
            if gen == self.brew_graph_gen && !self.scan_cancelled {
                self.brew_graph = built.graph;
                self.brew_orphan_counts = built.orphan_counts;
                self.brew_finding_ids = built.finding_ids;
                self.brew_graph_version = self.brew_graph_version.wrapping_add(1);
                outcome.changed = true;
                outcome.immediate = true;
            }
        }

        // 5. Async correlation results
        let mut corr_update = None;
        let mut corr_done = false;
        if let Some(rx) = &mut self.correlate_rx {
            match rx.try_recv() {
                Ok(res) => {
                    corr_update = Some(res);
                    corr_done = true;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    corr_done = true;
                }
            }
        }
        if corr_done {
            self.correlate_rx = None;
        }
        if let Some((gen, correlated, brew_built)) = corr_update {
            if gen == self.correlate_gen && !self.scan_cancelled {
                for f in correlated.into_values() {
                    let sec = f.kind.scanner();
                    self.findings.entry(sec).or_default().insert(f.id, f);
                }
                self.brew_graph = brew_built.graph;
                self.brew_orphan_counts = brew_built.orphan_counts;
                self.brew_finding_ids = brew_built.finding_ids;
                self.brew_graph_version = self.brew_graph_version.wrapping_add(1);
                self.findings_version = self.findings_version.wrapping_add(1);
                self.push_activity(format!(
                    "Scan finished: {} reclaimable",
                    crate::fmt::bytes(self.total_reclaimable_bytes())
                ));
                outcome.changed = true;
                outcome.immediate = true;
            }
        }

        // 6. Scan events (bounded batch per frame so UI stays responsive)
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
        let mut brew_finished = false;
        if !drained.is_empty() {
            let mut findings_changed = false;
            let mut dir_tree_updated = false;
            for ev in drained {
                outcome.changed = true;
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
                        self.findings
                            .entry(scanner)
                            .or_default()
                            .insert(finding.id, *finding);
                        findings_changed = true;
                    }
                    ScanEvent::Finished {
                        scanner, duration, ..
                    } => {
                        self.status
                            .insert(scanner, SectionStatus::Done { duration });
                        outcome.immediate = true;
                        if scanner == ScannerId::Brew {
                            brew_finished = true;
                        }
                        if scanner == ScannerId::Fs {
                            self.refresh_full_disk_access();
                            if self.dir_tree.is_none() {
                                self.explore_search_pending = false;
                            }
                        }
                    }
                    ScanEvent::Failed { scanner, error, .. } => {
                        self.push_activity(format!("{}: {error}", scanner.slug()));
                        self.status.insert(scanner, SectionStatus::Failed(error));
                        if scanner == ScannerId::Fs && self.dir_tree.is_none() {
                            self.explore_search_pending = false;
                        }
                        outcome.immediate = true;
                    }
                    ScanEvent::DirTree { tree, .. } => {
                        // Prefer the tree rooted at the selected root.
                        let is_selected = tree.root == self.selected_root;
                        if is_selected || self.dir_tree.is_none() {
                            let root = tree.root.clone();
                            self.dir_tree = Some(tree);
                            self.dir_tree_version = self.dir_tree_version.wrapping_add(1);
                            dir_tree_updated = true;
                            outcome.immediate = true;
                            if self.current_dir.is_none() {
                                self.current_dir = Some(root.clone());
                                self.refresh_live_files_for(root);
                            }
                        }
                    }
                    ScanEvent::Footprints { set, .. } => {
                        self.footprints.insert(set.axis, set);
                        self.footprints_version = self.footprints_version.wrapping_add(1);
                        outcome.immediate = true;
                    }
                }
            }
            if findings_changed {
                self.findings_version = self.findings_version.wrapping_add(1);
            }
            if dir_tree_updated && !self.explore_search.trim().is_empty() {
                self.spawn_explore_search();
            }
        }

        // 7. Off-main-thread correlation once all scanners reach terminal state.
        let should_correlate = self.needs_correlation
            && !self.status.is_empty()
            && self.status.values().all(SectionStatus::is_terminal);
        if should_correlate {
            self.spawn_correlation();
        } else if brew_finished {
            self.spawn_brew_graph_build();
        }

        // 8. Cleanup execution events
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
            outcome.changed = true;
            outcome.immediate = true;
            self.apply_exec_event(ev);
        }

        outcome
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

    /// Orphaned app data rows, whatever the current search.
    pub fn leftover_count(&self) -> usize {
        self.findings.get(&ScannerId::AppStorage).map_or(0, |m| {
            m.values()
                .filter(|f| f.kind == FindingKind::OrphanedAppData)
                .count()
        })
    }

    fn ensure_reclaimable_cache(&self) {
        let mut cache = self.reclaimable_cache.borrow_mut();
        if cache.initialized && cache.version == self.findings_version {
            return;
        }
        cache.by_section.clear();
        for (sec, map) in &self.findings {
            let bytes: u64 = map
                .values()
                .filter(|f| f.severity == Severity::Reclaimable && !is_brew_summary_row(f))
                .filter_map(|f| {
                    if f.kind == FindingKind::RuntimeVersion {
                        f.remedies
                            .iter()
                            .find(|r| !r.alternative)
                            .and_then(|r| r.reclaims_bytes)
                            .or(f.size_bytes)
                    } else {
                        f.size_bytes
                    }
                })
                .sum();
            cache.by_section.insert(*sec, bytes);
        }
        cache.total = ScannerId::ALL
            .iter()
            .filter(|s| !matches!(s, ScannerId::Projects | ScannerId::AppStorage))
            .map(|s| cache.by_section.get(s).copied().unwrap_or(0))
            .sum();
        cache.version = self.findings_version;
        cache.initialized = true;
    }

    pub fn section_reclaimable_bytes(&self, section: ScannerId) -> u64 {
        self.ensure_reclaimable_cache();
        self.reclaimable_cache
            .borrow()
            .by_section
            .get(&section)
            .copied()
            .unwrap_or(0)
    }

    pub fn total_reclaimable_bytes(&self) -> u64 {
        self.ensure_reclaimable_cache();
        self.reclaimable_cache.borrow().total
    }

    pub fn cached_overview(&self) -> Arc<OverviewSnapshot> {
        if let Some((ver, snap)) = self.overview_cache.borrow().as_ref() {
            if *ver == self.findings_version {
                return Arc::clone(snap);
            }
        }
        let snap = Arc::new(OverviewSnapshot {
            total_reclaimable: self.total_reclaimable_bytes(),
            disk_metric: self.disk_metric(),
            categories: self.storage_categories(),
            breakdown: self.reclaimable_breakdown(),
            recommendations: self.recommendations(),
        });
        *self.overview_cache.borrow_mut() = Some((self.findings_version, Arc::clone(&snap)));
        snap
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
                let mut roots: Vec<PathBuf> = f
                    .meta_strs("roots")
                    .into_iter()
                    .map(PathBuf::from)
                    .collect();
                if roots.is_empty() {
                    if let Some(p) = &f.path {
                        roots.push(p.clone());
                    }
                }
                let reclaimable = if !roots.is_empty() {
                    reclaimable_fs
                        .iter()
                        .filter(|r| {
                            r.path
                                .as_ref()
                                .is_some_and(|p| roots.iter().any(|root| p.starts_with(root)))
                        })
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
                    roots,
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
                roots: Vec::new(),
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
                let sz = if f.kind == FindingKind::RuntimeVersion {
                    f.remedies
                        .iter()
                        .find(|r| !r.alternative)
                        .and_then(|r| r.reclaims_bytes)
                        .or(f.size_bytes)
                } else {
                    f.size_bytes
                };
                let Some(sz) = sz.filter(|&b| b > 0) else {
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
                    FindingKind::CacheDir if is_temp_folder(f) => "Temp folders",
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
            .filter(|f| {
                f.kind == FindingKind::CacheDir
                    && f.severity == Severity::Reclaimable
                    && !is_temp_folder(f)
            })
            .collect();
        push_rec(
            "caches",
            "Developer caches",
            "Package-manager and tool caches rebuilt on demand.".into(),
            ScannerId::Fs,
            caches,
            true,
        );

        let temp_folders: Vec<&Finding> = fs_all
            .iter()
            .copied()
            .filter(|f| is_temp_folder(f) && f.severity == Severity::Reclaimable)
            .collect();
        push_rec(
            "temp-folders",
            "Unused temp folders",
            "Nothing inside changed in the last 24 hours and no process has it open. Review before removing."
                .into(),
            ScannerId::Fs,
            temp_folders,
            false,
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
        let locs = &self.location_filter;
        let mut rows: Vec<&Finding> = map
            .values()
            .filter(|f| {
                // The lens already shows owners and buckets.
                if section == ScannerId::AppStorage && f.kind != FindingKind::OrphanedAppData {
                    return false;
                }
                if !locs.is_empty() && section == ScannerId::Fs {
                    match &f.path {
                        Some(p) if locs.iter().any(|prefix| p.starts_with(prefix)) => {}
                        _ => return false,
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

    pub fn cached_section_ids(&self, section: ScannerId) -> Arc<Vec<FindingId>> {
        if let Some((key, ids)) = self.section_ids_cache.borrow().as_ref() {
            if key.version == self.findings_version
                && key.section == section
                && key.search == self.section_search
                && key.sort == self.section_sort
                && key.sort_asc == self.section_sort_asc
                && key.location_filter == self.location_filter
            {
                return Arc::clone(ids);
            }
        }
        let ids: Vec<FindingId> = self
            .visible_section_findings(section)
            .into_iter()
            .map(|f| f.id)
            .collect();
        let ids = Arc::new(ids);
        *self.section_ids_cache.borrow_mut() = Some((
            SectionIdsCacheKey {
                version: self.findings_version,
                section,
                search: self.section_search.clone(),
                sort: self.section_sort,
                sort_asc: self.section_sort_asc,
                location_filter: self.location_filter.clone(),
            },
            Arc::clone(&ids),
        ));
        ids
    }

    pub fn cached_section_rows(
        &self,
        section: ScannerId,
        grouped: bool,
    ) -> Arc<Vec<SectionListRow>> {
        if let Some((key, rows)) = self.section_rows_cache.borrow().as_ref() {
            if key.version == self.findings_version
                && key.section == section
                && key.grouped == grouped
                && key.search == self.section_search
                && key.sort == self.section_sort
                && key.sort_asc == self.section_sort_asc
                && key.location_filter == self.location_filter
                && key.collapsed_groups == self.collapsed_groups
            {
                return Arc::clone(rows);
            }
        }

        let ids = self.cached_section_ids(section);
        let built: Vec<SectionListRow> = if !grouped {
            ids.iter().copied().map(SectionListRow::Finding).collect()
        } else if let Some(map) = self.findings.get(&section) {
            let mut groups: BTreeMap<String, Vec<(FindingId, Option<u64>)>> = BTreeMap::new();
            for &id in ids.iter() {
                if let Some(f) = map.get(&id) {
                    groups
                        .entry(group_key(f).to_string())
                        .or_default()
                        .push((id, f.size_bytes));
                }
            }
            let mut group_list: Vec<(String, u64, Vec<FindingId>)> = groups
                .into_iter()
                .map(|(k, v)| {
                    let sz: u64 = v.iter().filter_map(|(_, s)| *s).sum();
                    let fids: Vec<FindingId> = v.into_iter().map(|(id, _)| id).collect();
                    (k, sz, fids)
                })
                .collect();
            group_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

            let mut out = Vec::with_capacity(ids.len() + group_list.len());
            for (g_name, g_bytes, g_ids) in group_list {
                let collapse_key = format!("{}:{g_name}", section.slug());
                let collapsed = self.collapsed_groups.contains(&collapse_key);
                let count = g_ids.len();
                out.push(SectionListRow::GroupHeader {
                    name: g_name,
                    collapse_key,
                    count,
                    bytes: g_bytes,
                    collapsed,
                });
                if !collapsed {
                    for id in g_ids {
                        out.push(SectionListRow::Finding(id));
                    }
                }
            }
            out
        } else {
            Vec::new()
        };

        let built = Arc::new(built);
        *self.section_rows_cache.borrow_mut() = Some((
            SectionRowsCacheKey {
                version: self.findings_version,
                section,
                grouped,
                search: self.section_search.clone(),
                sort: self.section_sort,
                sort_asc: self.section_sort_asc,
                location_filter: self.location_filter.clone(),
                collapsed_groups: self.collapsed_groups.clone(),
            },
            Arc::clone(&built),
        ));
        built
    }

    pub fn cached_brew_dep_rows(&self) -> Arc<Vec<BrewDepRow>> {
        if let Some((key, rows)) = self.brew_dep_rows_cache.borrow().as_ref() {
            if key.version == self.brew_graph_version
                && key.dir == self.brew_dir
                && key.search == self.section_search
                && key.expanded == self.brew_expanded
            {
                return Arc::clone(rows);
            }
        }

        let graph = &self.brew_graph;
        let built = if graph.is_empty() {
            Vec::new()
        } else {
            let dir = self.brew_dir;
            let query = self.section_search.trim().to_ascii_lowercase();
            let mut node_ids: Vec<String> = graph
                .nodes()
                .filter(|n| !n.stub)
                .filter(|n| {
                    query.is_empty()
                        || n.name.to_ascii_lowercase().contains(&query)
                        || n.id.to_ascii_lowercase().contains(&query)
                })
                .map(|n| n.id.clone())
                .collect();
            node_ids.sort_by(|a, b| {
                let sa = graph.get(a).and_then(|n| n.size_bytes).unwrap_or(0);
                let sb = graph.get(b).and_then(|n| n.size_bytes).unwrap_or(0);
                sb.cmp(&sa).then_with(|| a.cmp(b))
            });

            let mut rows = Vec::with_capacity(node_ids.len());
            for node_id in node_ids {
                let Some(node) = graph.get(&node_id) else {
                    continue;
                };
                let expanded = self.brew_expanded.contains(&node_id);
                let edges = match dir {
                    BrewDirection::Forward => graph.direct_deps(&node_id),
                    BrewDirection::Reverse => graph.direct_dependents(&node_id),
                };
                let orphan_count = self.brew_orphan_counts.get(&node_id).copied().unwrap_or(0);
                let finding_id = self.brew_finding_ids.get(&node_id).copied();
                rows.push(BrewDepRow::Node {
                    node_id: node_id.clone(),
                    name: node.name.clone(),
                    explicit: node.installed_on_request == Some(true),
                    edge_count: edges.len(),
                    orphan_count,
                    size_bytes: node.size_bytes,
                    expanded,
                    finding_id,
                });
                if expanded && !edges.is_empty() {
                    for edge in edges {
                        let edge_node = graph.get(&edge);
                        let edge_fid = self.brew_finding_ids.get(&edge).copied();
                        let edge_sz = edge_node.and_then(|n| n.size_bytes);
                        let edge_label = edge_node
                            .map(|n| n.name.clone())
                            .unwrap_or_else(|| edge.clone());
                        rows.push(BrewDepRow::Edge {
                            label: edge_label,
                            size_bytes: edge_sz,
                            finding_id: edge_fid,
                        });
                    }
                }
            }
            rows
        };

        let built = Arc::new(built);
        *self.brew_dep_rows_cache.borrow_mut() = Some((
            BrewDepRowsCacheKey {
                version: self.brew_graph_version,
                dir: self.brew_dir,
                search: self.section_search.clone(),
                expanded: self.brew_expanded.clone(),
            },
            Arc::clone(&built),
        ));
        built
    }

    pub fn cached_lens_owners(&self, axis: Axis) -> Arc<Vec<usize>> {
        if let Some((key, indices)) = self.lens_owners_cache.borrow().as_ref() {
            if key.version == self.footprints_version
                && key.axis == axis
                && key.sort == self.lens_sort
                && key.sort_asc == self.lens_sort_asc
            {
                return Arc::clone(indices);
            }
        }

        let built = if let Some(set) = self.footprints.get(&axis) {
            let mut indices: Vec<usize> = (0..set.footprints.len()).collect();
            indices.sort_by(|&ia, &ib| {
                let a = &set.footprints[ia];
                let b = &set.footprints[ib];
                let ord = match self.lens_sort {
                    LensSortCol::Exclusive => a.exclusive.cmp(&b.exclusive),
                    LensSortCol::Reach => a.reach.cmp(&b.reach),
                    LensSortCol::Shared => a.shared.cmp(&b.shared),
                    LensSortCol::Name => a
                        .owner
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.owner.name.to_ascii_lowercase()),
                };
                if self.lens_sort_asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
            indices
        } else {
            Vec::new()
        };

        let built = Arc::new(built);
        *self.lens_owners_cache.borrow_mut() = Some((
            LensOwnersCacheKey {
                version: self.footprints_version,
                axis,
                sort: self.lens_sort,
                sort_asc: self.lens_sort_asc,
            },
            Arc::clone(&built),
        ));
        built
    }

    // ---- Explore Navigation & Search ----

    pub fn current_dir_summary(&self) -> Option<DirNodeSummary> {
        let tree = self.dir_tree.as_ref()?;
        let target = self.current_dir.as_deref().unwrap_or(&tree.root);
        tree.summary_at(target, 1)
    }

    pub fn cached_explore_view(&self) -> Option<Arc<ExploreViewSnapshot>> {
        if let Some((key, snap)) = self.explore_view_cache.borrow().as_ref() {
            if key.dir_tree_version == self.dir_tree_version
                && key.current_dir == self.current_dir
                && key.sort == self.explore_sort
                && key.sort_asc == self.explore_sort_asc
            {
                return snap.as_ref().map(Arc::clone);
            }
        }

        let built = self.current_dir_summary().map(|summary| {
            let mut children = summary.children.clone();
            children.sort_by(|a, b| {
                let ord = match self.explore_sort {
                    ExploreSortCol::Alloc => {
                        a.alloc.cmp(&b.alloc).then_with(|| b.name.cmp(&a.name))
                    }
                    ExploreSortCol::Name => a
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                    ExploreSortCol::Files => {
                        a.files.cmp(&b.files).then_with(|| a.alloc.cmp(&b.alloc))
                    }
                };
                if self.explore_sort_asc {
                    ord
                } else {
                    ord.reverse()
                }
            });

            let mut largest_children: Vec<&DirNodeSummary> = children.iter().collect();
            largest_children
                .sort_by(|a, b| b.alloc.cmp(&a.alloc).then_with(|| a.name.cmp(&b.name)));
            let mut tile_color_by_path: HashMap<PathBuf, usize> = HashMap::new();
            let mut inputs: Vec<crate::squarify::TreemapInput> = largest_children
                .iter()
                .take(24)
                .enumerate()
                .map(|(i, child)| {
                    tile_color_by_path.insert(child.path.clone(), i);
                    crate::squarify::TreemapInput {
                        id: child.path.to_string_lossy().into_owned(),
                        label: child.name.clone(),
                        value: child.alloc,
                        color_index: i,
                        is_residual: false,
                    }
                })
                .collect();
            let shown_children_sum: u64 = inputs.iter().map(|i| i.value).sum();
            let residual = summary.alloc.saturating_sub(shown_children_sum);
            if residual > 0 {
                inputs.push(crate::squarify::TreemapInput {
                    id: "__residual__".into(),
                    label: "Files & smaller folders".into(),
                    value: residual,
                    color_index: 0,
                    is_residual: true,
                });
            }
            let tiles = crate::squarify::layout(
                &inputs,
                crate::squarify::RectF::new(0.0, 0.0, EXPLORE_TREEMAP_W, EXPLORE_TREEMAP_H),
            );

            Arc::new(ExploreViewSnapshot {
                summary,
                children,
                tiles,
                tile_color_by_path,
            })
        });

        *self.explore_view_cache.borrow_mut() = Some((
            ExploreViewCacheKey {
                dir_tree_version: self.dir_tree_version,
                current_dir: self.current_dir.clone(),
                sort: self.explore_sort,
                sort_asc: self.explore_sort_asc,
            },
            built.as_ref().map(Arc::clone),
        ));
        built
    }

    #[allow(dead_code)]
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

    pub fn set_explore_search(&mut self, query: String) {
        self.explore_search = query;
        if self.explore_search.trim().is_empty() {
            self.explore_search_gen = self.explore_search_gen.wrapping_add(1);
            self.explore_search_rx = None;
            self.explore_search_dirs.clear();
            self.explore_search_files.clear();
            self.explore_search_pending = false;
            return;
        }
        self.spawn_explore_search();
    }

    #[allow(dead_code)]
    pub fn explore_search_matches(&self) -> (Vec<DirNodeSummary>, Vec<BigFile>) {
        if self.explore_search.trim().is_empty() {
            return (Vec::new(), Vec::new());
        }
        (
            self.explore_search_dirs.clone(),
            self.explore_search_files.clone(),
        )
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
        self.set_explore_search(String::new());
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

    pub fn show_fs_findings_under_roots(&mut self, roots: Vec<PathBuf>) {
        self.nav = NavItem::Section(ScannerId::Fs);
        self.location_filter = roots;
        self.section_search.clear();
        self.selected_finding = None;
    }

    #[allow(dead_code)]
    pub fn show_fs_findings_under(&mut self, path: PathBuf) {
        self.show_fs_findings_under_roots(vec![path]);
    }

    // ---- Navigation Helpers ----

    pub fn select_nav(&mut self, item: NavItem) {
        if self.nav != item {
            self.nav = item;
            self.selected_finding = None;
            self.selected_entry = None;
            self.section_search.clear();
            self.location_filter.clear();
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
                let has_explicit_reclaims = rems.iter().any(|r| r.reclaims_bytes.is_some());
                if has_explicit_reclaims {
                    Some(rems.iter().filter_map(|r| r.reclaims_bytes).sum())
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

/// Rows from the Disk section's temp-folder pass: leftovers, not caches that
/// a tool rebuilds.
pub fn is_temp_folder(f: &Finding) -> bool {
    f.kind == FindingKind::CacheDir
        && f.meta.get("group").and_then(|v| v.as_str()) == Some(macaudit::scan::scratch::GROUP)
}

pub fn is_stale_artifact(f: &Finding) -> bool {
    f.kind == FindingKind::BuildArtifact
        && f.meta.get("stale").and_then(|v| v.as_bool()) == Some(true)
}

fn build_brew_graph_artifacts<'a>(
    findings: impl IntoIterator<Item = &'a Finding>,
) -> BrewGraphBuild {
    let items: Vec<&'a Finding> = findings.into_iter().collect();
    if items.is_empty() {
        return BrewGraphBuild::default();
    }
    let graph = BrewGraph::from_findings(items.iter().copied());
    let mut finding_ids = HashMap::with_capacity(items.len());
    for f in &items {
        let m = &f.meta;
        match f.kind {
            FindingKind::BrewFormula => {
                if m.get("name").is_none() && m.get("full_name").is_none() {
                    continue;
                }
                let name = m.get("name").and_then(|v| v.as_str()).unwrap_or(&f.title);
                let id = m.get("full_name").and_then(|v| v.as_str()).unwrap_or(name);
                finding_ids.insert(id.to_string(), f.id);
            }
            FindingKind::BrewCask => {
                let token = m.get("token").and_then(|v| v.as_str()).unwrap_or(&f.title);
                finding_ids.insert(format!("cask:{token}"), f.id);
            }
            _ => {}
        }
    }
    let mut orphan_counts = HashMap::new();
    for node in graph.nodes() {
        if node.stub {
            continue;
        }
        let newly_orphaned = graph
            .removal_preview(&BTreeSet::from([node.id.clone()]))
            .newly_orphaned
            .len();
        orphan_counts.insert(node.id.clone(), newly_orphaned);
    }
    BrewGraphBuild {
        graph,
        orphan_counts,
        finding_ids,
    }
}

fn search_dir_tree(tree: &DirTree, query_lower: &str) -> (Vec<DirNodeSummary>, Vec<BigFile>) {
    let mut dirs = Vec::new();
    if let Some(root_ref) = tree.node.find(&tree.root, &tree.root) {
        let mut stack = vec![(root_ref, tree.root.clone())];
        while let Some((node, path)) = stack.pop() {
            if dirs.len() >= 500 {
                break;
            }
            let name = node.name();
            if path != tree.root
                && (name.to_ascii_lowercase().contains(query_lower)
                    || path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(query_lower))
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
        .filter(|f| {
            f.path
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains(query_lower)
        })
        .take(200)
        .cloned()
        .collect();

    (dirs, files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn drain_until_done(store: &mut AuditStore) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            store.drain_events();
            if !store.is_scanning() && !store.is_correlating() && !store.is_building_brew_graph() {
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!("fake scan did not complete within 10s");
    }

    fn drain_until_search_done(store: &mut AuditStore) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            store.drain_events();
            if !store.explore_search_pending {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("explore search did not complete within 5s");
    }

    #[test]
    fn app_storage_list_shows_only_leftovers() {
        let mut store = AuditStore::new(AppOptions {
            home_override: None,
            initial_root: None,
            config_path: None,
            fake: true,
            offline: true,
            rm_mode: false,
        })
        .expect("init store");
        let orphan = Finding::new(FindingKind::OrphanedAppData, "com.example.gone", "gone");
        let owner = Finding::new(FindingKind::AppOwner, "com.example.app", "app");
        let rows = store.findings.entry(ScannerId::AppStorage).or_default();
        for f in [&orphan, &owner] {
            rows.insert(f.id, f.clone());
        }
        let shown: Vec<FindingId> = store
            .visible_section_findings(ScannerId::AppStorage)
            .iter()
            .map(|f| f.id)
            .collect();
        assert_eq!(shown, vec![orphan.id]);
        assert_eq!(store.leftover_count(), 1);
    }

    #[test]
    fn projects_lens_keeps_table_or_treemap_when_app_storage_shows_leftovers() {
        let mut store = AuditStore::new(AppOptions {
            home_override: None,
            initial_root: None,
            config_path: None,
            fake: true,
            offline: true,
            rm_mode: false,
        })
        .expect("init store");
        store.select_nav(NavItem::AppStorage);
        store.app_storage_leftovers = true;
        store.select_nav(NavItem::Projects);
        assert!(
            store.lens_view == ViewMode::Table || store.lens_view == ViewMode::Treemap,
            "Projects must keep Table or Treemap selected, got {:?}",
            store.lens_view
        );
        store.lens_view = ViewMode::Treemap;
        store.select_nav(NavItem::AppStorage);
        assert!(store.app_storage_leftovers);
        assert_eq!(store.lens_view, ViewMode::Treemap);
    }

    #[test]
    fn temp_folders_are_not_offered_as_developer_caches() {
        let row = |name: &str, group: &str| {
            Finding::new(FindingKind::CacheDir, name, name)
                .size(10)
                .severity(Severity::Reclaimable)
                .meta(serde_json::json!({ "group": group }))
        };
        let temp = row("old-run", macaudit::scan::scratch::GROUP);
        let cache = row("gh", "Caches");
        let mut store = AuditStore::new(AppOptions {
            home_override: None,
            initial_root: None,
            config_path: None,
            fake: true,
            offline: true,
            rm_mode: false,
        })
        .expect("init store");
        let fs = store.findings.entry(ScannerId::Fs).or_default();
        for f in [&temp, &cache] {
            fs.insert(f.id, f.clone());
        }
        let recs = store.recommendations();
        let find = |title: &str| recs.iter().find(|r| r.title == title).unwrap();
        assert_eq!(find("Developer caches").finding_ids, vec![cache.id]);
        assert_eq!(find("Unused temp folders").finding_ids, vec![temp.id]);
        assert!(!find("Unused temp folders").markable);
        assert!(store
            .reclaimable_breakdown()
            .contains(&("Temp folders".to_string(), 10)));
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

    fn fake_store_completed() -> AuditStore {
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
        store
    }

    #[test]
    fn brew_graph_precomputes_orphan_counts_finding_ids_and_cached_dep_rows() {
        let mut store = fake_store_completed();

        assert!(!store.brew_graph.is_empty());
        let non_stub_nodes: Vec<String> = store
            .brew_graph
            .nodes()
            .filter(|n| !n.stub)
            .map(|n| n.id.clone())
            .collect();
        assert!(!non_stub_nodes.is_empty());

        for id in &non_stub_nodes {
            let expected_orphans = store
                .brew_graph
                .removal_preview(&BTreeSet::from([id.clone()]))
                .newly_orphaned
                .len();
            assert_eq!(
                store.brew_orphan_counts.get(id).copied(),
                Some(expected_orphans),
                "orphan count mismatch for {id}"
            );
            let fid = store
                .brew_finding_ids
                .get(id)
                .copied()
                .expect("every non-stub node should map to a FindingId");
            assert!(store.finding(fid).is_some());
        }

        let rows1 = store.cached_brew_dep_rows();
        let rows2 = store.cached_brew_dep_rows();
        assert!(Arc::ptr_eq(&rows1, &rows2));
        assert_eq!(rows1.len(), non_stub_nodes.len());

        // Expanding a node with deps invalidates the cache and appends Edge rows.
        if let Some(node_with_deps) = non_stub_nodes
            .iter()
            .find(|id| !store.brew_graph.direct_deps(id).is_empty())
            .cloned()
        {
            store.brew_expanded.insert(node_with_deps);
            let rows3 = store.cached_brew_dep_rows();
            assert!(!Arc::ptr_eq(&rows1, &rows3));
            assert!(rows3.len() > rows1.len());
            assert!(rows3.iter().any(|r| matches!(r, BrewDepRow::Edge { .. })));
        }
    }

    #[test]
    fn cached_section_rows_supports_grouped_collapse_and_cache_reuse() {
        let mut store = fake_store_completed();

        let ids1 = store.cached_section_ids(ScannerId::Fs);
        let ids2 = store.cached_section_ids(ScannerId::Fs);
        assert!(Arc::ptr_eq(&ids1, &ids2));
        assert!(!ids1.is_empty());

        let flat = store.cached_section_rows(ScannerId::Fs, false);
        assert_eq!(flat.len(), ids1.len());
        assert!(flat.iter().all(|r| matches!(r, SectionListRow::Finding(_))));

        let grouped1 = store.cached_section_rows(ScannerId::Fs, true);
        let grouped2 = store.cached_section_rows(ScannerId::Fs, true);
        assert!(Arc::ptr_eq(&grouped1, &grouped2));
        let first_group = grouped1
            .iter()
            .find_map(|r| match r {
                SectionListRow::GroupHeader {
                    collapse_key,
                    count,
                    collapsed,
                    ..
                } => Some((collapse_key.clone(), *count, *collapsed)),
                _ => None,
            })
            .expect("Fs should have at least one group header");
        assert!(!first_group.2);
        assert!(first_group.1 > 0);

        store.collapsed_groups.insert(first_group.0);
        let grouped3 = store.cached_section_rows(ScannerId::Fs, true);
        assert!(!Arc::ptr_eq(&grouped1, &grouped3));
        assert_eq!(grouped3.len() + first_group.1, grouped1.len());
    }

    #[test]
    fn cached_explore_view_caches_and_rebuilds_on_sort_change() {
        let mut store = fake_store_completed();

        let view1 = store.cached_explore_view().expect("explore view snapshot");
        let view2 = store
            .cached_explore_view()
            .expect("cached explore view snapshot");
        assert!(Arc::ptr_eq(&view1, &view2));
        assert!(!view1.children.is_empty());
        assert!(!view1.tiles.is_empty());
        assert!(!view1.tile_color_by_path.is_empty());

        store.explore_sort = ExploreSortCol::Name;
        store.explore_sort_asc = true;
        let view3 = store
            .cached_explore_view()
            .expect("rebuilt explore view snapshot");
        assert!(!Arc::ptr_eq(&view1, &view3));
        assert_eq!(view3.children.len(), view1.children.len());
    }

    #[test]
    fn cached_overview_matches_analytics_and_reuses_arc() {
        let store = fake_store_completed();

        let ov1 = store.cached_overview();
        let ov2 = store.cached_overview();
        assert!(Arc::ptr_eq(&ov1, &ov2));
        assert_eq!(ov1.total_reclaimable, store.total_reclaimable_bytes());
        assert_eq!(ov1.disk_metric.is_some(), store.disk_metric().is_some());
        assert_eq!(ov1.categories.len(), store.storage_categories().len());
        assert_eq!(ov1.breakdown, store.reclaimable_breakdown());
        assert_eq!(ov1.recommendations.len(), store.recommendations().len());
    }

    #[test]
    fn async_explore_search_populates_and_clears_off_main_thread() {
        let mut store = fake_store_completed();
        let sample_name = store
            .cached_explore_view()
            .and_then(|v| v.children.first().map(|c| c.name.clone()))
            .expect("fake tree should have at least one child dir");

        store.set_explore_search(sample_name.clone());
        assert!(store.explore_search_pending);

        drain_until_search_done(&mut store);
        assert!(!store.explore_search_pending);
        let (dirs, _files) = store.explore_search_matches();
        assert!(
            dirs.iter()
                .any(|d| d.name.eq_ignore_ascii_case(&sample_name)),
            "expected async search to match {sample_name}"
        );

        // Clearing search cancels pending state and empties results immediately.
        store.set_explore_search(String::new());
        assert!(!store.explore_search_pending);
        assert!(store.explore_search_dirs.is_empty());
        assert!(store.explore_search_files.is_empty());
        assert_eq!(store.explore_search_matches(), (Vec::new(), Vec::new()));
    }

    #[test]
    fn drain_events_detailed_distinguishes_streaming_from_immediate() {
        let mut store = fake_store_completed();
        let (tx, rx) = mpsc::channel(8);
        let gen = store.run_id.0;
        store.scan_rx = Some(rx);
        store.scan_cancelled = false;

        let _ = tx.try_send(ScanEvent::Progress {
            scanner: ScannerId::Fs,
            gen,
            msg: "walking".into(),
            done: 42,
            total: None,
        });
        let streaming = store.drain_events_detailed();
        assert!(streaming.changed);
        assert!(!streaming.immediate);

        let _ = tx.try_send(ScanEvent::Finished {
            scanner: ScannerId::Fs,
            gen,
            duration: Duration::from_millis(12),
        });
        let terminal = store.drain_events_detailed();
        assert!(terminal.changed);
        assert!(terminal.immediate);
    }

    #[test]
    fn cached_lens_owners_reuses_arc_and_resorts_on_change() {
        let mut store = fake_store_completed();
        let o1 = store.cached_lens_owners(Axis::Projects);
        let o2 = store.cached_lens_owners(Axis::Projects);
        assert!(Arc::ptr_eq(&o1, &o2));

        store.lens_sort = LensSortCol::Name;
        store.lens_sort_asc = true;
        let o3 = store.cached_lens_owners(Axis::Projects);
        assert!(!Arc::ptr_eq(&o1, &o3));
        assert_eq!(o3.len(), o1.len());
    }

    #[test]
    fn multi_root_disk_category_sums_reclaimable_and_filters_all_roots() {
        let mut store = fake_store_completed();
        let codex = store.home().join(".codex/worktrees");
        let t3 = store.home().join(".t3/worktrees");
        let other = store.home().join("Projects/other");

        let cat = Finding::new(
            FindingKind::DiskCategory,
            "~/.codex/worktrees",
            "Agent worktrees",
        )
        .path(&codex)
        .size(1000)
        .meta(serde_json::json!({
            "category": "Agent worktrees",
            "roots": [codex.display().to_string(), t3.display().to_string()],
        }));
        let f_codex = Finding::new(FindingKind::BuildArtifact, "codex-target", "target")
            .path(codex.join("repo-a/target"))
            .size(200)
            .severity(Severity::Reclaimable);
        let f_t3 = Finding::new(FindingKind::BuildArtifact, "t3-target", "target")
            .path(t3.join("repo-b/target"))
            .size(350)
            .severity(Severity::Reclaimable);
        let f_other = Finding::new(FindingKind::BuildArtifact, "other-target", "target")
            .path(other.join("target"))
            .size(999)
            .severity(Severity::Reclaimable);

        let mut fs_map = BTreeMap::new();
        for f in [cat, f_codex.clone(), f_t3.clone(), f_other] {
            fs_map.insert(f.id, f);
        }
        store.findings.insert(ScannerId::Fs, fs_map);
        store.findings_version = store.findings_version.wrapping_add(1);

        let cats = store.storage_categories();
        let wt_cat = cats
            .iter()
            .find(|c| c.name == "Agent worktrees")
            .expect("Agent worktrees category present");
        assert_eq!(wt_cat.roots, vec![codex, t3]);
        assert_eq!(wt_cat.reclaimable, 550);

        store.show_fs_findings_under_roots(wt_cat.roots.clone());
        let visible_ids: Vec<FindingId> = store
            .visible_section_findings(ScannerId::Fs)
            .into_iter()
            .map(|f| f.id)
            .collect();
        assert!(visible_ids.contains(&f_codex.id));
        assert!(visible_ids.contains(&f_t3.id));
        assert_eq!(
            visible_ids
                .iter()
                .filter(|id| *id == &f_codex.id || *id == &f_t3.id)
                .count(),
            2
        );
    }

    #[test]
    fn explore_search_stays_pending_while_dir_tree_is_scanning() {
        let mut store = fake_store_completed();
        store.dir_tree = None;
        store.status.insert(
            ScannerId::Fs,
            SectionStatus::Scanning {
                msg: "walking".into(),
                done: 10,
                total: None,
            },
        );

        store.set_explore_search("src".into());
        assert!(
            store.explore_search_pending,
            "search should stay pending while DirTree is still scanning"
        );
        assert!(store.explore_search_rx.is_none());

        // When scan is cancelled without a tree, pending clears.
        store.cancel_scan();
        assert!(!store.explore_search_pending);
    }

    #[test]
    fn runtime_reclaimable_totals_use_freeable_bytes_not_total_allocation() {
        let mut store = fake_store_completed();
        store.findings.clear();
        store.marked.clear();

        let shared_only = Finding::new(
            FindingKind::RuntimeVersion,
            "/tmp/fnm/v20.11.0",
            "fnm node v20.11.0",
        )
        .size(0)
        .severity(Severity::Reclaimable)
        .meta(serde_json::json!({
            "manager": "fnm",
            "runtime": "node",
            "version": "v20.11.0",
            "total_bytes": 16384,
            "externally_linked_bytes": 16384,
        }))
        .remedy(
            macaudit::model::Remedy::new(
                "Move to Trash",
                macaudit::model::RemedyCommand::Trash {
                    path: PathBuf::from("/tmp/fnm/v20.11.0"),
                },
            )
            .destructive()
            .reclaims(Some(0)),
        );

        let partial = Finding::new(
            FindingKind::RuntimeVersion,
            "/tmp/nvm/v18.0.0",
            "nvm node v18.0.0",
        )
        .size(8192)
        .severity(Severity::Reclaimable)
        .meta(serde_json::json!({
            "manager": "nvm",
            "runtime": "node",
            "version": "v18.0.0",
            "total_bytes": 24576,
            "externally_linked_bytes": 16384,
        }))
        .remedy(
            macaudit::model::Remedy::new(
                "Move to Trash",
                macaudit::model::RemedyCommand::Trash {
                    path: PathBuf::from("/tmp/nvm/v18.0.0"),
                },
            )
            .destructive()
            .reclaims(Some(4096)),
        );

        let mut map = BTreeMap::new();
        map.insert(shared_only.id, shared_only.clone());
        map.insert(partial.id, partial.clone());
        store.findings.insert(ScannerId::Runtimes, map);
        store.findings_version = store.findings_version.wrapping_add(1);

        assert_eq!(store.section_reclaimable_bytes(ScannerId::Runtimes), 4096);
        assert_eq!(store.total_reclaimable_bytes(), 4096);
        assert_eq!(
            store.reclaimable_breakdown(),
            vec![("Toolchains".to_string(), 4096)]
        );

        store.marked.insert(shared_only.id);
        assert_eq!(store.marked_reclaimable_bytes(), 0);
        store.marked.insert(partial.id);
        assert_eq!(store.marked_reclaimable_bytes(), 4096);
    }
}
