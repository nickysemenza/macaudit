//! The parallel walk, and the accounting rules that make its numbers honest.
//!
//! Four decisions distinguish the totals here from `du`-style ones:
//!
//! 1. **Allocated, not apparent.** A size is `st_blocks * 512`. A 10 GB
//!    sparse disk image holding 200 MB counts as 200 MB, because that is what
//!    deleting it gives back. APFS clones are the known blind spot: two clones
//!    each report their full allocation.
//! 2. **Hard links once.** A file with `nlink > 1` is counted the first time
//!    its `(dev, ino)` is seen and skipped afterwards. Links the walk never
//!    reached (`seen < nlink`) are summed into `externally_linked`, which is
//!    how a pnpm `node_modules` reports how much of it is really the store's.
//! 3. **Directories once, too.** The same `(dev, ino)` rule applied to
//!    directories is what stops APFS *firmlinks* — `/Users` and
//!    `/System/Volumes/Data/Users` are the same directory — from doubling an
//!    entire home folder. Mount points are not entered at all.
//! 4. **Symlinks are never followed.** They are counted at their own size.
//!
//! Memory is bounded on purpose: only the directory tree survives the walk
//! (and only when the caller asks for it). Individual files contribute to
//! their parent's totals, to a small per-directory "largest" list, and to one
//! global bounded heap of the biggest files in the scan.

mod links;
pub mod listing;

pub use listing::{Entry, Kind, Listing};

use crate::inventory::{
    DirId, DirectoryRef, DiskInventory, MemoryBudget, Reservation, PARTIAL_DATALESS,
    PARTIAL_EXCLUDED,
};
use links::{LinkOutcome, LinkTable};
use rayon::prelude::*;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::ops::BitOr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

/// One directory and the totals for everything beneath it.
///
/// Kept for every directory of the walked roots (~750 k on a full disk), so
/// the layout is deliberately lean: boxed name and children (no `Vec`
/// capacity slack) and no per-directory file list — the largest files in a
/// directory are listed live by [`top_files_in`] when a view asks.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DirNode {
    /// The directory's own name — for the root, its full path.
    pub name: Box<str>,
    /// Allocated bytes of the whole subtree.
    pub alloc: u64,
    /// Apparent (logical) bytes of the whole subtree.
    pub apparent: u64,
    /// Files (and other non-directory entries) in the whole subtree.
    pub files: u64,
    /// Directories in the subtree, excluding this one.
    pub dirs: u64,
    /// Directories in the subtree that could not be read, plus entries the
    /// kernel could not stat — usually a missing Full Disk Access grant.
    pub errors: u64,
    /// Per-subtree partialness bitset (`PARTIAL_EXCLUDED`, `PARTIAL_DATALESS`),
    /// rolled up from children so unrelated clean branches stay trustworthy.
    pub partial_flags: u8,
    /// Subdirectories, sorted by `alloc` descending then name. Empty when the
    /// walk ran with `keep_tree: false`.
    pub children: Box<[DirNode]>,
}

impl DirNode {
    /// Resolve `target` (an absolute path under `root`) inside this tree,
    /// which is rooted at `root`.
    pub fn find(&self, root: &Path, target: &Path) -> Option<&DirNode> {
        let rel = target.strip_prefix(root).ok()?;
        let mut node = self;
        for component in rel.components() {
            let name = component.as_os_str().to_string_lossy();
            node = node.children.iter().find(|c| *c.name == *name)?;
        }
        Some(node)
    }
}

/// One of the largest files in the scan, kept with its absolute path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BigFile {
    pub path: PathBuf,
    pub alloc: u64,
}

/// A query result: one directory with absolute paths filled in and children
/// expanded to a requested depth.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DirNodeSummary {
    pub name: String,
    pub path: PathBuf,
    pub alloc: u64,
    pub apparent: u64,
    pub files: u64,
    pub dirs: u64,
    pub errors: u64,
    /// Number of subdirectories, even when `children` is not expanded.
    pub child_count: u64,
    /// Expanded to the requested depth; empty beyond it.
    pub children: Vec<DirNodeSummary>,
}

/// The complete result of walking one root with the tree kept.
#[derive(Debug)]
pub struct DirTree {
    pub root: PathBuf,
    pub node: DiskInventory,
    /// Largest files anywhere under the root, largest first.
    pub top_files: Vec<BigFile>,
    /// False if the walk was cancelled or hit a deadline / entry cap.
    pub complete: bool,
    pub coverage: WalkCoverage,
    pub memory: Option<Arc<Reservation>>,
    pub files: u64,
    pub entries: Option<u64>,
    pub externally_linked: Option<u64>,
    pub dirs: u64,
    pub bytes: u64,
    pub errors: u64,
    pub scanned_at: SystemTime,
    pub elapsed: Duration,
}

impl DirTree {
    pub fn from_result(root: PathBuf, result: WalkResult, started: Instant) -> Self {
        let mut coverage = result.coverage;
        let inventory = result.inventory.unwrap_or_else(|| {
            DiskInventory::from_node(&result.root, MemoryBudget::shared()).unwrap_or_else(|_| {
                coverage.resource_limited = true;
                DiskInventory::new(MemoryBudget::shared()).expect("zero-byte reservation")
            })
        });
        DirTree {
            root,
            files: result.root.files,
            entries: Some(result.entries),
            externally_linked: Some(result.externally_linked),
            dirs: result.root.dirs,
            bytes: result.root.alloc,
            errors: result.root.errors,
            node: inventory,
            top_files: result.top_files,
            complete: result.complete && !coverage.resource_limited,
            coverage,
            memory: result.memory,
            scanned_at: SystemTime::now(),
            elapsed: started.elapsed(),
        }
    }

    /// True if the walk stopped before traversing the whole root (cancelled,
    /// timed out, hit an entry/memory limit, or was marked incomplete without
    /// localized unreadable/dataless/excluded counts explaining why).
    pub fn was_cut_short(&self) -> bool {
        self.coverage.cancelled
            || self.coverage.resource_limited
            || self.coverage.deadline
            || self.coverage.entry_limit
            || (!self.complete
                && self.errors == 0
                && self.coverage.dataless == 0
                && self.coverage.excluded == 0)
    }

    /// Look up `path` in this tree only if the walk finished cleanly and this
    /// specific subtree had zero unreadable entries, zero dataless files, and
    /// zero excluded descendants. Unrelated TCC errors or iCloud stubs in
    /// other branches of `~` do not invalidate an otherwise clean subtree.
    pub fn complete_node(&self, path: &Path) -> Option<DirectoryRef<'_>> {
        if self.was_cut_short() {
            return None;
        }
        let node = self.node.find(&self.root, path)?;
        (node.errors == 0 && node.partial_flags == 0).then_some(node)
    }

    /// The subtree at `path` (which must be the root or under it), children
    /// expanded `depth` levels (0 = the node alone).
    pub fn summary_at(&self, path: &Path, depth: usize) -> Option<DirNodeSummary> {
        self.summary_at_bounded(path, depth, 500)
    }

    pub fn summary_at_bounded(
        &self,
        path: &Path,
        depth: usize,
        max_nodes: usize,
    ) -> Option<DirNodeSummary> {
        self.node
            .summary_at_bounded(&self.root, path, depth, max_nodes)
    }

    pub fn largest_files(&self, n: usize) -> Vec<BigFile> {
        self.top_files.iter().take(n).cloned().collect()
    }
}

/// Bits the walker interprets; visitors may use the high half privately.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags(pub u32);

impl Flags {
    pub const NONE: Flags = Flags(0);
    /// Files below are never "loose": they do not enter the threshold list.
    pub const NOT_LOOSE: Flags = Flags(1);
    /// Files below never enter the global top-N heap.
    pub const NO_TOP: Flags = Flags(2);

    pub fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for Flags {
    type Output = Flags;
    fn bitor(self, rhs: Flags) -> Flags {
        Flags(self.0 | rhs.0)
    }
}

/// What to do with a child directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirAction {
    /// List it and recurse; `flags` are inherited by the subtree.
    Descend(Flags),
    /// Do not list it; it contributes nothing.
    Skip,
}

/// Per-directory hooks. Every rayon worker calls these concurrently.
pub trait Visitor: Sync {
    fn inventory_publisher(&self, _root: &Path) -> Option<InventoryPublisher> {
        None
    }
    /// Whether to enter `child` (a directory entry of `parent`). `siblings`
    /// is the whole listing of `parent`, so a classifier can look for marker
    /// files by name without extra syscalls.
    fn on_child_dir(
        &self,
        parent: &Path,
        child: &Entry,
        siblings: &[Entry],
        flags: Flags,
    ) -> DirAction {
        let _ = (parent, child, siblings);
        DirAction::Descend(flags)
    }

    /// After the subtree under `dir` is complete and rolled up.
    fn on_dir_done(&self, dir: &Path, node: &DirNode, flags: Flags) {
        let _ = (dir, node, flags);
    }
}

pub type InventoryPublisher = Arc<dyn Fn(&DiskInventory) + Send + Sync>;

/// A visitor that descends everywhere and reports nothing.
pub struct NoVisitor;
impl Visitor for NoVisitor {}

#[derive(Debug, Clone)]
pub struct WalkOptions {
    /// Exact paths never entered.
    pub excludes: Vec<PathBuf>,
    /// Do not cross mount points (default true).
    pub same_device: bool,
    pub deadline: Option<Instant>,
    /// Stop (incomplete) once this many entries have been listed.
    pub max_entries: Option<u64>,
    /// Keep `DirNode::children`; false rolls them up and drops them.
    pub keep_tree: bool,
    pub keep_inventory: bool,
    /// Flags the root's own children are visited with — what the visitor
    /// would have chosen for the root had it been a child of something.
    pub root_flags: Flags,
    /// Size of the global largest-files heap; 0 disables.
    pub top_n: usize,
    /// Collect every loose file at least this large.
    pub threshold: Option<u64>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            excludes: Vec::new(),
            same_device: true,
            deadline: None,
            max_entries: None,
            keep_tree: true,
            keep_inventory: false,
            root_flags: Flags::NONE,
            top_n: 0,
            threshold: None,
        }
    }
}

/// Live counters for progress reporting; approximate by design.
#[derive(Debug, Default)]
pub struct WalkStats {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
    pub errors: AtomicU64,
    pub entries: AtomicU64,
}

const MAX_COVERAGE_PATHS: usize = 512;

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct WalkCoverage {
    pub unreadable: u64,
    pub excluded: u64,
    pub dataless: u64,
    pub aliases: u64,
    pub mounts: u64,
    pub cancelled: bool,
    pub resource_limited: bool,
    pub summaries_truncated: bool,
    pub deadline: bool,
    pub entry_limit: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable_paths: Vec<PathBuf>,
}

#[derive(Debug)]
pub struct WalkResult {
    /// The root's node; `name` is the root path.
    pub root: DirNode,
    pub inventory: Option<DiskInventory>,
    pub resource_limited: bool,
    pub coverage: WalkCoverage,
    pub memory: Option<Arc<Reservation>>,
    /// False if cancelled, past the deadline, or over `max_entries`.
    pub complete: bool,
    /// Every listed entry, files and directories alike.
    pub entries: u64,
    /// Bytes of hard-linked files that also have links outside the walk.
    pub externally_linked: u64,
    /// Global largest files, largest first.
    pub top_files: Vec<BigFile>,
    /// Loose files at or above `threshold`, largest first.
    pub threshold_files: Vec<BigFile>,
    /// Unreadable directories plus unstat-able entries.
    pub errors: u64,
}

impl WalkResult {
    fn empty(root: &Path, errors: u64) -> Self {
        WalkResult {
            inventory: None,
            resource_limited: false,
            coverage: WalkCoverage {
                unreadable: errors,
                unreadable_paths: if errors > 0 {
                    vec![root.to_path_buf()]
                } else {
                    Vec::new()
                },
                ..WalkCoverage::default()
            },
            memory: None,
            root: DirNode {
                name: root.to_string_lossy().into(),
                errors,
                ..DirNode::default()
            },
            complete: errors == 0,
            entries: 0,
            externally_linked: 0,
            top_files: Vec::new(),
            threshold_files: Vec::new(),
            errors,
        }
    }
}

const DIR_SHARDS: usize = 16;
const DIR_BUDGET_CHUNK: usize = 64 * 1024;

struct DirSeenShard {
    set: HashSet<(u64, u64)>,
    memory: Reservation,
    accounted_bytes: usize,
}

struct DirSeenSet {
    shards: [Mutex<DirSeenShard>; DIR_SHARDS],
}

impl DirSeenSet {
    fn new(root_key: (u64, u64)) -> Result<Self, crate::inventory::InventoryError> {
        let mut shards = Vec::with_capacity(DIR_SHARDS);
        for _ in 0..DIR_SHARDS {
            shards.push(Mutex::new(DirSeenShard {
                set: HashSet::new(),
                memory: MemoryBudget::shared().reserve(0)?,
                accounted_bytes: 0,
            }));
        }
        let set = Self {
            shards: shards.try_into().ok().expect("exact dir shard count"),
        };
        let _ = set.try_insert(root_key);
        Ok(set)
    }

    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if already visited,
    /// `Err(())` if the memory budget refused growth.
    fn try_insert(&self, key: (u64, u64)) -> Result<bool, ()> {
        let idx = ((key.1 ^ (key.1 >> 12)) as usize) & (DIR_SHARDS - 1);
        let mut shard = self.shards[idx].lock().expect("seen_dirs shard poisoned");
        if shard.set.contains(&key) {
            return Ok(false);
        }
        shard.accounted_bytes = shard.accounted_bytes.saturating_add(32);
        if shard.accounted_bytes > shard.memory.bytes() {
            let target = shard.accounted_bytes.next_multiple_of(DIR_BUDGET_CHUNK);
            if shard.memory.resize(target).is_err() {
                return Err(());
            }
        }
        shard.set.insert(key);
        Ok(true)
    }
}

/// Shared state for one walk. Every rayon worker holds the same `&Walk`.
struct Walk<'a> {
    opts: &'a WalkOptions,
    visitor: &'a dyn Visitor,
    stats: Option<&'a WalkStats>,
    cancelled: &'a (dyn Fn() -> bool + Sync),
    root_dev: u64,
    /// `(dev, ino)` of directories already entered — sharded firmlink guard.
    seen_dirs: DirSeenSet,
    /// Sharded, compact `nlink > 1` file tracker.
    links: LinkTable,
    top: Mutex<BinaryHeap<Reverse<(u64, PathBuf)>>>,
    /// Lock-free pre-filter: the smallest size in a full `top` heap, else 0.
    top_min: AtomicU64,
    threshold_files: Mutex<Vec<BigFile>>,
    stopped: AtomicBool,
    entries: AtomicU64,
    errors: AtomicU64,
    inventory: Option<InventoryCollector>,
    resource_limited: AtomicBool,
    excluded: AtomicU64,
    excluded_paths: Mutex<Vec<PathBuf>>,
    unreadable_paths: Mutex<Vec<PathBuf>>,
    aliases: AtomicU64,
    mounts: AtomicU64,
    dataless: AtomicU64,
    summaries_truncated: AtomicBool,
    bookkeeping: Mutex<Reservation>,
}

struct PublisherStop {
    done: Mutex<bool>,
    cond: Condvar,
}

struct InventoryCollector {
    arena: Arc<RwLock<DiskInventory>>,
    dirty: Arc<AtomicBool>,
    has_publisher: bool,
    stop: Option<Arc<PublisherStop>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl InventoryCollector {
    fn new(
        root: &Path,
        publisher: Option<InventoryPublisher>,
    ) -> Result<Self, crate::inventory::InventoryError> {
        let mut inventory = DiskInventory::new(MemoryBudget::shared())?;
        inventory.add_directory(None, root.as_os_str())?;
        let arena = Arc::new(RwLock::new(inventory));
        let dirty = Arc::new(AtomicBool::new(false));
        let has_publisher = publisher.is_some();
        let (stop, worker) = if let Some(publisher) = publisher {
            let stop = Arc::new(PublisherStop {
                done: Mutex::new(false),
                cond: Condvar::new(),
            });
            let stop_worker = stop.clone();
            let consumer = arena.clone();
            let dirty_worker = dirty.clone();
            let worker = std::thread::Builder::new()
                .name("macaudit-inv-pub".into())
                .spawn(move || {
                    crate::platform::qos::set_utility_qos();
                    let interval = Duration::from_millis(100);
                    let mut done = stop_worker.done.lock().unwrap();
                    while !*done {
                        let (guard, _) = stop_worker.cond.wait_timeout(done, interval).unwrap();
                        done = guard;
                        if *done {
                            break;
                        }
                        if dirty_worker.swap(false, Ordering::AcqRel) {
                            let inventory = consumer.read().unwrap();
                            let started = Instant::now();
                            publisher(&inventory);
                            tracing::debug!(
                                directories = inventory.len(),
                                inventory_bytes = inventory.retained_bytes(),
                                publish_micros = started.elapsed().as_micros() as u64,
                                "partial inventory published"
                            );
                        }
                    }
                })
                .expect("inventory publisher thread");
            (Some(stop), Some(worker))
        } else {
            (None, None)
        };
        Ok(Self {
            arena,
            dirty,
            has_publisher,
            stop,
            worker,
        })
    }

    fn complete(mut self) -> DiskInventory {
        if let Some(stop) = self.stop.take() {
            *stop.done.lock().unwrap() = true;
            stop.cond.notify_all();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        Arc::try_unwrap(self.arena)
            .expect("inventory still borrowed")
            .into_inner()
            .unwrap()
    }

    /// Register all direct child directories of `id` and (when live partial
    /// publishing is active) roll up `id`'s own file totals in one write lock.
    fn register_children_and_own(
        &self,
        id: DirId,
        own: &DirNode,
        child_names: &[&OsStr],
    ) -> Result<Vec<DirId>, crate::inventory::InventoryError> {
        let mut arena = self.arena.write().unwrap();
        let mut ids = Vec::with_capacity(child_names.len());
        for &name in child_names {
            ids.push(arena.add_directory(Some(id), name)?);
        }
        if self.has_publisher
            && (own.files > 0 || own.alloc > 0 || own.errors > 0 || own.partial_flags != 0)
        {
            arena.update_rollup(id, own);
            self.dirty.store(true, Ordering::Release);
        }
        Ok(ids)
    }

    /// Write the final bottom-up summed totals for `id` (no ancestor walk).
    fn finish_dir(&self, id: DirId, node: &DirNode) {
        let mut arena = self.arena.write().unwrap();
        arena.update(id, node);
    }

    /// Record a failed directory read.
    fn record_error(&self, id: DirId, node: &DirNode) {
        let mut arena = self.arena.write().unwrap();
        if self.has_publisher {
            arena.update_rollup(id, node);
            self.dirty.store(true, Ordering::Release);
        } else {
            arena.update(id, node);
        }
    }
}

/// Shared 4-thread `QOS_CLASS_UTILITY` pool for primary home/disk walks.
pub(crate) fn filesystem_pool() -> &'static rayon::ThreadPool {
    static FILESYSTEM_POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    FILESYSTEM_POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .thread_name(|index| format!("macaudit-fs-{index}"))
            .start_handler(|_| {
                crate::platform::qos::set_utility_qos();
                let _ = crate::platform::qos::pin_no_materialization_for_thread();
            })
            .build()
            .expect("filesystem pool")
    })
}

/// Separate lightweight 2-thread `QOS_CLASS_UTILITY` pool for secondary
/// `du_blocks*` walks (Tools, Brew Cellar, TimeMachine fallbacks) so a 20-file
/// package measurement never stalls behind a full home-directory walk.
pub(crate) fn aux_walk_pool() -> &'static rayon::ThreadPool {
    static AUX_POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    AUX_POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .thread_name(|index| format!("macaudit-aux-fs-{index}"))
            .start_handler(|_| {
                crate::platform::qos::set_utility_qos();
                let _ = crate::platform::qos::pin_no_materialization_for_thread();
            })
            .build()
            .expect("aux filesystem pool")
    })
}

/// Walk `root` and return its totals (and tree, if `keep_tree`).
///
/// A symlinked root is resolved first (matching `read_dir`'s behaviour for
/// callers that size a path that happens to be a symlink); symlinks below
/// the root are never followed.
pub fn walk(
    root: &Path,
    opts: WalkOptions,
    visitor: &dyn Visitor,
    stats: Option<&Arc<WalkStats>>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> WalkResult {
    let started = Instant::now();
    // If the caller is already executing on a rayon worker (e.g. `FsScanner`'s
    // parallel pnpm pass on `filesystem_pool`), run directly on the current
    // pool rather than cross-installing into `aux_walk_pool`.
    let result = if rayon::current_thread_index().is_some() {
        walk_impl(root, opts, visitor, stats, cancelled)
    } else {
        let pool = if opts.keep_inventory || opts.keep_tree {
            filesystem_pool()
        } else {
            aux_walk_pool()
        };
        pool.install(|| walk_impl(root, opts, visitor, stats, cancelled))
    };
    tracing::debug!(
        root = %root.display(),
        elapsed_micros = started.elapsed().as_micros() as u64,
        entries = result.entries,
        allocated_bytes = result.root.alloc,
        complete = result.complete,
        coverage = ?result.coverage,
        "filesystem walk finished"
    );
    result
}

fn walk_impl(
    root: &Path,
    opts: WalkOptions,
    visitor: &dyn Visitor,
    stats: Option<&Arc<WalkStats>>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> WalkResult {
    let Ok(_materialization) = listing::MaterializationGuard::enter() else {
        return WalkResult::empty(root, 1);
    };
    let resolved = match fs::symlink_metadata(root) {
        Ok(md) if md.file_type().is_symlink() => match fs::canonicalize(root) {
            Ok(p) => p,
            Err(_) => return WalkResult::empty(root, 1),
        },
        Ok(_) => root.to_path_buf(),
        Err(_) => return WalkResult::empty(root, 1),
    };
    let first = match listing::list(&resolved) {
        Ok(l) => l,
        Err(error) => {
            if let Some(s) = stats {
                s.errors.fetch_add(1, Ordering::Relaxed);
            }
            let mut result = WalkResult::empty(root, 1);
            result.resource_limited = error.raw_os_error() == Some(libc::ENOMEM);
            result.coverage.resource_limited = result.resource_limited;
            result.coverage.dataless = u64::from(error.raw_os_error() == Some(libc::EDEADLK));
            return result;
        }
    };

    let inventory = if opts.keep_inventory {
        match InventoryCollector::new(&resolved, visitor.inventory_publisher(root)) {
            Ok(inventory) => Some(inventory),
            Err(_) => {
                let mut result = WalkResult::empty(root, 1);
                result.resource_limited = true;
                result.coverage.resource_limited = true;
                return result;
            }
        }
    } else {
        None
    };
    let summary_capacity = opts.top_n.min(crate::inventory::MAX_SEARCH_MATCHES);
    let threshold_capacity = if opts.threshold.is_some() {
        crate::inventory::MAX_SEARCH_MATCHES
    } else {
        0
    };
    let bookkeeping = match MemoryBudget::shared().reserve(
        std::mem::size_of::<DirNode>()
            + root.as_os_str().len() * 2
            + summary_capacity * std::mem::size_of::<Reverse<(u64, PathBuf)>>()
            + threshold_capacity * std::mem::size_of::<BigFile>(),
    ) {
        Ok(memory) => memory,
        Err(_) => {
            let mut result = WalkResult::empty(root, 1);
            result.resource_limited = true;
            result.coverage.resource_limited = true;
            return result;
        }
    };
    let seen_dirs = match DirSeenSet::new((first.dev, first.ino)) {
        Ok(seen) => seen,
        Err(_) => {
            let mut result = WalkResult::empty(root, 1);
            result.resource_limited = true;
            result.coverage.resource_limited = true;
            return result;
        }
    };
    let full_links = opts.keep_inventory || opts.top_n > 0 || opts.threshold.is_some();
    let links = match LinkTable::new(full_links, opts.top_n) {
        Ok(links) => links,
        Err(_) => {
            let mut result = WalkResult::empty(root, 1);
            result.resource_limited = true;
            result.coverage.resource_limited = true;
            return result;
        }
    };
    let mut walk = Walk {
        opts: &opts,
        visitor,
        stats: stats.map(Arc::as_ref),
        cancelled,
        root_dev: first.dev,
        seen_dirs,
        links,
        top: Mutex::new(BinaryHeap::with_capacity(summary_capacity)),
        top_min: AtomicU64::new(0),
        threshold_files: Mutex::new(Vec::with_capacity(threshold_capacity)),
        stopped: AtomicBool::new(false),
        entries: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        inventory,
        resource_limited: AtomicBool::new(false),
        excluded: AtomicU64::new(0),
        excluded_paths: Mutex::new(Vec::new()),
        unreadable_paths: Mutex::new(Vec::new()),
        aliases: AtomicU64::new(0),
        mounts: AtomicU64::new(0),
        dataless: AtomicU64::new(0),
        summaries_truncated: AtomicBool::new(false),
        bookkeeping: Mutex::new(bookkeeping),
    };

    let mut node = walk.scan_listed(&resolved, first, walk.opts.root_flags, DirId(0));
    node.name = root.to_string_lossy().into();

    let mut inventory = walk.inventory.take().map(InventoryCollector::complete);
    let link_summary = walk.links.finish(inventory.as_mut());
    let externally_linked = link_summary.externally_linked;
    for (alloc, path) in link_summary.top_candidates {
        walk.offer_top(alloc, path);
    }
    for (alloc, path) in link_summary.threshold_candidates {
        walk.offer_threshold(alloc, path);
    }
    let mut top_files: Vec<BigFile> = walk
        .top
        .lock()
        .expect("top heap poisoned")
        .iter()
        .map(|Reverse((alloc, path))| BigFile {
            path: path.clone(),
            alloc: *alloc,
        })
        .collect();
    top_files.sort_by(|a, b| b.alloc.cmp(&a.alloc).then_with(|| a.path.cmp(&b.path)));
    let mut threshold_files =
        std::mem::take(&mut *walk.threshold_files.lock().expect("threshold poisoned"));
    threshold_files.sort_by(|a, b| b.alloc.cmp(&a.alloc).then_with(|| a.path.cmp(&b.path)));
    let mut excluded_paths = std::mem::take(&mut *walk.excluded_paths.lock().unwrap());
    excluded_paths.sort();
    excluded_paths.dedup();
    let mut unreadable_paths = std::mem::take(&mut *walk.unreadable_paths.lock().unwrap());
    unreadable_paths.sort();
    unreadable_paths.dedup();
    let coverage = WalkCoverage {
        unreadable: node.errors,
        excluded: walk.excluded.load(Ordering::Relaxed),
        aliases: walk.aliases.load(Ordering::Relaxed),
        mounts: walk.mounts.load(Ordering::Relaxed),
        dataless: walk.dataless.load(Ordering::Relaxed),
        cancelled: cancelled(),
        resource_limited: walk.resource_limited.load(Ordering::Relaxed),
        summaries_truncated: walk.summaries_truncated.load(Ordering::Relaxed),
        deadline: opts
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline),
        entry_limit: opts
            .max_entries
            .is_some_and(|limit| walk.entries.load(Ordering::Relaxed) > limit),
        excluded_paths,
        unreadable_paths,
    };
    let complete = !walk.stopped.load(Ordering::Relaxed)
        && node.errors == 0
        && coverage.dataless == 0
        && coverage.excluded == 0;
    WalkResult {
        inventory,
        coverage,
        memory: Some(Arc::new(walk.bookkeeping.into_inner().unwrap())),
        resource_limited: walk.resource_limited.load(Ordering::Relaxed),
        errors: node.errors,
        root: node,
        complete,
        entries: walk.entries.load(Ordering::Relaxed),
        externally_linked,
        top_files,
        threshold_files,
    }
}

impl Walk<'_> {
    fn record_excluded(&self, path: PathBuf) {
        let mut paths = self.excluded_paths.lock().unwrap();
        if paths.len() < MAX_COVERAGE_PATHS {
            paths.push(path);
        }
    }

    fn record_unreadable(&self, path: PathBuf) {
        let mut paths = self.unreadable_paths.lock().unwrap();
        if paths.len() < MAX_COVERAGE_PATHS {
            paths.push(path);
        }
    }

    fn stop_requested(&self) -> bool {
        if self.stopped.load(Ordering::Relaxed) {
            return true;
        }
        let stop = (self.cancelled)() || self.opts.deadline.is_some_and(|d| Instant::now() >= d);
        if stop {
            self.stopped.store(true, Ordering::Relaxed);
        }
        stop
    }

    fn scan_dir(&self, path: &Path, flags: Flags, id: DirId) -> DirNode {
        let mut node = DirNode {
            name: name_of(path),
            ..DirNode::default()
        };
        if self.stop_requested() {
            return node;
        }
        let Ok(_materialization) = listing::MaterializationGuard::enter() else {
            node.errors = 1;
            self.record_unreadable(path.to_path_buf());
            return node;
        };
        if path.components().count() > 256 {
            self.resource_limited.store(true, Ordering::Relaxed);
            self.stopped.store(true, Ordering::Relaxed);
            return node;
        }
        let listing = match listing::list_child(path) {
            Ok(l) => l,
            Err(error) => {
                node.errors = 1;
                if error.raw_os_error() == Some(libc::ENOMEM) {
                    self.resource_limited.store(true, Ordering::Relaxed);
                    self.stopped.store(true, Ordering::Relaxed);
                }
                if error.raw_os_error() == Some(libc::EDEADLK) {
                    self.dataless.fetch_add(1, Ordering::Relaxed);
                    node.partial_flags |= PARTIAL_DATALESS;
                }
                self.errors.fetch_add(1, Ordering::Relaxed);
                self.record_unreadable(path.to_path_buf());
                if let Some(s) = self.stats {
                    s.errors.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(inventory) = &self.inventory {
                    inventory.record_error(id, &node);
                }
                return node;
            }
        };
        // Second layer of the mount guard: the parent's listing reports the
        // covered vnode, so only the opened directory's own `st_dev` is
        // authoritative.
        if self.opts.same_device && listing.dev != self.root_dev {
            self.mounts.fetch_add(1, Ordering::Relaxed);
            return node;
        }
        self.scan_listed(path, listing, flags, id)
    }

    fn scan_listed(&self, path: &Path, listing: Listing, flags: Flags, id: DirId) -> DirNode {
        let mut node = DirNode {
            name: name_of(path),
            errors: listing.errors,
            ..DirNode::default()
        };
        // Also covers the root, which is listed before `scan_dir`'s check.
        if self.stop_requested() {
            return node;
        }
        if listing.errors > 0 {
            self.errors.fetch_add(listing.errors, Ordering::Relaxed);
            self.record_unreadable(path.to_path_buf());
        }
        let listed = listing.entries.len() as u64;
        let seen = self.entries.fetch_add(listed, Ordering::Relaxed) + listed;
        if self.opts.max_entries.is_some_and(|max| seen > max) {
            self.stopped.store(true, Ordering::Relaxed);
        }

        let transient_memory = if self.opts.keep_tree {
            let transient_bytes: usize = listing
                .entries
                .iter()
                .filter(|entry| entry.kind == Kind::Dir)
                .map(|entry| {
                    path.as_os_str().len()
                        + entry.name.len() * 2
                        + std::mem::size_of::<DirNode>() * 3
                        + 64
                })
                .sum();
            match MemoryBudget::shared().reserve(transient_bytes) {
                Ok(mem) => Some(mem),
                Err(_) => {
                    self.resource_limited.store(true, Ordering::Relaxed);
                    self.stopped.store(true, Ordering::Relaxed);
                    node.errors += 1;
                    return node;
                }
            }
        } else {
            None
        };
        let Listing {
            entries,
            _memory: listing_memory,
            ..
        } = listing;
        let mut pending_subdirs: Vec<(PathBuf, Flags, &OsStr)> = Vec::new();
        let mut own_files = 0u64;
        let mut own_bytes = 0u64;
        let arena_ref = self.inventory.as_ref().map(|inv| inv.arena.as_ref());

        for e in &entries {
            if e.dataless {
                self.dataless.fetch_add(1, Ordering::Relaxed);
                node.partial_flags |= PARTIAL_DATALESS;
            }
            match e.kind {
                Kind::Dir => {
                    let child = path.join(&e.name);
                    if self.opts.excludes.iter().any(|x| x == &child) {
                        self.excluded.fetch_add(1, Ordering::Relaxed);
                        node.partial_flags |= PARTIAL_EXCLUDED;
                        self.record_excluded(child);
                        continue;
                    }
                    if self.opts.same_device && e.mount_point {
                        self.mounts.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // Firmlink / already-visited guard (sharded, batched budget).
                    match self.seen_dirs.try_insert((e.dev, e.ino)) {
                        Ok(false) => {
                            self.aliases.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Err(()) => {
                            self.resource_limited.store(true, Ordering::Relaxed);
                            self.stopped.store(true, Ordering::Relaxed);
                            break;
                        }
                        Ok(true) => {}
                    }
                    match self.visitor.on_child_dir(path, e, &entries, flags) {
                        DirAction::Descend(f) => {
                            pending_subdirs.push((child, f, e.name.as_os_str()));
                        }
                        DirAction::Skip => {}
                    }
                }
                Kind::File | Kind::Other => {
                    if e.nlink > 1 {
                        match self.links.record(
                            path,
                            id,
                            e,
                            flags,
                            self.opts.top_n,
                            self.top_min.load(Ordering::Relaxed),
                            self.opts.threshold,
                            arena_ref,
                        ) {
                            LinkOutcome::FirstSeen => {}
                            LinkOutcome::Duplicate => continue,
                            LinkOutcome::ResourceLimited => {
                                self.resource_limited.store(true, Ordering::Relaxed);
                                self.stopped.store(true, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                    own_files += 1;
                    own_bytes += e.alloc;
                    node.apparent += e.apparent;
                    if e.kind == Kind::File && e.nlink <= 1 {
                        if self.opts.top_n > 0
                            && !flags.contains(Flags::NO_TOP)
                            && e.alloc >= self.top_min.load(Ordering::Relaxed)
                        {
                            self.offer_top(e.alloc, path.join(&e.name));
                        }
                        if let Some(threshold) = self.opts.threshold {
                            if !flags.contains(Flags::NOT_LOOSE)
                                && e.alloc > 0
                                && e.alloc >= threshold
                                && !self.offer_threshold(e.alloc, path.join(&e.name))
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }

        if let Some(s) = self.stats {
            s.files.fetch_add(own_files, Ordering::Relaxed);
            s.bytes.fetch_add(own_bytes, Ordering::Relaxed);
            s.dirs.fetch_add(1, Ordering::Relaxed);
            s.entries.fetch_add(listed, Ordering::Relaxed);
            s.errors.fetch_add(listing.errors, Ordering::Relaxed);
        }

        node.files = own_files;
        node.alloc = own_bytes;

        let subdirs: Vec<(PathBuf, Flags, DirId)> = if let Some(inventory) = &self.inventory {
            let names: Vec<&OsStr> = pending_subdirs.iter().map(|(_, _, n)| *n).collect();
            match inventory.register_children_and_own(id, &node, &names) {
                Ok(child_ids) => pending_subdirs
                    .into_iter()
                    .zip(child_ids)
                    .map(|((p, f, _), cid)| (p, f, cid))
                    .collect(),
                Err(_) => {
                    self.resource_limited.store(true, Ordering::Relaxed);
                    self.stopped.store(true, Ordering::Relaxed);
                    Vec::new()
                }
            }
        } else {
            pending_subdirs
                .into_iter()
                .map(|(p, f, _)| (p, f, DirId(0)))
                .collect()
        };

        // Release the directory's entry vector and its memory-budget reservation
        // before recursing into subdirectories so ancestor frames do not retain
        // listings across deep or wide subtrees.
        drop(entries);
        drop(listing_memory);

        let had_subdirs = !subdirs.is_empty();
        // rayon's work stealing is what keeps every core busy on a tree whose
        // branches differ in size by four orders of magnitude.
        let mut children: Vec<DirNode> = if !had_subdirs {
            Vec::new()
        } else {
            subdirs
                .into_par_iter()
                .map(|(path, flags, child_id)| self.scan_dir(&path, flags, child_id))
                .collect()
        };
        for c in &children {
            node.alloc += c.alloc;
            node.apparent += c.apparent;
            node.files += c.files;
            node.dirs += 1 + c.dirs;
            node.errors += c.errors;
            node.partial_flags |= c.partial_flags;
        }
        if self.opts.keep_tree {
            children.sort_by(|a, b| b.alloc.cmp(&a.alloc).then_with(|| a.name.cmp(&b.name)));
            node.children = children.into_boxed_slice();
        }

        self.visitor.on_dir_done(path, &node, flags);
        if let Some(inventory) = &self.inventory {
            // Leaf directories already had their exact final totals written by
            // `register_children_and_own` when `has_publisher` is active.
            if had_subdirs || !inventory.has_publisher {
                inventory.finish_dir(id, &node);
            }
        }
        if let Some(transient_memory) = transient_memory {
            if self
                .bookkeeping
                .lock()
                .unwrap()
                .absorb(transient_memory)
                .is_err()
            {
                self.resource_limited.store(true, Ordering::Relaxed);
                self.stopped.store(true, Ordering::Relaxed);
            }
        }
        node
    }

    fn offer_threshold(&self, alloc: u64, path: PathBuf) -> bool {
        let mut files = self.threshold_files.lock().expect("threshold poisoned");
        if files.len() >= crate::inventory::MAX_SEARCH_MATCHES {
            self.summaries_truncated.store(true, Ordering::Relaxed);
            return true;
        }
        if self
            .bookkeeping
            .lock()
            .unwrap()
            .grow(std::mem::size_of::<BigFile>() * 2 + path.capacity())
            .is_err()
        {
            self.resource_limited.store(true, Ordering::Relaxed);
            self.stopped.store(true, Ordering::Relaxed);
            return false;
        }
        files.push(BigFile { alloc, path });
        true
    }

    /// Offer a file to the global top-N heap.
    fn offer_top(&self, alloc: u64, path: PathBuf) {
        if alloc == 0 {
            return;
        }
        let mut heap = self.top.lock().expect("top heap poisoned");
        let limit = self.opts.top_n.min(crate::inventory::MAX_SEARCH_MATCHES);
        if heap.len() < limit {
            if self
                .bookkeeping
                .lock()
                .unwrap()
                .grow(std::mem::size_of::<BigFile>() * 3 + 16 * 1024)
                .is_err()
            {
                self.resource_limited.store(true, Ordering::Relaxed);
                self.stopped.store(true, Ordering::Relaxed);
                return;
            }
            heap.push(Reverse((alloc, path)));
            if heap.len() == limit {
                self.publish_min(&heap);
            }
        } else if heap.peek().is_some_and(|Reverse((min, _))| alloc > *min) {
            heap.pop();
            heap.push(Reverse((alloc, path)));
            self.publish_min(&heap);
        }
    }

    fn publish_min(&self, heap: &BinaryHeap<Reverse<(u64, PathBuf)>>) {
        if let Some(Reverse((min, _))) = heap.peek() {
            self.top_min.store(*min, Ordering::Relaxed);
        }
    }
}

/// Keep the `k` largest `(name, size)` pairs seen so far, largest first.
/// The `n` largest files directly inside `dir`, largest first (ties by name),
/// from a live listing: one `getattrlistbulk` pass, no recursion. Zero-byte
/// files are left out. An unreadable or missing directory yields an empty
/// list — the caller already knows about it from the tree's `errors`.
pub fn top_files_in(dir: &Path, n: usize) -> Vec<BigFile> {
    let limit = n.min(crate::inventory::MAX_PAGE_ROWS);
    if limit == 0 {
        return Vec::new();
    }
    let Ok(listing) = listing::list(dir) else {
        return Vec::new();
    };
    let mut heap = BinaryHeap::with_capacity(limit);
    for entry in &listing.entries {
        if entry.kind != Kind::File || entry.alloc == 0 {
            continue;
        }
        let candidate = Reverse((entry.alloc, dir.join(&entry.name)));
        if heap.len() < limit {
            heap.push(candidate);
        } else if heap.peek().is_some_and(|smallest| candidate < *smallest) {
            heap.pop();
            heap.push(candidate);
        }
    }
    let mut files: Vec<BigFile> = heap
        .into_iter()
        .map(|Reverse((alloc, path))| BigFile { alloc, path })
        .collect();
    files.sort_by(|a, b| b.alloc.cmp(&a.alloc).then_with(|| a.path.cmp(&b.path)));
    files
}

fn name_of(p: &Path) -> Box<str> {
    p.file_name()
        .map_or_else(|| p.to_string_lossy(), |n| n.to_string_lossy())
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    fn write_file(path: &Path, size: usize) {
        std::fs::write(path, vec![0u8; size]).unwrap();
    }

    /// Mirrors `sizing::tests::shared_size_counts_external_hard_links_but_not_internal_ones`,
    /// but exercised directly against `walk` rather than through the `du_blocks_shared`
    /// wrapper.
    #[test]
    fn hardlinks_count_once_and_external_links_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        let nm = tmp.path().join("node_modules/.pnpm/pkg");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&nm).unwrap();
        // A file hard-linked from outside the walked root …
        let ext = store.join("big");
        write_file(&ext, 4096);
        std::fs::hard_link(&ext, nm.join("big")).unwrap();
        // … a file hard-linked twice *inside* the root (internal only) …
        let inner = nm.join("a");
        write_file(&inner, 4096);
        std::fs::hard_link(&inner, nm.join("b")).unwrap();
        // … and a plain file.
        write_file(&nm.join("plain"), 4096);

        let result = walk(&nm, WalkOptions::default(), &NoVisitor, None, &|| false);
        let ext_bytes = std::fs::metadata(&ext).unwrap().blocks() * 512;

        assert_eq!(result.externally_linked, ext_bytes);
        // Internal double link counted once: total = big + a + plain.
        assert_eq!(result.root.alloc, ext_bytes * 3);
        let tree = DirTree::from_result(nm, result, Instant::now());
        assert_eq!(tree.entries, Some(4));
        assert_eq!(tree.files, 3);
        assert_eq!(tree.externally_linked, Some(ext_bytes));
    }

    #[test]
    fn arena_assigns_shared_allocation_to_lexical_owner() {
        let fixture = tempfile::tempdir().unwrap();
        let first = fixture.path().join("a");
        let second = fixture.path().join("z");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        write_file(&second.join("shared"), 8192);
        std::fs::hard_link(second.join("shared"), first.join("shared")).unwrap();
        let allocation = std::fs::metadata(first.join("shared")).unwrap().blocks() * 512;
        for _ in 0..16 {
            let result = walk(
                fixture.path(),
                WalkOptions {
                    keep_tree: false,
                    keep_inventory: true,
                    top_n: 10,
                    ..WalkOptions::default()
                },
                &NoVisitor,
                None,
                &|| false,
            );
            let arena = result.inventory.as_ref().unwrap();
            assert_eq!(arena.alloc, allocation);
            assert_eq!(arena.files, 1);
            assert_eq!(
                arena.find(fixture.path(), &first).unwrap().alloc,
                allocation
            );
            assert_eq!(arena.find(fixture.path(), &second).unwrap().alloc, 0);
            assert_eq!(result.top_files[0].path, first.join("shared"));
            assert!(result.complete);
        }
    }

    #[test]
    fn hardlink_summary_owners_never_cross_protected_aliases() {
        struct ProtectedAliases;
        impl Visitor for ProtectedAliases {
            fn on_child_dir(
                &self,
                _parent: &Path,
                child: &Entry,
                _siblings: &[Entry],
                flags: Flags,
            ) -> DirAction {
                if child.name.to_string_lossy().contains("protected") {
                    DirAction::Descend(flags | Flags::NOT_LOOSE | Flags::NO_TOP)
                } else {
                    DirAction::Descend(flags)
                }
            }
        }
        for (protected, loose) in [
            ("a-protected.photoslibrary", "z-loose"),
            ("z-protected.artifact", "a-loose"),
            ("a-protected.Trash", "z-loose"),
        ] {
            let fixture = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(fixture.path().join(protected)).unwrap();
            std::fs::create_dir_all(fixture.path().join(loose)).unwrap();
            let protected_path = fixture.path().join(protected).join("shared");
            let loose_path = fixture.path().join(loose).join("shared");
            write_file(&protected_path, 8192);
            std::fs::hard_link(&protected_path, &loose_path).unwrap();
            for _ in 0..16 {
                let result = walk(
                    fixture.path(),
                    WalkOptions {
                        keep_tree: false,
                        keep_inventory: true,
                        top_n: 10,
                        threshold: Some(1),
                        ..WalkOptions::default()
                    },
                    &ProtectedAliases,
                    None,
                    &|| false,
                );
                assert_eq!(result.root.files, 1);
                assert_eq!(result.top_files.len(), 1);
                assert_eq!(result.threshold_files.len(), 1);
                assert_eq!(result.top_files[0].path, loose_path);
                assert_eq!(result.threshold_files[0].path, loose_path);
            }
        }
    }

    #[test]
    fn retained_tree_credits_survive_recursion_and_multiple_results() {
        fn retained_bytes(node: &DirNode) -> usize {
            node.name.len()
                + std::mem::size_of_val(&*node.children)
                + node.children.iter().map(retained_bytes).sum::<usize>()
        }
        let fixture = tempfile::tempdir().unwrap();
        for index in 0..1000 {
            std::fs::create_dir_all(fixture.path().join(format!("directory-{index}/nested")))
                .unwrap();
        }
        let first = walk(
            fixture.path(),
            WalkOptions::default(),
            &NoVisitor,
            None,
            &|| false,
        );
        let second = walk(
            fixture.path(),
            WalkOptions::default(),
            &NoVisitor,
            None,
            &|| false,
        );
        for result in [&first, &second] {
            assert_eq!(result.root.dirs, 2000);
            assert!(result.memory.as_ref().unwrap().bytes() >= retained_bytes(&result.root));
        }
        let first_memory = Arc::downgrade(first.memory.as_ref().unwrap());
        let second_memory = Arc::downgrade(second.memory.as_ref().unwrap());
        drop(first);
        assert!(first_memory.upgrade().is_none());
        assert!(second_memory.upgrade().is_some());
        drop(second);
        assert!(second_memory.upgrade().is_none());
    }

    #[test]
    fn bounded_summary_preserves_omitted_mass() {
        let fixture = tempfile::tempdir().unwrap();
        for index in 0..12 {
            let directory = fixture.path().join(format!("directory-{index}"));
            std::fs::create_dir_all(&directory).unwrap();
            write_file(&directory.join("file"), 4096);
        }
        let result = walk(
            fixture.path(),
            WalkOptions {
                keep_tree: false,
                keep_inventory: true,
                ..WalkOptions::default()
            },
            &NoVisitor,
            None,
            &|| false,
        );
        let total = result.root.alloc;
        let tree = DirTree::from_result(fixture.path().to_path_buf(), result, Instant::now());
        let summary = tree.summary_at_bounded(fixture.path(), 1, 4).unwrap();
        assert_eq!(summary.alloc, total);
        assert_eq!(summary.child_count, 12);
        assert_eq!(summary.children.len(), 3);
        assert!(
            summary
                .children
                .iter()
                .map(|child| child.alloc)
                .sum::<u64>()
                < summary.alloc
        );
    }

    #[test]
    fn cancellation_returns_zero_and_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        write_file(&dir.path().join("f"), 4096);

        let result = walk(
            dir.path(),
            WalkOptions::default(),
            &NoVisitor,
            None,
            &|| true,
        );

        assert_eq!(result.root.alloc, 0);
        assert!(!result.complete);
    }

    #[test]
    fn deadline_marks_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        write_file(&dir.path().join("f"), 4096);
        let opts = WalkOptions {
            deadline: Some(Instant::now() - Duration::from_secs(1)),
            ..WalkOptions::default()
        };

        let result = walk(dir.path(), opts, &NoVisitor, None, &|| false);

        assert!(!result.complete);
    }

    #[test]
    fn max_entries_marks_incomplete_but_reports_entries() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..10 {
            write_file(&dir.path().join(format!("{n}.bin")), 4096);
        }
        let opts = WalkOptions {
            max_entries: Some(3),
            ..WalkOptions::default()
        };

        let result = walk(dir.path(), opts, &NoVisitor, None, &|| false);

        assert!(!result.complete);
        // The directory that pushed the count over the cap is still counted
        // whole: the walker checks the cap between directories, not entries.
        assert!(result.entries >= 10, "got {}", result.entries);
    }

    #[test]
    fn excludes_skip_subtree_by_exact_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("excluded")).unwrap();
        write_file(&root.join("excluded/file"), 4096);
        // Same name, one level deeper: only the exact path is excluded.
        std::fs::create_dir_all(root.join("keep/excluded")).unwrap();
        write_file(&root.join("keep/excluded/file2"), 4096);

        let opts = WalkOptions {
            excludes: vec![root.join("excluded")],
            ..WalkOptions::default()
        };
        let result = walk(root, opts, &NoVisitor, None, &|| false);

        assert!(!result.root.children.iter().any(|c| &*c.name == "excluded"));
        let keep = result
            .root
            .children
            .iter()
            .find(|c| &*c.name == "keep")
            .expect("keep present");
        assert!(
            keep.children.iter().any(|c| &*c.name == "excluded"),
            "nested directory with the same name must not be excluded"
        );
        // Only keep/excluded/file2 is counted; excluded/file is not.
        assert_eq!(result.root.files, 1);
    }

    #[test]
    fn keep_tree_false_drops_children_but_keeps_totals() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        write_file(&root.join("a/b/f"), 4096);
        write_file(&root.join("top"), 4096);

        let with_tree = walk(
            root,
            WalkOptions {
                keep_tree: true,
                ..WalkOptions::default()
            },
            &NoVisitor,
            None,
            &|| false,
        );
        let without_tree = walk(
            root,
            WalkOptions {
                keep_tree: false,
                ..WalkOptions::default()
            },
            &NoVisitor,
            None,
            &|| false,
        );

        assert_eq!(with_tree.root.alloc, without_tree.root.alloc);
        assert_eq!(with_tree.root.files, without_tree.root.files);
        assert_eq!(with_tree.root.dirs, without_tree.root.dirs);
        assert!(!with_tree.root.children.is_empty());
        assert!(without_tree.root.children.is_empty());
    }

    #[test]
    fn top_files_in_lists_one_directory_live() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let sizes = [4096, 8192, 12288, 16384, 20480];
        for (i, sz) in sizes.iter().enumerate() {
            write_file(&root.join(format!("f{i}")), *sz);
        }
        write_file(&root.join("empty"), 0);
        // Files in subdirectories are not this directory's own files.
        std::fs::create_dir_all(root.join("sub")).unwrap();
        write_file(&root.join("sub/bigger"), 1 << 20);

        let top = top_files_in(root, 3);
        let names: Vec<_> = top
            .iter()
            .map(|f| f.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["f4", "f3", "f2"]);
        assert!(top.windows(2).all(|w| w[0].alloc >= w[1].alloc));
        assert!(top_files_in(root, 0).is_empty());
        assert!(top_files_in(&root.join("missing"), 3).is_empty());
    }

    #[test]
    fn global_top_n_and_threshold_lists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        write_file(&root.join("a"), 4096);
        write_file(&root.join("sub/b"), 8192);
        write_file(&root.join("sub/c"), 12288);
        write_file(&root.join("zero"), 0);

        let opts = WalkOptions {
            top_n: 2,
            threshold: Some(8192),
            ..WalkOptions::default()
        };
        let result = walk(root, opts, &NoVisitor, None, &|| false);

        let top_paths: Vec<_> = result.top_files.iter().map(|f| f.path.clone()).collect();
        assert_eq!(top_paths, vec![root.join("sub/c"), root.join("sub/b")]);
        let threshold_paths: Vec<_> = result
            .threshold_files
            .iter()
            .map(|f| f.path.clone())
            .collect();
        assert_eq!(
            threshold_paths,
            vec![root.join("sub/c"), root.join("sub/b")]
        );

        // Even with room for everything, a zero-byte file never enters the
        // global top-N heap (`offer_top` refuses `alloc == 0` explicitly).
        let generous = WalkOptions {
            top_n: 10,
            ..WalkOptions::default()
        };
        let result2 = walk(root, generous, &NoVisitor, None, &|| false);
        assert_eq!(result2.top_files.len(), 3);
        assert!(!result2.top_files.iter().any(|f| f.path.ends_with("zero")));
    }

    #[test]
    fn visitor_flags_gate_top_and_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("hidden")).unwrap();
        write_file(&root.join("hidden/big"), 20480);
        write_file(&root.join("visible"), 4096);

        struct HiddenGate;
        impl Visitor for HiddenGate {
            fn on_child_dir(
                &self,
                _parent: &Path,
                child: &Entry,
                _siblings: &[Entry],
                flags: Flags,
            ) -> DirAction {
                if child.name.to_string_lossy() == "hidden" {
                    DirAction::Descend(Flags::NOT_LOOSE | Flags::NO_TOP)
                } else {
                    DirAction::Descend(flags)
                }
            }
        }

        let opts = WalkOptions {
            top_n: 10,
            threshold: Some(1),
            ..WalkOptions::default()
        };
        let result = walk(root, opts, &HiddenGate, None, &|| false);

        assert!(result.root.alloc >= 20480 + 4096);
        assert!(!result.top_files.iter().any(|f| f.path.ends_with("big")));
        assert!(!result
            .threshold_files
            .iter()
            .any(|f| f.path.ends_with("big")));
        assert!(result.top_files.iter().any(|f| f.path.ends_with("visible")));
        assert!(result
            .threshold_files
            .iter()
            .any(|f| f.path.ends_with("visible")));
    }

    #[test]
    fn visitor_skip_omits_the_subtree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("skipme")).unwrap();
        // Deliberately large: if the walker ever descended into `skipme`
        // despite the visitor's answer, this would show up in `root.alloc`.
        write_file(&root.join("skipme/huge"), 1_000_000);
        write_file(&root.join("kept"), 4096);

        struct SkipOne;
        impl Visitor for SkipOne {
            fn on_child_dir(
                &self,
                _parent: &Path,
                child: &Entry,
                _siblings: &[Entry],
                flags: Flags,
            ) -> DirAction {
                if child.name == "skipme" {
                    DirAction::Skip
                } else {
                    DirAction::Descend(flags)
                }
            }
        }

        let result = walk(root, WalkOptions::default(), &SkipOne, None, &|| false);

        assert!(!result.root.children.iter().any(|c| &*c.name == "skipme"));
        assert_eq!(result.root.alloc, 4096);
        assert_eq!(result.root.files, 1);
        assert_eq!(result.root.dirs, 0);
    }

    #[test]
    fn root_flags_reach_root_children() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("child/grandchild")).unwrap();

        struct Recorder(Mutex<Vec<(PathBuf, Flags)>>);
        impl Visitor for Recorder {
            fn on_child_dir(
                &self,
                parent: &Path,
                child: &Entry,
                _siblings: &[Entry],
                flags: Flags,
            ) -> DirAction {
                self.0
                    .lock()
                    .unwrap()
                    .push((parent.join(&child.name), flags));
                DirAction::Descend(flags)
            }
        }

        let marker = Flags(1 << 20);
        let recorder = Recorder(Mutex::new(Vec::new()));
        let opts = WalkOptions {
            root_flags: marker,
            ..WalkOptions::default()
        };
        walk(root, opts, &recorder, None, &|| false);

        let seen = recorder.0.into_inner().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter().all(|(_, f)| f.contains(marker)),
            "root children and their descendants inherit root_flags: {seen:?}"
        );
    }

    #[test]
    fn on_dir_done_fires_per_directory_with_rolled_up_totals() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        write_file(&root.join("a/b/f"), 4096);
        write_file(&root.join("top"), 4096);

        struct Recorder(Mutex<Vec<(PathBuf, u64)>>);
        impl Visitor for Recorder {
            fn on_dir_done(&self, dir: &Path, node: &DirNode, _flags: Flags) {
                self.0
                    .lock()
                    .expect("recorder poisoned")
                    .push((dir.to_path_buf(), node.alloc));
            }
        }

        let recorder = Recorder(Mutex::new(Vec::new()));
        let result = walk(root, WalkOptions::default(), &recorder, None, &|| false);

        let seen = recorder.0.into_inner().expect("recorder poisoned");
        let root_entry = seen
            .iter()
            .find(|(p, _)| p == root)
            .expect("root directory reported");
        assert_eq!(root_entry.1, result.root.alloc);
        assert!(seen.iter().any(|(p, _)| p == &root.join("a")));
        assert!(seen.iter().any(|(p, _)| p == &root.join("a/b")));
    }

    #[test]
    fn unreadable_dir_is_counted_as_error() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything; the permission bits are moot.
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("locked")).unwrap();
        write_file(&root.join("locked/secret"), 4096);
        write_file(&root.join("visible"), 4096);
        std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o000))
            .unwrap();

        let result = walk(root, WalkOptions::default(), &NoVisitor, None, &|| false);

        std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o755))
            .unwrap();

        assert_eq!(result.root.errors, 1);
        assert_eq!(result.errors, 1);
        assert_eq!(result.root.files, 1, "only the visible file is counted");
        assert!(result.root.alloc >= 4096);
    }

    #[test]
    fn symlinks_are_counted_but_never_followed() {
        let outside = tempfile::tempdir().unwrap();
        let big = outside.path().join("big.bin");
        write_file(&big, 1_000_000);
        std::fs::create_dir_all(outside.path().join("otherdir")).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("small.bin"), 4096);
        symlink(&big, root.join("link-to-big")).unwrap();
        symlink(outside.path().join("otherdir"), root.join("link-to-dir")).unwrap();

        let result = walk(root, WalkOptions::default(), &NoVisitor, None, &|| false);

        assert!(result.root.alloc >= 4096);
        assert!(
            result.root.alloc < 1_000_000,
            "symlink target was counted/traversed: {}",
            result.root.alloc
        );
        assert_eq!(
            result.root.dirs, 0,
            "the symlinked directory must not be entered"
        );
    }

    #[test]
    fn partial_inventory_is_published_on_deadline_before_walk_completion() {
        struct SlowVisitor {
            observations: Arc<Mutex<Vec<(Duration, u64)>>>,
            started: Instant,
        }
        impl Visitor for SlowVisitor {
            fn inventory_publisher(&self, _root: &Path) -> Option<InventoryPublisher> {
                let observations = self.observations.clone();
                let started = self.started;
                Some(Arc::new(move |inventory| {
                    observations
                        .lock()
                        .unwrap()
                        .push((started.elapsed(), inventory.files));
                }))
            }
            fn on_dir_done(&self, _dir: &Path, _node: &DirNode, _flags: Flags) {
                std::thread::sleep(Duration::from_millis(350));
            }
        }
        let root = tempfile::tempdir().unwrap();
        write_file(&root.path().join("file"), 4096);
        let observations = Arc::new(Mutex::new(Vec::new()));
        let visitor = SlowVisitor {
            observations: observations.clone(),
            started: Instant::now(),
        };
        let result = walk(
            root.path(),
            WalkOptions {
                keep_tree: false,
                keep_inventory: true,
                ..WalkOptions::default()
            },
            &visitor,
            None,
            &|| false,
        );
        assert_eq!(result.inventory.unwrap().files, 1);
        let observations = observations.lock().unwrap();
        assert!(!observations.is_empty());
        assert_eq!(observations[0].1, 1);
        assert!(observations[0].0 < Duration::from_millis(300));
    }

    #[test]
    fn stats_counters_match_result() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("a")).unwrap();
        write_file(&root.join("a/f1"), 4096);
        write_file(&root.join("f2"), 4096);

        let stats = Arc::new(WalkStats::default());
        let result = walk(
            root,
            WalkOptions::default(),
            &NoVisitor,
            Some(&stats),
            &|| false,
        );

        assert_eq!(stats.files.load(Ordering::Relaxed), result.root.files);
        // `stats.dirs` is incremented once per directory *visited* (root
        // included), while `root.dirs` counts subdirectories excluding the
        // root itself — hence the off-by-one.
        assert_eq!(stats.dirs.load(Ordering::Relaxed), result.root.dirs + 1);
        assert_eq!(stats.bytes.load(Ordering::Relaxed), result.root.alloc);
    }

    #[test]
    fn find_and_summary_at() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        write_file(&root.join("a/small"), 4096);
        write_file(&root.join("b/big"), 40960);

        let started = Instant::now();
        let opts = WalkOptions {
            top_n: 5,
            ..WalkOptions::default()
        };
        let result = walk(&root, opts, &NoVisitor, None, &|| false);
        let tree = DirTree::from_result(root.clone(), result, started);

        let s0 = tree.summary_at(&root, 0).expect("root resolves");
        assert_eq!(s0.child_count, 2);
        assert!(s0.children.is_empty());

        let s1 = tree.summary_at(&root, 1).expect("root at depth 1");
        assert_eq!(s1.children.len(), 2);
        for c in &s1.children {
            assert!(c.path.starts_with(&root));
        }

        let nested = root.join("b");
        let sn = tree.summary_at(&nested, 0).expect("nested path resolves");
        assert_eq!(sn.path, nested);

        let outside = tempfile::tempdir().unwrap();
        assert!(tree.summary_at(outside.path(), 0).is_none());

        let biggest = tree.largest_files(1);
        assert_eq!(biggest.len(), 1);
        assert_eq!(biggest[0].path, root.join("b/big"));
    }

    /// Mount points must never be entered, even for a real one. This needs a
    /// live macOS mount to assert against, so it is not portable to other
    /// platforms or to a filesystem fixture.
    #[cfg(target_os = "macos")]
    #[test]
    fn same_device_guard_predicate() {
        let root = Path::new("/System/Volumes");
        let result = walk(root, WalkOptions::default(), &NoVisitor, None, &|| false);
        assert!(
            !result.root.children.iter().any(|c| &*c.name == "Data"),
            "/System/Volumes/Data is a mount point and must be skipped"
        );
    }
}
