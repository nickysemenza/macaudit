//! Sharded, compact hardlink tracker for filesystem walks.
//!
//! Replaces a single global `Mutex<HashMap<(u64, u64), LinkRec>>` holding up to
//! four `PathBuf`s per hardlinked inode (which used 2–3 GB RAM on pnpm-heavy
//! Macs) with 16 lock-striped shards and compact `DirId`-based records:
//!
//! - **`TotalsOnly` mode** (`du_blocks*` / `du_blocks_shared`): 16 bytes per
//!   hardlinked inode, zero `PathBuf` allocations.
//! - **`Full` mode** (`FsScanner` with `DiskInventory`): 32 bytes per hardlinked
//!   inode using `DirId` instead of `PathBuf`, plus a bounded top-N table
//!   (`special_top_min` lock-free pre-filter) and bounded threshold table so
//!   millions of small pnpm hardlinks never allocate `PathBuf`s.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Mutex, RwLock};

use crate::inventory::{DirId, DiskInventory, InventoryError, MemoryBudget, Reservation};

use super::{Entry, Flags, Kind};

const SHARDS: usize = 16;
const BUDGET_CHUNK_BYTES: usize = 64 * 1024;

#[inline]
fn shard_index(ino: u64) -> usize {
    ((ino ^ (ino >> 12)) as usize) & (SHARDS - 1)
}

struct CompactLink {
    nlink: u32,
    seen: u32,
    alloc: u64,
}

struct FullLink {
    nlink: u32,
    seen: u32,
    alloc: u64,
    apparent: u64,
    charged_dir: DirId,
    owner_dir: DirId,
}

struct Shard<T> {
    map: HashMap<(u64, u64), T>,
    memory: Reservation,
    accounted_bytes: usize,
}

impl<T> Shard<T> {
    fn new() -> Result<Self, InventoryError> {
        Ok(Self {
            map: HashMap::new(),
            memory: MemoryBudget::shared().reserve(0)?,
            accounted_bytes: 0,
        })
    }

    fn charge(&mut self, bytes: usize) -> Result<(), InventoryError> {
        self.accounted_bytes = self.accounted_bytes.saturating_add(bytes);
        if self.accounted_bytes > self.memory.bytes() {
            let target = self.accounted_bytes.next_multiple_of(BUDGET_CHUNK_BYTES);
            self.memory.resize(target)?;
        }
        Ok(())
    }
}

/// Bounded side-table tracking only the largest hardlinked files (capped at
/// `top_n` entries) and hardlinked loose files over `threshold` (capped at
/// `MAX_SEARCH_MATCHES`).
struct SpecialTable {
    top_limit: usize,
    top_map: HashMap<(u64, u64), (u64, PathBuf)>,
    top_heap: BinaryHeap<Reverse<(u64, (u64, u64))>>,
    loose_map: HashMap<(u64, u64), (u64, PathBuf)>,
    memory: Reservation,
    accounted_bytes: usize,
}

impl SpecialTable {
    fn new(top_limit: usize) -> Result<Self, InventoryError> {
        Ok(Self {
            top_limit: top_limit.min(crate::inventory::MAX_SEARCH_MATCHES),
            top_map: HashMap::new(),
            top_heap: BinaryHeap::new(),
            loose_map: HashMap::new(),
            memory: MemoryBudget::shared().reserve(0)?,
            accounted_bytes: 0,
        })
    }

    fn charge(&mut self, bytes: usize) -> Result<(), InventoryError> {
        self.accounted_bytes = self.accounted_bytes.saturating_add(bytes);
        if self.accounted_bytes > self.memory.bytes() {
            let target = self.accounted_bytes.next_multiple_of(BUDGET_CHUNK_BYTES);
            self.memory.resize(target)?;
        }
        Ok(())
    }

    /// Offer a hardlinked file to the bounded top-N table and return the new
    /// minimum size threshold once the table is full.
    fn offer_top(
        &mut self,
        key: (u64, u64),
        alloc: u64,
        candidate: PathBuf,
    ) -> Result<u64, InventoryError> {
        if self.top_limit == 0 {
            return Ok(u64::MAX);
        }
        if let Some((_, existing)) = self.top_map.get(&key) {
            if candidate < *existing {
                let extra = candidate.capacity().saturating_sub(existing.capacity());
                if extra > 0 {
                    self.charge(extra)?;
                }
                if let Some((_, slot)) = self.top_map.get_mut(&key) {
                    *slot = candidate;
                }
            }
            return Ok(self.current_top_min());
        }
        if self.top_map.len() < self.top_limit {
            self.charge(candidate.capacity() + 64)?;
            self.top_map.insert(key, (alloc, candidate));
            self.top_heap.push(Reverse((alloc, key)));
            return Ok(self.current_top_min());
        }
        if let Some(&Reverse((smallest_alloc, _))) = self.top_heap.peek() {
            if alloc < smallest_alloc {
                return Ok(smallest_alloc);
            }
            if alloc == smallest_alloc {
                // Equal size: only replace if strictly smaller path lexically.
                // Check whether any smallest entry has a larger path.
                let mut worst_key: Option<(u64, u64)> = None;
                for (&k, &(a, ref p)) in &self.top_map {
                    if a == smallest_alloc && worst_key.is_none_or(|wk| p > &self.top_map[&wk].1) {
                        worst_key = Some(k);
                    }
                }
                if let Some(wk) = worst_key {
                    if candidate < self.top_map[&wk].1 {
                        self.top_map.remove(&wk);
                        self.charge(candidate.capacity() + 64)?;
                        self.top_map.insert(key, (alloc, candidate));
                        self.rebuild_heap();
                    }
                }
                return Ok(self.current_top_min());
            }
            // Strictly larger than smallest: evict smallest.
            if let Some(Reverse((_, evict_key))) = self.top_heap.pop() {
                self.top_map.remove(&evict_key);
            }
            self.charge(candidate.capacity() + 64)?;
            self.top_map.insert(key, (alloc, candidate));
            self.top_heap.push(Reverse((alloc, key)));
        }
        Ok(self.current_top_min())
    }

    fn rebuild_heap(&mut self) {
        self.top_heap.clear();
        for (&k, &(a, _)) in &self.top_map {
            self.top_heap.push(Reverse((a, k)));
        }
    }

    fn current_top_min(&self) -> u64 {
        if self.top_map.len() < self.top_limit {
            0
        } else {
            self.top_heap.peek().map_or(0, |Reverse((a, _))| *a)
        }
    }

    fn offer_loose(
        &mut self,
        key: (u64, u64),
        alloc: u64,
        candidate: PathBuf,
    ) -> Result<(), InventoryError> {
        if let Some((_, existing)) = self.loose_map.get(&key) {
            if candidate < *existing {
                let extra = candidate.capacity().saturating_sub(existing.capacity());
                if extra > 0 {
                    self.charge(extra)?;
                }
                if let Some((_, slot)) = self.loose_map.get_mut(&key) {
                    *slot = candidate;
                }
            }
            return Ok(());
        }
        if self.loose_map.len() >= crate::inventory::MAX_SEARCH_MATCHES {
            return Ok(());
        }
        self.charge(candidate.capacity() + 64)?;
        self.loose_map.insert(key, (alloc, candidate));
        Ok(())
    }
}

enum TableInner {
    TotalsOnly([Mutex<Shard<CompactLink>>; SHARDS]),
    Full {
        shards: [Mutex<Shard<FullLink>>; SHARDS],
        special: Mutex<SpecialTable>,
        special_top_min: AtomicU64,
    },
}

pub(crate) struct LinkTable {
    inner: TableInner,
}

/// Outcome of observing a file with `nlink > 1`.
pub(crate) enum LinkOutcome {
    /// First time this `(dev, ino)` was seen: count its bytes on this directory.
    FirstSeen,
    /// Already counted elsewhere: skip its bytes.
    Duplicate,
    /// Memory budget refused growth: stop the walk.
    ResourceLimited,
}

pub(crate) struct LinkSummary {
    pub externally_linked: u64,
    pub top_candidates: Vec<(u64, PathBuf)>,
    pub threshold_candidates: Vec<(u64, PathBuf)>,
}

impl LinkTable {
    pub(crate) fn new(full_mode: bool, top_n: usize) -> Result<Self, InventoryError> {
        let inner = if full_mode {
            let mut shards = Vec::with_capacity(SHARDS);
            for _ in 0..SHARDS {
                shards.push(Mutex::new(Shard::new()?));
            }
            TableInner::Full {
                shards: shards.try_into().ok().expect("exact shard count"),
                special: Mutex::new(SpecialTable::new(top_n)?),
                special_top_min: AtomicU64::new(0),
            }
        } else {
            let mut shards = Vec::with_capacity(SHARDS);
            for _ in 0..SHARDS {
                shards.push(Mutex::new(Shard::new()?));
            }
            TableInner::TotalsOnly(shards.try_into().ok().expect("exact shard count"))
        };
        Ok(Self { inner })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record(
        &self,
        path: &Path,
        dir_id: DirId,
        entry: &Entry,
        flags: Flags,
        top_n: usize,
        top_min: u64,
        threshold: Option<u64>,
        arena: Option<&RwLock<DiskInventory>>,
    ) -> LinkOutcome {
        let key = (entry.dev, entry.ino);
        let idx = shard_index(entry.ino);
        match &self.inner {
            TableInner::TotalsOnly(shards) => {
                let mut shard = shards[idx].lock().expect("links shard poisoned");
                if let Some(rec) = shard.map.get_mut(&key) {
                    rec.seen = rec.seen.saturating_add(1);
                    return LinkOutcome::Duplicate;
                }
                let entry_bytes = std::mem::size_of::<((u64, u64), CompactLink)>() + 16;
                if shard.charge(entry_bytes).is_err() {
                    return LinkOutcome::ResourceLimited;
                }
                shard.map.insert(
                    key,
                    CompactLink {
                        nlink: entry.nlink,
                        seen: 1,
                        alloc: entry.alloc,
                    },
                );
                LinkOutcome::FirstSeen
            }
            TableInner::Full {
                shards,
                special,
                special_top_min,
            } => {
                let outcome = {
                    let mut shard = shards[idx].lock().expect("links shard poisoned");
                    if let Some(rec) = shard.map.get_mut(&key) {
                        rec.seen = rec.seen.saturating_add(1);
                        if dir_id != rec.owner_dir {
                            if let Some(arena) = arena {
                                let guard = arena.read().expect("inventory poisoned");
                                if guard.cmp_dir_paths(dir_id, rec.owner_dir) == Ordering::Less {
                                    rec.owner_dir = dir_id;
                                }
                            }
                        }
                        LinkOutcome::Duplicate
                    } else {
                        let entry_bytes = std::mem::size_of::<((u64, u64), FullLink)>() + 16;
                        if shard.charge(entry_bytes).is_err() {
                            return LinkOutcome::ResourceLimited;
                        }
                        shard.map.insert(
                            key,
                            FullLink {
                                nlink: entry.nlink,
                                seen: 1,
                                alloc: entry.alloc,
                                apparent: entry.apparent,
                                charged_dir: dir_id,
                                owner_dir: dir_id,
                            },
                        );
                        LinkOutcome::FirstSeen
                    }
                };

                // Lock-free pre-filter: skip PathBuf allocation and mutex lock
                // for the 99.999% of hardlinked files too small for top-N or threshold.
                if entry.kind == Kind::File {
                    let effective_min = top_min.max(special_top_min.load(AtomicOrdering::Relaxed));
                    let wants_top =
                        top_n > 0 && !flags.contains(Flags::NO_TOP) && entry.alloc >= effective_min;
                    let wants_loose = !flags.contains(Flags::NOT_LOOSE)
                        && threshold.is_some_and(|t| entry.alloc > 0 && entry.alloc >= t);
                    if wants_top || wants_loose {
                        let candidate = path.join(&entry.name);
                        let mut sp = special.lock().expect("special links poisoned");
                        if wants_top {
                            match sp.offer_top(key, entry.alloc, candidate.clone()) {
                                Ok(new_min) => {
                                    special_top_min.store(new_min, AtomicOrdering::Relaxed);
                                }
                                Err(_) => return LinkOutcome::ResourceLimited,
                            }
                        }
                        if wants_loose && sp.offer_loose(key, entry.alloc, candidate).is_err() {
                            return LinkOutcome::ResourceLimited;
                        }
                    }
                }
                outcome
            }
        }
    }

    pub(crate) fn finish(&mut self, inventory: Option<&mut DiskInventory>) -> LinkSummary {
        let mut externally_linked = 0u64;
        let mut top_candidates = Vec::new();
        let mut threshold_candidates = Vec::new();
        match &mut self.inner {
            TableInner::TotalsOnly(shards) => {
                for shard in shards.iter_mut() {
                    let shard = shard.get_mut().expect("links shard poisoned");
                    for rec in shard.map.values() {
                        if rec.seen < rec.nlink {
                            externally_linked += rec.alloc;
                        }
                    }
                }
            }
            TableInner::Full {
                shards, special, ..
            } => {
                let mut inv = inventory;
                for shard in shards.iter_mut() {
                    let shard = shard.get_mut().expect("links shard poisoned");
                    for rec in shard.map.values() {
                        if rec.seen < rec.nlink {
                            externally_linked += rec.alloc;
                        }
                        if rec.owner_dir != rec.charged_dir {
                            if let Some(arena) = inv.as_deref_mut() {
                                arena.transfer_file_charge_by_id(
                                    rec.charged_dir,
                                    rec.owner_dir,
                                    rec.alloc,
                                    rec.apparent,
                                );
                            }
                        }
                    }
                }
                let special = special.get_mut().expect("special links poisoned");
                for &(alloc, ref path) in special.top_map.values() {
                    top_candidates.push((alloc, path.clone()));
                }
                for &(alloc, ref path) in special.loose_map.values() {
                    threshold_candidates.push((alloc, path.clone()));
                }
            }
        }
        LinkSummary {
            externally_linked,
            top_candidates,
            threshold_candidates,
        }
    }
}
