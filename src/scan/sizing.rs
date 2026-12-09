//! Disk sizing helpers.
//!
//! Sizes are reported as **on-disk blocks** (`blocks() * 512`), not apparent
//! `len()`: APFS clones and sparse files make apparent size a lie (spec §2).
//! Every function here is a thin wrapper over `walk::walk` (getattrlistbulk
//! listing, rayon recursion) with the tree discarded — a caller that wants
//! the tree uses `walk` directly.
//!
//! Hard links are counted ONCE per walk (like real `du`): pnpm's store model
//! hard-links every package file into each `node_modules`, so counting per
//! path would wildly overstate pnpm projects. Only multi-link files pay the
//! dedup bookkeeping cost. (Dedup is per-`du_blocks` call — two separate
//! findings that hard-link the same file each still report it, which is the
//! honest per-tree number.)

use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use crate::inventory::DirectoryRef;

use super::walk::{self, DirTree, NoVisitor, WalkOptions};

/// Result from a deliberately bounded directory measurement. `complete` is
/// false when a scan was cancelled, exceeded its entry cap, or hit its shared
/// time budget; callers must surface that fact rather than presenting it as an
/// exact total.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundedSize {
    pub bytes: u64,
    pub entries: u64,
    pub complete: bool,
}

/// Sum the on-disk size (in bytes) of everything under `root`, following no
/// symlinks, counting hard-linked files once. Best-effort: unreadable entries
/// are skipped. Checks `cancelled` per directory so a long walk stops promptly
/// on rescan.
pub fn du_blocks(root: &Path, cancelled: &(dyn Fn() -> bool + Sync)) -> u64 {
    size(root, WalkOptions::default(), cancelled).bytes
}

/// As `du_blocks`, but with both an entry cap and a deadline. This is used for
/// measurements that must not turn into a hidden full-disk scan.
pub fn du_blocks_bounded(
    root: &Path,
    max_entries: u64,
    deadline: Instant,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> BoundedSize {
    du_blocks_bounded_except(root, &HashSet::new(), max_entries, deadline, cancelled)
}

/// `du_blocks_bounded` that does not descend into any directory in `skip`
/// (compared by exact path). Lets a caller size "everything under here except
/// these children" in one pass — the Time Machine estimate walks a hub while
/// leaving out its excluded, unreadable, and separately-measured children.
pub fn du_blocks_bounded_except(
    root: &Path,
    skip: &HashSet<PathBuf>,
    max_entries: u64,
    deadline: Instant,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> BoundedSize {
    size(
        root,
        WalkOptions {
            excludes: skip.iter().cloned().collect(),
            deadline: Some(deadline),
            max_entries: Some(max_entries),
            ..WalkOptions::default()
        },
        cancelled,
    )
}

/// `du_blocks` plus how many of those bytes belong to files that are also
/// hard-linked from *outside* `root` (their `st_nlink` exceeds the links
/// seen inside the walk). Deleting `root` reclaims at most
/// `bytes - externally_linked`. APFS reflink clones are indistinguishable
/// from copies here and are *not* detected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SharedSize {
    pub bytes: u64,
    pub externally_linked: u64,
    pub complete: bool,
}

pub fn du_blocks_shared(root: &Path, cancelled: &(dyn Fn() -> bool + Sync)) -> SharedSize {
    let r = walk::walk(
        root,
        du_options(WalkOptions::default()),
        &NoVisitor,
        None,
        cancelled,
    );
    SharedSize {
        bytes: r.root.alloc,
        externally_linked: r.externally_linked,
        complete: r.complete,
    }
}

/// Totals only: no tree, no largest-file list.
fn du_options(opts: WalkOptions) -> WalkOptions {
    WalkOptions {
        keep_tree: false,
        top_n: 0,
        threshold: None,
        ..opts
    }
}

fn size(root: &Path, opts: WalkOptions, cancelled: &(dyn Fn() -> bool + Sync)) -> BoundedSize {
    let intentional_pruning = !opts.excludes.is_empty();
    let r = walk::walk(root, du_options(opts), &NoVisitor, None, cancelled);
    let complete = r.complete
        || (intentional_pruning
            && r.coverage.excluded > 0
            && r.coverage.unreadable == 0
            && r.coverage.dataless == 0
            && !r.coverage.cancelled
            && !r.coverage.resource_limited
            && !r.coverage.deadline
            && !r.coverage.entry_limit);
    BoundedSize {
        bytes: r.root.alloc,
        entries: r.entries,
        complete,
    }
}

/// Look up `path`'s allocated size directly in finished `DirTree`s (avoiding
/// a redundant filesystem walk). When `skip` is provided (e.g. a Time Machine
/// hub walk minus its excluded descendants), subtracts skipped descendants by
/// traversing only the ancestor chain in memory.
pub fn size_from_trees(
    trees: &[Arc<DirTree>],
    path: &Path,
    skip: Option<&HashSet<PathBuf>>,
    allow_partial: bool,
) -> Option<BoundedSize> {
    let skip = skip.filter(|s| !s.is_empty());
    for tree in trees {
        if tree.was_cut_short() {
            continue;
        }
        let Some(node) = tree.node.find(&tree.root, path) else {
            continue;
        };
        if let Some(skip_set) = skip {
            let mut bytes = 0u64;
            let mut entries = 0u64;
            let mut complete = true;
            accumulate_excluding(
                node,
                path,
                skip_set,
                &mut bytes,
                &mut entries,
                &mut complete,
            );
            if complete || allow_partial {
                return Some(BoundedSize {
                    bytes,
                    entries,
                    complete,
                });
            }
            continue;
        }
        let complete = node.errors == 0 && node.partial_flags == 0;
        if complete || allow_partial {
            return Some(BoundedSize {
                bytes: node.alloc,
                entries: node.files.saturating_add(node.dirs),
                complete,
            });
        }
    }
    None
}

fn accumulate_excluding(
    node: DirectoryRef<'_>,
    path: &Path,
    skip: &HashSet<PathBuf>,
    bytes: &mut u64,
    entries: &mut u64,
    complete: &mut bool,
) {
    let has_skipped_descendant = skip
        .iter()
        .any(|s| s.starts_with(path) && s.as_path() != path);
    if !has_skipped_descendant {
        *bytes = bytes.saturating_add(node.alloc);
        *entries = entries.saturating_add(node.files.saturating_add(node.dirs));
        if node.errors > 0 || node.partial_flags != 0 {
            *complete = false;
        }
        return;
    }

    // Add direct files inside `node` (its totals minus direct children's totals).
    let mut children_alloc = 0u64;
    let mut children_files = 0u64;
    let mut children_dirs = 0u64;
    let mut children_errors = 0u64;
    for child in node.children() {
        children_alloc = children_alloc.saturating_add(child.alloc);
        children_files = children_files.saturating_add(child.files);
        children_dirs = children_dirs.saturating_add(1u64.saturating_add(child.dirs));
        children_errors = children_errors.saturating_add(child.errors);
    }
    let own_alloc = node.alloc.saturating_sub(children_alloc);
    let own_files = node.files.saturating_sub(children_files);
    let own_errors = node.errors.saturating_sub(children_errors);
    *bytes = bytes.saturating_add(own_alloc);
    *entries = entries.saturating_add(own_files);
    if own_errors > 0 {
        *complete = false;
    }

    for child in node.children() {
        let child_path = path.join(OsStr::from_bytes(child.raw_name()));
        if skip.contains(&child_path) {
            continue;
        }
        *entries = entries.saturating_add(1);
        accumulate_excluding(child, &child_path, skip, bytes, entries, complete);
    }
}

/// On-disk bytes for a single file's metadata (blocks * 512 on Unix).
#[cfg(unix)]
pub fn on_disk_bytes(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks() * 512
}

#[cfg(not(unix))]
pub fn on_disk_bytes(meta: &std::fs::Metadata) -> u64 {
    meta.len()
}

/// On-disk size of a single path (file or directory root's own entry, not
/// recursive). For a directory use `du_blocks`.
pub fn path_on_disk_bytes(path: &Path) -> Option<u64> {
    let _materialization = walk::listing::MaterializationGuard::enter().ok()?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        if meta.st_flags() & 0x4000_0000 != 0 {
            return None;
        }
    }
    if meta.is_dir() {
        let measurement = du_blocks_shared(path, &|| false);
        measurement.complete.then_some(measurement.bytes)
    } else {
        Some(on_disk_bytes(&meta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    #[test]
    fn du_sums_a_tree() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        let mut f = std::fs::File::create(sub.join("file.bin")).unwrap();
        f.write_all(&vec![0u8; 8192]).unwrap();
        f.sync_all().unwrap();
        let size = du_blocks(dir.path(), &|| false);
        // At least the 8 KiB we wrote (block rounding may make it larger).
        assert!(size >= 8192, "got {size}");
    }

    /// Refutation of an external-audit claim: `std::fs::DirEntry::metadata()`
    /// does NOT follow symlinks (unlike `fs::metadata` on a path), so the
    /// `is_symlink()` guard works and a symlink pointing at data outside the
    /// tree is never counted or traversed.
    #[test]
    #[cfg(unix)]
    fn symlinks_are_not_followed_or_counted() {
        let outside = tempfile::tempdir().unwrap();
        let big = outside.path().join("big.bin");
        std::fs::write(&big, vec![0u8; 1_000_000]).unwrap();

        let tree = tempfile::tempdir().unwrap();
        std::fs::write(tree.path().join("small.bin"), vec![0u8; 4096]).unwrap();
        std::os::unix::fs::symlink(&big, tree.path().join("link-to-big")).unwrap();
        // Symlinked DIRECTORY must not be descended either (cycle safety).
        std::os::unix::fs::symlink(outside.path(), tree.path().join("link-to-dir")).unwrap();

        let size = du_blocks(tree.path(), &|| false);
        assert!(size >= 4096, "got {size}");
        assert!(
            size < 1_000_000,
            "symlink target was counted/traversed: {size}"
        );
    }

    /// Regression: pnpm hard-links every package file into each node_modules;
    /// counting per path would overstate such trees. Hard links count once.
    #[test]
    #[cfg(unix)]
    fn hard_links_count_once() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original.bin");
        std::fs::write(&original, vec![0u8; 8192]).unwrap();
        std::fs::hard_link(&original, dir.path().join("link1.bin")).unwrap();
        std::fs::hard_link(&original, dir.path().join("link2.bin")).unwrap();

        let size = du_blocks(dir.path(), &|| false);
        // Three directory entries, one payload: must count ~8 KiB once, not 3×.
        assert!(size >= 8192, "got {size}");
        assert!(size < 2 * 8192, "hard links double-counted: {size}");
    }

    #[test]
    fn du_stops_when_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        // Cancelled from the start ⇒ returns 0-ish without traversing much.
        let size = du_blocks(dir.path(), &|| true);
        assert_eq!(size, 0);
    }

    #[test]
    fn bounded_du_reports_incomplete_at_entry_cap() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..10 {
            std::fs::write(dir.path().join(format!("{n}.bin")), vec![0u8; 4096]).unwrap();
        }
        let result = du_blocks_bounded(
            dir.path(),
            3,
            Instant::now() + Duration::from_secs(1),
            &|| false,
        );
        assert!(!result.complete);
        assert!(result.entries > 3);
    }

    #[test]
    fn shared_size_counts_external_hard_links_but_not_internal_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        let nm = tmp.path().join("node_modules/.pnpm/pkg");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&nm).unwrap();
        // 4 KiB file linked from the store (external) …
        let ext = store.join("big");
        std::fs::write(&ext, vec![b'x'; 4096]).unwrap();
        std::fs::hard_link(&ext, nm.join("big")).unwrap();
        // … a file hard-linked twice *inside* the tree (internal only) …
        let inner = nm.join("a");
        std::fs::write(&inner, vec![b'y'; 4096]).unwrap();
        std::fs::hard_link(&inner, nm.join("b")).unwrap();
        // … and a plain file.
        std::fs::write(nm.join("plain"), vec![b'z'; 4096]).unwrap();
        let s = du_blocks_shared(&tmp.path().join("node_modules"), &|| false);
        let ext_bytes = on_disk_bytes(&std::fs::metadata(&ext).unwrap());
        assert_eq!(s.externally_linked, ext_bytes);
        // Internal double link counted once; total = big + a + plain.
        assert_eq!(s.bytes, ext_bytes * 3);
        assert_eq!(
            s.bytes,
            du_blocks(&tmp.path().join("node_modules"), &|| false)
        );
    }

    #[test]
    fn size_from_trees_measures_direct_and_excluded_subtrees_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("keep/sub")).unwrap();
        std::fs::create_dir_all(root.join("skip_me")).unwrap();
        std::fs::create_dir_all(root.join("hub/keep_child")).unwrap();
        std::fs::create_dir_all(root.join("hub/skip_child")).unwrap();
        std::fs::write(root.join("top.bin"), vec![1u8; 4096]).unwrap();
        std::fs::write(root.join("keep/sub/a.bin"), vec![1u8; 8192]).unwrap();
        std::fs::write(root.join("skip_me/b.bin"), vec![1u8; 16384]).unwrap();
        std::fs::write(root.join("hub/keep_child/c.bin"), vec![1u8; 4096]).unwrap();
        std::fs::write(root.join("hub/skip_child/d.bin"), vec![1u8; 32768]).unwrap();

        let started = Instant::now();
        let walk_res = walk::walk(
            root,
            WalkOptions {
                keep_tree: false,
                keep_inventory: true,
                ..WalkOptions::default()
            },
            &NoVisitor,
            None,
            &|| false,
        );
        let tree = Arc::new(DirTree::from_result(root.to_path_buf(), walk_res, started));
        let trees = [tree];

        let direct = size_from_trees(&trees, &root.join("keep"), None, false).expect("direct hit");
        assert!(direct.complete);
        assert_eq!(direct.bytes, du_blocks(&root.join("keep"), &|| false));

        let skip: HashSet<PathBuf> = [root.join("skip_me"), root.join("hub/skip_child")]
            .into_iter()
            .collect();
        let excluded = size_from_trees(&trees, root, Some(&skip), false).expect("hub hit");
        let expected = du_blocks_bounded_except(
            root,
            &skip,
            10_000,
            Instant::now() + Duration::from_secs(10),
            &|| false,
        );
        assert!(excluded.complete);
        assert_eq!(excluded.bytes, expected.bytes);
    }
}
