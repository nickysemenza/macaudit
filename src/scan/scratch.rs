//! Abandoned temp-folder detection for the Disk section.
//!
//! macOS temp roots (`/private/tmp` and the per-user temp directory returned by
//! `confstr(_CS_DARWIN_USER_TEMP_DIR)`) sit outside the default Home walk, so
//! stale agent/test leftovers accumulate unseen. This pass inspects direct
//! children of each applicable temp root and fails closed:
//!
//! - Apple-prefixed entries (`com.apple.*`), other users' entries, symlinks,
//!   sockets, pipes, and devices are skipped entirely.
//! - An entry is eligible for Trash only when `lsof` succeeded for this scan,
//!   `du_blocks_shared` completed, and `usage::check_idle` passed (no open
//!   files, no Git checkout/worktree/bare repo, no foreign/unreadable entries,
//!   and newest mtime/ctime at least `min_idle` old).
//! - Large ineligible entries (>= 50 MiB) are emitted as read-only review rows
//!   explaining why they were kept.
//! - Small entries are rolled into one summary finding per root so thousands of
//!   tiny entries never flood the UI. Trash is never offered on a root or group.

use std::collections::HashSet;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use serde_json::json;

use crate::model::{Finding, FindingKind, Guard, Remedy, RemedyCommand, Severity};
use crate::scan::sizing::{du_blocks_shared, on_disk_bytes};
use crate::scan::usage::{self, InUse, SCRATCH_IDLE};
use crate::scan::walk;

pub const GROUP: &str = "Temp folders";
pub const MIN_ELIGIBLE_BYTES: u64 = 1024 * 1024;
pub const MIN_REVIEW_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_ELIGIBLE_PER_ROOT: usize = 200;

/// Default temp roots to inspect on this host. Never reads `$TMPDIR`.
pub fn default_temp_roots() -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from("/private/tmp")];
    if let Some(user_temp) = darwin_user_temp_dir() {
        roots.push(user_temp);
    }
    dedupe_canonical(roots)
}

/// Per-user Darwin temp directory via `confstr(_CS_DARWIN_USER_TEMP_DIR)`.
#[cfg(target_os = "macos")]
pub fn darwin_user_temp_dir() -> Option<PathBuf> {
    use std::ffi::{CStr, OsString};
    use std::os::unix::ffi::OsStringExt;

    let len = unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, std::ptr::null_mut(), 0) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let written = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if written == 0 || written > buf.len() {
        return None;
    }
    let cstr = CStr::from_bytes_until_nul(&buf[..written]).ok()?;
    let mut bytes = cstr.to_bytes().to_vec();
    if bytes.is_empty() {
        return None;
    }
    while bytes.len() > 1 && bytes.ends_with(b"/") {
        bytes.pop();
    }
    let path = PathBuf::from(OsString::from_vec(bytes));
    Some(std::fs::canonicalize(&path).unwrap_or(path))
}

#[cfg(not(target_os = "macos"))]
pub fn darwin_user_temp_dir() -> Option<PathBuf> {
    None
}

/// Return the subset of `candidates` covered by this scan.
///
/// The default Home scan (`scan_roots` empty or equal to `[home]`) includes
/// every candidate temp root. Custom `scan.roots` mean "only these", so a
/// candidate is included only when one of the configured roots equals or is an
/// ancestor of it.
pub fn select_temp_roots(
    scan_roots: &[PathBuf],
    home: &Path,
    candidates: &[PathBuf],
) -> Vec<PathBuf> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let is_default_home = scan_roots.is_empty()
        || (scan_roots.len() == 1 && canonical_or_self(&scan_roots[0]) == canonical_or_self(home));
    if is_default_home {
        return dedupe_canonical(candidates.to_vec());
    }
    let canon_roots: Vec<PathBuf> = scan_roots.iter().map(|r| canonical_or_self(r)).collect();
    let selected = candidates
        .iter()
        .filter(|cand| {
            let canon_cand = canonical_or_self(cand);
            canon_roots.iter().any(|r| canon_cand.starts_with(r))
        })
        .cloned()
        .collect();
    dedupe_canonical(selected)
}

fn canonical_or_self(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn dedupe_canonical(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        let key = canonical_or_self(&p);
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out
}

/// Scan `roots` with the default 24-hour scratch idle threshold.
pub fn scan_roots(
    roots: &[PathBuf],
    in_use: &Result<InUse, String>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Vec<Finding> {
    scan_roots_with_idle(roots, in_use, SCRATCH_IDLE, cancelled)
}

/// Scan `roots` with an injectable idle threshold (so tests need not fake the
/// clock or status-change timestamps).
pub fn scan_roots_with_idle(
    roots: &[PathBuf],
    in_use: &Result<InUse, String>,
    min_idle: Duration,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for root in roots {
        if cancelled() {
            break;
        }
        findings.extend(scan_one_root(
            root,
            in_use,
            min_idle,
            MAX_ELIGIBLE_PER_ROOT,
            cancelled,
        ));
    }
    findings
}

enum EntryOutcome {
    Eligible {
        path: PathBuf,
        bytes: u64,
        externally_linked: u64,
        last_changed: SystemTime,
        is_dir: bool,
    },
    Review {
        path: PathBuf,
        bytes: u64,
        complete: bool,
        externally_linked: u64,
        last_changed: Option<SystemTime>,
        reason: String,
    },
    Unlisted {
        bytes: u64,
        complete: bool,
    },
    SkippedApple,
    SkippedOtherUser,
    SkippedSymlink,
    SkippedSpecial,
    SkippedUnreadable,
}

fn scan_one_root(
    root: &Path,
    in_use: &Result<InUse, String>,
    min_idle: Duration,
    max_eligible: usize,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Vec<Finding> {
    let Ok(_materialization) = walk::listing::MaterializationGuard::enter() else {
        return vec![unreadable_root_finding(
            root,
            "could not enable no-materialization policy",
            in_use,
        )];
    };

    let read = match std::fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            return vec![unreadable_root_finding(
                root,
                &format!("cannot read temp folder: {e}"),
                in_use,
            )];
        }
    };

    let mut children = Vec::new();
    let mut skipped_unreadable = 0u64;
    let mut dir_incomplete = false;
    for entry in read {
        if cancelled() {
            return Vec::new();
        }
        match entry {
            Ok(e) => children.push((e.file_name(), e.path())),
            Err(_) => {
                skipped_unreadable += 1;
                dir_incomplete = true;
            }
        }
    }

    let uid = usage::current_uid();
    let now = SystemTime::now();

    let outcomes: Vec<EntryOutcome> = walk::filesystem_pool().install(|| {
        children
            .into_par_iter()
            .filter_map(|(name, path)| {
                if cancelled() {
                    return None;
                }
                Some(inspect_child(
                    &name, path, uid, now, in_use, min_idle, cancelled,
                ))
            })
            .collect()
    });

    if cancelled() {
        return Vec::new();
    }

    let mut eligible = Vec::new();
    let mut review = Vec::new();
    let mut total_bytes = 0u64;
    let mut entry_count = 0u64;
    let mut all_complete = !dir_incomplete;
    let mut skipped_apple = 0u64;
    let mut skipped_other_user = 0u64;
    let mut skipped_symlinks = 0u64;
    let mut skipped_special = 0u64;
    let mut small_or_unlisted_count = 0u64;
    let mut small_or_unlisted_bytes = 0u64;

    for outcome in outcomes {
        match outcome {
            EntryOutcome::Eligible {
                path,
                bytes,
                externally_linked,
                last_changed,
                is_dir,
            } => {
                entry_count += 1;
                total_bytes = total_bytes.saturating_add(bytes);
                eligible.push((path, bytes, externally_linked, last_changed, is_dir));
            }
            EntryOutcome::Review {
                path,
                bytes,
                complete,
                externally_linked,
                last_changed,
                reason,
            } => {
                entry_count += 1;
                total_bytes = total_bytes.saturating_add(bytes);
                if !complete {
                    all_complete = false;
                }
                review.push((
                    path,
                    bytes,
                    complete,
                    externally_linked,
                    last_changed,
                    reason,
                ));
            }
            EntryOutcome::Unlisted { bytes, complete } => {
                entry_count += 1;
                total_bytes = total_bytes.saturating_add(bytes);
                if !complete {
                    all_complete = false;
                }
                small_or_unlisted_count += 1;
                small_or_unlisted_bytes = small_or_unlisted_bytes.saturating_add(bytes);
            }
            EntryOutcome::SkippedApple => skipped_apple += 1,
            EntryOutcome::SkippedOtherUser => skipped_other_user += 1,
            EntryOutcome::SkippedSymlink => skipped_symlinks += 1,
            EntryOutcome::SkippedSpecial => skipped_special += 1,
            EntryOutcome::SkippedUnreadable => {
                skipped_unreadable += 1;
                all_complete = false;
            }
        }
    }

    // Largest first for both eligible and review rows.
    eligible.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    review.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let eligible_count = eligible.len() as u64;
    let eligible_bytes: u64 = eligible.iter().map(|e| e.1).sum();
    let review_count = review.len() as u64;
    let review_bytes: u64 = review.iter().map(|r| r.1).sum();

    let emitted_eligible_len = eligible.len().min(max_eligible);
    let eligible_capped = eligible.len().saturating_sub(emitted_eligible_len) as u64;
    let eligible_capped_bytes: u64 = eligible[emitted_eligible_len..].iter().map(|e| e.1).sum();

    let mut out = Vec::with_capacity(1 + emitted_eligible_len + review.len());

    out.push(summary_finding(
        root,
        SummaryStats {
            total_bytes,
            entry_count,
            complete: all_complete,
            eligible_count,
            eligible_bytes,
            eligible_emitted: emitted_eligible_len as u64,
            eligible_capped,
            eligible_capped_bytes,
            review_count,
            review_bytes,
            small_or_unlisted_count,
            small_or_unlisted_bytes,
            skipped_apple,
            skipped_other_user,
            skipped_symlinks,
            skipped_special,
            skipped_unreadable,
            in_use_err: in_use.as_ref().err().cloned(),
        },
    ));

    for (path, bytes, externally_linked, last_changed, is_dir) in
        eligible.into_iter().take(emitted_eligible_len)
    {
        out.push(eligible_finding(
            root,
            path,
            bytes,
            externally_linked,
            last_changed,
            min_idle,
            is_dir,
        ));
    }

    for (path, bytes, complete, externally_linked, last_changed, reason) in review {
        out.push(review_finding(
            root,
            path,
            bytes,
            complete,
            externally_linked,
            last_changed,
            reason,
        ));
    }

    out
}

fn inspect_child(
    name: &std::ffi::OsStr,
    path: PathBuf,
    uid: u32,
    now: SystemTime,
    in_use: &Result<InUse, String>,
    min_idle: Duration,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> EntryOutcome {
    if name.as_bytes().starts_with(b"com.apple.") {
        return EntryOutcome::SkippedApple;
    }

    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return EntryOutcome::SkippedUnreadable;
    };

    let ft = meta.file_type();
    if ft.is_symlink() {
        return EntryOutcome::SkippedSymlink;
    }
    if !ft.is_file() && !ft.is_dir() {
        return EntryOutcome::SkippedSpecial;
    }
    if meta.uid() != uid {
        return EntryOutcome::SkippedOtherUser;
    }

    let is_dir = ft.is_dir();
    let top_changed = changed_time(&meta);
    let top_fresh = now.duration_since(top_changed).unwrap_or_default() < min_idle;

    // Fast path for a single regular file: metadata already has its allocated
    // size and link count, and `du_blocks_shared` only lists directories.
    if !is_dir {
        let dataless = is_dataless(&meta);
        let bytes = on_disk_bytes(&meta);
        let externally_linked = if meta.nlink() > 1 { bytes } else { 0 };
        let complete = !dataless;

        if bytes < MIN_ELIGIBLE_BYTES {
            return EntryOutcome::Unlisted { bytes, complete };
        }
        if dataless {
            return maybe_review(
                path,
                bytes,
                false,
                externally_linked,
                Some(top_changed),
                "dataless cloud-backed file".into(),
            );
        }
        let used = match in_use {
            Ok(u) => u,
            Err(reason) => {
                return maybe_review(
                    path,
                    bytes,
                    complete,
                    externally_linked,
                    Some(top_changed),
                    reason.clone(),
                );
            }
        };
        if top_fresh {
            if let Some(held) = used.holder(&path) {
                return maybe_review(
                    path,
                    bytes,
                    complete,
                    externally_linked,
                    Some(top_changed),
                    format!("in use by a running process: {}", held.display()),
                );
            }
            return maybe_review(
                path,
                bytes,
                complete,
                externally_linked,
                Some(top_changed),
                recent_change_reason(min_idle),
            );
        }
        return match usage::check_idle(&path, min_idle, used, &|| cancelled()) {
            Ok(facts) => EntryOutcome::Eligible {
                path,
                bytes,
                externally_linked,
                last_changed: facts.newest,
                is_dir: false,
            },
            Err(reason) => maybe_review(
                path,
                bytes,
                complete,
                externally_linked,
                Some(top_changed),
                reason,
            ),
        };
    }

    // Directory: measure allocated size and external hard links first.
    let size = du_blocks_shared(&path, cancelled);
    let bytes = size.bytes;
    let externally_linked = size.externally_linked;
    let complete = size.complete;

    if bytes < MIN_ELIGIBLE_BYTES {
        return EntryOutcome::Unlisted { bytes, complete };
    }

    // When lsof failed, nothing is eligible; large entries are review only.
    let used = match in_use {
        Ok(u) => u,
        Err(reason) => {
            return maybe_review(
                path,
                bytes,
                complete,
                externally_linked,
                Some(top_changed),
                reason.clone(),
            );
        }
    };

    if !complete {
        let reason = if let Some(held) = used.holder(&path) {
            format!("in use by a running process: {}", held.display())
        } else {
            "could not inspect every file inside".into()
        };
        return maybe_review(
            path,
            bytes,
            false,
            externally_linked,
            Some(top_changed),
            reason,
        );
    }

    // Cheap early exit: top-level change within `min_idle` already fails
    // `check_idle`, so skip walking the subtree with `inspect_tree`.
    if top_fresh {
        let reason = if let Some(held) = used.holder(&path) {
            format!("in use by a running process: {}", held.display())
        } else {
            recent_change_reason(min_idle)
        };
        return maybe_review(
            path,
            bytes,
            complete,
            externally_linked,
            Some(top_changed),
            reason,
        );
    }

    // Fast O(log N) open-file check before walking the subtree.
    if let Some(held) = used.holder(&path) {
        return maybe_review(
            path,
            bytes,
            complete,
            externally_linked,
            Some(top_changed),
            format!("in use by a running process: {}", held.display()),
        );
    }

    match usage::check_idle(&path, min_idle, used, &|| cancelled()) {
        Ok(facts) => EntryOutcome::Eligible {
            path,
            bytes,
            externally_linked,
            last_changed: facts.newest,
            is_dir: true,
        },
        Err(reason) => {
            // `check_idle` does not return the deep newest timestamp on Err;
            // avoid attaching a stale top-level time when a nested file changed.
            let last_changed = if reason.starts_with("changed within") && !top_fresh {
                None
            } else {
                Some(top_changed)
            };
            maybe_review(
                path,
                bytes,
                complete,
                externally_linked,
                last_changed,
                reason,
            )
        }
    }
}

fn maybe_review(
    path: PathBuf,
    bytes: u64,
    complete: bool,
    externally_linked: u64,
    last_changed: Option<SystemTime>,
    reason: String,
) -> EntryOutcome {
    if bytes >= MIN_REVIEW_BYTES {
        EntryOutcome::Review {
            path,
            bytes,
            complete,
            externally_linked,
            last_changed,
            reason,
        }
    } else {
        EntryOutcome::Unlisted { bytes, complete }
    }
}

fn recent_change_reason(min_idle: Duration) -> String {
    format!(
        "changed within the last {} hours",
        min_idle.as_secs() / 3600
    )
}

fn changed_time(meta: &std::fs::Metadata) -> SystemTime {
    let secs = meta.mtime().max(meta.ctime()).max(0) as u64;
    UNIX_EPOCH + Duration::from_secs(secs)
}

#[cfg(target_os = "macos")]
fn is_dataless(meta: &std::fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt as MacMetadataExt;
    meta.st_flags() & 0x4000_0000 != 0
}

#[cfg(not(target_os = "macos"))]
fn is_dataless(_meta: &std::fs::Metadata) -> bool {
    false
}

fn format_utc_timestamp(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn entry_title(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn reveal_remedy(path: &Path) -> Remedy {
    Remedy::new(
        "Reveal in Finder",
        RemedyCommand::RevealInFinder {
            path: path.to_path_buf(),
        },
    )
}

fn eligible_finding(
    root: &Path,
    path: PathBuf,
    bytes: u64,
    externally_linked: u64,
    last_changed: SystemTime,
    min_idle: Duration,
    is_dir: bool,
) -> Finding {
    let key = path.to_string_lossy().into_owned();
    let reclaims = bytes.saturating_sub(externally_linked);
    let last_changed_str = format_utc_timestamp(last_changed);
    let noun = if is_dir { "folder" } else { "file" };
    let mut coverage =
        "Measured allocation is from on-disk blocks; APFS shared extents are not detectable."
            .to_string();
    if externally_linked > 0 {
        coverage = format!(
            "{} of this size is hard-linked outside this {noun} and reclaims nothing while those links remain; reclaims at most {}. APFS clones are not detectable.",
            humansize::format_size(externally_linked, humansize::BINARY),
            humansize::format_size(reclaims, humansize::BINARY),
        );
    }

    Finding::new(FindingKind::CacheDir, &key, entry_title(&path))
        .path(path.clone())
        // Totals add up `size_bytes`, so it holds only what removal can free.
        .size(reclaims)
        .last_used(last_changed)
        .severity(Severity::Reclaimable)
        .detail(format!(
            "Unused temp {noun} in {} — last changed {last_changed_str}",
            root.display()
        ))
        .provenance("temp folder scan; lsof open-file check, tree inspection, block sizing")
        .coverage(coverage)
        .meta(json!({
            "group": GROUP,
            "context": "audit_host",
            "temp_root": root.display().to_string(),
            "complete": true,
            "last_changed": last_changed_str,
            "total_bytes": bytes,
            "externally_linked_bytes": externally_linked,
            "estimated_reclaim_bytes": reclaims,
        }))
        .remedy(
            Remedy::new("Move to Trash", RemedyCommand::Trash { path: path.clone() })
                .destructive()
                .reclaims(Some(reclaims))
                .guard(Guard::IdlePath {
                    path: path.clone(),
                    min_idle_secs: min_idle.as_secs(),
                    bundle_id: None,
                }),
        )
        .remedy(reveal_remedy(&path))
}

fn review_finding(
    root: &Path,
    path: PathBuf,
    bytes: u64,
    complete: bool,
    externally_linked: u64,
    last_changed: Option<SystemTime>,
    reason: String,
) -> Finding {
    let key = path.to_string_lossy().into_owned();
    let mut meta = json!({
        "group": GROUP,
        "context": "audit_host",
        "temp_root": root.display().to_string(),
        "complete": complete,
        "kept_because": reason,
    });
    if let Some(t) = last_changed {
        meta["last_changed"] = json!(format_utc_timestamp(t));
    }
    if complete && externally_linked > 0 {
        meta["externally_linked_bytes"] = json!(externally_linked);
    }

    let mut finding = Finding::new(FindingKind::CacheDir, &key, entry_title(&path))
        .path(path.clone())
        .severity(Severity::Info)
        .detail(format!("Kept for review — {reason}"))
        .provenance("temp folder scan; lsof open-file check, tree inspection, block sizing")
        .meta(meta)
        .remedy(reveal_remedy(&path));

    if complete {
        finding = finding.size(bytes);
    } else {
        finding = finding.coverage(format!(
            "Allocation is incomplete; at least {} measured before inspection stopped.",
            humansize::format_size(bytes, humansize::BINARY)
        ));
    }
    if let Some(t) = last_changed {
        finding = finding.last_used(t);
    }
    finding
}

struct SummaryStats {
    total_bytes: u64,
    entry_count: u64,
    complete: bool,
    eligible_count: u64,
    eligible_bytes: u64,
    eligible_emitted: u64,
    eligible_capped: u64,
    eligible_capped_bytes: u64,
    review_count: u64,
    review_bytes: u64,
    small_or_unlisted_count: u64,
    small_or_unlisted_bytes: u64,
    skipped_apple: u64,
    skipped_other_user: u64,
    skipped_symlinks: u64,
    skipped_special: u64,
    skipped_unreadable: u64,
    in_use_err: Option<String>,
}

fn summary_finding(root: &Path, s: SummaryStats) -> Finding {
    let key = format!("scratch:summary:{}", root.display());
    let fmt = |b: u64| humansize::format_size(b, humansize::BINARY);
    let mut parts = vec![format!(
        "{} across {} entries{}",
        fmt(s.total_bytes),
        s.entry_count,
        if s.complete { "" } else { " (incomplete)" }
    )];
    if let Some(ref err) = s.in_use_err {
        parts.push(format!("nothing eligible ({err})"));
    } else {
        parts.push(format!(
            "{} eligible ({}, {} listed)",
            s.eligible_count,
            fmt(s.eligible_bytes),
            s.eligible_emitted
        ));
    }
    if s.eligible_capped > 0 {
        parts.push(format!(
            "{} eligible over cap ({})",
            s.eligible_capped,
            fmt(s.eligible_capped_bytes)
        ));
    }
    if s.review_count > 0 {
        parts.push(format!(
            "{} review-only ({})",
            s.review_count,
            fmt(s.review_bytes)
        ));
    }
    if s.small_or_unlisted_count > 0 {
        parts.push(format!(
            "{} small/unlisted ({})",
            s.small_or_unlisted_count,
            fmt(s.small_or_unlisted_bytes)
        ));
    }
    let skipped = s.skipped_apple
        + s.skipped_other_user
        + s.skipped_symlinks
        + s.skipped_special
        + s.skipped_unreadable;
    if skipped > 0 {
        parts.push(format!(
            "skipped {skipped} (apple: {}, other user: {}, symlink: {}, special: {}, unreadable: {})",
            s.skipped_apple,
            s.skipped_other_user,
            s.skipped_symlinks,
            s.skipped_special,
            s.skipped_unreadable
        ));
    }

    let mut meta = json!({
        "group": GROUP,
        "context": "audit_host",
        "summary_row": true,
        "temp_root": root.display().to_string(),
        "complete": s.complete,
        "total_bytes": s.total_bytes,
        "entry_count": s.entry_count,
        "eligible_count": s.eligible_count,
        "eligible_bytes": s.eligible_bytes,
        "eligible_emitted": s.eligible_emitted,
        "eligible_capped": s.eligible_capped,
        "eligible_capped_bytes": s.eligible_capped_bytes,
        "review_count": s.review_count,
        "review_bytes": s.review_bytes,
        "small_or_unlisted_count": s.small_or_unlisted_count,
        "small_or_unlisted_bytes": s.small_or_unlisted_bytes,
        "skipped_apple": s.skipped_apple,
        "skipped_other_user": s.skipped_other_user,
        "skipped_symlinks": s.skipped_symlinks,
        "skipped_special": s.skipped_special,
        "skipped_unreadable": s.skipped_unreadable,
        "in_use_check": if s.in_use_err.is_some() { "failed" } else { "ok" },
    });
    if let Some(ref err) = s.in_use_err {
        meta["kept_because"] = json!(err);
    }

    Finding::new(
        FindingKind::CacheDir,
        &key,
        format!("Temp folders — {}", root.display()),
    )
    .path(root.to_path_buf())
    .severity(Severity::Info)
    .detail(parts.join("; "))
    .provenance("temp folder scan; summary row (size_bytes omitted to avoid double-counting listed rows)")
    .coverage("Summary row holds the full root total in meta.total_bytes; individual rows carry their own size_bytes. Never offers Trash on a root or group.")
    .meta(meta)
    .remedy(reveal_remedy(root))
}

fn unreadable_root_finding(root: &Path, reason: &str, in_use: &Result<InUse, String>) -> Finding {
    let key = format!("scratch:summary:{}", root.display());
    Finding::new(
        FindingKind::CacheDir,
        &key,
        format!("Temp folders — {}", root.display()),
    )
    .path(root.to_path_buf())
    .severity(Severity::Info)
    .detail(format!("Incomplete temp folder scan — {reason}"))
    .meta(json!({
        "group": GROUP,
        "context": "audit_host",
        "summary_row": true,
        "temp_root": root.display().to_string(),
        "complete": false,
        "kept_because": reason,
        "in_use_check": if in_use.is_err() { "failed" } else { "ok" },
    }))
    .remedy(reveal_remedy(root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::MockCommandRunner;
    use tokio_util::sync::CancellationToken;

    fn write_bytes(path: &Path, bytes: usize) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    #[test]
    fn eligible_folder_gets_trash_with_idle_path_guard_and_reveal() {
        let tmp = tempfile::tempdir().unwrap();
        let entry = tmp.path().join("old-agent-run");
        write_bytes(&entry.join("payload.bin"), 2 * 1024 * 1024);

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            Duration::ZERO,
            &|| false,
        );
        let row = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(entry.as_path()))
            .expect("eligible row");
        assert_eq!(row.kind, FindingKind::CacheDir);
        assert_eq!(row.meta["group"], GROUP);
        assert_eq!(row.severity, Severity::Reclaimable);
        assert!(row.meta["last_changed"].is_string());

        let trash = &row.remedies[0];
        assert!(trash.destructive);
        assert_eq!(
            trash.command,
            RemedyCommand::Trash {
                path: entry.clone()
            }
        );
        assert_eq!(trash.reclaims_bytes, row.size_bytes);
        assert_eq!(
            trash.guard,
            Some(Guard::IdlePath {
                path: entry.clone(),
                min_idle_secs: 0,
                bundle_id: None,
            })
        );
        assert!(matches!(
            row.remedies[1].command,
            RemedyCommand::RevealInFinder { .. }
        ));

        let summary = findings
            .iter()
            .find(|f| f.meta["summary_row"] == true)
            .expect("summary row");
        assert_eq!(summary.severity, Severity::Info);
        assert_eq!(summary.size_bytes, None);
        assert_eq!(summary.meta["eligible_count"], 1);
        assert!(summary
            .remedies
            .iter()
            .all(|r| !matches!(r.command, RemedyCommand::Trash { .. })));
    }

    #[test]
    fn recent_change_deep_inside_blocks_eligibility_and_emits_review_when_large() {
        let tmp = tempfile::tempdir().unwrap();
        let entry = tmp.path().join("big-recent");
        write_bytes(&entry.join("a/b/c/data.bin"), 51 * 1024 * 1024);

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            SCRATCH_IDLE,
            &|| false,
        );
        let row = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(entry.as_path()))
            .expect("review row");
        assert_eq!(row.severity, Severity::Info);
        assert!(row.meta["kept_because"]
            .as_str()
            .unwrap()
            .contains("changed within"));
        assert!(row
            .remedies
            .iter()
            .all(|r| !matches!(r.command, RemedyCommand::Trash { .. })));
        assert!(row
            .remedies
            .iter()
            .any(|r| matches!(r.command, RemedyCommand::RevealInFinder { .. })));
    }

    #[test]
    fn open_file_blocks_eligibility() {
        let tmp = tempfile::tempdir().unwrap();
        let entry = tmp.path().join("held-folder");
        let file = entry.join("sub/open.bin");
        write_bytes(&file, 51 * 1024 * 1024);
        let in_use = InUse::from_paths([file.clone()]);

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(in_use),
            Duration::ZERO,
            &|| false,
        );
        let row = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(entry.as_path()))
            .expect("review row");
        assert_eq!(row.severity, Severity::Info);
        assert!(row.meta["kept_because"]
            .as_str()
            .unwrap()
            .contains("in use by a running process"));
        assert!(row
            .remedies
            .iter()
            .all(|r| !matches!(r.command, RemedyCommand::Trash { .. })));
    }

    #[test]
    fn git_checkout_and_linked_worktree_block_eligibility() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("checkout");
        write_bytes(&repo.join("blob.bin"), 51 * 1024 * 1024);
        std::fs::create_dir_all(repo.join(".git")).unwrap();

        let wt = tmp.path().join("worktree");
        write_bytes(&wt.join("blob.bin"), 51 * 1024 * 1024);
        std::fs::write(wt.join(".git"), "gitdir: /somewhere/.git/worktrees/wt\n").unwrap();

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            Duration::ZERO,
            &|| false,
        );
        for p in [&repo, &wt] {
            let row = findings
                .iter()
                .find(|f| f.path.as_deref() == Some(p.as_path()))
                .expect("review row");
            assert_eq!(row.severity, Severity::Info);
            assert!(row.meta["kept_because"]
                .as_str()
                .unwrap()
                .contains("Git checkout"));
            assert!(row
                .remedies
                .iter()
                .all(|r| !matches!(r.command, RemedyCommand::Trash { .. })));
        }
    }

    #[tokio::test]
    async fn failed_lsof_blocks_all_eligibility_and_reports_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big-unverified");
        write_bytes(&big.join("blob.bin"), 51 * 1024 * 1024);
        let small_eligible = tmp.path().join("medium-unverified");
        write_bytes(&small_eligible.join("blob.bin"), 2 * 1024 * 1024);

        let args = usage::lsof_args(usage::current_uid());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mock = MockCommandRunner::new().on_fail("lsof", &args, 1, "boom");
        let in_use = usage::capture_in_use(&mock, &CancellationToken::new())
            .await
            .map_err(|e| format!("could not check open files: {e:#}"));
        assert!(in_use.is_err());

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &in_use,
            Duration::ZERO,
            &|| false,
        );
        let row = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(big.as_path()))
            .expect("review row for large entry");
        assert_eq!(row.severity, Severity::Info);
        assert!(row.meta["kept_because"]
            .as_str()
            .unwrap()
            .contains("could not check open files"));
        assert!(row
            .remedies
            .iter()
            .all(|r| !matches!(r.command, RemedyCommand::Trash { .. })));
        assert!(findings
            .iter()
            .all(|f| f.path.as_deref() != Some(small_eligible.as_path())));
        let summary = findings
            .iter()
            .find(|f| f.meta["summary_row"] == true)
            .unwrap();
        assert_eq!(summary.meta["in_use_check"], "failed");
        assert_eq!(summary.meta["eligible_count"], 0);
    }

    #[test]
    fn small_entries_appear_only_in_summary() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..5 {
            write_bytes(&tmp.path().join(format!("tiny-{i}/f.bin")), 4096);
        }

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            Duration::ZERO,
            &|| false,
        );
        assert_eq!(findings.len(), 1);
        let summary = &findings[0];
        assert_eq!(summary.meta["summary_row"], true);
        assert_eq!(summary.meta["entry_count"], 5);
        assert_eq!(summary.meta["eligible_count"], 0);
        assert_eq!(summary.meta["small_or_unlisted_count"], 5);
        assert!(summary.meta["total_bytes"].as_u64().unwrap() >= 5 * 4096);
    }

    #[test]
    fn apple_names_symlinks_and_sockets_are_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let apple = tmp.path().join("com.apple.test.dir");
        write_bytes(&apple.join("f"), 2 * 1024 * 1024);

        let outside = tempfile::tempdir().unwrap();
        write_bytes(&outside.path().join("f"), 2 * 1024 * 1024);
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("symlink-dir")).unwrap();

        let sock_path = tmp.path().join("ipc.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            Duration::ZERO,
            &|| false,
        );
        assert_eq!(findings.len(), 1);
        let summary = &findings[0];
        assert_eq!(summary.meta["entry_count"], 0);
        assert_eq!(summary.meta["skipped_apple"], 1);
        assert_eq!(summary.meta["skipped_symlinks"], 1);
        assert_eq!(summary.meta["skipped_special"], 1);
    }

    #[test]
    fn external_hard_links_are_excluded_from_reclaims_bytes() {
        let outside = tempfile::tempdir().unwrap();
        let shared = outside.path().join("shared.bin");
        write_bytes(&shared, 2 * 1024 * 1024);

        let tmp = tempfile::tempdir().unwrap();
        let entry = tmp.path().join("hardlinked-dir");
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::hard_link(&shared, entry.join("linked.bin")).unwrap();
        write_bytes(&entry.join("unique.bin"), 1024 * 1024);

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            Duration::ZERO,
            &|| false,
        );
        let row = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(entry.as_path()))
            .expect("eligible row");
        let shared_bytes = on_disk_bytes(&std::fs::metadata(&shared).unwrap());
        let size = row.meta["total_bytes"].as_u64().unwrap();
        assert_eq!(row.size_bytes, Some(size - shared_bytes));
        assert_eq!(row.meta["externally_linked_bytes"], shared_bytes);
        assert_eq!(row.remedies[0].reclaims_bytes, Some(size - shared_bytes));
        assert!(row.coverage.as_deref().unwrap().contains("hard-linked"));
    }

    #[test]
    fn select_temp_roots_honors_default_home_and_custom_roots() {
        let home = tempfile::tempdir().unwrap();
        let temp_a = tempfile::tempdir().unwrap();
        let temp_b = tempfile::tempdir().unwrap();
        let custom = tempfile::tempdir().unwrap();
        let candidates = vec![temp_a.path().to_path_buf(), temp_b.path().to_path_buf()];

        // Default Home (empty or explicitly [home]) includes all temp roots.
        assert_eq!(select_temp_roots(&[], home.path(), &candidates).len(), 2);
        assert_eq!(
            select_temp_roots(&[home.path().to_path_buf()], home.path(), &candidates).len(),
            2
        );

        // Unrelated custom root skips all temp roots.
        assert!(
            select_temp_roots(&[custom.path().to_path_buf()], home.path(), &candidates).is_empty()
        );

        // Custom root covering temp_a includes only temp_a.
        let picked = select_temp_roots(&[temp_a.path().to_path_buf()], home.path(), &candidates);
        assert_eq!(picked, vec![temp_a.path().canonicalize().unwrap()]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_user_temp_dir_returns_existing_absolute_path() {
        let p = darwin_user_temp_dir().expect("confstr temp dir");
        assert!(p.is_absolute());
        assert!(p.is_dir());
    }

    #[test]
    fn eligible_entries_are_capped_largest_first_and_summarized() {
        let tmp = tempfile::tempdir().unwrap();
        for (name, mb) in [("small", 1), ("mid", 2), ("big", 3)] {
            write_bytes(&tmp.path().join(name).join("f.bin"), mb * 1024 * 1024);
        }
        let findings = scan_one_root(
            tmp.path(),
            &Ok(InUse::default()),
            Duration::ZERO,
            2,
            &|| false,
        );
        let eligible: Vec<_> = findings
            .iter()
            .filter(|f| f.severity == Severity::Reclaimable)
            .collect();
        assert_eq!(eligible.len(), 2);
        assert_eq!(eligible[0].title, "big");
        assert_eq!(eligible[1].title, "mid");
        let summary = findings
            .iter()
            .find(|f| f.meta["summary_row"] == true)
            .unwrap();
        assert_eq!(summary.meta["eligible_count"], 3);
        assert_eq!(summary.meta["eligible_emitted"], 2);
        assert_eq!(summary.meta["eligible_capped"], 1);
    }

    #[test]
    fn external_hard_link_on_regular_file_is_excluded_from_reclaims() {
        let outside = tempfile::tempdir().unwrap();
        let shared = outside.path().join("shared.bin");
        write_bytes(&shared, 2 * 1024 * 1024);

        let tmp = tempfile::tempdir().unwrap();
        let linked = tmp.path().join("linked.bin");
        std::fs::hard_link(&shared, &linked).unwrap();

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            Duration::ZERO,
            &|| false,
        );
        let row = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(linked.as_path()))
            .expect("eligible regular file");
        let bytes = row.meta["total_bytes"].as_u64().unwrap();
        assert_eq!(row.size_bytes, Some(0));
        assert_eq!(row.meta["externally_linked_bytes"], bytes);
        assert_eq!(row.remedies[0].reclaims_bytes, Some(0));
    }

    #[test]
    fn nested_socket_and_case_insensitive_git_stay_review_only() {
        let tmp = tempfile::tempdir().unwrap();

        let with_sock = tmp.path().join("big-with-sock");
        write_bytes(&with_sock.join("blob.bin"), 51 * 1024 * 1024);
        let sock_dir = with_sock.join("nested");
        std::fs::create_dir_all(&sock_dir).unwrap();
        {
            let _listener =
                std::os::unix::net::UnixListener::bind(sock_dir.join("s.sock")).unwrap();
        }

        let with_git = tmp.path().join("big-with-upper-git");
        write_bytes(&with_git.join("blob.bin"), 51 * 1024 * 1024);
        std::fs::write(
            with_git.join(".GIT"),
            "gitdir: /somewhere/.git/worktrees/wt\n",
        )
        .unwrap();

        let findings = scan_roots_with_idle(
            &[tmp.path().to_path_buf()],
            &Ok(InUse::default()),
            Duration::ZERO,
            &|| false,
        );
        for (p, want) in [(&with_sock, "socket"), (&with_git, "Git checkout")] {
            let row = findings
                .iter()
                .find(|f| f.path.as_deref() == Some(p.as_path()))
                .expect("review row");
            assert_eq!(row.severity, Severity::Info);
            assert!(
                row.meta["kept_because"].as_str().unwrap().contains(want),
                "{:?}",
                row.meta["kept_because"]
            );
            assert!(row
                .remedies
                .iter()
                .all(|r| !matches!(r.command, RemedyCommand::Trash { .. })));
        }
    }
}
