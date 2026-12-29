//! Orphaned app data detection for the App Storage section.
//!
//! Turns unattributed App Storage entries into per-path
//! `FindingKind::OrphanedAppData` findings. Because deleting someone's only
//! copy of their app data is irreversible once emptied from Trash, every check
//! fails closed: prefer missing an orphan over a false positive.
//!
//! Trash is offered only when ALL five conditions hold:
//! 1. Unattributed entry whose stripped name is a third-party app identifier
//!    (`usage::is_third_party_bundle_id`), with Group Container prefixes
//!    (`group.`, `groups.`, `systemgroup.`, `<TEAMID>.`) stripped and no
//!    installed app sharing the two-component vendor prefix for group entries.
//! 2. `usage::spotlight_works` is true, no installed app identifier is a
//!    dotted prefix of it (or vice versa), and `usage::installed_copies` is
//!    empty for the identifier and all parent identifiers with >= 3 components.
//! 3. `usage::capture_in_use` succeeded and `usage::check_idle` passes.
//! 4. All App Storage dependencies reported (`missing_deps` is empty; checked
//!    by the caller before invoking [`detect`]).
//! 5. Not Apple data, not a symlink, not under system-wide `/Library`, and not
//!    a launchd label, Homebrew cask, or Homebrew formula for something
//!    installed.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::attribution::model::{EntryKind, FootprintEntry, ResolveEnv};
use crate::config::Paths;
use crate::model::{Finding, FindingKind, Guard, Remedy, RemedyCommand, ScannerId, Severity};
use crate::runner::CommandRunner;
use crate::scan::apps::{is_app_bundle_name, read_bundle_id};
use crate::scan::sizing;
use crate::scan::usage;

use super::owners::Owners;

/// Name-only unattributed folders (no reverse-DNS app identifier) are listed
/// as Info review rows only when at least this large, so the section is not
/// flooded with tiny unattributed directories.
pub const NAME_ONLY_REVIEW_MIN_BYTES: u64 = 50 * 1024 * 1024;

/// Maximum concurrent Spotlight (`mdfind`) lookups.
const MAX_SPOTLIGHT_CONCURRENCY: usize = 6;

const LAUNCHCTL_TIMEOUT: Duration = Duration::from_secs(5);
const PS_TIMEOUT: Duration = Duration::from_secs(5);
const SYSTEM_PROFILER_TIMEOUT: Duration = Duration::from_secs(15);

const COVERAGE_SPOTLIGHT_OK: &str = "Checked against installed apps and Spotlight; an app on a disconnected drive would look the same.";
const COVERAGE_SPOTLIGHT_UNAVAILABLE: &str = "Spotlight could not verify installed apps; an app outside standard directories or on a disconnected drive would look the same.";
const COVERAGE_INVENTORY_UNAVAILABLE: &str = "Installed app inventory (system_profiler) failed or was empty; app ownership could not be verified.";

/// Generic bundle-id components that must not be matched loosely against
/// Homebrew formula/cask names.
const GENERIC_ID_COMPONENTS: &[&str] = &[
    "app",
    "macos",
    "mac",
    "desktop",
    "client",
    "helper",
    "agent",
    "daemon",
    "dev",
    "beta",
    "pro",
    "lite",
    "free",
    "launcher",
    "extension",
    "widget",
    "widgets",
    "service",
    "shared",
    "invalid",
    "updater",
    "sync",
];

/// Installed-software context collected once during the App Storage resolve
/// pass so cheap checks run purely in memory before any Spotlight query or
/// directory walk.
#[derive(Clone, Debug, Default)]
pub struct InstalledContext {
    /// Lowercased bundle IDs of every installed app: `Owners::apps` keys and
    /// folded helper `aliases`, plus every `bundle_id` from `ScannerId::Apps`
    /// findings regardless of install directory.
    pub app_bundle_ids: HashSet<String>,
    /// Lowercased entitled app group identifiers from installed apps
    /// (`com.apple.security.application-groups`).
    pub entitled_groups: HashSet<String>,
    /// Installed Homebrew cask tokens (preserving original spelling for
    /// display, matched case-insensitively / normalised).
    pub brew_casks: Vec<String>,
    /// Installed Homebrew formula names and aliases.
    pub brew_formulae: Vec<String>,
    /// Installed launchd labels (from `ScannerId::Launchd` if present and from
    /// LaunchAgents/LaunchDaemons plists whose referenced binary exists).
    pub launchd_labels: HashSet<String>,
    /// Set when `ScannerId::Apps` failed, returned malformed output, or
    /// returned an empty application list. When `Some`, orphan candidates stay
    /// review-only and never get a Trash remedy.
    pub app_inventory_error: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct MinimalLaunchdPlist {
    #[serde(rename = "Label")]
    label: Option<String>,
    #[serde(rename = "Program")]
    program: Option<String>,
    #[serde(rename = "ProgramArguments")]
    program_arguments: Option<Vec<String>>,
}

impl InstalledContext {
    /// Build from the App Storage resolve environment, discovered owners, and
    /// already-fetched app-group entitlements.
    pub(crate) fn from_env(
        env: &ResolveEnv<'_>,
        owners: &Owners,
        entitlement_groups: &HashMap<PathBuf, Vec<String>>,
    ) -> Self {
        let mut ctx = InstalledContext::default();

        for app in &owners.apps {
            let key = app.owner.key.to_ascii_lowercase();
            if key.contains('.') && !key.starts_with('/') {
                ctx.app_bundle_ids.insert(key);
            }
            for alias in &app.aliases {
                ctx.app_bundle_ids.insert(alias.to_ascii_lowercase());
            }
        }
        let app_findings = env.findings(ScannerId::Apps);
        let mut real_app_count = 0usize;
        for f in app_findings {
            if crate::scan::apps::is_inventory_error(f) {
                if ctx.app_inventory_error.is_none() {
                    let msg = if f.detail.is_empty() {
                        f.title.clone()
                    } else {
                        format!("{}: {}", f.title, f.detail)
                    };
                    ctx.app_inventory_error = Some(msg);
                }
                continue;
            }
            if f.kind == FindingKind::App {
                real_app_count += 1;
            }
            if let Some(bid) = f.meta_str("bundle_id") {
                ctx.app_bundle_ids.insert(bid.to_ascii_lowercase());
            }
        }
        if ctx.app_inventory_error.is_none() && real_app_count == 0 {
            ctx.app_inventory_error = Some("system_profiler returned no applications".into());
        }

        for groups in entitlement_groups.values() {
            for g in groups {
                ctx.entitled_groups.insert(g.to_ascii_lowercase());
            }
        }

        let mut seen_casks = HashSet::new();
        let mut seen_formulae = HashSet::new();
        for f in env.findings(ScannerId::Brew) {
            match f.kind {
                FindingKind::BrewCask => {
                    let token = f.meta_str("token").unwrap_or(f.title.as_str());
                    if seen_casks.insert(token.to_ascii_lowercase()) {
                        ctx.brew_casks.push(token.to_string());
                    }
                    for cmd in f.meta_strs("commands") {
                        if seen_casks.insert(cmd.to_ascii_lowercase()) {
                            ctx.brew_casks.push(cmd);
                        }
                    }
                }
                FindingKind::BrewFormula => {
                    let name = f.meta_str("name").unwrap_or(f.title.as_str());
                    if seen_formulae.insert(name.to_ascii_lowercase()) {
                        ctx.brew_formulae.push(name.to_string());
                    }
                    for alias in f.meta_strs("aliases") {
                        if seen_formulae.insert(alias.to_ascii_lowercase()) {
                            ctx.brew_formulae.push(alias);
                        }
                    }
                    for cmd in f.meta_strs("commands") {
                        if seen_formulae.insert(cmd.to_ascii_lowercase()) {
                            ctx.brew_formulae.push(cmd);
                        }
                    }
                }
                _ => {}
            }
        }

        // Pull any launchd labels already scanned into the bus.
        for f in env.findings(ScannerId::Launchd) {
            if f.kind != FindingKind::LaunchdItem {
                continue;
            }
            let missing_bin = f
                .meta_str("program")
                .is_some_and(|p| !Path::new(p).exists());
            let running = f.meta.get("running").and_then(|v| v.as_bool()) == Some(true);
            if !missing_bin || running {
                if let Some(label) = f.meta_str("label") {
                    ctx.launchd_labels.insert(label.to_ascii_lowercase());
                }
            }
        }

        // Read LaunchAgents / LaunchDaemons plists directly because
        // `ScannerId::Launchd` is not in `APP_STORAGE_DEPS`. When running with
        // a mock runner in unit tests, only inspect the fixture's home dir so
        // real host `/Library` plists never pollute test fixtures.
        let mut launchd_dirs = vec![env.paths.expand("~/Library/LaunchAgents")];
        if env.is_real_runner() {
            launchd_dirs.push(PathBuf::from("/Library/LaunchAgents"));
            launchd_dirs.push(PathBuf::from("/Library/LaunchDaemons"));
        }
        for dir in launchd_dirs {
            collect_launchd_dir(&dir, &mut ctx.launchd_labels);
        }

        ctx
    }

    fn matches_entitled_group(&self, raw_name: &str, bundle_id: &str) -> bool {
        self.entitled_groups
            .contains(&raw_name.to_ascii_lowercase())
            || self
                .entitled_groups
                .contains(&bundle_id.to_ascii_lowercase())
    }

    /// True if any installed app shares the two-component vendor prefix
    /// (`com.vendor`) with `bundle_id`.
    fn shares_vendor_prefix(&self, bundle_id: &str) -> bool {
        let Some(target) = vendor_prefix(bundle_id) else {
            return false;
        };
        self.app_bundle_ids
            .iter()
            .any(|installed| vendor_prefix(installed).as_deref() == Some(target.as_str()))
    }

    /// True if any installed app identifier equals `bundle_id`, is a dotted
    /// prefix of `bundle_id`, or `bundle_id` is a dotted prefix of it.
    fn matches_app_prefix(&self, bundle_id: &str) -> bool {
        let cand = bundle_id.to_ascii_lowercase();
        self.app_bundle_ids
            .iter()
            .any(|installed| is_dotted_prefix_either(&cand, installed))
    }

    fn matching_brew_cask(&self, raw_name: &str, bundle_id: &str) -> Option<String> {
        matching_brew_item(&self.brew_casks, raw_name, bundle_id)
    }

    fn matching_brew_formula(&self, raw_name: &str, bundle_id: &str) -> Option<String> {
        matching_brew_item(&self.brew_formulae, raw_name, bundle_id)
    }
}

fn collect_launchd_dir(dir: &Path, out: &mut HashSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("plist") {
            continue;
        }
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        match plist::from_file::<_, MinimalLaunchdPlist>(&path) {
            Ok(parsed) => {
                let program = parsed.program.or_else(|| {
                    parsed
                        .program_arguments
                        .and_then(|args| args.into_iter().next())
                });
                // An installed launchd item either has an existing binary or
                // omits Program/ProgramArguments (e.g. XPC/BundleProgram).
                let missing = program.as_deref().is_some_and(|p| !Path::new(p).exists());
                if !missing {
                    let label = parsed.label.unwrap_or(stem);
                    if !label.is_empty() {
                        out.insert(label.to_ascii_lowercase());
                    }
                }
            }
            Err(_) => {
                // Fail closed: an unreadable plist may still belong to an
                // installed daemon.
                if !stem.is_empty() {
                    out.insert(stem.to_ascii_lowercase());
                }
            }
        }
    }
}

async fn loaded_launchd_labels(
    runner: &dyn CommandRunner,
    token: &CancellationToken,
) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(Ok(out)) =
        tokio::time::timeout(LAUNCHCTL_TIMEOUT, runner.run("launchctl", &["list"], token)).await
    else {
        return set;
    };
    if !out.success() {
        return set;
    }
    for line in out.stdout_str().lines() {
        if line.starts_with("PID") {
            continue;
        }
        let mut parts = line.split('\t');
        let _pid = parts.next();
        let _status = parts.next();
        let Some(label) = parts.next().map(str::trim).filter(|l| !l.is_empty()) else {
            continue;
        };
        let lower = label.to_ascii_lowercase();
        set.insert(lower.clone());
        // `launchctl list` prints running GUI apps as
        // `application.<bundle_id>.<num>.<num>`.
        if let Some(rest) = lower.strip_prefix("application.") {
            let trimmed = strip_trailing_numeric_components(rest);
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
        // Also store the prefix-stripped form for labels such as
        // `2BUA8C4S2C.com.1password.browser-helper`. Strip before lowercasing
        // so all-letter uppercase Team IDs stay recognisable.
        if let Some(stripped) = strip_team_or_group_once(label, false) {
            set.insert(stripped.to_ascii_lowercase());
        }
    }
    set
}

fn strip_trailing_numeric_components(s: &str) -> &str {
    let mut cur = s;
    while let Some((head, tail)) = cur.rsplit_once('.') {
        if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
            cur = head;
        } else {
            break;
        }
    }
    cur
}

fn matching_launchd_label(
    labels: &HashSet<String>,
    raw_name: &str,
    bundle_id: &str,
) -> Option<String> {
    let raw_lower = raw_name.to_ascii_lowercase();
    let bid_lower = bundle_id.to_ascii_lowercase();
    if labels.contains(&raw_lower) {
        return Some(raw_lower);
    }
    if labels.contains(&bid_lower) {
        return Some(bid_lower);
    }
    labels
        .iter()
        .find(|label| is_dotted_prefix_either(&bid_lower, label))
        .cloned()
}

fn matching_brew_item(items: &[String], raw_name: &str, bundle_id: &str) -> Option<String> {
    let raw_lower = raw_name.to_ascii_lowercase();
    let bid_lower = bundle_id.to_ascii_lowercase();
    let parts: Vec<&str> = bid_lower.split('.').collect();
    let is_brew_service = parts.len() >= 3
        && ((parts[0] == "homebrew" && parts[1] == "mxcl")
            || (parts[0] == "sh" && parts[1] == "brew"));

    // Components worth comparing against a formula/cask token: the last
    // component and (for 4+ component ids) the 3rd component, excluding
    // generic words like `app`, `helper`, `macos`.
    let mut comp_norms: Vec<String> = Vec::new();
    let mut push_comp = |comp: &str| {
        if !is_brew_service && GENERIC_ID_COMPONENTS.contains(&comp) {
            return;
        }
        let norm = normalise_token(comp);
        if norm.len() >= 3 && !comp_norms.contains(&norm) {
            comp_norms.push(norm);
        }
    };
    if let Some(last) = parts.last() {
        push_comp(last);
    }
    if parts.len() >= 3 {
        push_comp(parts[2]);
    }

    for item in items {
        let item_lower = item.to_ascii_lowercase();
        if item_lower == raw_lower || item_lower == bid_lower {
            return Some(item.clone());
        }
        let base = item_lower.split('@').next().unwrap_or(&item_lower);
        let item_norm = normalise_token(&item_lower);
        let base_norm = normalise_token(base);
        if is_brew_service
            && parts
                .last()
                .is_some_and(|last| *last == item_lower || *last == base)
        {
            return Some(item.clone());
        }
        if comp_norms
            .iter()
            .any(|c| *c == item_norm || (!base_norm.is_empty() && *c == base_norm))
        {
            return Some(item.clone());
        }
    }
    None
}

fn normalise_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_dotted_prefix_either(a: &str, b: &str) -> bool {
    a == b || is_strict_dotted_prefix(a, b) || is_strict_dotted_prefix(b, a)
}

fn is_strict_dotted_prefix(prefix: &str, full: &str) -> bool {
    full.len() > prefix.len() && full.starts_with(prefix) && full.as_bytes()[prefix.len()] == b'.'
}

fn vendor_prefix(bundle_id: &str) -> Option<String> {
    let mut parts = bundle_id.split('.');
    let first = parts.next()?;
    let second = parts.next()?;
    if first.is_empty() || second.is_empty() {
        return None;
    }
    Some(format!(
        "{}.{}",
        first.to_ascii_lowercase(),
        second.to_ascii_lowercase()
    ))
}

fn is_apple_bundle_id(id: &str) -> bool {
    let mut parts = id.split('.');
    matches!(
        (parts.next(), parts.next()),
        (Some(a), Some(b)) if a.eq_ignore_ascii_case("com") && b.eq_ignore_ascii_case("apple")
    )
}

fn strip_known_extensions(name: &str) -> &str {
    for ext in [".plist", ".savedState", ".binarycookies"] {
        if let Some(stem) = name.strip_suffix(ext) {
            return stem;
        }
    }
    name
}

fn strip_team_or_group_once(s: &str, is_group_container: bool) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    for pref in ["systemgroup.", "groups.", "group."] {
        if lower.starts_with(pref) {
            return Some(s[pref.len()..].to_string());
        }
    }
    if let Some((first, rest)) = s.split_once('.') {
        let is_team_len = first.len() == 10 && first.chars().all(|c| c.is_ascii_alphanumeric());
        // In Group Containers accept any 10-char alphanumeric Team ID prefix;
        // elsewhere require at least one digit or uppercase letter so a real
        // reverse-DNS label is never mistreated as a Team ID.
        let looks_like_team = is_team_len
            && (is_group_container
                || first
                    .chars()
                    .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase()));
        if looks_like_team && rest.contains('.') {
            return Some(rest.to_string());
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExtractedId {
    pub bundle_id: String,
    pub is_group: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NameKind {
    Apple,
    ThirdParty(ExtractedId),
    NameOnly,
}

/// Classify an unattributed entry's name after stripping known extensions and
/// Group Container / Team ID prefixes.
pub(crate) fn classify_name(raw_name: &str, kind: EntryKind) -> NameKind {
    let stem = strip_known_extensions(raw_name);
    if is_apple_bundle_id(stem) {
        return NameKind::Apple;
    }

    let is_group_container = kind == EntryKind::GroupContainer;
    let mut is_group = is_group_container;
    let mut cur = stem.to_string();

    loop {
        let lower = cur.to_ascii_lowercase();
        if lower.starts_with("systemgroup.")
            || lower.starts_with("groups.")
            || lower.starts_with("group.")
        {
            is_group = true;
        }
        match strip_team_or_group_once(&cur, is_group_container) {
            Some(next) => cur = next,
            None => break,
        }
    }

    if is_apple_bundle_id(&cur) {
        return NameKind::Apple;
    }
    if usage::is_third_party_bundle_id(&cur) {
        NameKind::ThirdParty(ExtractedId {
            bundle_id: cur,
            is_group,
        })
    } else {
        NameKind::NameOnly
    }
}

/// The identifier itself plus every parent identifier with three or more
/// components (e.g. `com.vendor.app.helper` -> `["com.vendor.app.helper",
/// "com.vendor.app"]`).
pub(crate) fn spotlight_lookup_ids(bundle_id: &str) -> Vec<String> {
    let parts: Vec<&str> = bundle_id.split('.').collect();
    let mut out = Vec::new();
    for len in (3..=parts.len()).rev() {
        let id = parts[..len].join(".");
        if usage::is_third_party_bundle_id(&id) {
            out.push(id);
        }
    }
    out
}

fn is_system_library(path: &Path, system_library_root: &Path) -> bool {
    path.starts_with(system_library_root) || path.starts_with("/System/Volumes/Data/Library")
}

pub(crate) fn location_of(path: &Path, home: &Path, kind: EntryKind) -> &'static str {
    let lib_rel = path
        .strip_prefix(home.join("Library"))
        .ok()
        .or_else(|| path.strip_prefix("/Library").ok())
        .or_else(|| path.strip_prefix("/System/Volumes/Data/Library").ok());
    if let Some(rel) = lib_rel {
        if let Some(first) = rel.components().next().and_then(|c| c.as_os_str().to_str()) {
            return match first {
                "Application Support" => "Application Support",
                "Caches" => "Caches",
                "Containers" => "Containers",
                "Group Containers" => "Group Containers",
                "Logs" => "Logs",
                "HTTPStorages" => "HTTPStorages",
                "WebKit" => "WebKit",
                "Saved Application State" => "Saved Application State",
                "Cookies" => "Cookies",
                "Application Scripts" => "Application Scripts",
                "Preferences" => "Preferences",
                _ => kind.label(),
            };
        }
    }
    if let Ok(rel) = path.strip_prefix(home) {
        let mut comps = rel.components().filter_map(|c| c.as_os_str().to_str());
        match (comps.next(), comps.next()) {
            (Some(".config"), _) => return ".config",
            (Some(".cache"), _) => return ".cache",
            (Some(".local"), Some("share")) => return ".local/share",
            (Some(".local"), Some("state")) => return ".local/state",
            (Some(name), None) if name.starts_with('.') => return "Home dotdir",
            _ => {}
        }
    }
    match kind {
        EntryKind::AppSupport => "Application Support",
        EntryKind::Cache => "Caches",
        EntryKind::Container => "Containers",
        EntryKind::GroupContainer => "Group Containers",
        EntryKind::Logs => "Logs",
        EntryKind::SavedState => "Saved Application State",
        EntryKind::Preferences => "Preferences",
        EntryKind::WebData => "WebKit",
        EntryKind::DotDir => "Home dotdir",
        _ => kind.label(),
    }
}

pub(crate) fn may_hold_user_data(location: &str) -> bool {
    !matches!(
        location,
        "Caches" | "Logs" | "HTTPStorages" | "Saved Application State"
    )
}

/// Entry-level name: prefer `FootprintEntry::label`, else path file name.
fn entry_raw_name(entry: &FootprintEntry) -> String {
    if !entry.label.is_empty() {
        entry.label.clone()
    } else {
        entry
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

fn root_last_changed(path: &Path) -> Option<SystemTime> {
    use std::os::unix::fs::MetadataExt;
    let _materialization = crate::scan::walk::listing::MaterializationGuard::enter().ok()?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    let secs = meta.mtime().max(meta.ctime());
    Some(UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64))
}

fn iso_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Measure `(total_bytes, reclaimable_bytes)` excluding hard-linked data that
/// also lives outside `path`. Returns `None` if `path` cannot be completely
/// measured, is a symlink, or is dataless.
fn measure_reclaim(path: &Path, cancelled: &(dyn Fn() -> bool + Sync)) -> Option<(u64, u64)> {
    let _materialization = crate::scan::walk::listing::MaterializationGuard::enter().ok()?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        if meta.st_flags() & 0x4000_0000 != 0 {
            return None;
        }
    }
    if meta.is_dir() {
        let shared = sizing::du_blocks_shared(path, cancelled);
        if !shared.complete {
            return None;
        }
        let reclaims = shared.bytes.saturating_sub(shared.externally_linked);
        Some((shared.bytes, reclaims))
    } else if meta.is_file() {
        use std::os::unix::fs::MetadataExt;
        let bytes = sizing::on_disk_bytes(&meta);
        let reclaims = if meta.nlink() > 1 { 0 } else { bytes };
        Some((bytes, reclaims))
    } else {
        None
    }
}

struct ThirdPartyCandidate<'a> {
    entry: &'a FootprintEntry,
    raw_name: String,
    extracted: ExtractedId,
    location: &'static str,
}

/// Detect orphaned app data from `unattributed` entries.
///
/// Caller MUST skip calling this when `FootprintSet::missing_deps` is
/// non-empty (condition 4).
///
/// `idle_threshold` is injectable for tests (where `ctime` cannot be faked);
/// production passes `usage::ORPHAN_IDLE`. Every Trash remedy's
/// `Guard::IdlePath` always records `usage::ORPHAN_IDLE.as_secs()`.
pub async fn detect(
    unattributed: &[FootprintEntry],
    installed: &InstalledContext,
    paths: &Paths,
    runner: Arc<dyn CommandRunner>,
    token: &CancellationToken,
    idle_threshold: Duration,
) -> Vec<Finding> {
    detect_with_system_library(
        unattributed,
        installed,
        paths,
        Path::new("/Library"),
        runner,
        token,
        idle_threshold,
    )
    .await
}

async fn detect_with_system_library(
    unattributed: &[FootprintEntry],
    installed: &InstalledContext,
    paths: &Paths,
    system_library_root: &Path,
    runner: Arc<dyn CommandRunner>,
    token: &CancellationToken,
    idle_threshold: Duration,
) -> Vec<Finding> {
    if unattributed.is_empty() || token.is_cancelled() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut name_only_candidates: Vec<&FootprintEntry> = Vec::new();
    let mut third_party_raw: Vec<ThirdPartyCandidate<'_>> = Vec::new();

    // Stage 1a: purely in-memory name classification and installed-app owner
    // filtering (cheapest checks first).
    for entry in unattributed {
        if entry.reason.as_deref() == Some("macOS system component") {
            continue;
        }
        let raw_name = entry_raw_name(entry);
        match classify_name(&raw_name, entry.kind) {
            NameKind::Apple => continue,
            NameKind::NameOnly => {
                if !is_system_library(&entry.path, system_library_root)
                    && entry.bytes >= NAME_ONLY_REVIEW_MIN_BYTES
                {
                    name_only_candidates.push(entry);
                }
            }
            NameKind::ThirdParty(extracted) => {
                if installed.matches_entitled_group(&raw_name, &extracted.bundle_id) {
                    continue;
                }
                if extracted.is_group && installed.shares_vendor_prefix(&extracted.bundle_id) {
                    continue;
                }
                if installed.matches_app_prefix(&extracted.bundle_id) {
                    continue;
                }
                let location = location_of(&entry.path, &paths.home, entry.kind);
                third_party_raw.push(ThirdPartyCandidate {
                    entry,
                    raw_name,
                    extracted,
                    location,
                });
            }
        }
    }

    // Large name-only review rows (no Trash).
    for entry in name_only_candidates {
        if token.is_cancelled() {
            return findings;
        }
        let Ok(meta) = std::fs::symlink_metadata(&entry.path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let location = location_of(&entry.path, &paths.home, entry.kind);
        let last_changed = root_last_changed(&entry.path);
        findings.push(build_name_only_review(
            entry,
            location,
            last_changed,
            COVERAGE_SPOTLIGHT_OK,
        ));
    }

    if third_party_raw.is_empty() || token.is_cancelled() {
        sort_findings(&mut findings);
        return findings;
    }

    // If the installed-app inventory itself failed, was malformed, or came back
    // empty, keep every third-party orphan row review-only with the reason.
    if let Some(inv_err) = &installed.app_inventory_error {
        let reason = format!("installed app inventory unavailable ({inv_err})");
        for cand in &third_party_raw {
            findings.push(build_third_party_review(
                cand,
                root_last_changed(&cand.entry.path),
                &reason,
                COVERAGE_INVENTORY_UNAVAILABLE,
                false,
            ));
        }
        sort_findings(&mut findings);
        return findings;
    }

    // Stage 1b: Condition 5 checks (symlink, /Library, launchd, Homebrew cask
    // or formula). Merge live `launchctl list` labels once only when there are
    // third-party candidates.
    let mut launchd_labels = installed.launchd_labels.clone();
    launchd_labels.extend(loaded_launchd_labels(runner.as_ref(), token).await);

    let mut spotlight_candidates: Vec<ThirdPartyCandidate<'_>> = Vec::new();
    for cand in third_party_raw {
        if token.is_cancelled() {
            return findings;
        }
        let meta = match std::fs::symlink_metadata(&cand.entry.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                findings.push(build_third_party_review(
                    &cand,
                    None,
                    &format!("cannot inspect path: {e}"),
                    COVERAGE_SPOTLIGHT_OK,
                    false,
                ));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            findings.push(build_third_party_review(
                &cand,
                root_last_changed(&cand.entry.path),
                "path is a symlink",
                COVERAGE_SPOTLIGHT_OK,
                false,
            ));
            continue;
        }
        if is_system_library(&cand.entry.path, system_library_root) {
            findings.push(build_third_party_review(
                &cand,
                root_last_changed(&cand.entry.path),
                "under system-wide /Library",
                COVERAGE_SPOTLIGHT_OK,
                false,
            ));
            continue;
        }
        if let Some(label) =
            matching_launchd_label(&launchd_labels, &cand.raw_name, &cand.extracted.bundle_id)
        {
            findings.push(build_third_party_review(
                &cand,
                root_last_changed(&cand.entry.path),
                &format!("matches installed launchd item `{label}`"),
                COVERAGE_SPOTLIGHT_OK,
                false,
            ));
            continue;
        }
        if let Some(cask) = installed.matching_brew_cask(&cand.raw_name, &cand.extracted.bundle_id)
        {
            findings.push(build_third_party_review(
                &cand,
                root_last_changed(&cand.entry.path),
                &format!("matches installed Homebrew cask `{cask}`"),
                COVERAGE_SPOTLIGHT_OK,
                false,
            ));
            continue;
        }
        if let Some(formula) =
            installed.matching_brew_formula(&cand.raw_name, &cand.extracted.bundle_id)
        {
            findings.push(build_third_party_review(
                &cand,
                root_last_changed(&cand.entry.path),
                &format!("matches installed Homebrew formula `{formula}`"),
                COVERAGE_SPOTLIGHT_OK,
                false,
            ));
            continue;
        }
        spotlight_candidates.push(cand);
    }

    if spotlight_candidates.is_empty() || token.is_cancelled() {
        sort_findings(&mut findings);
        return findings;
    }

    // Stage 2: Spotlight check (Condition 2), capped at 6 concurrent lookups
    // and deduplicated across candidates and parent identifiers.
    let spotlight_ok = usage::spotlight_works(runner.as_ref(), token).await;
    if !spotlight_ok {
        for cand in &spotlight_candidates {
            findings.push(build_third_party_review(
                cand,
                root_last_changed(&cand.entry.path),
                "Spotlight could not verify whether this app is installed",
                COVERAGE_SPOTLIGHT_UNAVAILABLE,
                false,
            ));
        }
        sort_findings(&mut findings);
        return findings;
    }

    let mut unique_queries: HashMap<String, String> = HashMap::new();
    for cand in &spotlight_candidates {
        for id in spotlight_lookup_ids(&cand.extracted.bundle_id) {
            unique_queries.entry(id.to_ascii_lowercase()).or_insert(id);
        }
    }

    let spotlight_results = run_spotlight_queries(
        unique_queries.into_values().collect(),
        runner.clone(),
        token,
    )
    .await;

    let mut idle_candidates: Vec<ThirdPartyCandidate<'_>> = Vec::new();
    for cand in spotlight_candidates {
        if token.is_cancelled() {
            return findings;
        }
        let ids = spotlight_lookup_ids(&cand.extracted.bundle_id);
        let mut found_installed = false;
        let mut lookup_error: Option<String> = None;
        for id in &ids {
            match spotlight_results.get(&id.to_ascii_lowercase()) {
                Some(Ok(copies)) if !copies.is_empty() => {
                    found_installed = true;
                    break;
                }
                Some(Ok(_)) => {}
                Some(Err(err)) => {
                    lookup_error.get_or_insert_with(|| err.clone());
                }
                None => {
                    lookup_error.get_or_insert_with(|| "Spotlight lookup was cancelled".into());
                }
            }
        }
        if found_installed {
            continue;
        }
        if let Some(err) = lookup_error {
            findings.push(build_third_party_review(
                &cand,
                root_last_changed(&cand.entry.path),
                &format!("Spotlight lookup failed: {err}"),
                COVERAGE_SPOTLIGHT_UNAVAILABLE,
                false,
            ));
            continue;
        }
        idle_candidates.push(cand);
    }

    if idle_candidates.is_empty() || token.is_cancelled() {
        sort_findings(&mut findings);
        return findings;
    }

    // Stage 3: Open-files snapshot + bounded idle/tree walk + hard-link-aware
    // reclaim sizing ONLY for survivors.
    let in_use = match usage::capture_in_use(runner.as_ref(), token).await {
        Ok(in_use) => Arc::new(in_use),
        Err(err) => {
            let reason = format!("could not check open files: {err:#}");
            for cand in &idle_candidates {
                findings.push(build_third_party_review(
                    cand,
                    root_last_changed(&cand.entry.path),
                    &reason,
                    COVERAGE_SPOTLIGHT_OK,
                    true,
                ));
            }
            sort_findings(&mut findings);
            return findings;
        }
    };

    struct WalkJob {
        path: PathBuf,
        bundle_id: String,
        location: &'static str,
        entry_bytes: Option<u64>,
    }
    let jobs: Vec<WalkJob> = idle_candidates
        .iter()
        .map(|c| WalkJob {
            path: c.entry.path.clone(),
            bundle_id: c.extracted.bundle_id.clone(),
            location: c.location,
            entry_bytes: (!c.entry.r#unsized).then_some(c.entry.bytes),
        })
        .collect();

    let walk_token = token.clone();
    let walk_findings = tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(jobs.len());
        let cancelled = || walk_token.is_cancelled();
        for job in jobs {
            if cancelled() {
                break;
            }
            match usage::check_idle(&job.path, idle_threshold, &in_use, &cancelled) {
                Ok(facts) => match measure_reclaim(&job.path, &cancelled) {
                    Some((size_bytes, reclaims_bytes)) => {
                        out.push(build_trashable_finding(
                            &job.path,
                            &job.bundle_id,
                            job.location,
                            size_bytes,
                            reclaims_bytes,
                            facts.newest,
                        ));
                    }
                    None => {
                        out.push(build_review_finding_from_parts(
                            &job.path,
                            Some(&job.bundle_id),
                            job.location,
                            job.entry_bytes,
                            Some(facts.newest),
                            "could not completely measure reclaimable size",
                            COVERAGE_SPOTLIGHT_OK,
                            true,
                        ));
                    }
                },
                Err(reason) => {
                    out.push(build_review_finding_from_parts(
                        &job.path,
                        Some(&job.bundle_id),
                        job.location,
                        job.entry_bytes,
                        root_last_changed(&job.path),
                        &reason,
                        COVERAGE_SPOTLIGHT_OK,
                        true,
                    ));
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default();

    findings.extend(walk_findings);
    sort_findings(&mut findings);
    findings
}

async fn run_spotlight_queries(
    ids: Vec<String>,
    runner: Arc<dyn CommandRunner>,
    token: &CancellationToken,
) -> HashMap<String, Result<Vec<PathBuf>, String>> {
    let sem = Arc::new(Semaphore::new(MAX_SPOTLIGHT_CONCURRENCY));
    let mut join_set = JoinSet::new();

    for id in ids {
        if token.is_cancelled() {
            break;
        }
        let sem = sem.clone();
        let runner = runner.clone();
        let token = token.clone();
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return (id.to_ascii_lowercase(), Err("semaphore closed".into()));
            };
            if token.is_cancelled() {
                return (id.to_ascii_lowercase(), Err("cancelled".into()));
            }
            let key = id.to_ascii_lowercase();
            let res = usage::installed_copies(runner.as_ref(), &id, &token)
                .await
                .map_err(|e| format!("{e:#}"));
            (key, res)
        });
    }

    let mut out = HashMap::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok((key, val)) = res {
            out.insert(key, val);
        }
    }
    out
}

fn build_trashable_finding(
    path: &Path,
    bundle_id: &str,
    location: &'static str,
    size_bytes: u64,
    reclaims_bytes: u64,
    last_changed: SystemTime,
) -> Finding {
    let user_data = may_hold_user_data(location);
    let detail = if user_data {
        format!(
            "No installed app found for {bundle_id}. This path may hold your only copy of the app's data."
        )
    } else {
        format!("No installed app found for {bundle_id}. Regenerable {location} data.")
    };
    let key = path.to_string_lossy();
    let title = format!("{bundle_id} — {location}");
    let last_changed_str = iso_date(last_changed);

    let mut meta = json!({
        "bundle_id": bundle_id,
        "location": location,
        "last_changed": last_changed_str,
        "group": "Orphaned app data",
        "may_hold_user_data": user_data,
        "total_bytes": size_bytes,
    });
    if reclaims_bytes < size_bytes {
        meta["externally_linked_bytes"] = json!(size_bytes.saturating_sub(reclaims_bytes));
    }

    Finding::new(FindingKind::OrphanedAppData, &key, title)
        .path(path.to_path_buf())
        // Totals add up `size_bytes`, so it holds only what removal can free.
        .size(reclaims_bytes)
        .last_used(last_changed)
        .severity(Severity::Reclaimable)
        .detail(detail)
        .coverage(COVERAGE_SPOTLIGHT_OK)
        .meta(meta)
        .remedy(
            Remedy::new(
                "Move to Trash",
                RemedyCommand::Trash {
                    path: path.to_path_buf(),
                },
            )
            .destructive()
            .reclaims(Some(reclaims_bytes))
            .guard(Guard::IdlePath {
                path: path.to_path_buf(),
                min_idle_secs: usage::ORPHAN_IDLE.as_secs(),
                bundle_id: Some(bundle_id.to_string()),
            }),
        )
        .remedy(Remedy::new(
            "Reveal in Finder",
            RemedyCommand::RevealInFinder {
                path: path.to_path_buf(),
            },
        ))
}

fn build_third_party_review(
    cand: &ThirdPartyCandidate<'_>,
    last_changed: Option<SystemTime>,
    reason: &str,
    coverage: &'static str,
    confirmed_not_installed: bool,
) -> Finding {
    build_review_finding_from_parts(
        &cand.entry.path,
        Some(&cand.extracted.bundle_id),
        cand.location,
        (!cand.entry.r#unsized).then_some(cand.entry.bytes),
        last_changed,
        reason,
        coverage,
        confirmed_not_installed,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_review_finding_from_parts(
    path: &Path,
    bundle_id: Option<&str>,
    location: &'static str,
    size_bytes: Option<u64>,
    last_changed: Option<SystemTime>,
    reason: &str,
    coverage: &'static str,
    confirmed_not_installed: bool,
) -> Finding {
    let user_data = may_hold_user_data(location);
    let label = bundle_id
        .map(str::to_string)
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| path.display().to_string());
    let mut detail = match (bundle_id, confirmed_not_installed) {
        (Some(id), true) => format!("No installed app found for {id}. Review only: {reason}."),
        (Some(id), false) => {
            format!("No installed app found for {id} in scanned app directories. Review only: {reason}.")
        }
        (None, _) => format!("Unattributed folder with no app identifier. Review only: {reason}."),
    };
    if user_data {
        detail.push_str(" This path may hold your only copy of the data.");
    }

    let key = path.to_string_lossy();
    let title = format!("{label} — {location}");
    let last_changed_str = last_changed.map(iso_date);

    let mut finding = Finding::new(FindingKind::OrphanedAppData, &key, title)
        .path(path.to_path_buf())
        .severity(Severity::Info)
        .detail(detail)
        .coverage(coverage)
        .meta(json!({
            "bundle_id": bundle_id,
            "location": location,
            "last_changed": last_changed_str,
            "group": "Orphaned app data",
            "may_hold_user_data": user_data,
            "review_reason": reason,
        }))
        .remedy(Remedy::new(
            "Reveal in Finder",
            RemedyCommand::RevealInFinder {
                path: path.to_path_buf(),
            },
        ));
    if let Some(bytes) = size_bytes {
        finding = finding.size(bytes);
    }
    if let Some(t) = last_changed {
        finding = finding.last_used(t);
    }
    finding
}

fn build_name_only_review(
    entry: &FootprintEntry,
    location: &'static str,
    last_changed: Option<SystemTime>,
    coverage: &'static str,
) -> Finding {
    build_review_finding_from_parts(
        &entry.path,
        None,
        location,
        (!entry.r#unsized).then_some(entry.bytes),
        last_changed,
        "name-only folder cannot be matched to an app identifier",
        coverage,
        false,
    )
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
}

/// Fresh installed-app and running-process ownership snapshot captured at
/// cleanup time so `Guard::IdlePath { bundle_id: Some(..), .. }` does not rely
/// solely on Spotlight.
#[derive(Clone, Debug, Default)]
pub(crate) struct FreshAppInventory {
    /// `(lowercased_bundle_id, bundle_path, verb)` where `verb` is
    /// `"installed at"` or `"running from"`.
    installed: Vec<(String, PathBuf, &'static str)>,
    launchd_labels: HashSet<String>,
}

impl FreshAppInventory {
    /// Capture a fresh installed-app listing directly from standard application
    /// folders (including Setapp and nested helper `.app` bundles), running
    /// processes (`ps`, `lsof`, `launchctl`), and a bounded, fail-closed
    /// `system_profiler` run.
    pub(crate) async fn capture(
        paths: &Paths,
        runner: &dyn CommandRunner,
        in_use: Option<&usage::InUse>,
        token: &CancellationToken,
    ) -> Result<Self, String> {
        // 1. Direct disk scan of standard application folders + nested helpers
        //    and LaunchAgents/LaunchDaemons plists.
        let home = paths.home.clone();
        let disk_roots = vec![
            PathBuf::from("/System/Applications"),
            PathBuf::from("/Applications"),
            PathBuf::from("/Applications/Setapp"),
            home.join("Applications"),
            home.join("Applications/Setapp"),
        ];
        let in_use_paths: Vec<PathBuf> = in_use
            .map(|u| u.iter_paths().map(Path::to_path_buf).collect())
            .unwrap_or_default();

        let (mut installed, mut seen_bundles, mut launchd_labels) =
            tokio::task::spawn_blocking(move || -> Result<_, String> {
                let _materialization = crate::scan::walk::listing::MaterializationGuard::enter()
                    .map_err(|e| {
                        format!("could not disable cloud materialization for app scan: {e}")
                    })?;
                let mut seen_bundles: HashSet<PathBuf> = HashSet::new();
                let mut installed: Vec<(String, PathBuf, &'static str)> = Vec::new();
                scan_app_roots(&disk_roots, &mut seen_bundles, &mut installed)?;

                // Check any `.app/` paths already held open by running processes.
                let mut seen_running: HashSet<PathBuf> = HashSet::new();
                for p in &in_use_paths {
                    record_app_bundles_in_path(
                        p,
                        "running from",
                        &mut seen_running,
                        &mut installed,
                    )?;
                }

                let mut launchd_labels = HashSet::new();
                for dir in [
                    home.join("Library/LaunchAgents"),
                    PathBuf::from("/Library/LaunchAgents"),
                    PathBuf::from("/Library/LaunchDaemons"),
                ] {
                    collect_launchd_dir(&dir, &mut launchd_labels);
                }
                Ok((installed, seen_bundles, launchd_labels))
            })
            .await
            .map_err(|e| format!("could not inspect installed application folders: {e}"))??;

        // 2. Running processes via `ps -axo comm=` (bounded, fail closed).
        let ps_out = tokio::time::timeout(PS_TIMEOUT, runner.run("ps", &["-axo", "comm="], token))
            .await
            .map_err(|_| "ps timed out while checking running apps".to_string())?
            .map_err(|e| format!("could not check running processes: {e:#}"))?;
        if !ps_out.success() {
            return Err(format!(
                "could not check running processes: ps exited with status {}",
                ps_out.status
            ));
        }
        let ps_text = ps_out.stdout_str();
        let ps_lines: Vec<PathBuf> = ps_text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect();
        if ps_lines.is_empty() {
            return Err("ps returned no running processes".into());
        }

        // 3. Loaded launchd labels (bounded, fail closed).
        let lc_out =
            tokio::time::timeout(LAUNCHCTL_TIMEOUT, runner.run("launchctl", &["list"], token))
                .await
                .map_err(|_| "launchctl list timed out".to_string())?
                .map_err(|e| format!("could not check launchd items: {e:#}"))?;
        if !lc_out.success() {
            return Err(format!(
                "could not check launchd items: launchctl exited with status {}",
                lc_out.status
            ));
        }
        parse_launchctl_list(&lc_out.stdout_str(), &mut launchd_labels);

        // 4. Fresh `system_profiler SPApplicationsDataType -json` (bounded, fail closed).
        let sp_out = tokio::time::timeout(
            SYSTEM_PROFILER_TIMEOUT,
            runner.run(
                "system_profiler",
                &["SPApplicationsDataType", "-json"],
                token,
            ),
        )
        .await
        .map_err(|_| "system_profiler timed out while refreshing installed apps".to_string())?
        .map_err(|e| format!("could not refresh installed app inventory: {e:#}"))?;
        if !sp_out.success() {
            return Err(format!(
                "could not refresh installed app inventory: system_profiler exited with status {}",
                sp_out.status
            ));
        }
        let sp_paths = crate::scan::apps::parse_sp_applications(&sp_out.stdout_str())?;

        // Read Info.plist for any running-process `.app` or system_profiler app
        // not already read during the disk scan.
        let extra = tokio::task::spawn_blocking(move || {
            let _materialization = crate::scan::walk::listing::MaterializationGuard::enter().ok();
            let mut extra_installed: Vec<(String, PathBuf, &'static str)> = Vec::new();
            let mut seen_running: HashSet<PathBuf> = HashSet::new();
            for p in &ps_lines {
                record_app_bundles_in_path(
                    p,
                    "running from",
                    &mut seen_running,
                    &mut extra_installed,
                )?;
            }
            for app_path in sp_paths {
                if seen_bundles.insert(app_path.clone()) {
                    if let Some(bid) = read_bundle_id(&app_path)? {
                        extra_installed.push((bid.to_ascii_lowercase(), app_path, "installed at"));
                    }
                }
            }
            Ok::<_, String>(extra_installed)
        })
        .await
        .map_err(|e| format!("could not read app bundle metadata: {e}"))??;

        installed.extend(extra);

        Ok(Self {
            installed,
            launchd_labels,
        })
    }

    /// Return `Err(reason)` if any installed app, nested helper, running
    /// process, or active launchd item owns `bundle_id` (or shares its vendor
    /// prefix for Group Container paths).
    pub(crate) fn verify_uninstalled(&self, path: &Path, bundle_id: &str) -> Result<(), String> {
        let cand = bundle_id.to_ascii_lowercase();
        let raw_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let in_group_containers = path
            .components()
            .any(|c| c.as_os_str() == "Group Containers");
        let is_group = in_group_containers
            || matches!(
                classify_name(
                    &raw_name,
                    if in_group_containers {
                        EntryKind::GroupContainer
                    } else {
                        EntryKind::AppSupport
                    }
                ),
                NameKind::ThirdParty(ExtractedId { is_group: true, .. })
            );
        let cand_vendor = is_group.then(|| vendor_prefix(&cand)).flatten();

        for (installed_id, app_path, verb) in &self.installed {
            if is_dotted_prefix_either(&cand, installed_id) {
                return Err(format!("{installed_id} is {verb} {}", app_path.display()));
            }
            if let Some(ref vendor) = cand_vendor {
                if vendor_prefix(installed_id).as_deref() == Some(vendor.as_str()) {
                    return Err(format!(
                        "vendor app {installed_id} is {verb} {}",
                        app_path.display()
                    ));
                }
            }
        }
        if let Some(label) = matching_launchd_label(&self.launchd_labels, &raw_name, bundle_id) {
            return Err(format!("matches active launchd item `{label}`"));
        }
        Ok(())
    }
}

fn parse_launchctl_list(stdout: &str, out: &mut HashSet<String>) {
    for line in stdout.lines() {
        if line.starts_with("PID") {
            continue;
        }
        let mut parts = line.split('\t');
        let _pid = parts.next();
        let _status = parts.next();
        let Some(label) = parts.next().map(str::trim).filter(|l| !l.is_empty()) else {
            continue;
        };
        let lower = label.to_ascii_lowercase();
        out.insert(lower.clone());
        if let Some(rest) = lower.strip_prefix("application.") {
            let trimmed = strip_trailing_numeric_components(rest);
            if !trimmed.is_empty() {
                out.insert(trimmed.to_string());
            }
        }
        if let Some(stripped) = strip_team_or_group_once(label, false) {
            out.insert(stripped.to_ascii_lowercase());
        }
    }
}

/// Extract every `.app` bundle ancestor along `path` (both outer app and any
/// nested helper `.app`), reading `CFBundleIdentifier` from each.
fn record_app_bundles_in_path(
    path: &Path,
    verb: &'static str,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf, &'static str)>,
) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if is_app_bundle_name(&cur) && seen.insert(cur.clone()) {
            if let Some(bid) = read_bundle_id(&cur)? {
                out.push((bid.to_ascii_lowercase(), cur.clone(), verb));
            }
        }
    }
    Ok(())
}

fn scan_app_roots(
    roots: &[PathBuf],
    seen_bundles: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf, &'static str)>,
) -> Result<(), String> {
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    for root in roots {
        let canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if !seen_dirs.insert(canon) {
            continue;
        }
        scan_app_dir(root, 0, seen_bundles, out)?;
    }
    Ok(())
}

/// Vendor folders nest apps (`Vendor/Suite/Tool.app`). Spotlight and
/// `system_profiler` cover anything deeper.
const MAX_APP_FOLDER_DEPTH: usize = 4;

fn scan_app_dir(
    dir: &Path,
    depth: usize,
    seen_bundles: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf, &'static str)>,
) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "cannot read application directory {}: {e}",
                dir.display()
            ));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "cannot read entry in application directory {}: {e}",
                dir.display()
            )
        })?;
        let path = entry.path();
        let is_app = is_app_bundle_name(&path);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_app {
            // Follow symlinks for app bundles (e.g. Setapp or Homebrew links).
            if path.is_dir() && seen_bundles.insert(path.clone()) {
                if let Some(bid) = read_bundle_id(&path)? {
                    out.push((bid.to_ascii_lowercase(), path.clone(), "installed at"));
                }
                scan_nested_helpers(&path.join("Contents"), 0, seen_bundles, out)?;
            }
        } else if depth < MAX_APP_FOLDER_DEPTH && meta.is_dir() {
            scan_app_dir(&path, depth + 1, seen_bundles, out)?;
        }
    }
    Ok(())
}

/// Scan `<App>.app/Contents` up to depth 4 for nested helper `.app` bundles
/// without following symlinks.
fn scan_nested_helpers(
    dir: &Path,
    depth: usize,
    seen_bundles: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf, &'static str)>,
) -> Result<(), String> {
    if depth > 4 {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if is_app_bundle_name(&path) {
            if seen_bundles.insert(path.clone()) {
                if let Some(bid) = read_bundle_id(&path)? {
                    out.push((bid.to_ascii_lowercase(), path, "installed at"));
                }
            }
        } else {
            scan_nested_helpers(&path, depth + 1, seen_bundles, out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::model::EvidenceTier;
    use crate::runner::MockCommandRunner;

    fn lsof_ok(mock: MockCommandRunner, extra_lines: &str) -> MockCommandRunner {
        let args = usage::lsof_args(usage::current_uid());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let body = format!("p1\nfd0\nn/dev/null\n{extra_lines}");
        mock.on("lsof", &args, &body)
    }

    fn spotlight_ok(mock: MockCommandRunner) -> MockCommandRunner {
        let q = usage::spotlight_query("com.apple.finder");
        mock.on(
            "mdfind",
            &[q.as_str()],
            "/System/Library/CoreServices/Finder.app\n",
        )
    }

    fn spotlight_empty(mock: MockCommandRunner, bundle_id: &str) -> MockCommandRunner {
        let q = usage::spotlight_query(bundle_id);
        mock.on("mdfind", &[q.as_str()], "")
    }

    fn spotlight_hit(mock: MockCommandRunner, bundle_id: &str, path: &str) -> MockCommandRunner {
        let q = usage::spotlight_query(bundle_id);
        mock.on("mdfind", &[q.as_str()], &format!("{path}\n"))
    }

    fn unattr_entry(path: PathBuf, label: &str, kind: EntryKind, bytes: u64) -> FootprintEntry {
        FootprintEntry {
            path,
            kind,
            bytes,
            raw_bytes: bytes,
            owners: vec!["unattributed".into()],
            tier: EvidenceTier::Curated,
            evidence: format!("no owner matched `{label}`"),
            label: label.to_string(),
            baseline: false,
            clone_of_store: false,
            virtual_bytes: false,
            r#unsized: false,
            stale: false,
            finding: None,
            reason: Some(format!("no owner matched `{label}`")),
        }
    }

    fn has_trash(f: &Finding) -> bool {
        f.remedies
            .iter()
            .any(|r| matches!(r.command, RemedyCommand::Trash { .. }))
    }

    fn has_reveal(f: &Finding) -> bool {
        f.remedies
            .iter()
            .any(|r| matches!(r.command, RemedyCommand::RevealInFinder { .. }))
    }

    #[tokio::test]
    async fn full_pass_offers_trash_with_idle_path_guard_and_reveal() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let app_support = tmp
            .path()
            .join("Library/Application Support/com.example.oldapp");
        std::fs::create_dir_all(&app_support).unwrap();
        std::fs::write(app_support.join("data.db"), vec![42u8; 16_384]).unwrap();

        let caches = tmp.path().join("Library/Caches/com.example.oldapp");
        std::fs::create_dir_all(&caches).unwrap();
        std::fs::write(caches.join("cache.bin"), vec![7u8; 8_192]).unwrap();

        let entries = vec![
            unattr_entry(
                app_support.clone(),
                "com.example.oldapp",
                EntryKind::AppSupport,
                16_384,
            ),
            unattr_entry(
                caches.clone(),
                "com.example.oldapp",
                EntryKind::Cache,
                8_192,
            ),
        ];

        let mock = lsof_ok(
            spotlight_empty(spotlight_ok(MockCommandRunner::new()), "com.example.oldapp"),
            "",
        );
        let findings = detect(
            &entries,
            &InstalledContext::default(),
            &paths,
            Arc::new(mock),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 2);
        let sup = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(app_support.as_path()))
            .unwrap();
        assert_eq!(sup.kind, FindingKind::OrphanedAppData);
        assert_eq!(sup.severity, Severity::Reclaimable);
        assert!(sup
            .detail
            .contains("No installed app found for com.example.oldapp"));
        assert!(sup.detail.contains("only copy"));
        assert!(sup
            .coverage
            .as_deref()
            .unwrap()
            .contains("disconnected drive"));
        assert_eq!(sup.meta["bundle_id"], "com.example.oldapp");
        assert_eq!(sup.meta["location"], "Application Support");
        assert_eq!(sup.meta["group"], "Orphaned app data");
        assert_eq!(sup.meta["may_hold_user_data"], true);
        assert!(sup.meta["last_changed"].as_str().is_some());
        assert!(has_reveal(sup));
        let trash = sup
            .remedies
            .iter()
            .find(|r| matches!(r.command, RemedyCommand::Trash { .. }))
            .expect("expected Trash remedy");
        assert!(trash.destructive);
        assert!(trash.reclaims_bytes.unwrap_or(0) > 0);
        assert_eq!(
            trash.guard,
            Some(Guard::IdlePath {
                path: app_support,
                min_idle_secs: usage::ORPHAN_IDLE.as_secs(),
                bundle_id: Some("com.example.oldapp".into()),
            })
        );

        let cache = findings
            .iter()
            .find(|f| f.path.as_deref() == Some(caches.as_path()))
            .unwrap();
        assert_eq!(cache.severity, Severity::Reclaimable);
        assert_eq!(cache.meta["location"], "Caches");
        assert_eq!(cache.meta["may_hold_user_data"], false);
        assert!(!cache.detail.contains("only copy"));
        assert!(has_trash(cache));
        assert!(has_reveal(cache));
    }

    #[tokio::test]
    async fn cond1_name_only_folders_never_get_trash_and_only_50mb_plus_are_listed() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let small = tmp.path().join("Library/Application Support/SmallFolder");
        let big = tmp.path().join("Library/Application Support/BigFolder");
        std::fs::create_dir_all(&small).unwrap();
        std::fs::create_dir_all(&big).unwrap();

        let entries = vec![
            unattr_entry(
                small,
                "SmallFolder",
                EntryKind::AppSupport,
                10 * 1024 * 1024,
            ),
            unattr_entry(
                big.clone(),
                "BigFolder",
                EntryKind::AppSupport,
                NAME_ONLY_REVIEW_MIN_BYTES,
            ),
        ];

        let findings = detect(
            &entries,
            &InstalledContext::default(),
            &paths,
            Arc::new(MockCommandRunner::new()),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path.as_deref(), Some(big.as_path()));
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(!has_trash(&findings[0]));
        assert!(has_reveal(&findings[0]));
        assert!(findings[0].meta["bundle_id"].is_null());
        assert_eq!(findings[0].meta["may_hold_user_data"], true);
        assert!(findings[0].detail.contains("only copy"));
    }

    #[tokio::test]
    async fn cond1_group_container_prefixes_and_shared_vendor_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let gc = tmp.path().join("Library/Group Containers");
        let g1 = gc.join("group.com.sharedvendor.app");
        let g2 = gc.join("TEAM123456.com.sharedvendor.other");
        let g3 = gc.join("TEAM999999.group.com.orphanvendor.suite");
        for d in [&g1, &g2, &g3] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("state"), b"abc").unwrap();
        }

        let entries = vec![
            unattr_entry(
                g1,
                "group.com.sharedvendor.app",
                EntryKind::GroupContainer,
                4096,
            ),
            unattr_entry(
                g2,
                "TEAM123456.com.sharedvendor.other",
                EntryKind::GroupContainer,
                4096,
            ),
            unattr_entry(
                g3.clone(),
                "TEAM999999.group.com.orphanvendor.suite",
                EntryKind::GroupContainer,
                4096,
            ),
        ];

        let mut installed = InstalledContext::default();
        installed
            .app_bundle_ids
            .insert("com.sharedvendor.installedapp".into());

        let mock = lsof_ok(
            spotlight_empty(
                spotlight_ok(MockCommandRunner::new()),
                "com.orphanvendor.suite",
            ),
            "",
        );
        let findings = detect(
            &entries,
            &installed,
            &paths,
            Arc::new(mock),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path.as_deref(), Some(g3.as_path()));
        assert_eq!(findings[0].severity, Severity::Reclaimable);
        assert_eq!(findings[0].meta["bundle_id"], "com.orphanvendor.suite");
        let trash = findings[0]
            .remedies
            .iter()
            .find(|r| matches!(r.command, RemedyCommand::Trash { .. }))
            .unwrap();
        assert_eq!(
            trash.guard,
            Some(Guard::IdlePath {
                path: g3,
                min_idle_secs: usage::ORPHAN_IDLE.as_secs(),
                bundle_id: Some("com.orphanvendor.suite".into()),
            })
        );
    }

    #[tokio::test]
    async fn cond2_helper_and_parent_identifiers_block_orphan() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let caches = tmp.path().join("Library/Caches");
        // Helper of installed app `com.example.installed`
        let helper = caches.join("com.example.installed.helper");
        // Parent of installed app `com.example.suite.desktop`
        let parent_of_installed = caches.join("com.example.suite");
        // Helper whose parent `com.example.spot` is found in Spotlight
        let spotlight_parent = caches.join("com.example.spot.helper.agent");
        // Unrelated sibling `com.example.installed2` must NOT be blocked by dotted-prefix
        let unrelated = caches.join("com.example.installed2");
        for d in [&helper, &parent_of_installed, &spotlight_parent, &unrelated] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("f"), b"x").unwrap();
        }

        let entries = vec![
            unattr_entry(
                helper,
                "com.example.installed.helper",
                EntryKind::Cache,
                4096,
            ),
            unattr_entry(
                parent_of_installed,
                "com.example.suite",
                EntryKind::Cache,
                4096,
            ),
            unattr_entry(
                spotlight_parent,
                "com.example.spot.helper.agent",
                EntryKind::Cache,
                4096,
            ),
            unattr_entry(
                unrelated.clone(),
                "com.example.installed2",
                EntryKind::Cache,
                4096,
            ),
        ];

        let mut installed = InstalledContext::default();
        installed
            .app_bundle_ids
            .insert("com.example.installed".into());
        installed
            .app_bundle_ids
            .insert("com.example.suite.desktop".into());

        // Spotlight knows `com.example.spot` (3-component parent) but not the
        // 4/5-component helper ids or `com.example.installed2`.
        let mock = spotlight_ok(MockCommandRunner::new());
        let mock = spotlight_empty(mock, "com.example.spot.helper.agent");
        let mock = spotlight_empty(mock, "com.example.spot.helper");
        let mock = spotlight_hit(mock, "com.example.spot", "/Applications/Spot.app");
        let mock = spotlight_empty(mock, "com.example.installed2");
        let mock = lsof_ok(mock, "");

        let findings = detect(
            &entries,
            &installed,
            &paths,
            Arc::new(mock),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path.as_deref(), Some(unrelated.as_path()));
        assert!(has_trash(&findings[0]));
    }

    #[tokio::test]
    async fn cond2_spotlight_not_working_gives_review_only() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let dir = tmp.path().join("Library/Caches/com.example.unverified");
        std::fs::create_dir_all(&dir).unwrap();

        let entries = vec![unattr_entry(
            dir.clone(),
            "com.example.unverified",
            EntryKind::Cache,
            4096,
        )];

        // MockCommandRunner has no Finder hit -> spotlight_works() is false.
        let findings = detect(
            &entries,
            &InstalledContext::default(),
            &paths,
            Arc::new(MockCommandRunner::new()),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(!has_trash(&findings[0]));
        assert!(has_reveal(&findings[0]));
        assert!(findings[0]
            .coverage
            .as_deref()
            .unwrap()
            .contains("disconnected drive"));
    }

    #[tokio::test]
    async fn cond3_lsof_failure_gives_review_only() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let dir = tmp.path().join("Library/Caches/com.example.nolsof");
        std::fs::create_dir_all(&dir).unwrap();

        let entries = vec![unattr_entry(
            dir,
            "com.example.nolsof",
            EntryKind::Cache,
            4096,
        )];

        let mock = spotlight_empty(spotlight_ok(MockCommandRunner::new()), "com.example.nolsof");
        let findings = detect(
            &entries,
            &InstalledContext::default(),
            &paths,
            Arc::new(mock),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(!has_trash(&findings[0]));
        assert!(has_reveal(&findings[0]));
    }

    #[tokio::test]
    async fn cond3_in_use_and_recently_changed_and_unreadable_block_trash() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());

        // 1. In-use path
        let in_use_dir = tmp.path().join("Library/Caches/com.example.open");
        std::fs::create_dir_all(&in_use_dir).unwrap();
        let open_file = in_use_dir.join("active.lock");
        std::fs::write(&open_file, b"lock").unwrap();

        // 2. Unreadable macOS Container
        let container_dir = tmp.path().join("Library/Containers/com.example.locked");
        let locked_sub = container_dir.join("Data");
        std::fs::create_dir_all(&locked_sub).unwrap();
        std::fs::set_permissions(&locked_sub, std::fs::Permissions::from_mode(0o000)).unwrap();

        let entries = vec![
            unattr_entry(
                in_use_dir.clone(),
                "com.example.open",
                EntryKind::Cache,
                4096,
            ),
            unattr_entry(
                container_dir.clone(),
                "com.example.locked",
                EntryKind::Container,
                4096,
            ),
        ];

        let mock = spotlight_ok(MockCommandRunner::new());
        let mock = spotlight_empty(mock, "com.example.open");
        let mock = spotlight_empty(mock, "com.example.locked");
        let mock = lsof_ok(mock, &format!("p99\nf1\nn{}\n", open_file.display()));

        let findings = detect(
            &entries,
            &InstalledContext::default(),
            &paths,
            Arc::new(mock),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        std::fs::set_permissions(&locked_sub, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(findings.len(), 2);
        for f in &findings {
            assert_eq!(f.severity, Severity::Info);
            assert!(!has_trash(f), "expected no Trash for {:?}", f.path);
            assert!(has_reveal(f));
        }

        // 3. Recently changed blocks Trash when idle_threshold = ORPHAN_IDLE
        let fresh = tmp.path().join("Library/Caches/com.example.fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::write(fresh.join("recent"), b"now").unwrap();
        let mock2 = lsof_ok(
            spotlight_empty(spotlight_ok(MockCommandRunner::new()), "com.example.fresh"),
            "",
        );
        let fresh_findings = detect(
            &[unattr_entry(
                fresh,
                "com.example.fresh",
                EntryKind::Cache,
                4096,
            )],
            &InstalledContext::default(),
            &paths,
            Arc::new(mock2),
            &CancellationToken::new(),
            usage::ORPHAN_IDLE,
        )
        .await;
        assert_eq!(fresh_findings.len(), 1);
        assert_eq!(fresh_findings[0].severity, Severity::Info);
        assert!(!has_trash(&fresh_findings[0]));
        assert!(has_reveal(&fresh_findings[0]));
    }

    #[tokio::test]
    async fn cond5_apple_symlink_system_library_launchd_and_brew_block_trash() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());

        // Apple data (including group/systemgroup prefixes) -> omitted entirely
        let apple_dir = tmp.path().join("Library/Caches/com.apple.SomeDaemon");
        let apple_group = tmp
            .path()
            .join("Library/Group Containers/group.com.apple.SiriTTS");
        let apple_sysgroup = tmp
            .path()
            .join("Library/Preferences/systemgroup.com.apple.shared.plist");
        std::fs::create_dir_all(&apple_dir).unwrap();
        std::fs::create_dir_all(&apple_group).unwrap();
        std::fs::create_dir_all(apple_sysgroup.parent().unwrap()).unwrap();
        std::fs::write(&apple_sysgroup, b"x").unwrap();

        // Symlink -> review only
        let target = tmp.path().join("real-target");
        std::fs::create_dir_all(&target).unwrap();
        let link_path = tmp.path().join("Library/Caches/com.example.symlinked");
        std::os::unix::fs::symlink(&target, &link_path).unwrap();

        // Launchd label -> review only
        let launchd_dir = tmp.path().join("Library/Caches/com.example.mydaemon");
        std::fs::create_dir_all(&launchd_dir).unwrap();

        // Homebrew cask -> review only
        let cask_dir = tmp.path().join("Library/Caches/com.example.mycask");
        std::fs::create_dir_all(&cask_dir).unwrap();

        // Homebrew formula -> review only
        let formula_dir = tmp.path().join("Library/Caches/homebrew.mxcl.myformula");
        std::fs::create_dir_all(&formula_dir).unwrap();

        let entries = vec![
            unattr_entry(
                apple_dir,
                "com.apple.SomeDaemon",
                EntryKind::Cache,
                100 * 1024 * 1024,
            ),
            unattr_entry(
                apple_group,
                "group.com.apple.SiriTTS",
                EntryKind::GroupContainer,
                100 * 1024 * 1024,
            ),
            unattr_entry(
                apple_sysgroup,
                "systemgroup.com.apple.shared",
                EntryKind::Preferences,
                4096,
            ),
            unattr_entry(
                link_path.clone(),
                "com.example.symlinked",
                EntryKind::Cache,
                4096,
            ),
            unattr_entry(
                launchd_dir.clone(),
                "com.example.mydaemon",
                EntryKind::Cache,
                4096,
            ),
            unattr_entry(
                cask_dir.clone(),
                "com.example.mycask",
                EntryKind::Cache,
                4096,
            ),
            unattr_entry(
                formula_dir.clone(),
                "homebrew.mxcl.myformula",
                EntryKind::Cache,
                4096,
            ),
        ];

        let mut installed = InstalledContext::default();
        installed
            .launchd_labels
            .insert("com.example.mydaemon".into());
        installed.brew_casks.push("mycask".into());
        installed.brew_formulae.push("myformula".into());

        let findings = detect(
            &entries,
            &installed,
            &paths,
            Arc::new(MockCommandRunner::new()),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        // Apple entries are never emitted; symlink/launchd/cask/formula are
        // review-only with no Trash.
        assert_eq!(findings.len(), 4);
        for f in &findings {
            assert_eq!(f.severity, Severity::Info);
            assert!(!has_trash(f), "expected no Trash for {:?}", f.path);
            assert!(has_reveal(f));
        }

        // System-wide /Library path blocks Trash (exercised via injectable root
        // so the test stays inside its tempdir).
        let fake_sys_lib = tmp.path().join("SysLibrary");
        let sys_pref = fake_sys_lib.join("Preferences/com.example.syspref.plist");
        std::fs::create_dir_all(sys_pref.parent().unwrap()).unwrap();
        std::fs::write(&sys_pref, b"plist").unwrap();
        let sys_findings = detect_with_system_library(
            &[unattr_entry(
                sys_pref.clone(),
                "com.example.syspref",
                EntryKind::Preferences,
                4096,
            )],
            &InstalledContext::default(),
            &paths,
            &fake_sys_lib,
            Arc::new(MockCommandRunner::new()),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;
        assert_eq!(sys_findings.len(), 1);
        assert_eq!(sys_findings[0].severity, Severity::Info);
        assert!(!has_trash(&sys_findings[0]));
        assert!(has_reveal(&sys_findings[0]));
        assert!(sys_findings[0]
            .meta_str("review_reason")
            .unwrap()
            .contains("/Library"));

        // launchctl list label blocks Trash even when InstalledContext had no plist.
        let loaded_dir = tmp.path().join("Library/Caches/com.example.loadedsvc");
        std::fs::create_dir_all(&loaded_dir).unwrap();
        let mock_lc = MockCommandRunner::new().on(
            "launchctl",
            &["list"],
            "PID\tStatus\tLabel\n42\t0\tcom.example.loadedsvc\n",
        );
        let lc_findings = detect(
            &[unattr_entry(
                loaded_dir,
                "com.example.loadedsvc",
                EntryKind::Cache,
                4096,
            )],
            &InstalledContext::default(),
            &paths,
            Arc::new(mock_lc),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;
        assert_eq!(lc_findings.len(), 1);
        assert_eq!(lc_findings[0].severity, Severity::Info);
        assert!(!has_trash(&lc_findings[0]));
        assert!(has_reveal(&lc_findings[0]));
    }

    #[tokio::test]
    async fn hard_linked_data_is_excluded_from_reclaims_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let outside = tmp.path().join("elsewhere.bin");
        std::fs::write(&outside, vec![1u8; 65_536]).unwrap();

        let dir = tmp.path().join("Library/Caches/com.example.hardlinked");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::hard_link(&outside, dir.join("shared.bin")).unwrap();
        std::fs::write(dir.join("unique.bin"), vec![2u8; 16_384]).unwrap();

        let mock = lsof_ok(
            spotlight_empty(
                spotlight_ok(MockCommandRunner::new()),
                "com.example.hardlinked",
            ),
            "",
        );
        let findings = detect(
            &[unattr_entry(
                dir.clone(),
                "com.example.hardlinked",
                EntryKind::Cache,
                81_920,
            )],
            &InstalledContext::default(),
            &paths,
            Arc::new(mock),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        let trash = f
            .remedies
            .iter()
            .find(|r| matches!(r.command, RemedyCommand::Trash { .. }))
            .unwrap();
        let total = f.meta["total_bytes"].as_u64().unwrap();
        let reclaims = trash.reclaims_bytes.unwrap();
        assert_eq!(f.size_bytes, Some(reclaims));
        assert!(total > reclaims, "total={total} reclaims={reclaims}");
        assert!((16_384..65_536).contains(&reclaims), "reclaims={reclaims}");
    }

    #[test]
    fn collect_launchd_dir_keeps_installed_and_skips_missing_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("daemon-bin");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let agents = tmp.path().join("LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();

        let write_plist = |name: &str, label: &str, prog: &str| {
            let xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{label}</string>
  <key>Program</key><string>{prog}</string>
</dict></plist>"#
            );
            std::fs::write(agents.join(name), xml).unwrap();
        };
        write_plist("ok.plist", "com.example.installed", bin.to_str().unwrap());
        write_plist(
            "gone.plist",
            "com.example.missing",
            "/nonexistent/macaudit-test-binary",
        );

        let mut labels = HashSet::new();
        collect_launchd_dir(&agents, &mut labels);
        assert!(labels.contains("com.example.installed"));
        assert!(!labels.contains("com.example.missing"));
    }

    #[test]
    fn may_hold_user_data_excludes_only_regenerable_locations() {
        for regen in ["Caches", "Logs", "HTTPStorages", "Saved Application State"] {
            assert!(!may_hold_user_data(regen), "{regen}");
        }
        for data in [
            "Application Support",
            "Containers",
            "Group Containers",
            "Preferences",
            "WebKit",
            "Cookies",
            "Application Scripts",
            ".config",
            "Home dotdir",
        ] {
            assert!(may_hold_user_data(data), "{data}");
        }
    }

    #[test]
    fn classify_name_strips_extensions_and_group_prefixes() {
        assert_eq!(
            classify_name("com.example.app.plist", EntryKind::Preferences),
            NameKind::ThirdParty(ExtractedId {
                bundle_id: "com.example.app".into(),
                is_group: false,
            })
        );
        assert_eq!(
            classify_name("com.example.app.savedState", EntryKind::SavedState),
            NameKind::ThirdParty(ExtractedId {
                bundle_id: "com.example.app".into(),
                is_group: false,
            })
        );
        assert_eq!(
            classify_name("group.com.example.app", EntryKind::GroupContainer),
            NameKind::ThirdParty(ExtractedId {
                bundle_id: "com.example.app".into(),
                is_group: true,
            })
        );
        assert_eq!(
            classify_name("TEAM123456.com.example.app", EntryKind::GroupContainer),
            NameKind::ThirdParty(ExtractedId {
                bundle_id: "com.example.app".into(),
                is_group: true,
            })
        );
        assert_eq!(
            classify_name(
                "243LU875E5.groups.com.apple.podcasts",
                EntryKind::GroupContainer
            ),
            NameKind::Apple
        );
        assert_eq!(
            classify_name("group.com.apple.mail", EntryKind::Preferences),
            NameKind::Apple
        );
        assert_eq!(
            spotlight_lookup_ids("com.vendor.app.helper.daemon"),
            vec![
                "com.vendor.app.helper.daemon".to_string(),
                "com.vendor.app.helper".to_string(),
                "com.vendor.app".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn invalid_app_inventory_keeps_old_orphan_review_only_with_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let dir = tmp.path().join("Library/Caches/com.example.oldapp");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("data"), vec![1u8; 4096]).unwrap();

        let installed = InstalledContext {
            app_inventory_error: Some("system_profiler failed: boom".into()),
            ..InstalledContext::default()
        };
        let mock = lsof_ok(
            spotlight_empty(spotlight_ok(MockCommandRunner::new()), "com.example.oldapp"),
            "",
        );
        let findings = detect(
            &[unattr_entry(
                dir.clone(),
                "com.example.oldapp",
                EntryKind::Cache,
                4096,
            )],
            &installed,
            &paths,
            Arc::new(mock),
            &CancellationToken::new(),
            Duration::ZERO,
        )
        .await;

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(!has_trash(&findings[0]));
        assert!(has_reveal(&findings[0]));
        let reason = findings[0].meta_str("review_reason").unwrap();
        assert!(reason.contains("system_profiler failed"), "{reason}");
    }

    #[test]
    fn installed_apps_are_found_in_any_case_and_depth_or_reported_unreadable() {
        let tmp = tempfile::tempdir().unwrap();
        let app = |at: &str, id: &str| {
            let contents = tmp.path().join(at).join("Contents");
            std::fs::create_dir_all(&contents).unwrap();
            let mut info = plist::Dictionary::new();
            info.insert("CFBundleIdentifier".into(), id.into());
            plist::Value::Dictionary(info)
                .to_file_binary(contents.join("Info.plist"))
                .unwrap();
            contents.join("Info.plist")
        };
        app("Vendor/Suite/Deep.app", "com.example.deep");
        let upper = app("Upper.APP", "com.example.upper");
        let scan = || {
            let mut found = Vec::new();
            scan_app_roots(&[tmp.path().into()], &mut HashSet::new(), &mut found).map(|()| {
                let mut ids: Vec<String> = found.into_iter().map(|(id, _, _)| id).collect();
                ids.sort();
                ids
            })
        };
        assert_eq!(scan().unwrap(), ["com.example.deep", "com.example.upper"]);
        std::fs::write(upper, "garbage").unwrap();
        assert!(scan().unwrap_err().contains("Upper.APP"));
    }

    /// Reads the real machine: cleanup must not be refused everywhere because
    /// of one odd app.
    #[tokio::test]
    #[ignore = "reads this Mac's installed apps"]
    async fn real_app_inventory_can_be_captured() {
        let paths = Paths::from_home(std::env::var("HOME").unwrap());
        let started = std::time::Instant::now();
        let inventory = FreshAppInventory::capture(
            &paths,
            &crate::runner::RealCommandRunner,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        eprintln!(
            "{} apps, {:?}",
            inventory.installed.len(),
            started.elapsed()
        );
    }
}
