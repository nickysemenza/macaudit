//! Project version-pin discovery, manager default reading, and fail-closed
//! version/channel matching.
//!
//! Every project pin source lives in one table (`PIN_SOURCES`): its path
//! relative to the project, the runtimes it can affect, whether its version
//! ranges are restricted to searched projects, and its single reader. The Home
//! link walk (`pin_project`), searched-project scan, hidden/deep project scan,
//! and cleanup recheck all derive from `PIN_SOURCES`, so a pin file cannot be
//! wired into one path and forgotten in another. Any truncation, permission,
//! directory-listing, or parse error reports incompleteness for the affected
//! runtimes so incomplete evidence keeps the runtime copy.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::Paths;
use crate::inventory::DirectoryRef;
use crate::scan::global_tools::projects::SKIP_DIRS;
use crate::scan::global_tools::util;
use crate::scan::walk::DirTree;
use crate::scan::ScanCtx;

use super::discover::{normalize_runtime, ManagerEnv};

/// Which runtimes a pin source can affect (and therefore block on read/parse
/// errors).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AffectedRuntimes {
    /// Multi-tool config (`.tool-versions`, `mise.toml`, etc.) can pin any
    /// runtime.
    All,
    /// Only these canonical runtime names.
    Only(&'static [&'static str]),
}

/// Filename match inside a `PinSource`'s `subdir` (ASCII case-insensitive, to
/// match macOS default APFS behavior).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilePattern {
    Exact(&'static str),
    /// `prefix` + at least one character + `suffix`. When `prefix` is empty
    /// (e.g. `conf.d/*.toml`), leading dotfiles are ignored.
    Glob {
        prefix: &'static str,
        suffix: &'static str,
    },
}

impl FilePattern {
    pub(crate) fn matches(self, name: &[u8]) -> bool {
        match self {
            Self::Exact(want) => name.eq_ignore_ascii_case(want.as_bytes()),
            Self::Glob { prefix, suffix } => {
                if name.len() <= prefix.len() + suffix.len() {
                    return false;
                }
                if prefix.is_empty() && name.starts_with(b".") {
                    return false;
                }
                // Check suffix first so non-`.toml` names reject in ~1 byte compare.
                name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
                    && name[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
            }
        }
    }
}

/// Whether version-range fields inside a pin file count everywhere or only in
/// searched projects (avoiding thousands of `engines` ranges in caches/stores).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RangePolicy {
    /// Every pin in this file counts in searched, hidden, deep, and cleanup
    /// checks.
    Always,
    /// Exact pins (`volta`, `packageManager`) count everywhere; version ranges
    /// (`engines`, `devEngines`) count only in searched projects.
    RangesOnlyInSearchedProjects,
}

type PinReader = fn(
    source: &PinSource,
    project: &Path,
    path: &Path,
    include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
);

/// One row in the single source-of-truth table of project pin files.
pub(crate) struct PinSource {
    /// Human-readable relative path pattern from the project root.
    #[cfg_attr(not(test), allow(dead_code))]
    pub label: &'static str,
    /// Relative directory components beneath the project root (`&[]` = root).
    pub subdir: &'static [&'static str],
    /// Filename matcher inside `subdir`.
    pub pattern: FilePattern,
    /// Runtimes this file can pin (and block when unreadable or malformed).
    affects: AffectedRuntimes,
    /// Whether range-based fields are limited to searched projects.
    range_policy: RangePolicy,
    /// Single reader shared by searched projects, hidden/deep projects, and
    /// cleanup rechecks.
    read: PinReader,
}

const PACKAGE_JSON_RUNTIMES: &[&str] = &["node", "bun", "npm", "pnpm", "yarn", "deno"];

/// Single source of truth for project runtime pin files.
///
/// The Home walk (`pin_project`), searched-project scan, hidden/deep scan, and
/// cleanup recheck all derive from this table.
pub(crate) const PIN_SOURCES: &[PinSource] = &[
    // Single-runtime version files
    PinSource {
        label: ".nvmrc",
        subdir: &[],
        pattern: FilePattern::Exact(".nvmrc"),
        affects: AffectedRuntimes::Only(&["node"]),
        range_policy: RangePolicy::Always,
        read: read_nvmrc,
    },
    PinSource {
        label: ".node-version",
        subdir: &[],
        pattern: FilePattern::Exact(".node-version"),
        affects: AffectedRuntimes::Only(&["node"]),
        range_policy: RangePolicy::Always,
        read: read_single_version_file,
    },
    PinSource {
        label: ".python-version",
        subdir: &[],
        pattern: FilePattern::Exact(".python-version"),
        affects: AffectedRuntimes::Only(&["python"]),
        range_policy: RangePolicy::Always,
        read: read_multi_version_file,
    },
    PinSource {
        label: ".python-versions",
        subdir: &[],
        pattern: FilePattern::Exact(".python-versions"),
        affects: AffectedRuntimes::Only(&["python"]),
        range_policy: RangePolicy::Always,
        read: read_multi_version_file,
    },
    PinSource {
        label: ".ruby-version",
        subdir: &[],
        pattern: FilePattern::Exact(".ruby-version"),
        affects: AffectedRuntimes::Only(&["ruby"]),
        range_policy: RangePolicy::Always,
        read: read_single_version_file,
    },
    PinSource {
        label: ".bun-version",
        subdir: &[],
        pattern: FilePattern::Exact(".bun-version"),
        affects: AffectedRuntimes::Only(&["bun"]),
        range_policy: RangePolicy::Always,
        read: read_single_version_file,
    },
    PinSource {
        label: ".go-version",
        subdir: &[],
        pattern: FilePattern::Exact(".go-version"),
        affects: AffectedRuntimes::Only(&["go"]),
        range_policy: RangePolicy::Always,
        read: read_single_version_file,
    },
    PinSource {
        label: ".java-version",
        subdir: &[],
        pattern: FilePattern::Exact(".java-version"),
        affects: AffectedRuntimes::Only(&["java"]),
        range_policy: RangePolicy::Always,
        read: read_single_version_file,
    },
    // asdf / mise multi-tool file
    PinSource {
        label: ".tool-versions",
        subdir: &[],
        pattern: FilePattern::Exact(".tool-versions"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_tool_versions,
    },
    // mise TOML configs (base, local, environment overlays, and conf.d)
    PinSource {
        label: "mise.toml",
        subdir: &[],
        pattern: FilePattern::Exact("mise.toml"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".mise.toml",
        subdir: &[],
        pattern: FilePattern::Exact(".mise.toml"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: "mise.*.toml",
        subdir: &[],
        pattern: FilePattern::Glob {
            prefix: "mise.",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".mise.*.toml",
        subdir: &[],
        pattern: FilePattern::Glob {
            prefix: ".mise.",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".config/mise.toml",
        subdir: &[".config"],
        pattern: FilePattern::Exact("mise.toml"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".config/mise.*.toml",
        subdir: &[".config"],
        pattern: FilePattern::Glob {
            prefix: "mise.",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".config/mise/config.toml",
        subdir: &[".config", "mise"],
        pattern: FilePattern::Exact("config.toml"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".config/mise/config.*.toml",
        subdir: &[".config", "mise"],
        pattern: FilePattern::Glob {
            prefix: "config.",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".config/mise/conf.d/*.toml",
        subdir: &[".config", "mise", "conf.d"],
        pattern: FilePattern::Glob {
            prefix: "",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".mise/config.toml",
        subdir: &[".mise"],
        pattern: FilePattern::Exact("config.toml"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".mise/config.*.toml",
        subdir: &[".mise"],
        pattern: FilePattern::Glob {
            prefix: "config.",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: ".mise/conf.d/*.toml",
        subdir: &[".mise", "conf.d"],
        pattern: FilePattern::Glob {
            prefix: "",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: "mise/config.toml",
        subdir: &["mise"],
        pattern: FilePattern::Exact("config.toml"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: "mise/config.*.toml",
        subdir: &["mise"],
        pattern: FilePattern::Glob {
            prefix: "config.",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    PinSource {
        label: "mise/conf.d/*.toml",
        subdir: &["mise", "conf.d"],
        pattern: FilePattern::Glob {
            prefix: "",
            suffix: ".toml",
        },
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    },
    // rustup toolchain overrides
    PinSource {
        label: "rust-toolchain",
        subdir: &[],
        pattern: FilePattern::Exact("rust-toolchain"),
        affects: AffectedRuntimes::Only(&["rust"]),
        range_policy: RangePolicy::Always,
        read: read_rust_toolchain,
    },
    PinSource {
        label: "rust-toolchain.toml",
        subdir: &[],
        pattern: FilePattern::Exact("rust-toolchain.toml"),
        affects: AffectedRuntimes::Only(&["rust"]),
        range_policy: RangePolicy::Always,
        read: read_rust_toolchain_toml,
    },
    // Node / Bun / Volta / Corepack / fnm manifest
    PinSource {
        label: "package.json",
        subdir: &[],
        pattern: FilePattern::Exact("package.json"),
        affects: AffectedRuntimes::Only(PACKAGE_JSON_RUNTIMES),
        range_policy: RangePolicy::RangesOnlyInSearchedProjects,
        read: read_package_json,
    },
];

/// Whether a directory is inside the configured searched project roots (so
/// `RangePolicy::RangesOnlyInSearchedProjects` ranges count) or only reached
/// via the Home walk (hidden / deeper than `max_depth`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinScope {
    Searched,
    ExactOnly,
}

/// Discovered project pins, manager defaults, and any incompleteness errors
/// encountered while collecting them.
#[derive(Default, Debug)]
pub(crate) struct RuntimePins {
    /// Pins read from project directories (via `PIN_SOURCES`) and manager defaults.
    pins: Vec<ExtraPin>,
    /// Project directories examined for pins (stored in `Guard::UnusedRuntime`
    /// so cleanup can re-check them without a full Home walk).
    pub checked_projects: Vec<PathBuf>,
    /// `(affected_runtime_or_all, reason)` for truncation, unreadable files,
    /// or unparseable pin configs.
    incomplete: Vec<(Option<String>, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ExtraPin {
    project: PathBuf,
    source: PathBuf,
    runtime: String,
    declared_version: Option<String>,
}

/// A pin that matched (or could not be proven not to match) a runtime copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MatchedPin {
    pub project: PathBuf,
    pub source: PathBuf,
    pub spec: Option<String>,
}

impl MatchedPin {
    pub(crate) fn label(&self) -> String {
        let proj = self
            .project
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| self.project.display().to_string());
        match &self.spec {
            Some(s) => format!("{proj} ({s})"),
            None => proj,
        }
    }
}

/// The project that file `name` in `dir` pins a version for, if it matches any
/// entry in `PIN_SOURCES`. Names and subdirectories match ASCII
/// case-insensitively, with zero heap allocations for non-matching names.
pub(crate) fn pin_project(dir: &Path, name: &[u8]) -> Option<PathBuf> {
    let mut best_depth: Option<usize> = None;
    for source in PIN_SOURCES {
        if !source.pattern.matches(name) {
            continue;
        }
        if best_depth.is_some_and(|d| d >= source.subdir.len()) {
            continue;
        }
        if dir_ends_with_ci(dir, source.subdir) {
            best_depth = Some(source.subdir.len());
        }
    }
    best_depth.and_then(|depth| dir.ancestors().nth(depth).map(Path::to_path_buf))
}

fn dir_ends_with_ci(dir: &Path, subdir: &[&str]) -> bool {
    if subdir.is_empty() {
        return true;
    }
    let mut comps = dir.components();
    for want in subdir.iter().rev() {
        let Some(Component::Normal(c)) = comps.next_back() else {
            return false;
        };
        if !c.as_bytes().eq_ignore_ascii_case(want.as_bytes()) {
            return false;
        }
    }
    true
}

fn report_incomplete(
    affects: AffectedRuntimes,
    reason: String,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    match affects {
        AffectedRuntimes::All => incomplete.push((None, reason)),
        AffectedRuntimes::Only(runtimes) => {
            for rt in runtimes {
                incomplete.push((Some((*rt).to_string()), reason.clone()));
            }
        }
    }
}

fn report_incomplete_for_subdir(
    subdir: &[&str],
    reason: String,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let mut any_all = false;
    let mut specific: BTreeSet<&'static str> = BTreeSet::new();
    for source in PIN_SOURCES {
        if source.subdir.len() >= subdir.len()
            && source.subdir[..subdir.len()]
                .iter()
                .zip(subdir)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            match source.affects {
                AffectedRuntimes::All => any_all = true,
                AffectedRuntimes::Only(rts) => specific.extend(rts.iter().copied()),
            }
        }
    }
    if any_all {
        incomplete.push((None, reason));
    } else {
        for rt in specific {
            incomplete.push((Some(rt.to_string()), reason.clone()));
        }
    }
}

/// Discover project version pins and manager defaults without starting a
/// second full-disk walk when `fs_trees` already covers a configured root.
pub(crate) async fn discover_project_pins(
    ctx: &ScanCtx,
    fs_trees: &[Arc<DirTree>],
    pin_dirs: Vec<PathBuf>,
    env: &ManagerEnv,
) -> RuntimePins {
    let roots: Vec<PathBuf> = if !ctx.config.tools.project_roots.is_empty() {
        ctx.config
            .tools
            .project_roots
            .iter()
            .map(|r| ctx.paths.expand(r))
            .collect()
    } else {
        ctx.paths.default_roots()
    };
    let paths = ctx.paths.clone();
    let env = env.clone();
    let max_depth = ctx.config.tools.project_max_depth;
    let budget = Duration::from_secs(ctx.config.tools.project_time_budget_secs);
    let trees: Vec<Arc<DirTree>> = fs_trees.to_vec();

    tokio::task::spawn_blocking(move || {
        let mut pins = build_pins(&roots, max_depth, budget, &trees, &pin_dirs);
        collect_manager_defaults(&paths, &env, &mut pins.pins, &mut pins.incomplete);
        pins.pins.sort();
        pins.pins.dedup();
        pins.incomplete.sort();
        pins.incomplete.dedup();
        pins
    })
    .await
    .unwrap_or_else(|e| {
        let mut pins = RuntimePins::default();
        pins.incomplete
            .push((None, format!("project pin check failed ({e})")));
        pins
    })
}

/// Rebuild manager defaults and re-examine recorded project directories for
/// cleanup preflight (no full Home walk).
pub(crate) fn collect_pins_for_cleanup(
    paths: &Paths,
    env: &ManagerEnv,
    checked_projects: &[PathBuf],
    configured_project_roots: &[String],
    max_depth: usize,
    budget: Duration,
) -> RuntimePins {
    let mut pins = RuntimePins::default();
    let mut dirs: BTreeSet<PathBuf> = checked_projects.iter().cloned().collect();

    let search_roots: Vec<PathBuf> = if !configured_project_roots.is_empty() {
        configured_project_roots
            .iter()
            .map(|r| paths.expand(r))
            .collect()
    } else {
        paths.default_roots()
    };

    // If explicit project_roots are configured, also re-walk them (typically a
    // small set of repo roots).
    if !configured_project_roots.is_empty() {
        let walked = walk_candidate_dirs(&search_roots, max_depth, budget, &mut pins.incomplete);
        dirs.extend(walked);
    }

    let started = Instant::now();
    let dir_vec: Vec<PathBuf> = dirs.into_iter().collect();
    for dir in &dir_vec {
        if budget.is_zero() || started.elapsed() > budget {
            pins.incomplete
                .push((None, "project pin recheck exceeded time budget".into()));
            break;
        }
        let scope = if is_within_searched_roots(dir, &search_roots, max_depth) {
            PinScope::Searched
        } else {
            PinScope::ExactOnly
        };
        collect_project_pins(dir, scope, &mut pins.pins, &mut pins.incomplete);
    }
    collect_manager_defaults(paths, env, &mut pins.pins, &mut pins.incomplete);

    pins.checked_projects = dir_vec;
    pins.pins.sort();
    pins.pins.dedup();
    pins.incomplete.sort();
    pins.incomplete.dedup();
    pins
}

fn build_pins(
    roots: &[PathBuf],
    max_depth: usize,
    budget: Duration,
    fs_trees: &[Arc<DirTree>],
    pin_dirs: &[PathBuf],
) -> RuntimePins {
    let mut tree_candidates: Vec<PathBuf> = Vec::new();
    let mut fallback_roots: Vec<PathBuf> = Vec::new();
    let mut incomplete: Vec<(Option<String>, String)> = Vec::new();

    for root in roots {
        if let Some(dirs) = sweep_tree_dirs(fs_trees, root, max_depth) {
            tree_candidates.extend(dirs);
        } else {
            fallback_roots.push(root.clone());
        }
    }

    let mut fallback_candidates = Vec::new();
    if !fallback_roots.is_empty() {
        fallback_candidates =
            walk_candidate_dirs(&fallback_roots, max_depth, budget, &mut incomplete);
    }

    let mut all_candidates: BTreeSet<PathBuf> = BTreeSet::new();
    all_candidates.extend(tree_candidates);
    all_candidates.extend(fallback_candidates);

    let mut pins = Vec::new();
    let mut checked_projects = BTreeSet::new();
    let started = Instant::now();
    for dir in &all_candidates {
        if budget.is_zero() || started.elapsed() > budget {
            incomplete.push((None, "direct project pin scan exceeded time budget".into()));
            break;
        }
        let outcome = collect_project_pins(dir, PinScope::Searched, &mut pins, &mut incomplete);
        if outcome.saw_any_source || outcome.had_pin_or_error {
            checked_projects.insert(dir.clone());
        }
    }
    // Folders the project search does not reach: hidden, or nested too deep.
    // `RangePolicy::RangesOnlyInSearchedProjects` ranges are left out; exact
    // pins count everywhere.
    for dir in pin_dirs {
        if all_candidates.contains(dir) {
            continue;
        }
        if budget.is_zero() || started.elapsed() > budget {
            incomplete.push((None, "direct project pin scan exceeded time budget".into()));
            break;
        }
        let outcome = collect_project_pins(dir, PinScope::ExactOnly, &mut pins, &mut incomplete);
        if outcome.saw_always_source || outcome.had_pin_or_error {
            checked_projects.insert(dir.clone());
        }
    }

    pins.sort();
    pins.dedup();

    RuntimePins {
        pins,
        checked_projects: checked_projects.into_iter().collect(),
        incomplete,
    }
}

#[derive(Default)]
struct ProjectScanOutcome {
    saw_any_source: bool,
    saw_always_source: bool,
    had_pin_or_error: bool,
}

/// Read every matching `PIN_SOURCES` entry in `project` by listing `project`
/// once and descending only into subdirectories referenced by `PIN_SOURCES`
/// that actually exist in `project`.
fn collect_project_pins(
    project: &Path,
    scope: PinScope,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) -> ProjectScanOutcome {
    let mut outcome = ProjectScanOutcome::default();
    let mut subdir: Vec<&'static str> = Vec::new();
    collect_project_subdir(
        project,
        project,
        &mut subdir,
        scope,
        out,
        incomplete,
        &mut outcome,
    );
    outcome
}

fn collect_project_subdir(
    project: &Path,
    current_dir: &Path,
    subdir: &mut Vec<&'static str>,
    scope: PinScope,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
    outcome: &mut ProjectScanOutcome,
) {
    let rd = match std::fs::read_dir(current_dir) {
        Ok(rd) => rd,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return,
        Err(e) => {
            outcome.had_pin_or_error = true;
            report_incomplete_for_subdir(
                subdir,
                format!("could not read {} ({e})", current_dir.display()),
                incomplete,
            );
            return;
        }
    };

    // Unique next subdir components referenced by any `PIN_SOURCES` entry
    // strictly deeper than `subdir`.
    let mut next_children: Vec<&'static str> = Vec::new();
    for source in PIN_SOURCES {
        if source.subdir.len() > subdir.len() && source.subdir[..subdir.len()] == subdir[..] {
            let next = source.subdir[subdir.len()];
            if !next_children.contains(&next) {
                next_children.push(next);
            }
        }
    }

    let mut entries: Vec<(Vec<u8>, PathBuf, Option<std::fs::FileType>)> = Vec::new();
    for item in rd {
        match item {
            Ok(entry) => {
                let name = entry.file_name();
                let name_bytes = name.as_bytes();
                let matches_source = PIN_SOURCES
                    .iter()
                    .any(|s| s.subdir == subdir.as_slice() && s.pattern.matches(name_bytes));
                let matches_child = next_children
                    .iter()
                    .any(|c| name_bytes.eq_ignore_ascii_case(c.as_bytes()));
                if matches_source || matches_child {
                    entries.push((name_bytes.to_vec(), entry.path(), entry.file_type().ok()));
                }
            }
            Err(e) => {
                outcome.had_pin_or_error = true;
                report_incomplete_for_subdir(
                    subdir,
                    format!("could not read entry in {} ({e})", current_dir.display()),
                    incomplete,
                );
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path, ft) in &entries {
        for source in PIN_SOURCES {
            if source.subdir != subdir.as_slice() || !source.pattern.matches(name) {
                continue;
            }
            outcome.saw_any_source = true;
            if source.range_policy == RangePolicy::Always {
                outcome.saw_always_source = true;
            }
            let include_ranges = match source.range_policy {
                RangePolicy::Always => true,
                RangePolicy::RangesOnlyInSearchedProjects => scope == PinScope::Searched,
            };
            let before_pins = out.len();
            let before_err = incomplete.len();
            (source.read)(source, project, path, include_ranges, out, incomplete);
            if out.len() > before_pins || incomplete.len() > before_err {
                outcome.had_pin_or_error = true;
            }
        }

        if let Some(&child_comp) = next_children
            .iter()
            .find(|c| name.eq_ignore_ascii_case(c.as_bytes()))
        {
            if ft.is_some_and(|t| t.is_file()) {
                continue;
            }
            subdir.push(child_comp);
            collect_project_subdir(project, path, subdir, scope, out, incomplete, outcome);
            subdir.pop();
        }
    }
}

fn is_within_searched_roots(dir: &Path, roots: &[PathBuf], max_depth: usize) -> bool {
    let real_dir = util::real_path(dir).ok();
    for root in roots {
        let real_root = util::real_path(root).ok();
        let rel = dir.strip_prefix(root).ok().or_else(|| {
            real_dir
                .as_deref()
                .zip(real_root.as_deref())
                .and_then(|(d, r)| d.strip_prefix(r).ok())
        });
        let Some(rel) = rel else { continue };
        let mut depth = 0usize;
        let mut ok = true;
        for comp in rel.components() {
            match comp {
                Component::Normal(name) => {
                    depth += 1;
                    let s = name.to_string_lossy();
                    if depth > max_depth || s.starts_with('.') || SKIP_DIRS.contains(&s.as_ref()) {
                        ok = false;
                        break;
                    }
                }
                Component::CurDir => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return true;
        }
    }
    false
}

/// Walk `roots` up to `max_depth` (skipping dotfiles and `SKIP_DIRS`) when no
/// `DirTree` covered them, collecting every candidate directory.
fn walk_candidate_dirs(
    roots: &[PathBuf],
    max_depth: usize,
    budget: Duration,
    incomplete: &mut Vec<(Option<String>, String)>,
) -> Vec<PathBuf> {
    let start = Instant::now();
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = roots
        .iter()
        .filter(|r| r.is_dir())
        .map(|r| (r.clone(), 0))
        .collect();
    while let Some((dir, depth)) = stack.pop() {
        if budget.is_zero() || start.elapsed() > budget {
            incomplete.push((None, "project directory walk exceeded time budget".into()));
            break;
        }
        out.push(dir.clone());
        if depth >= max_depth {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => {
                incomplete.push((None, format!("could not list directory {}", dir.display())));
                continue;
            }
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let n = name.to_string_lossy();
            if n.starts_with('.') || SKIP_DIRS.contains(&n.as_ref()) {
                continue;
            }
            let path = entry.path();
            if std::fs::symlink_metadata(&path)
                .ok()
                .is_some_and(|m| m.file_type().is_dir())
            {
                children.push(path);
            }
        }
        children.sort();
        for child in children {
            stack.push((child, depth + 1));
        }
    }
    out
}

/// Collect non-hidden, non-`SKIP_DIRS` directories under `root` up to
/// `max_depth` from an already-completed `DirTree`, avoiding disk traversal.
fn sweep_tree_dirs(trees: &[Arc<DirTree>], root: &Path, max_depth: usize) -> Option<Vec<PathBuf>> {
    let canonical_root = std::fs::canonicalize(root).ok();
    for tree in trees {
        if tree.was_cut_short() {
            continue;
        }
        let start = find_node(tree, root)
            .or_else(|| canonical_root.as_deref().and_then(|c| find_node(tree, c)));
        let Some((base_path, start_node)) = start else {
            continue;
        };
        let mut out = Vec::new();
        let mut stack: Vec<(PathBuf, DirectoryRef<'_>, usize)> = vec![(base_path, start_node, 0)];
        while let Some((path, node, depth)) = stack.pop() {
            out.push(path.clone());
            if depth >= max_depth {
                continue;
            }
            for child in node.children() {
                let name = child.name();
                let n = name.as_ref();
                if n.starts_with('.') || SKIP_DIRS.contains(&n) {
                    continue;
                }
                stack.push((path.join(n), child, depth + 1));
            }
        }
        return Some(out);
    }
    None
}

fn find_node<'a>(tree: &'a DirTree, target: &Path) -> Option<(PathBuf, DirectoryRef<'a>)> {
    let node = tree.node.find(&tree.root, target)?;
    Some((target.to_path_buf(), node))
}

/// Read a file if present; returns `Ok(None)` on `NotFound`, `Err(msg)` on any
/// other I/O error (permission denied, non-UTF-8, FIFO, etc.).
fn read_optional_file(path: &Path) -> Result<Option<String>, String> {
    match util::read_regular_text(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(format!("could not read {} ({e})", path.display())),
    }
}

/// Versions the managers themselves select. A lazily loaded manager (common
/// for nvm) is in no shell's `PATH` until first use, so probes miss it.
fn collect_manager_defaults(
    paths: &Paths,
    env: &ManagerEnv,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let home = &paths.home;
    let default_proj = Path::new("manager default");
    let mut add = |source: PathBuf, runtime: &str, version: Option<String>| {
        out.push(ExtraPin {
            project: default_proj.to_path_buf(),
            source,
            runtime: runtime.into(),
            declared_version: version,
        });
    };

    // nvm default alias (including chained aliases under ~/.nvm/alias/<name>).
    let nvm_default = home.join(".nvm/alias/default");
    match read_optional_file(&nvm_default) {
        Ok(Some(text)) => {
            let mut cur = text.trim().to_string();
            for _ in 0..6 {
                if cur.is_empty() {
                    break;
                }
                add(nvm_default.clone(), "node", Some(cur.clone()));
                // Follow simple named alias files inside ~/.nvm/alias/
                if !cur.contains('/') && !cur.contains("..") {
                    let next_path = home.join(".nvm/alias").join(&cur);
                    match read_optional_file(&next_path) {
                        Ok(Some(next)) => {
                            let next = next.trim().to_string();
                            if next == cur || next.is_empty() {
                                break;
                            }
                            cur = next;
                        }
                        Ok(None) => break,
                        Err(err) => {
                            incomplete.push((Some("node".into()), err));
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
        }
        Ok(None) => {}
        Err(err) => incomplete.push((Some("node".into()), err)),
    }

    // pyenv global version(s)
    let pyenv_ver = home.join(".pyenv/version");
    match read_optional_file(&pyenv_ver) {
        Ok(Some(text)) => {
            for version in text.split_whitespace() {
                if !version.starts_with('#') {
                    add(pyenv_ver.clone(), "python", Some(version.into()));
                }
            }
        }
        Ok(None) => {}
        Err(err) => incomplete.push((Some("python".into()), err)),
    }

    // Volta user platform default (~/.volta/tools/user/platform.json)
    let volta_platform = home.join(".volta/tools/user/platform.json");
    match read_optional_file(&volta_platform) {
        Ok(Some(text)) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(val) => {
                if let Some(node_val) = val.get("node") {
                    let ver = node_val
                        .as_str()
                        .or_else(|| node_val.get("runtime").and_then(|r| r.as_str()));
                    if let Some(v) = ver.map(str::trim).filter(|s| !s.is_empty()) {
                        add(volta_platform.clone(), "node", Some(v.to_string()));
                    } else if !node_val.is_null() {
                        incomplete.push((
                            Some("node".into()),
                            format!(
                                "could not parse node version in {}",
                                volta_platform.display()
                            ),
                        ));
                    }
                }
            }
            Err(e) => incomplete.push((
                Some("node".into()),
                format!("could not parse {} ({e})", volta_platform.display()),
            )),
        },
        Ok(None) => {}
        Err(err) => incomplete.push((Some("node".into()), err)),
    }

    // uv global Python pin (`uv python pin --global` -> $XDG_CONFIG_HOME/uv/.python-version)
    let uv_global = env
        .xdg_config_home
        .as_deref()
        .map(|d| expand_path(d, paths).join("uv/.python-version"))
        .unwrap_or_else(|| home.join(".config/uv/.python-version"));
    let uv_source = &PinSource {
        label: ".python-version",
        subdir: &[],
        pattern: FilePattern::Exact(".python-version"),
        affects: AffectedRuntimes::Only(&["python"]),
        range_policy: RangePolicy::Always,
        read: read_multi_version_file,
    };
    read_multi_version_file(uv_source, default_proj, &uv_global, true, out, incomplete);

    // asdf / mise global ~/.tool-versions
    let home_tv = home.join(".tool-versions");
    let tv_source = &PinSource {
        label: ".tool-versions",
        subdir: &[],
        pattern: FilePattern::Exact(".tool-versions"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_tool_versions,
    };
    read_tool_versions(tv_source, default_proj, &home_tv, true, out, incomplete);

    // mise global config files (honoring MISE_GLOBAL_CONFIG_FILE / MISE_CONFIG_DIR /
    // XDG_CONFIG_HOME), including config.local.toml, config.override.toml,
    // config.<env>.toml, and conf.d/*.toml.
    let mise_source = &PinSource {
        label: "config.toml",
        subdir: &[],
        pattern: FilePattern::Exact("config.toml"),
        affects: AffectedRuntimes::All,
        range_policy: RangePolicy::Always,
        read: read_mise_toml,
    };
    if env.mise_global_config_file.is_some() {
        for source in env.mise_global_config_files(paths) {
            read_mise_toml(mise_source, default_proj, &source, true, out, incomplete);
        }
    } else {
        let cfg_dir = env
            .mise_config_dir
            .as_deref()
            .map(|d| expand_path(d, paths))
            .or_else(|| {
                env.xdg_config_home
                    .as_deref()
                    .map(|d| expand_path(d, paths).join("mise"))
            })
            .unwrap_or_else(|| paths.expand("~/.config/mise"));
        let mut subdir = vec![".config", "mise"];
        let mut outcome = ProjectScanOutcome::default();
        collect_project_subdir(
            default_proj,
            &cfg_dir,
            &mut subdir,
            PinScope::Searched,
            out,
            incomplete,
            &mut outcome,
        );
    }
}

fn expand_path(path: &Path, paths: &Paths) -> PathBuf {
    path.to_str()
        .map(|s| paths.expand(s))
        .unwrap_or_else(|| path.to_path_buf())
}

// ---------------------------------------------------------------------------
// Single readers referenced by `PIN_SOURCES`
// ---------------------------------------------------------------------------

fn single_affected_runtime(source: &PinSource) -> &'static str {
    match source.affects {
        AffectedRuntimes::Only([rt]) => rt,
        _ => unreachable!("single-runtime reader must declare exactly one affected runtime"),
    }
}

/// Reader for `.nvmrc`: a single bare version/alias (optional `#` comments and
/// blank lines). Any empty, multi-line, whitespace-containing, or `key=value`
/// content reports incompleteness for `node`.
fn read_nvmrc(
    source: &PinSource,
    project: &Path,
    path: &Path,
    _include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or(l).trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 || lines[0].contains(char::is_whitespace) || lines[0].contains('=') {
        report_incomplete(
            source.affects,
            format!("could not parse {}", path.display()),
            incomplete,
        );
        return;
    }
    out.push(ExtraPin {
        project: project.to_path_buf(),
        source: path.to_path_buf(),
        runtime: single_affected_runtime(source).into(),
        declared_version: Some(lines[0].to_string()),
    });
}

/// Reader for single-version files (`.node-version`, `.ruby-version`,
/// `.bun-version`, `.go-version`, `.java-version`).
fn read_single_version_file(
    source: &PinSource,
    project: &Path,
    path: &Path,
    _include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or(l).trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 || lines[0].contains(char::is_whitespace) {
        report_incomplete(
            source.affects,
            format!("could not parse {}", path.display()),
            incomplete,
        );
        return;
    }
    out.push(ExtraPin {
        project: project.to_path_buf(),
        source: path.to_path_buf(),
        runtime: single_affected_runtime(source).into(),
        declared_version: Some(lines[0].to_string()),
    });
}

/// Reader for multi-version files (`.python-version`, `.python-versions`),
/// accepting newline- or space-separated versions with `#` comments.
fn read_multi_version_file(
    source: &PinSource,
    project: &Path,
    path: &Path,
    _include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    let runtime = single_affected_runtime(source);
    let mut found = 0usize;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or(line).trim();
        for token in line.split_whitespace() {
            found += 1;
            out.push(ExtraPin {
                project: project.to_path_buf(),
                source: path.to_path_buf(),
                runtime: runtime.into(),
                declared_version: Some(token.to_string()),
            });
        }
    }
    if found == 0 {
        report_incomplete(
            source.affects,
            format!("{} does not specify a version", path.display()),
            incomplete,
        );
    }
}

/// Reader for asdf/mise `.tool-versions` (preserves every version on each
/// line; reports incompleteness if a non-comment line names a tool with no
/// version).
fn read_tool_versions(
    source: &PinSource,
    project: &Path,
    path: &Path,
    _include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or(line).trim();
        let mut it = line.split_whitespace();
        let Some(tool) = it.next() else { continue };
        let (runtime, _) = normalize_runtime(tool);
        let mut saw_ver = false;
        for ver in it {
            saw_ver = true;
            out.push(ExtraPin {
                project: project.to_path_buf(),
                source: path.to_path_buf(),
                runtime: runtime.clone(),
                declared_version: Some(ver.to_string()),
            });
        }
        if !saw_ver {
            report_incomplete(
                source.affects,
                format!("could not parse `{line}` in {}", path.display()),
                incomplete,
            );
        }
    }
}

/// Reader for mise TOML configuration files (`mise.toml`, `.mise.toml`,
/// `mise.*.toml`, `config*.toml`, `conf.d/*.toml`).
fn read_mise_toml(
    source: &PinSource,
    project: &Path,
    path: &Path,
    _include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    let table = match toml::from_str::<toml::Table>(&text) {
        Ok(v) => v,
        Err(e) => {
            report_incomplete(
                source.affects,
                format!("could not parse {} ({e})", path.display()),
                incomplete,
            );
            return;
        }
    };
    let Some(tools_val) = table.get("tools") else {
        return;
    };
    let Some(tools) = tools_val.as_table() else {
        report_incomplete(
            source.affects,
            format!("`tools` in {} is not a table", path.display()),
            incomplete,
        );
        return;
    };
    for (tool, spec) in tools {
        let stripped = tool.strip_prefix("core:").unwrap_or(tool);
        let (runtime, _) = normalize_runtime(&stripped.replace([':', '/'], "-"));
        let items = match spec {
            toml::Value::Array(arr) => {
                if arr.is_empty() {
                    incomplete.push((
                        Some(runtime),
                        format!("empty tool list for `{tool}` in {}", path.display()),
                    ));
                    continue;
                }
                arr.clone()
            }
            one => vec![one.clone()],
        };
        for item in items {
            let ver = item
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    item.get("version")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .or_else(|| {
                    item.get("version")
                        .and_then(|v| v.as_integer())
                        .map(|n| n.to_string())
                })
                .or_else(|| item.as_integer().map(|n| n.to_string()));
            out.push(ExtraPin {
                project: project.to_path_buf(),
                source: path.to_path_buf(),
                runtime: runtime.clone(),
                declared_version: ver,
            });
        }
    }
}

/// The rustup toolchain folder a `path = "..."` pin points at, or `None` when
/// it points somewhere rustup does not manage.
fn toolchain_at(path: &Path) -> Result<Option<String>, String> {
    let real = util::real_path(path)
        .map_err(|e| format!("could not resolve toolchain path {} ({e})", path.display()))?;
    let mut parts = real.components().map(|c| c.as_os_str().to_string_lossy());
    Ok(parts
        .find(|c| c == "toolchains")
        .and_then(|_| parts.next())
        .map(|c| c.into_owned()))
}

fn parse_rust_toolchain_toml_text(
    source: &PinSource,
    project: &Path,
    path: &Path,
    text: &str,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let table = match toml::from_str::<toml::Table>(text) {
        Ok(v) => v,
        Err(e) => {
            report_incomplete(
                source.affects,
                format!("could not parse {} ({e})", path.display()),
                incomplete,
            );
            return;
        }
    };
    let tc = table.get("toolchain").and_then(|t| t.as_table());
    if let Some(ch_val) = tc.and_then(|t| t.get("channel")) {
        match ch_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(ch) => out.push(ExtraPin {
                project: project.to_path_buf(),
                source: path.to_path_buf(),
                runtime: "rust".into(),
                declared_version: Some(ch.to_string()),
            }),
            None => report_incomplete(
                source.affects,
                format!("invalid toolchain channel in {}", path.display()),
                incomplete,
            ),
        }
    } else if let Some(path_val) = tc.and_then(|t| t.get("path")) {
        match path_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(at) => match toolchain_at(&project.join(at)) {
                Ok(Some(name)) => out.push(ExtraPin {
                    project: project.to_path_buf(),
                    source: path.to_path_buf(),
                    runtime: "rust".into(),
                    declared_version: Some(name),
                }),
                Ok(None) => {}
                Err(err) => report_incomplete(source.affects, err, incomplete),
            },
            None => report_incomplete(
                source.affects,
                format!("invalid toolchain path in {}", path.display()),
                incomplete,
            ),
        }
    } else {
        report_incomplete(
            source.affects,
            format!("{} did not specify a toolchain channel", path.display()),
            incomplete,
        );
    }
}

/// Reader for `rust-toolchain.toml` (TOML only).
fn read_rust_toolchain_toml(
    source: &PinSource,
    project: &Path,
    path: &Path,
    _include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    parse_rust_toolchain_toml_text(source, project, path, &text, out, incomplete);
}

/// Reader for legacy extensionless `rust-toolchain` (plain single-line channel
/// OR TOML, including commented TOML).
fn read_rust_toolchain(
    source: &PinSource,
    project: &Path,
    path: &Path,
    _include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        report_incomplete(
            source.affects,
            format!("{} does not specify a toolchain channel", path.display()),
            incomplete,
        );
        return;
    }
    // Like rustup: a lone line is a channel, anything longer TOML.
    if trimmed.starts_with('[') || trimmed.lines().count() > 1 {
        parse_rust_toolchain_toml_text(source, project, path, &text, out, incomplete);
    } else if trimmed.starts_with('#')
        || trimmed.contains(char::is_whitespace)
        || trimmed.contains('=')
    {
        report_incomplete(
            source.affects,
            format!("could not parse {}", path.display()),
            incomplete,
        );
    } else {
        out.push(ExtraPin {
            project: project.to_path_buf(),
            source: path.to_path_buf(),
            runtime: "rust".into(),
            declared_version: Some(trimmed.to_string()),
        });
    }
}

/// Single reader for `package.json`: exact pins (`volta`, `packageManager`)
/// count everywhere; range sections (`engines`, `devEngines`) count only when
/// `include_ranges` is true (searched projects).
fn read_package_json(
    source: &PinSource,
    project: &Path,
    path: &Path,
    include_ranges: bool,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(err) => {
            report_incomplete(source.affects, err, incomplete);
            return;
        }
    };
    parse_package_json_pins(
        source,
        project,
        path,
        &text,
        include_ranges,
        0,
        out,
        incomplete,
    );
}

#[allow(clippy::too_many_arguments)]
fn parse_package_json_pins(
    source_spec: &PinSource,
    project: &Path,
    source: &Path,
    text: &str,
    include_ranges: bool,
    depth: usize,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let val = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(v) => v,
        Err(e) => {
            report_incomplete(
                source_spec.affects,
                format!("could not parse {} ({e})", source.display()),
                incomplete,
            );
            return;
        }
    };
    let Some(root) = val.as_object() else {
        report_incomplete(
            source_spec.affects,
            format!("{} is not a JSON object", source.display()),
            incomplete,
        );
        return;
    };

    // Exact: Volta project pins (`volta.{node,npm,pnpm,yarn}`, plus `volta.extends`).
    if let Some(volta_val) = root.get("volta").filter(|v| !v.is_null()) {
        if let Some(volta) = volta_val.as_object() {
            for (key, runtime) in [
                ("node", "node"),
                ("npm", "npm"),
                ("pnpm", "pnpm"),
                ("yarn", "yarn"),
            ] {
                if let Some(v) = volta.get(key).filter(|v| !v.is_null()) {
                    match v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        Some(ver) => out.push(ExtraPin {
                            project: project.to_path_buf(),
                            source: source.to_path_buf(),
                            runtime: runtime.into(),
                            declared_version: Some(ver.to_string()),
                        }),
                        None => incomplete.push((
                            Some(runtime.into()),
                            format!("could not parse volta.{key} in {}", source.display()),
                        )),
                    }
                }
            }
            if let Some(ext_val) = volta.get("extends").filter(|v| !v.is_null()) {
                match ext_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(extends) => {
                        if depth >= 4 {
                            incomplete.push((
                                Some("node".into()),
                                format!(
                                    "{} continues a long volta.extends chain",
                                    source.display()
                                ),
                            ));
                        } else {
                            let base_dir = source.parent().unwrap_or(project);
                            let target = base_dir.join(extends);
                            match read_optional_file(&target) {
                                Ok(Some(ext_text)) => {
                                    parse_package_json_pins(
                                        source_spec,
                                        project,
                                        &target,
                                        &ext_text,
                                        false,
                                        depth + 1,
                                        out,
                                        incomplete,
                                    );
                                }
                                Ok(None) => incomplete.push((
                                    Some("node".into()),
                                    format!("volta.extends target {} is missing", target.display()),
                                )),
                                Err(err) => incomplete.push((Some("node".into()), err)),
                            }
                        }
                    }
                    None => incomplete.push((
                        Some("node".into()),
                        format!("could not parse volta.extends in {}", source.display()),
                    )),
                }
            }
        } else {
            incomplete.push((
                Some("node".into()),
                format!("`volta` in {} is not an object", source.display()),
            ));
        }
    }

    // Exact: Corepack / Bun `packageManager` (e.g. `bun@1.1.20`, `pnpm@10.30.0+sha512...`).
    if let Some(pm_val) = root.get("packageManager").filter(|v| !v.is_null()) {
        match pm_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(pm) => {
                let (tool, ver) = match pm.split_once('@') {
                    Some((t, v)) => {
                        let v = v.split('+').next().unwrap_or(v).trim();
                        (t.trim(), (!v.is_empty()).then(|| v.to_string()))
                    }
                    None => (pm, None),
                };
                if tool.is_empty() || (pm.contains('@') && ver.is_none()) {
                    report_incomplete(
                        source_spec.affects,
                        format!("could not parse packageManager in {}", source.display()),
                        incomplete,
                    );
                } else {
                    let (runtime, _) = normalize_runtime(tool);
                    out.push(ExtraPin {
                        project: project.to_path_buf(),
                        source: source.to_path_buf(),
                        runtime,
                        declared_version: ver,
                    });
                }
            }
            None => report_incomplete(
                source_spec.affects,
                format!("could not parse packageManager in {}", source.display()),
                incomplete,
            ),
        }
    }

    if !include_ranges {
        return;
    }

    // Range (searched projects only): `engines`.
    if let Some(eng_val) = root.get("engines").filter(|v| !v.is_null()) {
        if let Some(engines) = eng_val.as_object() {
            for (k, v) in engines {
                if v.is_null() {
                    continue;
                }
                let Some(rt) = package_json_engine_runtime(k) else {
                    continue;
                };
                match v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(spec) => out.push(ExtraPin {
                        project: project.to_path_buf(),
                        source: source.to_path_buf(),
                        runtime: rt.into(),
                        declared_version: Some(spec.to_string()),
                    }),
                    None => incomplete.push((
                        Some(rt.into()),
                        format!("could not parse engines.{k} in {}", source.display()),
                    )),
                }
            }
        } else {
            report_incomplete(
                source_spec.affects,
                format!("`engines` in {} is not an object", source.display()),
                incomplete,
            );
        }
    }

    // Range (searched projects only): `devEngines.{runtime,packageManager}` (OpenJS / Corepack).
    if let Some(dev_val) = root.get("devEngines").filter(|v| !v.is_null()) {
        if let Some(dev) = dev_val.as_object() {
            for field in ["runtime", "packageManager"] {
                let Some(entry) = dev.get(field).filter(|v| !v.is_null()) else {
                    continue;
                };
                let items: Vec<&serde_json::Value> = match entry {
                    serde_json::Value::Array(arr) => arr.iter().collect(),
                    serde_json::Value::Object(_) => vec![entry],
                    _ => {
                        report_incomplete(
                            source_spec.affects,
                            format!("could not parse devEngines.{field} in {}", source.display()),
                            incomplete,
                        );
                        continue;
                    }
                };
                for item in items {
                    let Some(obj) = item.as_object() else {
                        report_incomplete(
                            source_spec.affects,
                            format!("could not parse devEngines.{field} in {}", source.display()),
                            incomplete,
                        );
                        continue;
                    };
                    let Some(name) = obj
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        report_incomplete(
                            source_spec.affects,
                            format!("devEngines.{field} missing name in {}", source.display()),
                            incomplete,
                        );
                        continue;
                    };
                    let (runtime, _) = normalize_runtime(name);
                    let ver = match obj.get("version") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(v) => match v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(s) => Some(s.to_string()),
                            None => {
                                incomplete.push((
                                    Some(runtime),
                                    format!(
                                        "could not parse devEngines.{field}.version in {}",
                                        source.display()
                                    ),
                                ));
                                continue;
                            }
                        },
                    };
                    out.push(ExtraPin {
                        project: project.to_path_buf(),
                        source: source.to_path_buf(),
                        runtime,
                        declared_version: ver,
                    });
                }
            }
        } else {
            report_incomplete(
                source_spec.affects,
                format!("`devEngines` in {} is not an object", source.display()),
                incomplete,
            );
        }
    }
}

fn package_json_engine_runtime(key: &str) -> Option<&'static str> {
    match key.to_ascii_lowercase().as_str() {
        "node" | "nodejs" => Some("node"),
        "bun" => Some("bun"),
        "npm" => Some("npm"),
        "pnpm" => Some("pnpm"),
        "yarn" => Some("yarn"),
        "deno" => Some("deno"),
        _ => None,
    }
}

impl RuntimePins {
    /// Any truncation, read error, or parse error that leaves pin coverage
    /// incomplete for `runtime`.
    pub(crate) fn incompleteness_for(&self, runtime: &str) -> Option<String> {
        let reasons: Vec<&str> = self
            .incomplete
            .iter()
            .filter(|(scope, _)| scope.is_none() || scope.as_deref() == Some(runtime))
            .map(|(_, msg)| msg.as_str())
            .collect();
        if reasons.is_empty() {
            None
        } else if reasons.len() <= 2 {
            Some(reasons.join("; "))
        } else {
            Some(format!(
                "{} (+{} more pin errors)",
                reasons[0],
                reasons.len() - 1
            ))
        }
    }

    pub(crate) fn matching(
        &self,
        runtime: &str,
        version: &str,
        aliases: &[String],
    ) -> Vec<MatchedPin> {
        let mut matched: Vec<MatchedPin> = Vec::new();

        for pin in &self.pins {
            if pin.runtime == runtime
                && pin_matches(runtime, version, aliases, pin.declared_version.as_deref())
            {
                matched.push(MatchedPin {
                    project: pin.project.clone(),
                    source: pin.source.clone(),
                    spec: pin.declared_version.clone(),
                });
            }
        }

        matched.sort_by(|a, b| {
            (&a.project, &a.source, &a.spec).cmp(&(&b.project, &b.source, &b.spec))
        });
        matched.dedup();
        matched
    }
}

/// Fail-closed pin match: returns `true` (pinned) UNLESS we can prove `pin`
/// does NOT match `installed_version` (or any of `aliases`).
pub(crate) fn pin_matches(
    runtime: &str,
    installed_version: &str,
    aliases: &[String],
    pin: Option<&str>,
) -> bool {
    let Some(raw_pin) = pin.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };

    if installed_version.eq_ignore_ascii_case("unknown") {
        // Cannot prove an unknown version does not match a pin.
        return true;
    }

    if runtime == "rust" {
        return rust_spec_matches(installed_version, raw_pin);
    }

    let inst_norm = normalize_version_str(installed_version);
    let mut pin_norm = raw_pin.trim_start_matches(['v', 'V', '=']).trim();
    if runtime == "go" {
        if let Some(rest) = pin_norm
            .strip_prefix("go")
            .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        {
            pin_norm = rest;
        }
    } else if runtime == "ruby" {
        if let Some(rest) = pin_norm
            .strip_prefix("ruby-")
            .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        {
            pin_norm = rest;
        }
    } else if runtime == "python" {
        if let Some(rest) = pin_norm
            .strip_prefix("cpython@")
            .or_else(|| pin_norm.strip_prefix("cpython-"))
            .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        {
            pin_norm = rest;
        }
    }

    if inst_norm.eq_ignore_ascii_case(pin_norm) || installed_version.eq_ignore_ascii_case(raw_pin) {
        return true;
    }
    if aliases.iter().any(|a| {
        a.eq_ignore_ascii_case(raw_pin)
            || a.trim_start_matches(['v', 'V'])
                .eq_ignore_ascii_case(pin_norm)
    }) {
        return true;
    }

    // Parse installed version numerically; if unparseable, fail closed.
    let Some(inst_nums) = parse_numeric_parts(&inst_norm) else {
        return true;
    };

    // 1. Simple numeric / wildcard prefix pin: `22`, `22.1`, `22.1.0`, `20.x`, `20.*`.
    if let Some(pin_nums) = parse_prefix_pin(pin_norm) {
        if pin_nums.is_empty() {
            return true;
        }
        return prefix_matches(&inst_nums, &pin_nums);
    }

    // 2. Semver range (`^20`, `~1.5`, `>=20 <22`, `18 || 20`, `>=3.12,<3.14`).
    if let Some(matched) = try_semver_range(&inst_nums, raw_pin) {
        return matched;
    }

    // 3. Symbolic/unparseable pins (`lts/*`, `latest`, `lts/iron`, `system`, …):
    // cannot prove a mismatch -> treat as pinned.
    true
}

fn normalize_version_str(v: &str) -> String {
    let v = v.trim().trim_start_matches(['v', 'V']);
    // Strip build metadata (`3.13.18+freethreaded`) and Homebrew revision (`26.15.1_2`).
    let v = v.split('+').next().unwrap_or(v);
    let v = v.split('_').next().unwrap_or(v);
    v.to_string()
}

/// Extract numeric dot-separated version parts (`20.5.0` -> `[20, 5, 0]`,
/// `3.14.0a7` -> `[3, 14, 0]`).
fn parse_numeric_parts(s: &str) -> Option<Vec<u64>> {
    // Strip trailing prerelease like `-rc.1`
    let core = s.split('-').next().unwrap_or(s);
    let mut parts = Vec::new();
    for seg in core.split('.') {
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        parts.push(digits.parse::<u64>().ok()?);
    }
    (!parts.is_empty()).then_some(parts)
}

/// Parse a pure numeric prefix pin (`22`, `22.1`, `22.1.0`, `20.x`, `20.*`).
/// Returns `None` if the pin contains operators (`^`, `~`, `>`, `<`, `||`) or
/// symbolic words (`lts/*`, `latest`).
fn parse_prefix_pin(pin: &str) -> Option<Vec<u64>> {
    let mut parts = Vec::new();
    let mut saw_wildcard = false;
    for seg in pin.split('.') {
        if seg == "*" || seg.eq_ignore_ascii_case("x") {
            saw_wildcard = true;
            continue;
        }
        if saw_wildcard {
            return None;
        }
        if seg.is_empty() || !seg.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    Some(parts)
}

fn prefix_matches(installed: &[u64], pin: &[u64]) -> bool {
    for (i, &p) in pin.iter().enumerate() {
        let Some(&inst) = installed.get(i) else {
            // Pin specifies more precision than installed has (e.g. pin 22.1.0
            // vs installed 22.1): treat missing trailing zeros as 0, else fail closed.
            if p == 0 {
                continue;
            }
            return false;
        };
        if inst != p {
            return false;
        }
    }
    true
}

fn try_semver_range(inst_nums: &[u64], raw_pin: &str) -> Option<bool> {
    let major = *inst_nums.first()?;
    let minor = inst_nums.get(1).copied().unwrap_or(0);
    let patch = inst_nums.get(2).copied().unwrap_or(0);
    let ver_str = format!("{major}.{minor}.{patch}");

    // Try node_semver first (handles `^20`, `~1.5`, `>=20 <22`, `18 || 20`).
    let normalized_pin = raw_pin.trim();
    if let (Ok(v), Ok(range)) = (
        ver_str.parse::<node_semver::Version>(),
        normalized_pin.parse::<node_semver::Range>(),
    ) {
        return Some(range.satisfies(&v));
    }

    // Try cargo/PEP-style comma-separated comparators (`>=3.12,<3.14`, `^20`).
    if let (Ok(v), Ok(req)) = (
        semver::Version::parse(&ver_str),
        semver::VersionReq::parse(normalized_pin),
    ) {
        return Some(req.matches(&v));
    }

    None
}

#[derive(Debug, PartialEq, Eq)]
enum RustSpec<'a> {
    Named {
        channel: &'a str,
        date: Option<&'a str>,
        target: Option<&'a str>,
    },
    Version {
        parts: Vec<u64>,
        target: Option<&'a str>,
    },
    Custom(&'a str),
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn parse_rust_spec(raw: &str) -> RustSpec<'_> {
    let s = raw.trim();
    for ch in ["stable", "beta", "nightly"] {
        if s == ch {
            return RustSpec::Named {
                channel: ch,
                date: None,
                target: None,
            };
        }
        if let Some(rest) = s.strip_prefix(ch).and_then(|r| r.strip_prefix('-')) {
            if let Some((date, tail)) = rest.split_at_checked(10).filter(|(d, _)| is_iso_date(d)) {
                let target = tail.strip_prefix('-').filter(|t| !t.is_empty());
                return RustSpec::Named {
                    channel: ch,
                    date: Some(date),
                    target,
                };
            }
            return RustSpec::Named {
                channel: ch,
                date: None,
                target: (!rest.is_empty()).then_some(rest),
            };
        }
    }

    let (head, tail) = match s.split_once('-') {
        Some((h, t)) => (h, (!t.is_empty()).then_some(t)),
        None => (s, None),
    };
    if let Some(parts) = parse_prefix_pin(head.trim_start_matches(['v', 'V'])) {
        if !parts.is_empty() {
            return RustSpec::Version {
                parts,
                target: tail,
            };
        }
    }

    RustSpec::Custom(s)
}

/// Match a Rust channel/version/override pin against an installed rustup
/// toolchain directory name (`1.90` -> `1.90.0-aarch64-apple-darwin`,
/// `nightly` -> `nightly-2025-11-01-aarch64-apple-darwin`, etc.).
pub(crate) fn rust_spec_matches(installed: &str, pin: &str) -> bool {
    let installed = installed.trim();
    let pin = pin.trim();
    if pin.is_empty() || installed.eq_ignore_ascii_case(pin) {
        return true;
    }

    let inst = parse_rust_spec(installed);
    let want = parse_rust_spec(pin);

    match (inst, want) {
        (
            RustSpec::Named {
                channel: ic,
                date: id,
                target: it,
            },
            RustSpec::Named {
                channel: pc,
                date: pd,
                target: pt,
            },
        ) => {
            if ic != pc {
                return false;
            }
            if let (Some(pt), Some(it)) = (pt, it) {
                if !pt.eq_ignore_ascii_case(it) {
                    return false;
                }
            }
            // Undated channel pin (e.g. `nightly`) matches both undated and
            // dated toolchains (`nightly-2025-11-01-...`). A dated pin only
            // matches that date.
            match pd {
                Some(pd) => id == Some(pd),
                None => true,
            }
        }
        (
            RustSpec::Version {
                parts: ip,
                target: it,
            },
            RustSpec::Version {
                parts: pp,
                target: pt,
            },
        ) => {
            if let (Some(pt), Some(it)) = (pt, it) {
                if !pt.eq_ignore_ascii_case(it) {
                    return false;
                }
            }
            prefix_matches(&ip, &pp)
        }
        (RustSpec::Named { .. }, RustSpec::Version { .. })
        | (RustSpec::Version { .. }, RustSpec::Named { .. }) => false,
        (RustSpec::Version { parts, .. }, RustSpec::Custom(p)) => {
            if p.eq_ignore_ascii_case("latest") || p == "*" {
                return true;
            }
            try_semver_range(&parts, p).unwrap_or(true)
        }
        (RustSpec::Named { .. }, RustSpec::Custom(p)) => {
            p.eq_ignore_ascii_case("latest") || p == "*"
        }
        (RustSpec::Custom(i), RustSpec::Custom(p)) => {
            p.eq_ignore_ascii_case("latest")
                || p == "*"
                || i.eq_ignore_ascii_case(p)
                || i.starts_with(&format!("{p}-"))
        }
        (RustSpec::Custom(_), _) => true,
    }
}
