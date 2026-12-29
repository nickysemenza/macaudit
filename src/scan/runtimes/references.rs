//! What still depends on a runtime copy even when no shell's main command
//! (`node`, `python3`, …) comes from it: other commands it provides, symlinks
//! anywhere in the walked Home, virtual environments, launchd jobs, and
//! manager shims.
//!
//! Every reader carries permission and parse errors forward so incomplete
//! evidence keeps the copy instead of treating absence as proof.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::ErrorKind;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rayon::prelude::*;

use crate::config::{Paths, ToolsConfig};
use crate::inventory::{DirectoryRef, PARTIAL_EXCLUDED};
use crate::scan::global_tools::util;
use crate::scan::shell_probe::ShellProbes;
use crate::scan::walk::listing::MaterializationGuard;
use crate::scan::walk::DirTree;

use super::discover::ManagerEnv;
use super::pins::is_pin_file;
use super::policy::shim_manager_for_hit;

/// Directory names virtual environments usually have. The disk walk may keep
/// such a directory as one sized leaf, hiding its children.
pub(crate) const VENV_NAMES: &[&str] =
    &[".venv", "venv", ".env", "env", ".virtualenv", "virtualenv"];

/// Documents that macOS stores as folders. They cannot hold a project, and
/// ones iCloud has not downloaded are unreadable, so they never block removal.
const DOCUMENT_PACKAGES: &[&str] = &[
    "rtfd", "pages", "numbers", "key", "graffle", "sketch", "logicx", "band", "scriv",
];

const HOME_LINK_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Default)]
pub(crate) struct HomeWalkCoverage {
    /// Whether a completed (non-cut-short) walk covered Home.
    pub covered: bool,
    /// Blocking reason when Home was not walked, was cut short, or had
    /// unreadable/excluded folders outside ~/Library, ~/.Trash, and other-user
    /// folders.
    pub blocking_reason: Option<String>,
    /// Non-blocking coverage text naming unchecked folders under ~/Library,
    /// ~/.Trash, or other-user folders.
    pub coverage_note: Option<String>,
}

/// Inspect `fs_trees` for Home walk coverage using the runtime policy:
/// unreadable/excluded folders under `~/Library`, `~/.Trash`, and other-user
/// folders do not block (they are named in `coverage_note`), while any other
/// unreadable/excluded folder under Home blocks removal.
pub(crate) fn assess_home_walk_coverage(trees: &[Arc<DirTree>], home: &Path) -> HomeWalkCoverage {
    let real_home = util::real_path(home).ok();
    let found = trees.iter().find_map(|tree| {
        [Some(home), real_home.as_deref()]
            .into_iter()
            .flatten()
            .find_map(|h| Some((tree, h.to_path_buf(), tree.node.find(&tree.root, h)?)))
    });
    let Some((tree, start_path, start_node)) = found else {
        return HomeWalkCoverage {
            covered: false,
            blocking_reason: Some(
                "this scan did not cover Home, so links and virtual environments could not be checked"
                    .into(),
            ),
            coverage_note: None,
        };
    };

    if tree.was_cut_short() {
        return HomeWalkCoverage {
            covered: false,
            blocking_reason: Some(
                "Home disk walk was incomplete (cancelled or hit a limit)".into(),
            ),
            coverage_note: None,
        };
    }

    // Collect every unreadable directory under Home from the in-memory
    // DiskInventory (uncapped) plus `coverage.unreadable_paths`.
    let mut unreadable_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    collect_error_nodes(&start_path, start_node, &mut unreadable_dirs);
    for p in &tree.coverage.unreadable_paths {
        if under_home(p, home, real_home.as_deref()) {
            unreadable_dirs.insert(p.clone());
        }
    }

    let mut excluded_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for p in &tree.coverage.excluded_paths {
        if under_home(p, home, real_home.as_deref()) {
            excluded_dirs.insert(p.clone());
        }
    }

    let mut coverage =
        classify_unchecked_folders(home, real_home.as_deref(), &unreadable_dirs, &excluded_dirs);
    coverage.covered = true;

    // Guard against synthetic DirTrees that report errors/exclusions without
    // populating path lists, or capped `excluded_paths`.
    if start_node.errors > 0 && unreadable_dirs.is_empty() {
        append_reason(
            &mut coverage.blocking_reason,
            format!("{} unreadable folder(s) under Home", start_node.errors),
        );
    }
    if (start_node.partial_flags & PARTIAL_EXCLUDED != 0 || tree.coverage.excluded > 0)
        && excluded_dirs.is_empty()
    {
        append_reason(
            &mut coverage.blocking_reason,
            "excluded folder(s) under Home".into(),
        );
    } else if tree.coverage.excluded as usize > tree.coverage.excluded_paths.len() {
        append_reason(
            &mut coverage.blocking_reason,
            format!(
                "{} excluded folder(s) under Home (list truncated)",
                tree.coverage.excluded
            ),
        );
    }

    coverage
}

fn collect_error_nodes(path: &Path, node: DirectoryRef<'_>, out: &mut BTreeSet<PathBuf>) {
    if node.errors == 0 {
        return;
    }
    let mut child_errors = 0u64;
    for child in node.children() {
        child_errors = child_errors.saturating_add(child.errors);
        if child.errors > 0 {
            let child_path = path.join(OsStr::from_bytes(child.raw_name()));
            collect_error_nodes(&child_path, child, out);
        }
    }
    if node.errors > child_errors {
        out.insert(path.to_path_buf());
    }
}

fn under_home(path: &Path, home: &Path, real_home: Option<&Path>) -> bool {
    path.starts_with(home) || real_home.is_some_and(|rh| path.starts_with(rh))
}

fn is_under_subdir(path: &Path, home: &Path, real_home: Option<&Path>, sub: &str) -> bool {
    let h_sub = home.join(sub);
    if path == h_sub || path.starts_with(&h_sub) {
        return true;
    }
    if let Some(rh) = real_home {
        let rh_sub = rh.join(sub);
        if path == rh_sub || path.starts_with(&rh_sub) {
            return true;
        }
    }
    false
}

fn is_other_user_path(path: &Path, current_uid: u32) -> bool {
    std::fs::symlink_metadata(path)
        .ok()
        .is_some_and(|m| m.uid() != current_uid)
}

fn is_document_package(path: &Path) -> bool {
    path.ancestors().any(|p| {
        p.extension().and_then(OsStr::to_str).is_some_and(|ext| {
            DOCUMENT_PACKAGES
                .iter()
                .any(|d| ext.eq_ignore_ascii_case(d))
        })
    })
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn classify_unchecked_folders(
    home: &Path,
    real_home: Option<&Path>,
    unreadable_dirs: &BTreeSet<PathBuf>,
    excluded_dirs: &BTreeSet<PathBuf>,
) -> HomeWalkCoverage {
    let uid = current_uid();
    let mut tolerated_library = 0usize;
    let mut tolerated_trash = 0usize;
    let mut tolerated_other_user = 0usize;
    let mut tolerated_documents = 0usize;
    let mut blocking_unreadable: Vec<PathBuf> = Vec::new();
    let mut blocking_excluded: Vec<PathBuf> = Vec::new();

    for p in unreadable_dirs {
        if is_under_subdir(p, home, real_home, "Library") {
            tolerated_library += 1;
        } else if is_under_subdir(p, home, real_home, ".Trash") {
            tolerated_trash += 1;
        } else if is_other_user_path(p, uid) {
            tolerated_other_user += 1;
        } else if is_document_package(p) {
            tolerated_documents += 1;
        } else {
            blocking_unreadable.push(p.clone());
        }
    }

    for p in excluded_dirs {
        if is_under_subdir(p, home, real_home, "Library") {
            tolerated_library += 1;
        } else if is_under_subdir(p, home, real_home, ".Trash") {
            tolerated_trash += 1;
        } else if is_other_user_path(p, uid) {
            tolerated_other_user += 1;
        } else if is_document_package(p) {
            tolerated_documents += 1;
        } else {
            blocking_excluded.push(p.clone());
        }
    }

    let mut blocking_reason: Option<String> = None;
    if !blocking_excluded.is_empty() {
        append_reason(
            &mut blocking_reason,
            format_folder_list("excluded", &blocking_excluded, home, real_home),
        );
    }
    if !blocking_unreadable.is_empty() {
        append_reason(
            &mut blocking_reason,
            format_folder_list("unreadable", &blocking_unreadable, home, real_home),
        );
    }

    let mut tolerated_parts = Vec::new();
    if tolerated_library > 0 {
        tolerated_parts.push(format!("~/Library ({tolerated_library})"));
    }
    if tolerated_trash > 0 {
        tolerated_parts.push(format!("~/.Trash ({tolerated_trash})"));
    }
    if tolerated_other_user > 0 {
        tolerated_parts.push(format!("other-user folders ({tolerated_other_user})"));
    }
    if tolerated_documents > 0 {
        tolerated_parts.push(format!("document packages ({tolerated_documents})"));
    }
    let coverage_note = (!tolerated_parts.is_empty())
        .then(|| format!("Unchecked folders: {}.", tolerated_parts.join(", ")));

    HomeWalkCoverage {
        covered: true,
        blocking_reason,
        coverage_note,
    }
}

fn abbrev_home_path(path: &Path, home: &Path, real_home: Option<&Path>) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        if rel.as_os_str().is_empty() {
            return "~".into();
        }
        return format!("~/{}", rel.display());
    }
    if let Some(rh) = real_home {
        if let Ok(rel) = path.strip_prefix(rh) {
            if rel.as_os_str().is_empty() {
                return "~".into();
            }
            return format!("~/{}", rel.display());
        }
    }
    path.display().to_string()
}

fn format_folder_list(
    kind: &str,
    folders: &[PathBuf],
    home: &Path,
    real_home: Option<&Path>,
) -> String {
    if folders.len() == 1 {
        format!(
            "{kind} folder {} under Home",
            abbrev_home_path(&folders[0], home, real_home)
        )
    } else if folders.len() <= 3 {
        let names: Vec<String> = folders
            .iter()
            .map(|p| abbrev_home_path(p, home, real_home))
            .collect();
        format!(
            "{} {kind} folders under Home ({})",
            folders.len(),
            names.join(", ")
        )
    } else {
        let sample: Vec<String> = folders
            .iter()
            .take(2)
            .map(|p| abbrev_home_path(p, home, real_home))
            .collect();
        format!(
            "{} {kind} folders under Home ({}, ...)",
            folders.len(),
            sample.join(", ")
        )
    }
}

fn append_reason(slot: &mut Option<String>, msg: String) {
    match slot {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(&msg);
        }
        None => *slot = Some(msg),
    }
}

pub(crate) struct References {
    /// `(link, real target)` for links in PATH, `.local/bin`, fnm aliases,
    /// and any link anywhere in the walked Home pointing into a runtime root.
    links: Vec<(PathBuf, PathBuf)>,
    /// `(environment, real folder of its base Python)`.
    venvs: Vec<(PathBuf, PathBuf)>,
    /// `(plist_path, extracted_strings)` from structural plist parsing
    /// (`Program`, `ProgramArguments`, `EnvironmentVariables`, `WorkingDirectory`).
    launchd: Vec<(PathBuf, Vec<String>)>,
    /// `(affected_runtime_or_all, reason)` for any permission/parse error or
    /// truncated pass.
    incomplete: Vec<(Option<String>, String)>,
}

impl References {
    /// Blocking. `venv_dirs` are extra folders to check, on top of the uv and
    /// pipx tool environments that are always read. `extra_links` are links
    /// found by the bounded Home link pass (already resolved to canonical
    /// targets).
    pub(crate) fn collect(
        probes: &ShellProbes,
        paths: &Paths,
        config: &ToolsConfig,
        venv_dirs: &[PathBuf],
        extra_links: Vec<(PathBuf, PathBuf)>,
        extra_incomplete: Vec<(Option<String>, String)>,
    ) -> Self {
        let mut incomplete = extra_incomplete;

        let mut link_dirs: BTreeSet<PathBuf> = probes
            .probes
            .iter()
            .flat_map(|p| p.path.iter().flatten().cloned())
            .collect();
        link_dirs.insert(paths.home.join(".local/bin"));
        link_dirs.insert(paths.home.join(".fnm/aliases"));
        link_dirs.insert(paths.home.join("Library/Application Support/fnm/aliases"));
        link_dirs.insert(paths.expand(&config.pnpm_home));

        let mut links: Vec<(PathBuf, PathBuf)> = extra_links;
        for dir in &link_dirs {
            match read_dir_checked(dir) {
                Ok(Some(entries)) => {
                    for p in entries {
                        let Ok(meta) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if !meta.file_type().is_symlink() {
                            continue;
                        }
                        match util::real_path(&p) {
                            Ok(real) => links.push((p, real)),
                            Err(e) if e.kind() == ErrorKind::NotFound => {}
                            Err(e) => {
                                // Only treat permission failures on symlinks
                                // owned by the current user or inside Home as
                                // incomplete; root-owned macOS system links
                                // like `/usr/sbin/weakpass_edit` cannot point
                                // into user runtime installs.
                                if e.kind() == ErrorKind::PermissionDenied
                                    && (p.starts_with(&paths.home) || meta.uid() == current_uid())
                                {
                                    incomplete.push((
                                        None,
                                        format!("could not resolve symlink {} ({e})", p.display()),
                                    ));
                                }
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    // Only flag unreadable link dirs that belong under Home or
                    // user-configured paths (system dirs like /var/run shouldn't
                    // exist in PATH, and if a PATH dir is unreadable we can't
                    // verify what's in it).
                    incomplete.push((None, err));
                }
            }
        }
        links.sort();
        links.dedup();

        let tool_envs = [
            paths.expand(&config.uv_tool_dir),
            paths.expand(&config.pipx_home).join("venvs"),
            paths.home.join("Library/Application Support/pipx/venvs"),
            paths.home.join(".local/share/pipx/venvs"),
        ];
        let mut all_venv_dirs: BTreeSet<PathBuf> = venv_dirs.iter().cloned().collect();
        for dir in &tool_envs {
            match read_dir_checked(dir) {
                Ok(Some(entries)) => all_venv_dirs.extend(entries),
                Ok(None) => {}
                Err(err) => incomplete.push((Some("python".into()), err)),
            }
        }
        let mut venvs = Vec::new();
        for dir in all_venv_dirs {
            match base_python_checked(&dir) {
                Ok(Some(base)) => venvs.push((dir, base)),
                Ok(None) => {}
                Err(err) => incomplete.push((Some("python".into()), err)),
            }
        }

        let user_agents = paths.home.join("Library/LaunchAgents");
        let launchd_dirs = [
            (user_agents, true),
            (PathBuf::from("/Library/LaunchAgents"), false),
            (PathBuf::from("/Library/LaunchDaemons"), false),
        ];
        let mut launchd = Vec::new();
        for (dir, is_user_agents) in &launchd_dirs {
            match read_dir_checked(dir) {
                Ok(Some(entries)) => {
                    for p in entries {
                        if p.extension().is_none_or(|e| e != "plist") {
                            continue;
                        }
                        match parse_launchd_plist(&p) {
                            Ok(strings) => launchd.push((p, strings)),
                            Err(err) => {
                                if *is_user_agents || !err.contains("Permission denied") {
                                    incomplete.push((None, err));
                                }
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    if *is_user_agents {
                        incomplete.push((None, err));
                    }
                }
            }
        }

        incomplete.sort();
        incomplete.dedup();
        Self {
            links,
            venvs,
            launchd,
            incomplete,
        }
    }

    /// Any read/parse/truncation error in reference collection that affects
    /// `runtime`.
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
                "{} (+{} more reference errors)",
                reasons[0],
                reasons.len() - 1
            ))
        }
    }

    /// Why `root` is still needed, or `None`. `aliases` are sibling links to
    /// it, whose paths configuration may name instead.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn holding(
        &self,
        root: &Path,
        runtime: &str,
        aliases: &[String],
        probes: &ShellProbes,
        paths: &Paths,
        config: &ToolsConfig,
        env: &ManagerEnv,
    ) -> Option<String> {
        let real = util::real_path(root).unwrap_or_else(|_| root.to_path_buf());

        for probe in &probes.probes {
            let entry = probe.path.iter().flatten().find(|e| {
                e.starts_with(root) || util::real_path(e).is_ok_and(|e| e.starts_with(&real))
            });
            if let Some(entry) = entry {
                return Some(format!("{} has {} in PATH", probe.label(), entry.display()));
            }
        }
        // A sibling symlink in the same parent dir (like `~/.bun/bin/bunx -> bun`,
        // or a manager's own version alias `./1.5 -> ./1.5.0`) does not hold
        // `root` by itself, unless a shell runs that link directly.
        let outside = |link: &Path| {
            link.parent() != root.parent()
                || link
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| {
                        probes
                            .probes
                            .iter()
                            .any(|p| p.resolve(name).as_deref() == Some(link))
                    })
        };
        if let Some((link, _)) = self.links.iter().find(|(link, target)| {
            target.starts_with(&real)
                && !link.starts_with(root)
                && !link.starts_with(&real)
                && outside(link)
        }) {
            return Some(format!("{} links into it", link.display()));
        }
        if let Some((env_dir, _)) = self.venvs.iter().find(|(_, base)| base.starts_with(&real)) {
            return Some(format!("virtual environment {} uses it", env_dir.display()));
        }

        let mut names = BTreeSet::new();
        names.insert(root.to_string_lossy().into_owned());
        names.insert(real.to_string_lossy().into_owned());
        if let Some(parent) = root.parent() {
            for a in aliases {
                let alias_path = parent.join(a);
                names.insert(alias_path.to_string_lossy().into_owned());
                if let Ok(real_parent) = util::real_path(parent) {
                    names.insert(real_parent.join(a).to_string_lossy().into_owned());
                }
            }
        }
        for name in &names {
            if let Some((plist_path, _)) = self
                .launchd
                .iter()
                .find(|(_, vals)| vals.iter().any(|s| mentions(s, name)))
            {
                return Some(format!("launchd job {} runs it", plist_path.display()));
            }
        }

        // A manager's shim runs whichever version it selects, so a shim for
        // any command this copy provides counts for the copy.
        if let Some(manager) = managing(root, paths, env) {
            let bin_dir = root.join("bin");
            match read_dir_checked(&bin_dir) {
                Ok(Some(entries)) => {
                    for command in entries {
                        let Some(command) = command.file_name().and_then(|n| n.to_str()) else {
                            continue;
                        };
                        for probe in &probes.probes {
                            let shim = probe.resolve(command).and_then(|hit| {
                                shim_manager_for_hit(&hit, command, paths, config, env)
                            });
                            if shim == Some(manager) {
                                return Some(format!(
                                    "{} runs {command} through {manager}",
                                    probe.label()
                                ));
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => return Some(err),
            }
        }

        if let Some(err) = self.incompleteness_for(runtime) {
            return Some(err);
        }

        None
    }
}

/// Structurally parse a launchd plist (XML or binary, including UTF-16BE
/// non-ASCII strings) and extract string values from `Program`,
/// `ProgramArguments`, `EnvironmentVariables`, and `WorkingDirectory`.
pub(crate) fn parse_launchd_plist(path: &Path) -> Result<Vec<String>, String> {
    let unreadable = |e: &dyn std::fmt::Display| {
        format!("could not read launchd plist {} ({e})", path.display())
    };
    let bytes = util::read_regular(path).map_err(|e| unreadable(&e))?;
    let val = plist::Value::from_reader(std::io::Cursor::new(bytes)).map_err(|e| unreadable(&e))?;
    let Some(dict) = val.as_dictionary() else {
        return Err(format!(
            "launchd plist {} is not a dictionary",
            path.display()
        ));
    };
    let mut out = Vec::new();
    if let Some(p) = dict.get("Program").and_then(plist::Value::as_string) {
        out.push(p.to_string());
    }
    if let Some(args) = dict
        .get("ProgramArguments")
        .and_then(plist::Value::as_array)
    {
        for arg in args {
            if let Some(s) = arg.as_string() {
                out.push(s.to_string());
            }
        }
    }
    if let Some(wd) = dict
        .get("WorkingDirectory")
        .and_then(plist::Value::as_string)
    {
        out.push(wd.to_string());
    }
    if let Some(env_vars) = dict
        .get("EnvironmentVariables")
        .and_then(plist::Value::as_dictionary)
    {
        for (_, v) in env_vars {
            if let Some(s) = v.as_string() {
                out.push(s.to_string());
            }
        }
    }
    // The same file may be spelled another way: other case, `..`, or a link.
    let resolved: Vec<String> = out
        .iter()
        .flat_map(|s| s.split(':'))
        .filter(|s| s.starts_with('/'))
        .filter_map(|s| util::real_path(Path::new(s)).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    out.extend(resolved);
    Ok(out)
}

/// Read directory entries, returning `Ok(None)` for `NotFound`/`NotADirectory`
/// and `Err(reason)` for permission or other I/O errors.
fn read_dir_checked(dir: &Path) -> Result<Option<Vec<PathBuf>>, String> {
    match std::fs::read_dir(dir) {
        Ok(rd) => {
            let mut out = Vec::new();
            for item in rd {
                match item {
                    Ok(entry) => out.push(entry.path()),
                    Err(e) => {
                        return Err(format!("could not read entry in {} ({e})", dir.display()));
                    }
                }
            }
            Ok(Some(out))
        }
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(format!("could not read {} ({e})", dir.display())),
    }
}

/// The shim-based manager that owns `root`.
fn managing(root: &Path, paths: &Paths, env: &ManagerEnv) -> Option<&'static str> {
    let real_root = util::real_path(root).unwrap_or_else(|_| root.to_path_buf());
    let mise_data = env.mise_data_dir(paths);
    let mise_installs = env.mise_installs_dir(paths);
    for cand in [&mise_data, &mise_installs] {
        let real_cand = util::real_path(cand).unwrap_or_else(|_| cand.to_path_buf());
        if root.starts_with(cand) || real_root.starts_with(&real_cand) {
            return Some("mise");
        }
    }
    [
        ("mise", ".local/share/mise"),
        ("mise", ".mise"),
        ("asdf", ".asdf"),
        ("volta", ".volta"),
        ("pyenv", ".pyenv"),
    ]
    .into_iter()
    .find(|(_, dir)| {
        let p = paths.home.join(dir);
        let rp = util::real_path(&p).unwrap_or_else(|_| p.clone());
        root.starts_with(&p) || real_root.starts_with(&rp)
    })
    .map(|(manager, _)| manager)
}

/// Whether `text` names `path` itself or something inside it, not a sibling
/// that merely starts with the same characters.
fn mentions(text: &str, path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let (text, path) = (text.to_ascii_lowercase(), path.to_ascii_lowercase());
    text.match_indices(path.as_str()).any(|(at, _)| {
        !text[at + path.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    })
}

/// The folder of the Python that virtual environment `dir` was made from.
/// Returns `Ok(None)` when `pyvenv.cfg` does not exist; `Err(msg)` when
/// `pyvenv.cfg` exists but cannot be read, lacks a `home = ...` entry, or
/// cannot be canonicalized due to permissions.
fn base_python_checked(dir: &Path) -> Result<Option<PathBuf>, String> {
    let cfg = dir.join("pyvenv.cfg");
    let text = match util::read_regular_text(&cfg) {
        Ok(t) => t,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None)
        }
        Err(e) => return Err(format!("could not read {} ({e})", cfg.display())),
    };
    let Some(home) = text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "home").then(|| value.trim())
    }) else {
        return Err(format!("{} is missing a `home = ...` entry", cfg.display()));
    };
    if home.is_empty() {
        return Err(format!("{} has an empty `home` entry", cfg.display()));
    }
    match util::real_path(Path::new(home)) {
        Ok(real) => Ok(Some(real)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "could not resolve Python home {} from {} ({e})",
            home,
            cfg.display()
        )),
    }
}

/// Folders in the finished disk walk that look like virtual environments.
/// `None` when no walk covers `home`, so absence would prove nothing.
pub(crate) fn venv_candidates(
    trees: &[std::sync::Arc<DirTree>],
    home: &Path,
) -> Option<Vec<PathBuf>> {
    let real_home = util::real_path(home).ok();
    let (start, node) = trees
        .iter()
        .filter(|t| !t.was_cut_short())
        .find_map(|tree| {
            [Some(home), real_home.as_deref()]
                .into_iter()
                .flatten()
                .find_map(|h| Some((h.to_path_buf(), tree.node.find(&tree.root, h)?)))
        })?;
    let mut out = Vec::new();
    let mut stack = vec![(start, node)];
    while let Some((path, node)) = stack.pop() {
        let (mut bin, mut lib) = (false, false);
        for child in node.children() {
            let name = child.name();
            let name = name.as_ref();
            bin |= name == "bin";
            lib |= name == "lib";
            let child_path = path.join(name);
            if VENV_NAMES.contains(&name) {
                out.push(child_path.clone());
            }
            stack.push((child_path, child));
        }
        if bin && lib {
            out.push(path);
        }
    }
    Some(out)
}

/// Virtual environments, under any name, up to two folders inside the recorded
/// `projects`. Cleanup uses this instead of another walk of Home.
pub(crate) fn project_venv_candidates(projects: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<(PathBuf, usize)> = projects.iter().map(|p| (p.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        // Kept when the marker cannot be ruled out, so reading it reports why.
        if !matches!(dir.join("pyvenv.cfg").try_exists(), Ok(false)) {
            out.insert(dir);
            continue;
        }
        if depth == 2 {
            continue;
        }
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let skip = [".git", "node_modules", "target"];
            if entry.file_type().is_ok_and(|t| t.is_dir())
                && !skip.iter().any(|s| entry.file_name() == *s)
            {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    out.into_iter().collect()
}

pub(crate) struct HomeScanExtra {
    pub links: Vec<(PathBuf, PathBuf)>,
    /// Folders holding a version-pin file, wherever they are in Home.
    pub pin_dirs: Vec<PathBuf>,
    pub venvs: Vec<PathBuf>,
    pub coverage: HomeWalkCoverage,
    pub incomplete: Vec<(Option<String>, String)>,
}

/// Fast, bounded link-only scan over the walked Home tree (reusing the
/// directory list from `DirTree` when available, or walking `home` directly
/// in standalone unit tests where no `ScanBus` is attached).
///
/// Uses `opendir`/`readdir` checking `d_type == DT_LNK` so regular files never
/// incur `lstat` syscalls, and retains only symlinks whose resolved target
/// lands inside one of `target_roots`.
pub(crate) fn scan_home_links_and_venvs(
    trees: &[Arc<DirTree>],
    has_bus: bool,
    home: &Path,
    target_roots: &[PathBuf],
    cancelled: &(dyn Fn() -> bool + Sync),
) -> HomeScanExtra {
    let real_targets: Vec<PathBuf> = target_roots
        .iter()
        .map(|r| util::real_path(r).unwrap_or_else(|_| r.clone()))
        .collect();

    if has_bus || !trees.is_empty() {
        let coverage = assess_home_walk_coverage(trees, home);
        let venvs = venv_candidates(trees, home).unwrap_or_default();
        if !coverage.covered {
            return HomeScanExtra {
                links: Vec::new(),
                pin_dirs: Vec::new(),
                venvs,
                coverage,
                incomplete: Vec::new(),
            };
        }
        let dirs = collect_tree_dirs_for_links(trees, home);
        let (links, mut pin_dirs, timed_out) =
            scan_dirs_for_links(&dirs, &real_targets, HOME_LINK_BUDGET, cancelled);
        let mut incomplete = Vec::new();
        if timed_out {
            incomplete.push((
                None,
                "could not check every folder in Home for links".into(),
            ));
        }
        pin_dirs.retain(|dir| !in_package_store(dir, home));
        return HomeScanExtra {
            links,
            pin_dirs,
            venvs,
            coverage,
            incomplete,
        };
    }

    // Standalone unit tests without ScanBus: do one bounded direct walk of
    // `home` (typically a small tempdir) collecting links, venvs, and
    // unreadable directories with the exact same coverage policy.
    let DirectWalkResult {
        links,
        pin_dirs,
        venvs,
        unreadable,
        timed_out,
    } = direct_walk_home_links_and_venvs(home, &real_targets, HOME_LINK_BUDGET, cancelled);
    let real_home = util::real_path(home).ok();
    let coverage =
        classify_unchecked_folders(home, real_home.as_deref(), &unreadable, &BTreeSet::new());
    let mut incomplete = Vec::new();
    if timed_out {
        incomplete.push((
            None,
            "could not check every folder in Home for links".into(),
        ));
    }
    HomeScanExtra {
        links,
        pin_dirs,
        venvs,
        coverage,
        incomplete,
    }
}

/// Downloaded packages and the managers' own files carry version files that no
/// project of the user's depends on.
fn in_package_store(dir: &Path, home: &Path) -> bool {
    [
        ".asdf",
        ".bun/install",
        ".cache",
        ".cargo",
        ".fnm",
        ".gradle",
        ".local/share/fnm",
        ".local/share/mise",
        ".local/share/pnpm",
        ".local/share/uv",
        ".mise",
        ".npm",
        ".nvm",
        ".pyenv",
        ".rustup",
        ".volta",
        "go/pkg",
    ]
    .iter()
    .any(|store| dir.starts_with(home.join(store)))
}

/// Collect directories from the Home `DirTree` that have at least one direct
/// non-directory entry (`own_files > 0`) to scan for `DT_LNK` entries.
/// Skips `~/Library`, `~/.Trash`, `.git`, and directories with zero direct
/// files so the pass stays well under ~2 seconds on real Macs.
fn collect_tree_dirs_for_links(trees: &[Arc<DirTree>], home: &Path) -> Vec<PathBuf> {
    let real_home = util::real_path(home).ok();
    let Some((start, node)) = trees
        .iter()
        .filter(|t| !t.was_cut_short())
        .find_map(|tree| {
            [Some(home), real_home.as_deref()]
                .into_iter()
                .flatten()
                .find_map(|h| Some((h.to_path_buf(), tree.node.find(&tree.root, h)?)))
        })
    else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    let mut stack = vec![(start, node, 0usize)];
    while let Some((path, node, depth)) = stack.pop() {
        if node.files == 0 {
            continue;
        }
        let mut child_files = 0u64;
        for child in node.children() {
            child_files = child_files.saturating_add(child.files);
            if child.files == 0 {
                continue;
            }
            let name = child.name();
            let n = name.as_ref();
            if depth == 0 && (n == "Library" || n == ".Trash") {
                continue;
            }
            if n == ".git" || n == "node_modules" || n == "target" || n.ends_with(".photoslibrary")
            {
                continue;
            }
            let child_path = path.join(OsStr::from_bytes(child.raw_name()));
            stack.push((child_path, child, depth + 1));
        }
        if node.files > child_files {
            dirs.push(path);
        }
    }
    dirs
}

/// Scan `dirs` in parallel with `readdir` looking ONLY at `DT_LNK` entries,
/// returning `(link, real_target)` pairs that land inside any of `real_targets`.
fn scan_dirs_for_links(
    dirs: &[PathBuf],
    real_targets: &[PathBuf],
    budget: Duration,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> (Vec<(PathBuf, PathBuf)>, Vec<PathBuf>, bool) {
    if dirs.is_empty() || real_targets.is_empty() {
        return (Vec::new(), Vec::new(), false);
    }
    let started = Instant::now();
    let deadline = started + budget;
    // Set when any folder went unchecked: out of time, or not openable.
    let timed_out = AtomicBool::new(false);
    let matches: Mutex<Vec<(PathBuf, PathBuf)>> = Mutex::new(Vec::new());
    let pin_dirs: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    let symlinks_seen = std::sync::atomic::AtomicUsize::new(0);
    let canonicalize_calls = std::sync::atomic::AtomicUsize::new(0);

    dirs.par_chunks(128).for_each(|chunk| {
        if timed_out.load(Ordering::Relaxed) || cancelled() {
            return;
        }
        if Instant::now() >= deadline {
            timed_out.store(true, Ordering::Relaxed);
            return;
        }
        let Ok(_guard) = MaterializationGuard::enter() else {
            timed_out.store(true, Ordering::Relaxed);
            return;
        };
        let mut local = Vec::new();
        let mut local_pins = Vec::new();
        let mut local_links = 0usize;
        let mut local_canon = 0usize;
        for dir in chunk {
            if Instant::now() >= deadline {
                timed_out.store(true, Ordering::Relaxed);
                break;
            }
            let checked = scan_one_dir_links(
                dir,
                real_targets,
                &mut local,
                &mut local_pins,
                &mut local_links,
                &mut local_canon,
            );
            if !checked {
                timed_out.store(true, Ordering::Relaxed);
            }
        }
        symlinks_seen.fetch_add(local_links, Ordering::Relaxed);
        canonicalize_calls.fetch_add(local_canon, Ordering::Relaxed);
        if !local.is_empty() {
            matches.lock().unwrap().extend(local);
        }
        pin_dirs.lock().unwrap().extend(local_pins);
    });

    let mut out = matches.into_inner().unwrap();
    out.sort();
    out.dedup();
    tracing::debug!(
        dirs = dirs.len(),
        symlinks_seen = symlinks_seen.load(Ordering::Relaxed),
        canonicalize_calls = canonicalize_calls.load(Ordering::Relaxed),
        matched = out.len(),
        timed_out = timed_out.load(Ordering::Relaxed),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "runtimes link pass detail"
    );
    let mut pin_dirs = pin_dirs.into_inner().unwrap();
    pin_dirs.sort();
    (out, pin_dirs, timed_out.load(Ordering::Relaxed))
}

/// Fast single-directory `readdir` pass checking only `d_type == DT_LNK` (and
/// `DT_UNKNOWN` fallback). False when the folder could not be opened. Pre-filters with `readlinkat` on the open dir fd.
fn scan_one_dir_links(
    dir: &Path,
    real_targets: &[PathBuf],
    out: &mut Vec<(PathBuf, PathBuf)>,
    pin_dirs: &mut Vec<PathBuf>,
    symlinks_seen: &mut usize,
    canonicalize_calls: &mut usize,
) -> bool {
    let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    let dp = unsafe { libc::opendir(cpath.as_ptr()) };
    if dp.is_null() {
        // A folder removed since the walk holds no links.
        return std::io::Error::last_os_error().kind() == ErrorKind::NotFound;
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let _guard = DirGuard(dp);

    loop {
        let entry = unsafe { libc::readdir(dp) };
        if entry.is_null() {
            break;
        }
        let name_bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
        if is_pin_file(name_bytes) && pin_dirs.last().map(PathBuf::as_path) != Some(dir) {
            pin_dirs.push(dir.to_path_buf());
        }
        let d_type = unsafe { (*entry).d_type };
        if d_type != libc::DT_LNK && d_type != libc::DT_UNKNOWN {
            continue;
        }
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        if d_type == libc::DT_UNKNOWN {
            let link_path = dir.join(OsString::from_vec(name_bytes.to_vec()));
            let Ok(meta) = std::fs::symlink_metadata(&link_path) else {
                continue;
            };
            if !meta.file_type().is_symlink() {
                continue;
            }
        }
        *symlinks_seen += 1;

        *canonicalize_calls += 1;
        let link_path = dir.join(OsString::from_vec(name_bytes.to_vec()));
        if let Ok(real) = util::real_path(&link_path) {
            if real_targets.iter().any(|t| real.starts_with(t)) {
                out.push((link_path, real));
            }
        }
    }
    true
}

struct DirectWalkResult {
    links: Vec<(PathBuf, PathBuf)>,
    pin_dirs: Vec<PathBuf>,
    venvs: Vec<PathBuf>,
    unreadable: BTreeSet<PathBuf>,
    timed_out: bool,
}

/// Direct bounded walk used only in standalone tests (no `ScanBus` / `DirTree`).
fn direct_walk_home_links_and_venvs(
    home: &Path,
    real_targets: &[PathBuf],
    budget: Duration,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> DirectWalkResult {
    let deadline = Instant::now() + budget;
    let mut links = Vec::new();
    let mut pin_dirs = Vec::new();
    let mut venvs = Vec::new();
    let mut unreadable = BTreeSet::new();
    let mut timed_out = false;

    let Ok(_guard) = MaterializationGuard::enter() else {
        unreadable.insert(home.to_path_buf());
        return DirectWalkResult {
            links,
            pin_dirs,
            venvs,
            unreadable,
            timed_out: false,
        };
    };

    let root_dev = std::fs::symlink_metadata(home).ok().map(|m| m.dev());
    let mut stack = vec![(home.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if cancelled() || Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
            continue;
        };
        let dp = unsafe { libc::opendir(cpath.as_ptr()) };
        if dp.is_null() {
            unreadable.insert(dir);
            continue;
        }
        let mut saw_bin = false;
        let mut saw_lib = false;
        loop {
            let entry = unsafe { libc::readdir(dp) };
            if entry.is_null() {
                break;
            }
            let name_bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            if is_pin_file(name_bytes) && pin_dirs.last() != Some(&dir) {
                pin_dirs.push(dir.clone());
            }
            let name_os = OsString::from_vec(name_bytes.to_vec());
            let name_str = name_os.to_string_lossy();
            let child_path = dir.join(&name_os);
            let d_type = unsafe { (*entry).d_type };
            let is_dir;
            let is_lnk;
            if d_type == libc::DT_DIR {
                is_dir = true;
                is_lnk = false;
            } else if d_type == libc::DT_LNK {
                is_dir = false;
                is_lnk = true;
            } else if d_type == libc::DT_UNKNOWN {
                match std::fs::symlink_metadata(&child_path) {
                    Ok(m) => {
                        is_dir = m.file_type().is_dir();
                        is_lnk = m.file_type().is_symlink();
                    }
                    Err(_) => continue,
                }
            } else {
                continue;
            }

            if is_lnk {
                if !real_targets.is_empty() {
                    if let Ok(real) = util::real_path(&child_path) {
                        if real_targets.iter().any(|t| real.starts_with(t)) {
                            links.push((child_path, real));
                        }
                    }
                }
            } else if is_dir {
                saw_bin |= name_str == "bin";
                saw_lib |= name_str == "lib";
                if VENV_NAMES.contains(&name_str.as_ref()) {
                    venvs.push(child_path.clone());
                }
                if depth == 0 && (name_str == "Library" || name_str == ".Trash") {
                    continue;
                }
                if let Some(rdev) = root_dev {
                    if std::fs::symlink_metadata(&child_path)
                        .ok()
                        .is_some_and(|m| m.dev() != rdev)
                    {
                        continue;
                    }
                }
                if depth < 64 {
                    stack.push((child_path, depth + 1));
                }
            }
        }
        unsafe {
            libc::closedir(dp);
        }
        if saw_bin && saw_lib {
            venvs.push(dir);
        }
    }

    links.sort();
    links.dedup();
    venvs.sort();
    venvs.dedup();
    DirectWalkResult {
        links,
        pin_dirs,
        venvs,
        unreadable,
        timed_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::shell_probe::{ProbeMode, ShellProbe};
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Fixture {
        _tmp: tempfile::TempDir,
        paths: Paths,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().canonicalize().unwrap();
            Self {
                paths: Paths::from_home(&home),
                _tmp: tmp,
            }
        }

        fn exe(&self, rel: &str) -> PathBuf {
            let path = self.paths.home.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        fn holding(
            &self,
            root: &str,
            runtime: &str,
            aliases: &[&str],
            path: &[&str],
            venvs: &[&str],
        ) -> Option<String> {
            let probes = ShellProbes {
                probes: vec![ShellProbe {
                    shell: "zsh".into(),
                    program: "/bin/zsh".into(),
                    mode: ProbeMode::Terminal,
                    path: Some(path.iter().map(|p| self.paths.home.join(p)).collect()),
                    error: None,
                }],
            };
            let config = ToolsConfig::default();
            let env = ManagerEnv::default();
            let venvs: Vec<PathBuf> = venvs.iter().map(|v| self.paths.home.join(v)).collect();
            let aliases: Vec<String> = aliases.iter().map(|a| a.to_string()).collect();
            References::collect(
                &probes,
                &self.paths,
                &config,
                &venvs,
                Vec::new(),
                Vec::new(),
            )
            .holding(
                &self.paths.home.join(root),
                runtime,
                &aliases,
                &probes,
                &self.paths,
                &config,
                &env,
            )
        }
    }

    const UV: &str = ".local/share/uv/python";

    #[test]
    fn unreferenced_copy_is_free() {
        let f = Fixture::new();
        f.exe(&format!("{UV}/cpython-3.13/bin/python3.13"));
        f.exe("bin/other");
        assert_eq!(
            f.holding(&format!("{UV}/cpython-3.13"), "python", &[], &["bin"], &[]),
            None
        );
    }

    #[test]
    fn virtual_environment_through_an_alias_holds_its_python() {
        let f = Fixture::new();
        f.exe(&format!("{UV}/cpython-3.13.1/bin/python3.13"));
        let dir = f.paths.home.join(UV);
        symlink(dir.join("cpython-3.13.1"), dir.join("cpython-3.13")).unwrap();
        for (env, extra) in [
            ("dev/app/.venv", vec!["dev/app/.venv"]),
            (".local/share/uv/tools/ruff", vec![]),
        ] {
            let env_dir = f.paths.home.join(env);
            std::fs::create_dir_all(&env_dir).unwrap();
            let cfg = env_dir.join("pyvenv.cfg");
            std::fs::write(&cfg, format!("home = {}/cpython-3.13/bin\n", dir.display())).unwrap();
            let why = f.holding(&format!("{UV}/cpython-3.13.1"), "python", &[], &[], &extra);
            assert!(why.is_some_and(|w| w.contains(env)), "{env}");
            std::fs::remove_file(cfg).unwrap();
        }
    }

    #[test]
    fn versioned_command_link_and_path_entry_hold() {
        let f = Fixture::new();
        let py = f.exe(&format!("{UV}/cpython-3.13/bin/python3.13"));
        std::fs::create_dir_all(f.paths.home.join(".local/bin")).unwrap();
        symlink(&py, f.paths.home.join(".local/bin/python3.13")).unwrap();
        assert!(f
            .holding(&format!("{UV}/cpython-3.13"), "python", &[], &[], &[])
            .is_some());

        f.exe(".nvm/versions/node/v20/bin/node");
        assert!(f
            .holding(
                ".nvm/versions/node/v20",
                "node",
                &[],
                &["bin", ".nvm/versions/node/v20/bin"],
                &[]
            )
            .is_some());
    }

    #[test]
    fn launchd_job_holds_only_the_exact_version() {
        let f = Fixture::new();
        f.exe(".nvm/versions/node/v20.1/bin/node");
        f.exe(".nvm/versions/node/v20/bin/node");
        let agents = f.paths.home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        let node = f.paths.home.join(".nvm/versions/node/v20.1/bin/node");
        let mut dict = plist::Dictionary::new();
        dict.insert("Label".into(), plist::Value::String("com.test.job".into()));
        dict.insert(
            "Program".into(),
            plist::Value::String(node.display().to_string()),
        );
        plist::Value::Dictionary(dict)
            .to_file_xml(agents.join("job.plist"))
            .unwrap();
        assert!(f
            .holding(".nvm/versions/node/v20.1", "node", &[], &[], &[])
            .is_some());
        assert_eq!(
            f.holding(".nvm/versions/node/v20", "node", &[], &[], &[]),
            None
        );
        assert!(f
            .holding(".nvm/versions/node/v20.1.0", "node", &["v20.1"], &[], &[])
            .is_some());
    }

    #[test]
    fn launchd_binary_plist_checks_env_and_working_dir_and_rejects_corrupt_user_plist() {
        let f = Fixture::new();
        let node = f.exe(".nvm/versions/node/v22.0.0/bin/node");
        let agents = f.paths.home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();

        // EnvironmentVariables reference in binary plist
        let mut env_dict = plist::Dictionary::new();
        env_dict.insert(
            "PATH".into(),
            plist::Value::String(format!("{}:/usr/bin", node.parent().unwrap().display())),
        );
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "EnvironmentVariables".into(),
            plist::Value::Dictionary(env_dict),
        );
        // StandardOutPath referencing another version must NOT hold that version.
        let other = f.exe(".nvm/versions/node/v18.0.0/bin/node");
        dict.insert(
            "StandardOutPath".into(),
            plist::Value::String(format!("{}/out.log", other.parent().unwrap().display())),
        );
        plist::Value::Dictionary(dict)
            .to_file_binary(agents.join("env.plist"))
            .unwrap();

        assert!(f
            .holding(".nvm/versions/node/v22.0.0", "node", &[], &[], &[])
            .is_some());
        assert_eq!(
            f.holding(".nvm/versions/node/v18.0.0", "node", &[], &[], &[]),
            None
        );

        // Corrupt/unparseable plist in user's LaunchAgents makes evidence incomplete.
        std::fs::write(agents.join("broken.plist"), b"not a valid plist").unwrap();
        let why = f.holding(".nvm/versions/node/v18.0.0", "node", &[], &[], &[]);
        assert!(
            why.as_deref().is_some_and(|w| w.contains("broken.plist")),
            "corrupt user LaunchAgents plist must fail closed: {why:?}"
        );
    }

    #[test]
    fn tool_whose_command_differs_from_its_name_is_held_by_its_shim() {
        let f = Fixture::new();
        f.exe(".local/share/mise/installs/npm-prettier/3.0/bin/prettier");
        f.exe(".local/share/mise/shims/prettier");
        let root = ".local/share/mise/installs/npm-prettier/3.0";
        assert!(f
            .holding(root, "npm-prettier", &[], &[".local/share/mise/shims"], &[])
            .is_some());
        assert_eq!(f.holding(root, "npm-prettier", &[], &["bin"], &[]), None);
    }

    #[test]
    fn unreadable_documents_do_not_block_but_other_folders_do() {
        let home = Path::new("/h");
        let assess = |dirs: &[&str]| {
            let dirs = dirs.iter().map(PathBuf::from).collect();
            classify_unchecked_folders(home, None, &dirs, &BTreeSet::new())
        };
        let documents = assess(&["/h/Documents/a.rtfd", "/h/Documents/b.Pages/Data"]);
        assert_eq!(documents.blocking_reason, None);
        assert_eq!(
            documents.coverage_note.as_deref(),
            Some("Unchecked folders: document packages (2).")
        );
        assert!(assess(&["/h/Documents/a.rtfd", "/h/Documents/project"])
            .blocking_reason
            .is_some_and(|r| r.contains("~/Documents/project")));
    }

    #[test]
    fn a_folder_that_cannot_be_opened_leaves_the_link_search_incomplete() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let locked = tmp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        let targets = [tmp.path().join("runtime")];
        let search = |dir: &Path| {
            scan_dirs_for_links(&[dir.to_path_buf()], &targets, HOME_LINK_BUDGET, &|| false).2
        };
        assert!(!search(&locked));
        assert!(!search(&tmp.path().join("gone")));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let incomplete = search(&locked);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(incomplete);
    }

    #[test]
    fn links_are_followed_however_their_target_is_spelled() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let root = home.join(".nvm/v20");
        std::fs::create_dir_all(&root).unwrap();
        let links = home.join("links");
        std::fs::create_dir(&links).unwrap();
        std::os::unix::fs::symlink("/usr/bin/true", links.join("unrelated")).unwrap();
        let data = Path::new("/System/Volumes/Data").join(root.strip_prefix("/").unwrap());
        let mut expected = 0;
        for (name, target) in [("case", home.join(".NVM/v20")), ("data", data)] {
            if target.exists() {
                std::os::unix::fs::symlink(&target, links.join(name)).unwrap();
                expected += 1;
            }
        }
        let (found, _, incomplete) =
            scan_dirs_for_links(&[links], &[root], HOME_LINK_BUDGET, &|| false);
        assert_eq!(found.len(), expected, "{found:?}");
        assert!(!incomplete);
    }

    #[test]
    fn cleanup_finds_environments_under_any_name_in_a_known_project() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp.path().join("tools/custom");
        std::fs::create_dir_all(&env).unwrap();
        std::fs::write(env.join("pyvenv.cfg"), "home = /x\n").unwrap();
        assert_eq!(project_venv_candidates(&[tmp.path().into()]), [env]);
    }
}
