//! Project version-pin discovery, manager default reading, and fail-closed
//! version/channel matching.
//!
//! Reads version pins directly from every candidate project directory in the
//! walked trees (whether or not `projects::ProjectIndex` has a reference
//! there), preserves every version on an asdf `.tool-versions` line, reads
//! Volta user platform defaults and project selections, and carries any
//! truncation, permission, or parse error forward so incomplete evidence keeps
//! the copy.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::Paths;
use crate::inventory::DirectoryRef;
use crate::scan::global_tools::projects::{self, ProjectIndex, ProjectRef, SKIP_DIRS};
use crate::scan::global_tools::util;
use crate::scan::walk::DirTree;
use crate::scan::ScanCtx;

use super::discover::{normalize_runtime, ManagerEnv};

/// Discovered project pins, manager defaults, and any incompleteness errors
/// encountered while collecting them.
#[derive(Default, Debug)]
pub(crate) struct RuntimePins {
    index: ProjectIndex,
    /// Pins read directly from candidate directories and manager defaults.
    extra: Vec<ExtraPin>,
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
        collect_manager_defaults(&paths, &env, &mut pins.extra, &mut pins.incomplete);
        pins.extra.sort();
        pins.extra.dedup();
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

    // If explicit project_roots are configured, also re-index them (typically
    // a small set of repo roots).
    if !configured_project_roots.is_empty() {
        let roots: Vec<PathBuf> = configured_project_roots
            .iter()
            .map(|r| paths.expand(r))
            .collect();
        let idx = projects::index_roots(&roots, max_depth, budget);
        if idx.coverage.truncated {
            pins.incomplete.push((
                None,
                "project pin search was truncated by project/time limit".into(),
            ));
        }
        dirs.extend(idx.project_dirs());
        let walked = walk_candidate_dirs(&roots, max_depth, budget, &mut pins.incomplete);
        dirs.extend(walked);
    }

    let dir_vec: Vec<PathBuf> = dirs.iter().cloned().collect();
    let index = if dir_vec.is_empty() {
        ProjectIndex::default()
    } else {
        projects::index_candidate_dirs(dir_vec.clone(), budget)
    };
    if index.coverage.truncated {
        pins.incomplete.push((
            None,
            "project pin search was truncated by project/time limit".into(),
        ));
    }

    for dir in &dir_vec {
        if dir.is_dir() {
            collect_direct_pins(dir, &mut pins.extra, &mut pins.incomplete);
        }
    }
    collect_manager_defaults(paths, env, &mut pins.extra, &mut pins.incomplete);

    pins.index = index;
    pins.checked_projects = dir_vec;
    pins.extra.sort();
    pins.extra.dedup();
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
    all_candidates.extend(tree_candidates.iter().cloned());
    all_candidates.extend(fallback_candidates.iter().cloned());

    let mut indexes = Vec::new();
    if !tree_candidates.is_empty() {
        indexes.push(projects::index_candidate_dirs(tree_candidates, budget));
    }
    if !fallback_roots.is_empty() {
        indexes.push(projects::index_roots(&fallback_roots, max_depth, budget));
    }

    let mut truncated = indexes.iter().any(|i| i.coverage.truncated);
    let mut unreadable_from_index = Vec::new();
    for idx in &indexes {
        unreadable_from_index.extend(idx.unreadable_dirs().iter().cloned());
    }

    // Merge into one ProjectIndex if needed; typically only one path runs.
    let index = match indexes.len() {
        0 => ProjectIndex::default(),
        1 => indexes.into_iter().next().unwrap(),
        _ => {
            let dirs: BTreeSet<PathBuf> = indexes
                .iter()
                .flat_map(ProjectIndex::project_dirs)
                .collect();
            let merged = projects::index_candidate_dirs(dirs, budget);
            truncated |= merged.coverage.truncated;
            merged
        }
    };

    if truncated {
        incomplete.push((
            None,
            "project pin search was truncated by project/time limit".into(),
        ));
    }
    for dir in unreadable_from_index {
        incomplete.push((
            None,
            format!("could not read project directory {}", dir.display()),
        ));
    }

    let mut extra = Vec::new();
    let mut checked_projects = BTreeSet::new();
    let started = Instant::now();
    for dir in &all_candidates {
        if started.elapsed() > budget {
            incomplete.push((None, "direct project pin scan exceeded time budget".into()));
            break;
        }
        let before_pins = extra.len();
        let before_err = incomplete.len();
        let had_pin_file = collect_direct_pins(dir, &mut extra, &mut incomplete);
        if had_pin_file || extra.len() > before_pins || incomplete.len() > before_err {
            checked_projects.insert(dir.clone());
        }
    }
    // Folders the project search does not reach: hidden, or nested too deep.
    // Their `package.json` ranges are left out; package managers keep many.
    for dir in pin_dirs {
        if all_candidates.contains(dir) {
            continue;
        }
        if started.elapsed() > budget {
            incomplete.push((None, "direct project pin scan exceeded time budget".into()));
            break;
        }
        if collect_version_files(dir, &mut extra, &mut incomplete)
            | collect_exact_package_pin(dir, &mut extra, &mut incomplete)
        {
            checked_projects.insert(dir.clone());
        }
    }
    checked_projects.extend(index.project_dirs());

    extra.sort();
    extra.dedup();

    RuntimePins {
        index,
        extra,
        checked_projects: checked_projects.into_iter().collect(),
        incomplete,
    }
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
        if start.elapsed() > budget {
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
/// other I/O error (permission denied, non-UTF-8, etc.).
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
    let mut add = |source: PathBuf, runtime: &str, version: Option<String>| {
        out.push(ExtraPin {
            project: PathBuf::from("manager default"),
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

    // asdf / mise global ~/.tool-versions
    let home_tv = home.join(".tool-versions");
    parse_tool_versions_file(&home_tv, Path::new("manager default"), out, incomplete);

    // mise global config files (honoring MISE_GLOBAL_CONFIG_FILE / MISE_CONFIG_DIR / XDG_CONFIG_HOME)
    for source in env.mise_global_config_files(paths) {
        parse_mise_toml_file(&source, Path::new("manager default"), out, incomplete);
    }
}

fn parse_tool_versions_file(
    path: &Path,
    project: &Path,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) -> bool {
    match read_optional_file(path) {
        Ok(Some(text)) => {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or(line).trim();
                let mut it = line.split_whitespace();
                let Some(tool) = it.next() else { continue };
                let (runtime, _) = normalize_runtime(tool);
                for ver in it {
                    out.push(ExtraPin {
                        project: project.to_path_buf(),
                        source: path.to_path_buf(),
                        runtime: runtime.clone(),
                        declared_version: Some(ver.to_string()),
                    });
                }
            }
            true
        }
        Ok(None) => false,
        Err(err) => {
            incomplete.push((None, err));
            true
        }
    }
}

fn parse_mise_toml_file(
    path: &Path,
    project: &Path,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) -> bool {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return false,
        Err(err) => {
            incomplete.push((None, err));
            return true;
        }
    };
    let val = match toml::from_str::<toml::Value>(&text) {
        Ok(v) => v,
        Err(e) => {
            incomplete.push((None, format!("could not parse {} ({e})", path.display())));
            return true;
        }
    };
    let Some(tools) = val.get("tools").and_then(|t| t.as_table()) else {
        return true;
    };
    for (tool, spec) in tools {
        let (runtime, _) = normalize_runtime(&tool.replace([':', '/'], "-"));
        let items = match spec {
            toml::Value::Array(arr) => arr.clone(),
            one => vec![one.clone()],
        };
        for item in items {
            let ver = item
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    item.get("version")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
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
    true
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

/// Read all supported runtime version-pin files directly from `project`.
/// Returns `true` if any pin file existed in `project`.
fn collect_direct_pins(
    project: &Path,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) -> bool {
    let mut found_any = collect_version_files(project, out, incomplete);

    // package.json: volta, engines, packageManager
    let pkg_json = project.join("package.json");
    match read_optional_file(&pkg_json) {
        Ok(Some(text)) => {
            found_any = true;
            parse_package_json_pins(project, &pkg_json, &text, 0, out, incomplete);
        }
        Ok(None) => {}
        Err(err) => {
            found_any = true;
            incomplete.push((Some("node".into()), err.clone()));
            incomplete.push((Some("bun".into()), err));
        }
    }

    found_any
}

/// Only a `package.json` that picks an exact Node or Bun: through Volta, or
/// `packageManager`. Returns `true` if there was one, or it was unreadable.
fn collect_exact_package_pin(
    project: &Path,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) -> bool {
    let pkg_json = project.join("package.json");
    match read_optional_file(&pkg_json) {
        Ok(Some(text)) => {
            let exact = text.contains("\"volta\"")
                || (text.contains("\"packageManager\"") && text.contains("bun"));
            if exact {
                parse_package_json_pins(project, &pkg_json, &text, 0, out, incomplete);
            }
            exact
        }
        Ok(None) => false,
        Err(err) => {
            incomplete.push((Some("node".into()), err.clone()));
            incomplete.push((Some("bun".into()), err));
            true
        }
    }
}

/// mise configuration a project may have, relative to it.
const MISE_FILES: &[&str] = &[
    ".mise.toml",
    "mise.toml",
    ".mise.local.toml",
    "mise.local.toml",
    ".config/mise.toml",
    ".config/mise.local.toml",
    ".config/mise/config.toml",
    ".config/mise/config.local.toml",
    ".mise/config.toml",
    ".mise/config.local.toml",
    "mise/config.toml",
    "mise/config.local.toml",
];
const MISE_CONF_DIR: &str = ".config/mise/conf.d";

/// The project that file `name` in `dir` pins a version for, if it is a pin
/// file. Names match in any case, as they do on most Mac disks.
pub(crate) fn pin_project(dir: &Path, name: &[u8]) -> Option<PathBuf> {
    const NAMES: &[&str] = &[
        ".nvmrc",
        ".node-version",
        ".python-version",
        ".ruby-version",
        ".bun-version",
        ".tool-versions",
        "rust-toolchain",
        "rust-toolchain.toml",
        "package.json",
    ];
    let is = |want: &str| name.eq_ignore_ascii_case(want.as_bytes());
    if NAMES.iter().any(|want| is(want)) {
        return Some(dir.to_path_buf());
    }
    if !name.to_ascii_lowercase().ends_with(b".toml") {
        return None;
    }
    // Longest first, so `.config/mise.toml` belongs to `.config`'s parent.
    let mut files: Vec<&Path> = MISE_FILES.iter().map(Path::new).collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.components().count()));
    for file in files {
        let (parent, file_name) = (file.parent()?, file.file_name()?.to_str()?);
        if is(file_name) && dir.ends_with(parent) {
            return dir
                .ancestors()
                .nth(parent.components().count())
                .map(Path::to_path_buf);
        }
    }
    dir.ends_with(MISE_CONF_DIR)
        .then(|| dir.ancestors().nth(3).map(Path::to_path_buf))
        .flatten()
}

/// Every pin file except `package.json`.
fn collect_version_files(
    project: &Path,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) -> bool {
    let mut found_any = false;

    // Single-runtime version files
    for (file, runtime, multi_line) in [
        (".nvmrc", "node", false),
        (".node-version", "node", false),
        (".python-version", "python", true),
        (".ruby-version", "ruby", false),
        (".bun-version", "bun", false),
    ] {
        let path = project.join(file);
        match read_optional_file(&path) {
            Ok(Some(text)) => {
                found_any = true;
                if multi_line {
                    for line in text.lines() {
                        let line = line.split('#').next().unwrap_or(line).trim();
                        if !line.is_empty() {
                            out.push(ExtraPin {
                                project: project.to_path_buf(),
                                source: path.clone(),
                                runtime: runtime.into(),
                                declared_version: Some(line.to_string()),
                            });
                        }
                    }
                } else {
                    let v = text
                        .lines()
                        .map(|l| l.split('#').next().unwrap_or(l).trim())
                        .find(|l| !l.is_empty());
                    if let Some(v) = v {
                        out.push(ExtraPin {
                            project: project.to_path_buf(),
                            source: path,
                            runtime: runtime.into(),
                            declared_version: Some(v.to_string()),
                        });
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                found_any = true;
                incomplete.push((Some(runtime.into()), err));
            }
        }
    }

    // .tool-versions (asdf / mise) — preserve EVERY version on every line.
    if parse_tool_versions_file(&project.join(".tool-versions"), project, out, incomplete) {
        found_any = true;
    }

    // mise.toml variants
    let conf_dir = util::list_dir(&project.join(MISE_CONF_DIR));
    let conf_files = conf_dir
        .into_iter()
        .filter(|p| p.extension().is_some_and(|ext| ext == "toml"));
    for path in MISE_FILES.iter().map(|f| project.join(f)).chain(conf_files) {
        if parse_mise_toml_file(&path, project, out, incomplete) {
            found_any = true;
        }
    }

    // rust-toolchain (plain channel OR TOML) and rust-toolchain.toml
    for file in ["rust-toolchain", "rust-toolchain.toml"] {
        let path = project.join(file);
        match read_optional_file(&path) {
            Ok(Some(text)) => {
                found_any = true;
                let trimmed = text.trim();
                // Like rustup: a lone line is a channel, anything longer TOML.
                if file == "rust-toolchain.toml"
                    || trimmed.starts_with('[')
                    || trimmed.lines().count() > 1
                {
                    match toml::from_str::<toml::Value>(&text) {
                        Ok(val) => {
                            if let Some(ch) = val
                                .get("toolchain")
                                .and_then(|t| t.get("channel"))
                                .and_then(|c| c.as_str())
                            {
                                out.push(ExtraPin {
                                    project: project.to_path_buf(),
                                    source: path,
                                    runtime: "rust".into(),
                                    declared_version: Some(ch.to_string()),
                                });
                            } else if let Some(at) = val
                                .get("toolchain")
                                .and_then(|t| t.get("path"))
                                .and_then(|p| p.as_str())
                            {
                                match toolchain_at(&project.join(at)) {
                                    Ok(Some(name)) => out.push(ExtraPin {
                                        project: project.to_path_buf(),
                                        source: path,
                                        runtime: "rust".into(),
                                        declared_version: Some(name),
                                    }),
                                    Ok(None) => {}
                                    Err(err) => incomplete.push((Some("rust".into()), err)),
                                }
                            } else {
                                incomplete.push((
                                    Some("rust".into()),
                                    format!(
                                        "{} did not specify a toolchain channel",
                                        path.display()
                                    ),
                                ));
                            }
                        }
                        Err(e) => incomplete.push((
                            Some("rust".into()),
                            format!("could not parse {} ({e})", path.display()),
                        )),
                    }
                } else if !trimmed.is_empty() {
                    let first = trimmed.lines().next().unwrap_or(trimmed).trim();
                    out.push(ExtraPin {
                        project: project.to_path_buf(),
                        source: path,
                        runtime: "rust".into(),
                        declared_version: Some(first.to_string()),
                    });
                }
            }
            Ok(None) => {}
            Err(err) => {
                found_any = true;
                incomplete.push((Some("rust".into()), err));
            }
        }
    }

    found_any
}

fn parse_package_json_pins(
    project: &Path,
    source: &Path,
    text: &str,
    depth: usize,
    out: &mut Vec<ExtraPin>,
    incomplete: &mut Vec<(Option<String>, String)>,
) {
    let val = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("could not parse {} ({e})", source.display());
            incomplete.push((Some("node".into()), msg.clone()));
            incomplete.push((Some("bun".into()), msg));
            return;
        }
    };

    // Volta project pins (`volta.node`, plus `volta.extends`).
    if let Some(volta) = val.get("volta").and_then(|v| v.as_object()) {
        if let Some(node) = volta.get("node").and_then(|v| v.as_str()) {
            let v = node.trim();
            if !v.is_empty() {
                out.push(ExtraPin {
                    project: project.to_path_buf(),
                    source: source.to_path_buf(),
                    runtime: "node".into(),
                    declared_version: Some(v.to_string()),
                });
            }
        }
        if let Some(extends) = volta.get("extends").and_then(|v| v.as_str()) {
            if depth >= 4 {
                incomplete.push((
                    Some("node".into()),
                    format!("{} continues a long volta.extends chain", source.display()),
                ));
            } else {
                let base_dir = source.parent().unwrap_or(project);
                let target = base_dir.join(extends);
                match read_optional_file(&target) {
                    Ok(Some(ext_text)) => {
                        parse_package_json_pins(
                            project,
                            &target,
                            &ext_text,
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
    }

    // `engines` (`node`, `bun`, `python`, `ruby`, `deno`).
    if let Some(engines) = val.get("engines").and_then(|v| v.as_object()) {
        for (k, v) in engines {
            let Some(spec) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let runtime = match k.to_ascii_lowercase().as_str() {
                "node" | "nodejs" => Some("node"),
                "bun" => Some("bun"),
                "python" | "python3" => Some("python"),
                "ruby" => Some("ruby"),
                "deno" => Some("deno"),
                _ => None,
            };
            if let Some(rt) = runtime {
                out.push(ExtraPin {
                    project: project.to_path_buf(),
                    source: source.to_path_buf(),
                    runtime: rt.into(),
                    declared_version: Some(spec.to_string()),
                });
            }
        }
    }

    // `packageManager` (e.g. `bun@1.1.20`)
    if let Some(pm) = val.get("packageManager").and_then(|v| v.as_str()) {
        let (tool, ver) = pm
            .split_once('@')
            .map(|(t, v)| (t.trim(), Some(v.trim().to_string())))
            .unwrap_or((pm.trim(), None));
        if tool.eq_ignore_ascii_case("bun") {
            out.push(ExtraPin {
                project: project.to_path_buf(),
                source: source.to_path_buf(),
                runtime: "bun".into(),
                declared_version: ver,
            });
        }
    }
}

/// Tool keys in `ProjectIndex` that correspond to a canonical runtime name.
fn pin_lookup_names(runtime: &str) -> Vec<&str> {
    match runtime {
        "node" => vec!["node", "nodejs"],
        "python" => vec!["python", "python3"],
        "bun" => vec!["bun"],
        "go" => vec!["go", "golang"],
        "ruby" => vec!["ruby"],
        "deno" => vec!["deno"],
        "java" => vec!["java", "openjdk"],
        "rust" => vec!["rust", "rustc"],
        other => vec![other],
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
        let names = pin_lookup_names(runtime);
        let mut matched: Vec<MatchedPin> = Vec::new();

        for pref in self.index.version_pins(&names) {
            if self.is_replaced_by_extra(&pref) {
                continue;
            }
            if pin_matches(runtime, version, aliases, pref.declared_version.as_deref()) {
                matched.push(MatchedPin {
                    project: pref.project,
                    source: pref.source,
                    spec: pref.declared_version,
                });
            }
        }

        for extra in &self.extra {
            if extra.runtime == runtime
                && pin_matches(runtime, version, aliases, extra.declared_version.as_deref())
            {
                matched.push(MatchedPin {
                    project: extra.project.clone(),
                    source: extra.source.clone(),
                    spec: extra.declared_version.clone(),
                });
            }
        }

        matched.sort_by(|a, b| {
            (&a.project, &a.source, &a.spec).cmp(&(&b.project, &b.source, &b.spec))
        });
        matched.dedup();
        matched
    }

    /// When `projects.rs` produced a `declared_version: None` placeholder for a
    /// non-string `mise.toml` entry that we parsed concretely into `self.extra`,
    /// prefer the concrete `extra` pins instead of letting the `None`
    /// placeholder wildly pin every version.
    fn is_replaced_by_extra(&self, pref: &ProjectRef) -> bool {
        pref.declared_version.is_none()
            && pref.kind == "tool_versions"
            && self
                .extra
                .iter()
                .any(|e| e.source == pref.source && e.project == pref.project)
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
    let pin_norm = raw_pin.trim_start_matches(['v', 'V', '=']).trim();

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
