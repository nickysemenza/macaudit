//! Project version-pin discovery and manager default reading.
//!
//! Every supported project version file lives in one table (`PIN_SOURCES`).
//! Project reads run on a blocking thread guarded by `MaterializationGuard` so
//! macOS never downloads evicted iCloud files while scanning. Read or parse
//! issues are tracked briefly so rows can report what could not be checked.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::Paths;
use crate::scan::global_tools::projects::SKIP_DIRS;
use crate::scan::global_tools::util;
use crate::scan::walk::listing::MaterializationGuard;
use crate::scan::ScanCtx;

use super::discover::{normalize_runtime, ManagerEnv};

/// Document bundles macOS stores as directories; skip them during project walks.
const DOCUMENT_PACKAGES: &[&str] = &[
    "rtfd",
    "pages",
    "numbers",
    "key",
    "graffle",
    "sketch",
    "logicx",
    "band",
    "scriv",
    "photoslibrary",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AffectedRuntimes {
    All,
    Only(&'static [&'static str]),
}

type PinReader =
    fn(source: &PinSource, project: &Path, path: &Path, out: &mut Vec<Pin>, errors: &mut PinErrors);

/// One row in the single source-of-truth table of project version files.
pub(crate) struct PinSource {
    /// Exact filename at the project root (matched ASCII case-insensitively).
    pub filename: &'static str,
    /// Runtimes this file can pin.
    pub affects: AffectedRuntimes,
    read: PinReader,
}

const PACKAGE_JSON_RUNTIMES: &[&str] = &["node", "bun", "npm", "pnpm", "yarn", "deno"];

/// Single source of truth for project runtime version files.
pub(crate) const PIN_SOURCES: &[PinSource] = &[
    PinSource {
        filename: ".nvmrc",
        affects: AffectedRuntimes::Only(&["node"]),
        read: read_version_file,
    },
    PinSource {
        filename: ".node-version",
        affects: AffectedRuntimes::Only(&["node"]),
        read: read_version_file,
    },
    PinSource {
        filename: ".python-version",
        affects: AffectedRuntimes::Only(&["python"]),
        read: read_version_file,
    },
    PinSource {
        filename: ".ruby-version",
        affects: AffectedRuntimes::Only(&["ruby"]),
        read: read_version_file,
    },
    PinSource {
        filename: ".bun-version",
        affects: AffectedRuntimes::Only(&["bun"]),
        read: read_version_file,
    },
    PinSource {
        filename: ".go-version",
        affects: AffectedRuntimes::Only(&["go"]),
        read: read_version_file,
    },
    PinSource {
        filename: ".java-version",
        affects: AffectedRuntimes::Only(&["java"]),
        read: read_version_file,
    },
    PinSource {
        filename: ".tool-versions",
        affects: AffectedRuntimes::All,
        read: read_tool_versions,
    },
    PinSource {
        filename: "mise.toml",
        affects: AffectedRuntimes::All,
        read: read_mise_toml,
    },
    PinSource {
        filename: ".mise.toml",
        affects: AffectedRuntimes::All,
        read: read_mise_toml,
    },
    PinSource {
        filename: "mise.local.toml",
        affects: AffectedRuntimes::All,
        read: read_mise_toml,
    },
    PinSource {
        filename: "rust-toolchain",
        affects: AffectedRuntimes::Only(&["rust"]),
        read: read_rust_toolchain,
    },
    PinSource {
        filename: "rust-toolchain.toml",
        affects: AffectedRuntimes::Only(&["rust"]),
        read: read_rust_toolchain_toml,
    },
    PinSource {
        filename: "package.json",
        affects: AffectedRuntimes::Only(PACKAGE_JSON_RUNTIMES),
        read: read_package_json,
    },
];

#[derive(Default, Debug)]
struct PinErrors {
    guard_failed: bool,
    timed_out: bool,
    unreadable_dirs: usize,
    all_runtime_files: usize,
    per_runtime_files: BTreeMap<String, usize>,
}

impl PinErrors {
    fn record_file(&mut self, affects: AffectedRuntimes) {
        match affects {
            AffectedRuntimes::All => self.all_runtime_files += 1,
            AffectedRuntimes::Only(rts) => {
                for rt in rts {
                    *self.per_runtime_files.entry((*rt).to_string()).or_default() += 1;
                }
            }
        }
    }

    fn record_runtime(&mut self, runtime: &str) {
        *self
            .per_runtime_files
            .entry(runtime.to_string())
            .or_default() += 1;
    }

    fn summary_for(&self, runtime: &str) -> Option<String> {
        let mut parts = Vec::new();
        if self.guard_failed {
            parts.push("project pin check skipped (could not guard cloud files)".to_string());
            return Some(parts.join("; "));
        }
        if self.timed_out {
            parts.push("project pin check timed out".to_string());
        }
        if self.unreadable_dirs > 0 {
            parts.push(if self.unreadable_dirs == 1 {
                "1 project folder could not be read".to_string()
            } else {
                format!("{} project folders could not be read", self.unreadable_dirs)
            });
        }
        let file_errs =
            self.all_runtime_files + self.per_runtime_files.get(runtime).copied().unwrap_or(0);
        if file_errs > 0 {
            parts.push(if file_errs == 1 {
                "1 pin file could not be read".to_string()
            } else {
                format!("{file_errs} pin files could not be read")
            });
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

#[derive(Default, Debug)]
pub(crate) struct RuntimePins {
    pins: Vec<Pin>,
    errors: PinErrors,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pin {
    project: PathBuf,
    runtime: String,
    spec: String,
    /// Managers this default belongs to; `None` for a project pin.
    default_of: Option<&'static [&'static str]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MatchedPin {
    pub project: PathBuf,
    pub spec: String,
    pub is_default: bool,
}

impl MatchedPin {
    pub(crate) fn label(&self) -> String {
        if self.is_default {
            return format!("manager default ({})", self.spec);
        }
        let proj = self
            .project
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| self.project.display().to_string());
        format!("{proj} ({})", self.spec)
    }
}

/// Discover project version pins and manager defaults on a blocking thread
/// protected by `MaterializationGuard`.
pub(crate) async fn discover_project_pins(ctx: &ScanCtx, env: &ManagerEnv) -> RuntimePins {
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
    let token = ctx.token.clone();

    tokio::task::spawn_blocking(move || {
        let mut pins = RuntimePins::default();
        let Ok(_materialization) = MaterializationGuard::enter() else {
            pins.errors.guard_failed = true;
            return pins;
        };

        let started = Instant::now();
        let dirs =
            walk_candidate_dirs(&roots, max_depth, budget, started, &token, &mut pins.errors);
        for dir in &dirs {
            if token.is_cancelled() {
                break;
            }
            if budget.is_zero() || started.elapsed() > budget {
                pins.errors.timed_out = true;
                break;
            }
            collect_project_pins(dir, &mut pins.pins, &mut pins.errors);
        }
        if !token.is_cancelled() {
            collect_manager_defaults(&paths, &env, &mut pins.pins, &mut pins.errors);
        }
        pins.pins.sort();
        pins.pins.dedup();
        pins
    })
    .await
    .unwrap_or_else(|_| {
        let mut pins = RuntimePins::default();
        pins.errors.guard_failed = true;
        pins
    })
}

fn is_skipped_dir(name: &str) -> bool {
    if name.starts_with('.') || SKIP_DIRS.contains(&name) {
        return true;
    }
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            DOCUMENT_PACKAGES
                .iter()
                .any(|d| ext.eq_ignore_ascii_case(d))
        })
}

fn walk_candidate_dirs(
    roots: &[PathBuf],
    max_depth: usize,
    budget: Duration,
    started: Instant,
    token: &tokio_util::sync::CancellationToken,
    errors: &mut PinErrors,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = roots
        .iter()
        .filter(|r| r.is_dir())
        .map(|r| (r.clone(), 0))
        .collect();
    while let Some((dir, depth)) = stack.pop() {
        if token.is_cancelled() {
            break;
        }
        if budget.is_zero() || started.elapsed() > budget {
            errors.timed_out = true;
            break;
        }
        out.push(dir.clone());
        if depth >= max_depth {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => {
                errors.unreadable_dirs += 1;
                continue;
            }
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let n = name.to_string_lossy();
            if is_skipped_dir(&n) {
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

fn collect_project_pins(project: &Path, out: &mut Vec<Pin>, errors: &mut PinErrors) {
    let rd = match std::fs::read_dir(project) {
        Ok(rd) => rd,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return,
        Err(_) => {
            errors.unreadable_dirs += 1;
            return;
        }
    };

    let mut matched: Vec<(&'static PinSource, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(source) = PIN_SOURCES
            .iter()
            .find(|s| name_str.eq_ignore_ascii_case(s.filename))
        {
            matched.push((source, entry.path()));
        }
    }
    matched.sort_by(|a, b| a.1.cmp(&b.1));
    for (source, path) in matched {
        (source.read)(source, project, &path, out, errors);
    }
}

fn read_optional_file(path: &Path) -> Result<Option<String>, std::io::Error> {
    match util::read_regular_text(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Read version defaults configured directly in each manager.
fn collect_manager_defaults(
    paths: &Paths,
    env: &ManagerEnv,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let home = &paths.home;
    let default_proj = Path::new("manager default");
    let mut add = |manager: &'static [&'static str], runtime: &str, version: String| {
        out.push(Pin {
            project: default_proj.to_path_buf(),
            runtime: runtime.into(),
            spec: version,
            default_of: Some(manager),
        });
    };

    // nvm default alias (including simple chained aliases under ~/.nvm/alias/).
    let nvm_default = home.join(".nvm/alias/default");
    match read_optional_file(&nvm_default) {
        Ok(Some(text)) => {
            let mut cur = text.trim().to_string();
            for _ in 0..6 {
                if cur.is_empty() {
                    break;
                }
                add(&["nvm"], "node", cur.clone());
                if cur.contains('/') || cur.contains("..") {
                    break;
                }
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
                    Err(_) => {
                        errors.record_runtime("node");
                        break;
                    }
                }
            }
        }
        Ok(None) => {}
        Err(_) => errors.record_runtime("node"),
    }

    // pyenv global version(s)
    match read_optional_file(&home.join(".pyenv/version")) {
        Ok(Some(text)) => {
            for version in text.split_whitespace() {
                if !version.starts_with('#') {
                    add(&["pyenv"], "python", version.into());
                }
            }
        }
        Ok(None) => {}
        Err(_) => errors.record_runtime("python"),
    }

    // Volta user default (~/.volta/tools/user/platform.json)
    match read_optional_file(&home.join(".volta/tools/user/platform.json")) {
        Ok(Some(text)) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(val) => {
                if let Some(node_val) = val.get("node").filter(|v| !v.is_null()) {
                    let ver = node_val
                        .as_str()
                        .or_else(|| node_val.get("runtime").and_then(|r| r.as_str()))
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(v) = ver {
                        add(&["volta"], "node", v.to_string());
                    } else {
                        errors.record_runtime("node");
                    }
                }
            }
            Err(_) => errors.record_runtime("node"),
        },
        Ok(None) => {}
        Err(_) => errors.record_runtime("node"),
    }

    // uv global Python pin
    let uv_global = env
        .xdg_config_home
        .as_deref()
        .map(|d| expand_path(d, paths).join("uv/.python-version"))
        .unwrap_or_else(|| home.join(".config/uv/.python-version"));
    let uv_start = out.len();
    read_version_file(
        pin_source(".python-version"),
        default_proj,
        &uv_global,
        out,
        errors,
    );
    for p in &mut out[uv_start..] {
        p.default_of = Some(&["uv"]);
    }

    // asdf / mise global ~/.tool-versions
    let tv_start = out.len();
    read_tool_versions(
        pin_source(".tool-versions"),
        default_proj,
        &home.join(".tool-versions"),
        out,
        errors,
    );
    for p in &mut out[tv_start..] {
        p.default_of = Some(&["mise", "asdf"]);
    }

    // mise global config files
    let mise_source = pin_source("mise.toml");
    for cfg in env.mise_global_config_files(paths) {
        let start = out.len();
        read_mise_toml(mise_source, default_proj, &cfg, out, errors);
        for p in &mut out[start..] {
            p.default_of = Some(&["mise"]);
        }
    }
}

fn pin_source(filename: &str) -> &'static PinSource {
    PIN_SOURCES
        .iter()
        .find(|s| s.filename == filename)
        .expect("built-in pin source must exist in PIN_SOURCES")
}

fn expand_path(path: &Path, paths: &Paths) -> PathBuf {
    path.to_str()
        .map(|s| paths.expand(s))
        .unwrap_or_else(|| path.to_path_buf())
}

fn single_runtime(source: &PinSource) -> &'static str {
    match source.affects {
        AffectedRuntimes::Only([rt]) => rt,
        _ => unreachable!("single-runtime reader must declare one runtime"),
    }
}

fn read_version_file(
    source: &PinSource,
    project: &Path,
    path: &Path,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(_) => {
            errors.record_file(source.affects);
            return;
        }
    };
    let runtime = single_runtime(source);
    let mut found = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or(line).trim();
        for token in line.split_whitespace() {
            found = true;
            out.push(Pin {
                project: project.to_path_buf(),
                runtime: runtime.into(),
                spec: token.to_string(),
                default_of: None,
            });
        }
    }
    if !found {
        errors.record_file(source.affects);
    }
}

fn read_tool_versions(
    source: &PinSource,
    project: &Path,
    path: &Path,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(_) => {
            errors.record_file(source.affects);
            return;
        }
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or(line).trim();
        let mut it = line.split_whitespace();
        let Some(tool) = it.next() else { continue };
        let (runtime, _) = normalize_runtime(tool);
        for ver in it {
            out.push(Pin {
                project: project.to_path_buf(),
                runtime: runtime.clone(),
                spec: ver.to_string(),
                default_of: None,
            });
        }
    }
}

fn read_mise_toml(
    source: &PinSource,
    project: &Path,
    path: &Path,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(_) => {
            errors.record_file(source.affects);
            return;
        }
    };
    let Ok(table) = toml::from_str::<toml::Table>(&text) else {
        errors.record_file(source.affects);
        return;
    };
    let Some(tools) = table.get("tools").and_then(|v| v.as_table()) else {
        return;
    };
    for (tool, spec) in tools {
        let stripped = tool.strip_prefix("core:").unwrap_or(tool);
        let (runtime, _) = normalize_runtime(&stripped.replace([':', '/'], "-"));
        let items: Vec<&toml::Value> = match spec {
            toml::Value::Array(arr) => arr.iter().collect(),
            one => vec![one],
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
            if let Some(ver) = ver {
                out.push(Pin {
                    project: project.to_path_buf(),
                    runtime: runtime.clone(),
                    spec: ver,
                    default_of: None,
                });
            }
        }
    }
}

fn parse_rust_toolchain_toml_text(
    source: &PinSource,
    project: &Path,
    text: &str,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        errors.record_file(source.affects);
        return;
    };
    if let Some(ch) = table
        .get("toolchain")
        .and_then(|t| t.as_table())
        .and_then(|t| t.get("channel"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push(Pin {
            project: project.to_path_buf(),
            runtime: "rust".into(),
            spec: ch.to_string(),
            default_of: None,
        });
    }
}

fn read_rust_toolchain_toml(
    source: &PinSource,
    project: &Path,
    path: &Path,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(_) => {
            errors.record_file(source.affects);
            return;
        }
    };
    parse_rust_toolchain_toml_text(source, project, &text, out, errors);
}

fn read_rust_toolchain(
    source: &PinSource,
    project: &Path,
    path: &Path,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(_) => {
            errors.record_file(source.affects);
            return;
        }
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        errors.record_file(source.affects);
        return;
    }
    if trimmed.starts_with('[') || trimmed.lines().count() > 1 {
        parse_rust_toolchain_toml_text(source, project, &text, out, errors);
    } else if !trimmed.starts_with('#') && !trimmed.contains(char::is_whitespace) {
        out.push(Pin {
            project: project.to_path_buf(),
            runtime: "rust".into(),
            spec: trimmed.to_string(),
            default_of: None,
        });
    }
}

fn read_package_json(
    source: &PinSource,
    project: &Path,
    path: &Path,
    out: &mut Vec<Pin>,
    errors: &mut PinErrors,
) {
    let text = match read_optional_file(path) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        Err(_) => {
            errors.record_file(source.affects);
            return;
        }
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
        errors.record_file(source.affects);
        return;
    };
    let Some(root) = val.as_object() else {
        errors.record_file(source.affects);
        return;
    };

    if let Some(volta) = root.get("volta").and_then(|v| v.as_object()) {
        for (key, runtime) in [
            ("node", "node"),
            ("npm", "npm"),
            ("pnpm", "pnpm"),
            ("yarn", "yarn"),
        ] {
            if let Some(ver) = volta
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push(Pin {
                    project: project.to_path_buf(),
                    runtime: runtime.into(),
                    spec: ver.to_string(),
                    default_of: None,
                });
            }
        }
    }

    if let Some(pm) = root
        .get("packageManager")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some((t, v)) = pm.split_once('@') {
            let v = v.split('+').next().unwrap_or(v).trim();
            if !t.trim().is_empty() && !v.is_empty() {
                let (runtime, _) = normalize_runtime(t.trim());
                out.push(Pin {
                    project: project.to_path_buf(),
                    runtime,
                    spec: v.to_string(),
                    default_of: None,
                });
            }
        }
    }

    if let Some(engines) = root.get("engines").and_then(|v| v.as_object()) {
        for (k, v) in engines {
            let Some(rt) = package_json_engine_runtime(k) else {
                continue;
            };
            if let Some(spec) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                out.push(Pin {
                    project: project.to_path_buf(),
                    runtime: rt.into(),
                    spec: spec.to_string(),
                    default_of: None,
                });
            }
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
    pub(crate) fn incompleteness_for(&self, runtime: &str) -> Option<String> {
        self.errors.summary_for(runtime)
    }

    pub(crate) fn matching(
        &self,
        manager: &str,
        runtime: &str,
        version: &str,
        aliases: &[String],
    ) -> Vec<MatchedPin> {
        let mut matched: Vec<MatchedPin> = Vec::new();
        for pin in &self.pins {
            if pin.default_of.is_some_and(|m| !m.contains(&manager)) {
                continue;
            }
            if pin.runtime == runtime && pin_matches(runtime, version, aliases, &pin.spec) {
                matched.push(MatchedPin {
                    project: pin.project.clone(),
                    spec: pin.spec.clone(),
                    is_default: pin.default_of.is_some(),
                });
            }
        }
        matched.sort_by(|a, b| {
            (a.is_default, &a.project, &a.spec).cmp(&(b.is_default, &b.project, &b.spec))
        });
        matched.dedup();
        matched
    }
}

/// Informational pin match: returns `true` when `pin` matches
/// `installed_version` or any of `aliases`.
pub(crate) fn pin_matches(
    runtime: &str,
    installed_version: &str,
    aliases: &[String],
    pin: &str,
) -> bool {
    let raw_pin = pin.trim();
    if raw_pin.is_empty() || installed_version.eq_ignore_ascii_case("unknown") {
        return false;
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

    let Some(inst_nums) = parse_numeric_parts(&inst_norm) else {
        return false;
    };

    if let Some(pin_nums) = parse_prefix_pin(pin_norm) {
        return !pin_nums.is_empty() && prefix_matches(&inst_nums, &pin_nums);
    }

    try_semver_range(&inst_nums, raw_pin).unwrap_or(false)
}

fn normalize_version_str(v: &str) -> String {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let v = v.split('+').next().unwrap_or(v);
    let v = v.split('_').next().unwrap_or(v);
    v.to_string()
}

fn parse_numeric_parts(s: &str) -> Option<Vec<u64>> {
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

fn parse_prefix_pin(pin: &str) -> Option<Vec<u64>> {
    let mut parts = Vec::new();
    let mut saw_wildcard = false;
    for seg in pin.split('.') {
        if seg == "*" || seg.eq_ignore_ascii_case("x") {
            saw_wildcard = true;
            continue;
        }
        if saw_wildcard || seg.is_empty() || !seg.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    Some(parts)
}

fn prefix_matches(installed: &[u64], pin: &[u64]) -> bool {
    for (i, &p) in pin.iter().enumerate() {
        let Some(&inst) = installed.get(i) else {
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
    let normalized_pin = raw_pin.trim();

    if let (Ok(v), Ok(range)) = (
        ver_str.parse::<node_semver::Version>(),
        normalized_pin.parse::<node_semver::Range>(),
    ) {
        return Some(range.satisfies(&v));
    }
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

/// Match a Rust channel/version pin against an installed rustup toolchain name.
pub(crate) fn rust_spec_matches(installed: &str, pin: &str) -> bool {
    let installed = installed.trim();
    let pin = pin.trim();
    if pin.is_empty() {
        return false;
    }
    if installed.eq_ignore_ascii_case(pin) {
        return true;
    }

    match (parse_rust_spec(installed), parse_rust_spec(pin)) {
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
            try_semver_range(&parts, p).unwrap_or(false)
        }
        (RustSpec::Custom(i), RustSpec::Custom(p)) => {
            i.eq_ignore_ascii_case(p) || i.starts_with(&format!("{p}-"))
        }
        _ => false,
    }
}
