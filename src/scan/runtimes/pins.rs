//! Project version-pin discovery (reusing `global_tools::projects`) and
//! fail-closed version/channel matching.
//!
//! If a pin is partial (`22`, `lts/*`, `^20`, `latest`) or an installed copy's
//! version is unknown, any pin we cannot *prove* does not match is treated as
//! pinned.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::inventory::DirectoryRef;
use crate::scan::global_tools::projects::{self, ProjectIndex, ProjectRef, SKIP_DIRS};
use crate::scan::walk::DirTree;
use crate::scan::ScanCtx;

/// Discovered project pins for this scan.
#[derive(Default, Debug)]
pub(crate) struct RuntimePins {
    index: ProjectIndex,
    /// Additional pins read from discovered project dirs that `projects.rs`
    /// does not index (`.nvmrc`, TOML-format `rust-toolchain`, non-string
    /// `mise.toml` tool specs).
    extra: Vec<ExtraPin>,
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

/// Discover project version pins without starting a second full-disk walk:
/// when `fs_trees` already covers a configured project root, sweep its
/// in-memory `DirTree` and pass the candidate directories to
/// `projects::index_candidate_dirs`. Otherwise fall back to `projects`'s
/// bounded `index_roots`.
pub(crate) async fn discover_project_pins(ctx: &ScanCtx, fs_trees: &[Arc<DirTree>]) -> RuntimePins {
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
    let home = ctx.paths.home.clone();
    let max_depth = ctx.config.tools.project_max_depth;
    let budget = Duration::from_secs(ctx.config.tools.project_time_budget_secs);
    let trees: Vec<Arc<DirTree>> = fs_trees.to_vec();

    tokio::task::spawn_blocking(move || {
        let mut pins = build_pins(&roots, max_depth, budget, &trees);
        collect_manager_defaults(&home, &mut pins.extra);
        pins
    })
    .await
    .unwrap_or_default()
}

fn build_pins(
    roots: &[PathBuf],
    max_depth: usize,
    budget: Duration,
    fs_trees: &[Arc<DirTree>],
) -> RuntimePins {
    let mut tree_candidates: Vec<PathBuf> = Vec::new();
    let mut fallback_roots: Vec<PathBuf> = Vec::new();

    for root in roots {
        if let Some(dirs) = sweep_tree_dirs(fs_trees, root, max_depth) {
            tree_candidates.extend(dirs);
        } else {
            fallback_roots.push(root.clone());
        }
    }

    let mut indexes = Vec::new();
    if !tree_candidates.is_empty() {
        indexes.push(projects::index_candidate_dirs(tree_candidates, budget));
    }
    if !fallback_roots.is_empty() {
        indexes.push(projects::index_roots(&fallback_roots, max_depth, budget));
    }

    // Merge into one ProjectIndex if needed; typically only one path runs.
    let index = match indexes.len() {
        0 => ProjectIndex::default(),
        1 => indexes.into_iter().next().unwrap(),
        _ => {
            // Multiple roots split across tree + fallback: combine candidate
            // project dirs through `index_candidate_dirs`.
            let dirs: BTreeSet<PathBuf> = indexes
                .iter()
                .flat_map(ProjectIndex::project_dirs)
                .collect();
            projects::index_candidate_dirs(dirs, budget)
        }
    };

    let mut extra = Vec::new();
    for dir in index.project_dirs() {
        collect_extra_pins(&dir, &mut extra);
    }
    extra.sort();
    extra.dedup();

    RuntimePins { index, extra }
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

/// Versions the managers themselves select. A lazily loaded manager (common
/// for nvm) is in no shell's `PATH` until first use, so probes miss it.
fn collect_manager_defaults(home: &Path, out: &mut Vec<ExtraPin>) {
    let mut add = |source: PathBuf, runtime: &str, version: String| {
        out.push(ExtraPin {
            project: PathBuf::from("manager default"),
            source,
            runtime: runtime.into(),
            declared_version: Some(version),
        });
    };
    for (file, runtime) in [(".nvm/alias/default", "node"), (".pyenv/version", "python")] {
        let source = home.join(file);
        for version in std::fs::read_to_string(&source)
            .unwrap_or_default()
            .split_whitespace()
        {
            add(source.clone(), runtime, version.into());
        }
    }
    let source = home.join(".config/mise/config.toml");
    let tools = std::fs::read_to_string(&source)
        .ok()
        .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
        .and_then(|v| v.get("tools")?.as_table().cloned())
        .unwrap_or_default();
    for (tool, spec) in tools {
        // mise names install folders `npm-prettier` for `npm:prettier`.
        let (runtime, _) = super::discover::normalize_runtime(&tool.replace([':', '/'], "-"));
        let specs = match spec {
            toml::Value::Array(items) => items,
            one => vec![one],
        };
        for spec in specs {
            let version = spec.as_str().or_else(|| spec.get("version")?.as_str());
            add(source.clone(), &runtime, version.unwrap_or("latest").into());
        }
    }
}

/// Read pin formats that `projects.rs` skips (`.nvmrc`, TOML-format
/// `rust-toolchain`, and non-string `[tools]` entries in `mise.toml`).
fn collect_extra_pins(project: &Path, out: &mut Vec<ExtraPin>) {
    // .nvmrc -> node
    let nvmrc = project.join(".nvmrc");
    if let Ok(text) = std::fs::read_to_string(&nvmrc) {
        let v = text.trim();
        if !v.is_empty() {
            out.push(ExtraPin {
                project: project.to_path_buf(),
                source: nvmrc,
                runtime: "node".into(),
                declared_version: Some(v.to_string()),
            });
        }
    }

    // Legacy `rust-toolchain` file in TOML format (`[toolchain]\nchannel = ...`)
    let rust_tc = project.join("rust-toolchain");
    if let Ok(text) = std::fs::read_to_string(&rust_tc) {
        if text.trim_start().starts_with('[') {
            if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                if let Some(ch) = val
                    .get("toolchain")
                    .and_then(|t| t.get("channel"))
                    .and_then(|c| c.as_str())
                {
                    out.push(ExtraPin {
                        project: project.to_path_buf(),
                        source: rust_tc,
                        runtime: "rust".into(),
                        declared_version: Some(ch.to_string()),
                    });
                }
            }
        }
    }

    // Array/table tool specs in `.mise.toml` / `mise.toml`
    for mise in [".mise.toml", "mise.toml"] {
        let path = project.join(mise);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = toml::from_str::<toml::Value>(&text) else {
            continue;
        };
        let Some(tools) = val.get("tools").and_then(|t| t.as_table()) else {
            continue;
        };
        for (tool, spec) in tools {
            let (runtime, _) = super::discover::normalize_runtime(tool);
            match spec {
                toml::Value::Array(items) => {
                    for item in items {
                        let ver = item.as_str().map(str::to_string).or_else(|| {
                            item.get("version")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                        });
                        out.push(ExtraPin {
                            project: project.to_path_buf(),
                            source: path.clone(),
                            runtime: runtime.clone(),
                            declared_version: ver,
                        });
                    }
                }
                toml::Value::Table(tbl) => {
                    let ver = tbl
                        .get("version")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    out.push(ExtraPin {
                        project: project.to_path_buf(),
                        source: path.clone(),
                        runtime,
                        declared_version: ver,
                    });
                }
                _ => {}
            }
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
            if rest.len() >= 10 && is_iso_date(&rest[..10]) {
                let date = &rest[..10];
                let target = rest[10..].strip_prefix('-').filter(|t| !t.is_empty());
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
