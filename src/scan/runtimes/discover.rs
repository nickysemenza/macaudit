//! Discovery of installed runtime copies across version managers, uv-managed
//! Pythons, standalone Bun, Homebrew Cellar/opt, and rustup toolchains.
//!
//! Directory-based managers list only real directories (never following
//! symlinks), recording symlink names as `aliases`. Standalone launcher paths
//! only count when they are regular files or symlinks resolving inside their
//! own home directory (so `~/.bun/bin/bun -> ~/.local/share/mise/shims/bun` is
//! ignored as a mise shim, not a standalone Bun copy).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::scan::sizing::{du_blocks_shared, size_from_trees, SharedSize};
use crate::scan::walk::DirTree;
use crate::scan::ScanCtx;

use super::pins::rust_spec_matches;

#[derive(Clone, Debug)]
pub(crate) struct RuntimeCopy {
    pub manager: String,
    pub runtime: String,
    /// Manager-native tool identifier (e.g. mise's `installs/<raw_tool>`,
    /// Homebrew formula name `python@3.15`, or `"bunx"` for standalone bunx).
    pub raw_tool: String,
    /// Executable command checked against shell probes and carried in
    /// `Guard::UnusedRuntime`.
    pub command: String,
    pub version: String,
    pub root: PathBuf,
    pub aliases: Vec<String>,
    /// True for primary runtime copies; false for helper launchers like
    /// standalone `bunx` so they don't generate bogus cross-manager conflicts.
    pub primary_copy: bool,
    pub rustup: Option<RustupMeta>,
}

#[derive(Clone, Debug)]
pub(crate) struct RustupMeta {
    pub is_default: Option<bool>,
    pub overrides: Vec<String>,
    pub settings_unreadable: bool,
}

/// Normalize a runtime/plugin name to `(canonical_runtime, probe_command)`.
pub(crate) fn normalize_runtime(raw: &str) -> (String, String) {
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "node" | "nodejs" => ("node".into(), "node".into()),
        "python" | "python3" | "cpython" => ("python".into(), "python3".into()),
        "bun" => ("bun".into(), "bun".into()),
        "go" | "golang" => ("go".into(), "go".into()),
        "ruby" => ("ruby".into(), "ruby".into()),
        "deno" => ("deno".into(), "deno".into()),
        "java" | "openjdk" => ("java".into(), "java".into()),
        "rust" | "rustc" => ("rust".into(), "rustc".into()),
        _ => (lower.clone(), lower),
    }
}

/// List real subdirectories under `dir` (ignoring dotfiles and never following
/// symlinks), returning each real directory together with any sibling symlink
/// names that resolve to it.
pub(crate) fn list_real_versions(dir: &Path) -> Vec<(PathBuf, Vec<String>)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut reals: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut aliases_by_target: HashMap<PathBuf, Vec<String>> = HashMap::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            reals.push((path, canonical));
        } else if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::canonicalize(&path) {
                aliases_by_target.entry(target).or_default().push(name);
            }
        }
    }

    reals.sort_by(|a, b| a.0.cmp(&b.0));
    reals
        .into_iter()
        .map(|(path, canonical)| {
            let mut aliases = aliases_by_target.remove(&canonical).unwrap_or_default();
            aliases.sort();
            aliases.dedup();
            (path, aliases)
        })
        .collect()
}

/// A standalone launcher path counts as a copy owned by `owner_home` ONLY when
/// it is a regular file or a symlink whose resolved target is an existing file
/// inside `owner_home`. Symlinks pointing elsewhere (e.g. `~/.bun/bin/bun ->
/// ~/.local/share/mise/shims/bun`) are not standalone copies.
pub(crate) fn is_standalone_launcher(path: &Path, owner_home: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_file() {
        return true;
    }
    if meta.file_type().is_symlink() {
        let (Ok(real_target), Ok(real_home)) = (
            std::fs::canonicalize(path),
            std::fs::canonicalize(owner_home),
        ) else {
            return false;
        };
        return real_target.is_file() && real_target.starts_with(&real_home);
    }
    false
}

/// Discover every runtime copy across all supported managers and sources.
pub(crate) async fn discover_all(ctx: &ScanCtx) -> Vec<RuntimeCopy> {
    let mut copies = Vec::new();

    // nvm: ~/.nvm/versions/node/vX.Y.Z
    let nvm_dir = ctx.paths.expand("~/.nvm");
    if nvm_dir.is_dir() {
        collect_versions_dir("nvm", "node", &nvm_dir.join("versions/node"), &mut copies);
    }

    // fnm: ~/.fnm/node-versions/<v> or ~/Library/Application Support/fnm/node-versions/<v>
    for cand in [
        ctx.paths.expand("~/.fnm"),
        ctx.paths.expand("~/Library/Application Support/fnm"),
    ] {
        if cand.is_dir() {
            collect_versions_dir("fnm", "node", &cand.join("node-versions"), &mut copies);
            break;
        }
    }

    // volta: ~/.volta/tools/image/node/<v>
    let volta_dir = ctx.paths.expand("~/.volta");
    if volta_dir.is_dir() {
        collect_versions_dir(
            "volta",
            "node",
            &volta_dir.join("tools/image/node"),
            &mut copies,
        );
    }

    // mise: ~/.local/share/mise/installs/<runtime>/<v> (or legacy ~/.mise)
    for cand in [
        ctx.paths.expand("~/.local/share/mise"),
        ctx.paths.expand("~/.mise"),
    ] {
        if cand.is_dir() {
            collect_multi_runtime_manager("mise", &cand.join("installs"), &mut copies);
            break;
        }
    }

    // asdf: ~/.asdf/installs/<plugin>/<v>
    let asdf_dir = ctx.paths.expand("~/.asdf");
    if asdf_dir.is_dir() {
        collect_multi_runtime_manager("asdf", &asdf_dir.join("installs"), &mut copies);
    }

    // pyenv: ~/.pyenv/versions/<v>
    let pyenv_dir = ctx.paths.expand("~/.pyenv");
    if pyenv_dir.is_dir() {
        collect_versions_dir("pyenv", "python", &pyenv_dir.join("versions"), &mut copies);
    }

    // uv-managed Pythons: ~/.local/share/uv/python/<name>
    let uv_python_dir = ctx.paths.expand("~/.local/share/uv/python");
    if uv_python_dir.is_dir() {
        collect_uv_pythons(&uv_python_dir, &mut copies);
    }

    // Standalone Bun: ~/.bun/bin/bun (and separate ~/.bun/bin/bunx if owned)
    collect_standalone_bun(ctx, &mut copies);

    // Homebrew runtimes (inventory only): <prefix>/Cellar/<formula>/<ver>
    if let Some(prefix) = homebrew_prefix(ctx) {
        collect_homebrew_runtimes(&prefix, &mut copies);
    }

    // rustup: ~/.rustup/toolchains/<name>
    collect_rustup(ctx, &mut copies).await;

    copies
}

fn collect_versions_dir(
    manager: &str,
    raw_runtime: &str,
    versions_dir: &Path,
    out: &mut Vec<RuntimeCopy>,
) {
    let (runtime, command) = normalize_runtime(raw_runtime);
    for (path, aliases) in list_real_versions(versions_dir) {
        let version = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        out.push(RuntimeCopy {
            manager: manager.to_string(),
            runtime: runtime.clone(),
            raw_tool: raw_runtime.to_string(),
            command: command.clone(),
            version,
            root: path,
            aliases,
            primary_copy: true,
            rustup: None,
        });
    }
}

fn collect_multi_runtime_manager(manager: &str, installs_dir: &Path, out: &mut Vec<RuntimeCopy>) {
    let Ok(entries) = std::fs::read_dir(installs_dir) else {
        return;
    };
    let mut runtime_dirs: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                return None;
            }
            let path = e.path();
            std::fs::symlink_metadata(&path)
                .ok()
                .filter(|m| m.file_type().is_dir())
                .map(|_| path)
        })
        .collect();
    runtime_dirs.sort();
    for rd in runtime_dirs {
        let raw_tool = rd
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        collect_versions_dir(manager, &raw_tool, &rd, out);
    }
}

/// Parse a uv Python directory name like `cpython-3.13.18-macos-aarch64-none`
/// into its version (`3.13.18`), falling back to the raw directory name.
pub(crate) fn parse_uv_python_version(dir_name: &str) -> String {
    let mut parts = dir_name.split('-');
    let _impl_name = parts.next();
    if let Some(ver) = parts.next() {
        if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return ver.to_string();
        }
    }
    dir_name.to_string()
}

fn collect_uv_pythons(uv_python_dir: &Path, out: &mut Vec<RuntimeCopy>) {
    for (path, aliases) in list_real_versions(uv_python_dir) {
        let dir_name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let version = parse_uv_python_version(&dir_name);
        out.push(RuntimeCopy {
            manager: "uv".to_string(),
            runtime: "python".to_string(),
            raw_tool: dir_name,
            command: "python3".to_string(),
            version,
            root: path,
            aliases,
            primary_copy: true,
            rustup: None,
        });
    }
}

fn collect_standalone_bun(ctx: &ScanCtx, out: &mut Vec<RuntimeCopy>) {
    let bun_home = ctx.paths.expand(&ctx.config.tools.bun_home);
    let bin_dir = bun_home.join("bin");
    let bun_path = bin_dir.join("bun");
    if is_standalone_launcher(&bun_path, &bun_home) {
        out.push(RuntimeCopy {
            manager: "standalone".to_string(),
            runtime: "bun".to_string(),
            raw_tool: "bun".to_string(),
            command: "bun".to_string(),
            version: "unknown".to_string(),
            root: bun_path,
            aliases: Vec::new(),
            primary_copy: true,
            rustup: None,
        });
    }
    let bunx_path = bin_dir.join("bunx");
    if is_standalone_launcher(&bunx_path, &bun_home) {
        out.push(RuntimeCopy {
            manager: "standalone".to_string(),
            runtime: "bun".to_string(),
            raw_tool: "bunx".to_string(),
            command: "bunx".to_string(),
            version: "unknown".to_string(),
            root: bunx_path,
            aliases: Vec::new(),
            primary_copy: false,
            rustup: None,
        });
    }
}

/// Resolve Homebrew prefix. When `config.tools.homebrew_prefix` is explicitly
/// set, only that prefix is used (never falling back to the host's
/// `/opt/homebrew`), so tests stay isolated from the developer's Mac.
fn homebrew_prefix(ctx: &ScanCtx) -> Option<PathBuf> {
    match &ctx.config.tools.homebrew_prefix {
        Some(p) => {
            let expanded = ctx.paths.expand(p);
            expanded.join("Cellar").is_dir().then_some(expanded)
        }
        None => crate::scan::brew::brew_prefix(),
    }
}

/// Match Homebrew runtime formulae (`node`, `node@N`, `python@N`, `go`, `ruby`,
/// `deno`, `bun`, `openjdk`, plus versioned variants) to `(runtime, command)`.
fn homebrew_runtime_formula(formula: &str) -> Option<(&'static str, &'static str)> {
    let base = match formula.split_once('@') {
        Some((b, suffix)) if !suffix.is_empty() => b,
        Some(_) => return None,
        None => formula,
    };
    match base {
        "node" => Some(("node", "node")),
        "python" => Some(("python", "python3")),
        "go" => Some(("go", "go")),
        "ruby" => Some(("ruby", "ruby")),
        "deno" => Some(("deno", "deno")),
        "bun" => Some(("bun", "bun")),
        "openjdk" => Some(("java", "java")),
        _ => None,
    }
}

fn collect_homebrew_runtimes(prefix: &Path, out: &mut Vec<RuntimeCopy>) {
    let cellar = prefix.join("Cellar");
    let Ok(entries) = std::fs::read_dir(&cellar) else {
        return;
    };

    // Map canonical Cellar version dir -> Homebrew `opt/` symlink names.
    let mut opt_aliases: HashMap<PathBuf, Vec<String>> = HashMap::new();
    if let Ok(opt_entries) = std::fs::read_dir(prefix.join("opt")) {
        for entry in opt_entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            if std::fs::symlink_metadata(&path)
                .ok()
                .is_some_and(|m| m.file_type().is_symlink())
            {
                if let Ok(target) = std::fs::canonicalize(&path) {
                    opt_aliases.entry(target).or_default().push(name);
                }
            }
        }
    }

    let mut formula_dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                return None;
            }
            let path = e.path();
            std::fs::symlink_metadata(&path)
                .ok()
                .filter(|m| m.file_type().is_dir())
                .map(|_| (name, path))
        })
        .collect();
    formula_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (formula, fdir) in formula_dirs {
        let Some((runtime, command)) = homebrew_runtime_formula(&formula) else {
            continue;
        };
        for (ver_path, mut aliases) in list_real_versions(&fdir) {
            let version = ver_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let canonical = std::fs::canonicalize(&ver_path).unwrap_or_else(|_| ver_path.clone());
            if let Some(opts) = opt_aliases.get(&canonical) {
                aliases.extend(opts.iter().cloned());
                aliases.sort();
                aliases.dedup();
            }
            out.push(RuntimeCopy {
                manager: "homebrew".to_string(),
                runtime: runtime.to_string(),
                raw_tool: formula.clone(),
                command: command.to_string(),
                version,
                root: ver_path,
                aliases,
                primary_copy: true,
                rustup: None,
            });
        }
    }
}

#[derive(Default)]
struct RustupSettings {
    default_toolchain: Option<String>,
    /// `(directory, toolchain_spec)` pairs from `[overrides]`.
    overrides: Vec<(String, String)>,
    unreadable: bool,
}

fn read_rustup_settings(rustup_dir: &Path) -> RustupSettings {
    let path = rustup_dir.join("settings.toml");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return RustupSettings::default(),
        Err(_) => {
            return RustupSettings {
                unreadable: true,
                ..Default::default()
            };
        }
    };
    let Ok(val) = toml::from_str::<toml::Value>(&text) else {
        return RustupSettings {
            unreadable: true,
            ..Default::default()
        };
    };
    let default_toolchain = val
        .get("default_toolchain")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let mut overrides = Vec::new();
    if let Some(table) = val.get("overrides").and_then(|v| v.as_table()) {
        for (dir, spec) in table {
            if let Some(s) = spec.as_str() {
                overrides.push((dir.clone(), s.to_string()));
            }
        }
    }
    overrides.sort();
    RustupSettings {
        default_toolchain,
        overrides,
        unreadable: false,
    }
}

/// Parse one line of `rustup toolchain list`, handling both legacy `(default)`
/// and newer `(active, default)` / `(override)` annotations.
pub(crate) fn parse_rustup_toolchain_line(line: &str) -> Option<(String, bool)> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let (name, rest) = match line.split_once(char::is_whitespace) {
        Some((n, r)) => (n.trim(), r.trim()),
        None => (line, ""),
    };
    if name.is_empty() {
        return None;
    }
    let is_default = rest
        .trim_start_matches('(')
        .trim_end_matches(')')
        .split(',')
        .any(|tok| tok.trim() == "default");
    Some((name.to_string(), is_default))
}

async fn collect_rustup(ctx: &ScanCtx, out: &mut Vec<RuntimeCopy>) {
    let rustup_dir = ctx.paths.expand("~/.rustup");
    let toolchains_dir = rustup_dir.join("toolchains");
    let versions = list_real_versions(&toolchains_dir);
    if versions.is_empty() {
        return;
    }

    let settings = read_rustup_settings(&rustup_dir);

    let mut list_defaults: BTreeMap<String, bool> = BTreeMap::new();
    if let Ok(out_cmd) = ctx
        .runner
        .run("rustup", &["toolchain", "list"], &ctx.token)
        .await
    {
        if out_cmd.success() {
            for line in out_cmd.stdout_str().lines() {
                if let Some((name, is_def)) = parse_rustup_toolchain_line(line) {
                    list_defaults.insert(name, is_def);
                }
            }
        }
    }

    for (path, aliases) in versions {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let from_list = list_defaults.get(&name).copied();
        let from_settings = settings
            .default_toolchain
            .as_deref()
            .map(|def| rust_spec_matches(&name, def));
        let is_default = match (from_list, from_settings) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), _) | (_, Some(false)) => Some(false),
            (None, None) => None,
        };
        let matching_overrides: Vec<String> = settings
            .overrides
            .iter()
            .filter(|(_, spec)| rust_spec_matches(&name, spec))
            .map(|(dir, spec)| format!("{dir} ({spec})"))
            .collect();

        out.push(RuntimeCopy {
            manager: "rustup".to_string(),
            runtime: "rust".to_string(),
            raw_tool: name.clone(),
            command: "rustc".to_string(),
            version: name,
            root: path,
            aliases,
            primary_copy: true,
            rustup: Some(RustupMeta {
                is_default,
                overrides: matching_overrides,
                settings_unreadable: settings.unreadable,
            }),
        });
    }
}

/// Measure one copy: directory trees reuse `fs_trees` or `du_blocks_shared`,
/// while single-file/symlink entries (standalone Bun/Bunx) read allocated
/// blocks directly from `symlink_metadata`.
pub(crate) async fn measure_copy(
    ctx: &ScanCtx,
    path: &Path,
    fs_trees: &[Arc<DirTree>],
) -> SharedSize {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return SharedSize::default();
    };
    if meta.file_type().is_dir() {
        if let Some(sized) = size_from_trees(fs_trees, path, None, false) {
            if sized.complete {
                return SharedSize {
                    bytes: sized.bytes,
                    externally_linked: 0,
                    complete: true,
                };
            }
        }
        let root = path.to_path_buf();
        let token = ctx.token.clone();
        return tokio::task::spawn_blocking(move || {
            du_blocks_shared(&root, &|| token.is_cancelled())
        })
        .await
        .unwrap_or_default();
    }

    // Single file or symlink (never follow symlinks, never materialize dataless).
    use std::os::unix::fs::MetadataExt;
    let Ok(_guard) = crate::scan::walk::listing::MaterializationGuard::enter() else {
        return SharedSize::default();
    };
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return SharedSize::default();
    };
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacMetadataExt;
        if meta.st_flags() & 0x4000_0000 != 0 {
            return SharedSize::default();
        }
    }
    let bytes = meta.blocks().saturating_mul(512);
    let externally_linked = if meta.file_type().is_file() && meta.nlink() > 1 {
        bytes
    } else {
        0
    };
    SharedSize {
        bytes,
        externally_linked,
        complete: true,
    }
}
