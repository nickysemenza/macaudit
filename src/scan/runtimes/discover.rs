//! Discovery of installed language runtime copies across version managers
//! (nvm, fnm, Volta, mise, asdf, pyenv, uv, rustup), standalone Bun, and
//! Homebrew Cellar/opt.
//!
//! Only real installs are listed: each version directory name must match the
//! manager's naming rules, the expected executable must live inside that root,
//! and custom manager roots (`MISE_*`, `XDG_*`, `RUSTUP_*`, Homebrew prefix)
//! are checked so unrelated folders are never listed.

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::config::Paths;
use crate::runner::CommandRunner;
use crate::scan::global_tools::util;
use crate::scan::sizing::du_blocks_shared;
use crate::scan::ScanCtx;

use super::pins::rust_spec_matches;

const MANAGER_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Process environment overrides that change where `mise` or `rustup` store
/// installs or config. Captured only on a real host (`runner.is_real()`) so
/// tests stay isolated from the developer's environment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ManagerEnv {
    pub mise_installs_dir: Option<PathBuf>,
    pub mise_data_dir: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
    pub mise_global_config_file: Option<PathBuf>,
    pub mise_config_dir: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub mise_shims_dir: Option<PathBuf>,
    pub rustup_home: Option<PathBuf>,
    pub rustup_toolchain: Option<String>,
}

impl ManagerEnv {
    pub(crate) fn for_runner(is_real: bool) -> Self {
        if !is_real {
            return Self::default();
        }
        let env_path = |key: &str| {
            std::env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let env_str = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        Self {
            mise_installs_dir: env_path("MISE_INSTALLS_DIR"),
            mise_data_dir: env_path("MISE_DATA_DIR"),
            xdg_data_home: env_path("XDG_DATA_HOME"),
            mise_global_config_file: env_path("MISE_GLOBAL_CONFIG_FILE"),
            mise_config_dir: env_path("MISE_CONFIG_DIR"),
            xdg_config_home: env_path("XDG_CONFIG_HOME"),
            mise_shims_dir: env_path("MISE_SHIMS_DIR"),
            rustup_home: env_path("RUSTUP_HOME"),
            rustup_toolchain: env_str("RUSTUP_TOOLCHAIN"),
        }
    }

    pub(crate) fn mise_data_dir(&self, paths: &Paths) -> PathBuf {
        if let Some(d) = &self.mise_data_dir {
            return expand_env_path(d, paths);
        }
        if let Some(xdg) = &self.xdg_data_home {
            return expand_env_path(xdg, paths).join("mise");
        }
        paths.expand("~/.local/share/mise")
    }

    pub(crate) fn mise_installs_dir(&self, paths: &Paths) -> PathBuf {
        if let Some(d) = &self.mise_installs_dir {
            return expand_env_path(d, paths);
        }
        self.mise_data_dir(paths).join("installs")
    }

    pub(crate) fn mise_shims_dir(&self, paths: &Paths) -> PathBuf {
        if let Some(d) = &self.mise_shims_dir {
            return expand_env_path(d, paths);
        }
        self.mise_data_dir(paths).join("shims")
    }

    pub(crate) fn mise_global_config_files(&self, paths: &Paths) -> Vec<PathBuf> {
        if let Some(f) = &self.mise_global_config_file {
            return vec![expand_env_path(f, paths)];
        }
        let cfg_dir = if let Some(d) = &self.mise_config_dir {
            expand_env_path(d, paths)
        } else if let Some(xdg) = &self.xdg_config_home {
            expand_env_path(xdg, paths).join("mise")
        } else {
            paths.expand("~/.config/mise")
        };
        vec![
            cfg_dir.join("config.toml"),
            cfg_dir.join("config.local.toml"),
        ]
    }

    pub(crate) fn rustup_home(&self, paths: &Paths) -> PathBuf {
        if let Some(d) = &self.rustup_home {
            return expand_env_path(d, paths);
        }
        paths.expand("~/.rustup")
    }
}

fn expand_env_path(path: &Path, paths: &Paths) -> PathBuf {
    path.to_str()
        .map(|s| paths.expand(s))
        .unwrap_or_else(|| path.to_path_buf())
}

#[derive(Clone, Debug)]
pub(crate) struct RuntimeCopy {
    pub manager: String,
    pub runtime: String,
    /// Manager-native identifier (e.g. Homebrew formula `python@3.15` or `bunx`).
    pub raw_tool: String,
    /// Executable command checked against shell probes.
    pub command: String,
    pub version: String,
    pub root: PathBuf,
    pub aliases: Vec<String>,
    /// True for primary runtime copies; false for helper launchers like
    /// standalone `bunx` so they do not trigger bogus duplicate findings.
    pub primary_copy: bool,
    pub rustup: Option<RustupMeta>,
}

#[derive(Clone, Debug)]
pub(crate) struct RustupMeta {
    pub is_default: Option<bool>,
    pub is_active: Option<bool>,
    pub overrides: Vec<String>,
    pub settings_unreadable: bool,
}

/// Normalize a runtime/plugin name to `(canonical_runtime, probe_command)`.
const LANGUAGE_RUNTIMES: &[&str] = &[
    "node", "python", "bun", "go", "ruby", "deno", "java", "rust",
];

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

fn is_version_chars(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

fn starts_with_semver_like(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_digit()) && is_version_chars(s)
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

/// Whether `dir_name` parses as a valid version or toolchain name for
/// `manager`. Rejects arbitrary folders such as `Documents` or `notes`.
pub(crate) fn is_valid_version_name(manager: &str, dir_name: &str) -> bool {
    if dir_name.is_empty()
        || dir_name.starts_with('.')
        || dir_name.contains('/')
        || dir_name.contains('\\')
    {
        return false;
    }
    match manager {
        "nvm" => {
            let s = dir_name.strip_prefix("iojs-").unwrap_or(dir_name);
            let Some(rest) = s.strip_prefix('v').or_else(|| s.strip_prefix('V')) else {
                return false;
            };
            starts_with_semver_like(rest)
        }
        "fnm" | "volta" => {
            let rest = dir_name
                .strip_prefix('v')
                .or_else(|| dir_name.strip_prefix('V'))
                .unwrap_or(dir_name);
            starts_with_semver_like(rest)
        }
        "pyenv" => {
            if starts_with_semver_like(dir_name) {
                return true;
            }
            const PYENV_PREFIXES: &[&str] = &[
                "pypy",
                "cpython",
                "miniconda",
                "anaconda",
                "mambaforge",
                "miniforge",
                "pyston",
                "graalpy",
                "stackless",
                "jython",
                "ironpython",
                "micropython",
                "activepython",
                "nogil",
            ];
            let lower = dir_name.to_ascii_lowercase();
            PYENV_PREFIXES.iter().any(|p| {
                lower.strip_prefix(p).is_some_and(|rest| {
                    rest.starts_with(|c: char| c.is_ascii_digit())
                        || rest.starts_with('-') && rest.len() > 1
                })
            }) && is_version_chars(dir_name)
        }
        "uv" => {
            let mut parts = dir_name.split('-');
            let (Some(impl_name), Some(ver)) = (parts.next(), parts.next()) else {
                return false;
            };
            !impl_name.is_empty()
                && impl_name.bytes().all(|b| b.is_ascii_alphabetic())
                && starts_with_semver_like(ver)
                && ver.contains('.')
        }
        "rustup" => {
            for ch in ["stable", "beta", "nightly"] {
                if dir_name == ch {
                    return true;
                }
                if let Some(rest) = dir_name.strip_prefix(ch).and_then(|r| r.strip_prefix('-')) {
                    if let Some((_, tail)) = rest
                        .split_at_checked(10)
                        .filter(|(date, _)| is_iso_date(date))
                    {
                        return tail.is_empty()
                            || (tail.starts_with('-') && is_version_chars(&tail[1..]));
                    }
                    return rest.contains('-') && is_version_chars(rest);
                }
            }
            let (head, tail) = match dir_name.split_once('-') {
                Some((h, t)) => (h, Some(t)),
                None => (dir_name, None),
            };
            let head_ok = head.contains('.')
                && head
                    .split('.')
                    .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
            head_ok && tail.is_none_or(|t| !t.is_empty() && is_version_chars(t))
        }
        "mise" | "asdf" => {
            let rest = dir_name
                .strip_prefix('v')
                .or_else(|| dir_name.strip_prefix('V'))
                .unwrap_or(dir_name);
            if starts_with_semver_like(rest) {
                return true;
            }
            if let Some((prefix, ver)) = dir_name.split_once('-') {
                let p = prefix.to_ascii_lowercase();
                let known_flavor = matches!(
                    p.as_str(),
                    "temurin"
                        | "corretto"
                        | "zulu"
                        | "openjdk"
                        | "graalvm"
                        | "liberica"
                        | "sapmachine"
                        | "semeru"
                        | "oracle"
                        | "dragonwell"
                        | "kona"
                        | "mandrel"
                        | "cpython"
                        | "pypy"
                        | "truffleruby"
                        | "jruby"
                        | "mruby"
                        | "nightly"
                        | "beta"
                        | "stable"
                        | "lts"
                ) || p.starts_with("pypy")
                    || p.starts_with("miniconda")
                    || p.starts_with("anaconda");
                if known_flavor && starts_with_semver_like(ver) {
                    return true;
                }
            }
            false
        }
        "homebrew" => {
            dir_name == "HEAD" || dir_name.starts_with("HEAD-") || starts_with_semver_like(dir_name)
        }
        "standalone" => dir_name == "unknown",
        _ => false,
    }
}

/// True when `candidate` is an executable file physically inside `real_root`.
fn is_executable_inside(candidate: &Path, real_root: &Path) -> bool {
    std::fs::canonicalize(candidate).is_ok_and(|real| {
        real.starts_with(real_root)
            && std::fs::metadata(&real)
                .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
    })
}

/// Verify that `root` contains the expected executable for `(manager, runtime,
/// raw_tool, command)` as an executable regular file or an in-root symlink.
pub(crate) fn has_expected_executable(
    manager: &str,
    runtime: &str,
    raw_tool: &str,
    command: &str,
    root: &Path,
) -> bool {
    let Ok(real_root) = std::fs::canonicalize(root) else {
        return false;
    };
    if !real_root.is_dir() {
        return false;
    }

    let check_any = |rels: &[&str]| {
        rels.iter()
            .any(|rel| is_executable_inside(&root.join(rel), &real_root))
    };

    let check_python_in_bin = || {
        if check_any(&["bin/python3", "bin/python"]) {
            return true;
        }
        let Ok(entries) = std::fs::read_dir(root.join("bin")) else {
            return false;
        };
        entries.flatten().any(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with("python3.") && is_executable_inside(&e.path(), &real_root)
        })
    };

    match manager {
        "nvm" | "volta" => check_any(&["bin/node"]),
        "fnm" => check_any(&["installation/bin/node", "bin/node"]),
        "pyenv" | "uv" => check_python_in_bin(),
        "rustup" => check_any(&["bin/rustc"]),
        "mise" | "asdf" | "homebrew" => match runtime {
            "node" => check_any(&["bin/node"]),
            "python" => {
                check_python_in_bin()
                    || (manager == "homebrew" && check_any(&["libexec/bin/python3"]))
            }
            "bun" => check_any(&["bin/bun"]),
            "go" => check_any(&["bin/go", "libexec/bin/go"]),
            "ruby" => check_any(&["bin/ruby"]),
            "deno" => check_any(&["bin/deno"]),
            "java" => check_any(&[
                "bin/java",
                "Contents/Home/bin/java",
                "libexec/openjdk.jdk/Contents/Home/bin/java",
            ]),
            "rust" => check_any(&["bin/rustc"]),
            _ => {
                let by_cmd = root.join("bin").join(command);
                let by_raw = root.join("bin").join(raw_tool);
                let top_cmd = root.join(command);
                if is_executable_inside(&by_cmd, &real_root)
                    || is_executable_inside(&by_raw, &real_root)
                    || is_executable_inside(&top_cmd, &real_root)
                {
                    return true;
                }
                std::fs::read_dir(root.join("bin"))
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|e| is_executable_inside(&e.path(), &real_root))
            }
        },
        _ => false,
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

/// A standalone launcher path counts as a copy owned by `owner_home` only when
/// it is an executable regular file or a symlink resolving to an executable
/// file inside `owner_home`. Symlinks pointing elsewhere (such as a mise shim)
/// are ignored.
pub(crate) fn is_standalone_launcher(path: &Path, owner_home: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_file() {
        return (meta.permissions().mode() & 0o111) != 0;
    }
    if meta.file_type().is_symlink() {
        let (Ok(real_target), Ok(real_home)) = (
            std::fs::canonicalize(path),
            std::fs::canonicalize(owner_home),
        ) else {
            return false;
        };
        return real_target.starts_with(&real_home)
            && std::fs::metadata(&real_target)
                .ok()
                .is_some_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0);
    }
    false
}

/// The existing directories in `dirs`, each physical directory once.
fn distinct_dirs(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for dir in dirs {
        match std::fs::canonicalize(dir) {
            Ok(real) if real.is_dir() && !seen.contains(&real) => {
                seen.push(real);
                out.push(dir.clone());
            }
            _ => {}
        }
    }
    out
}

/// Discover every runtime copy across all supported managers and sources.
pub(crate) async fn discover_all(ctx: &ScanCtx, env: &ManagerEnv) -> Vec<RuntimeCopy> {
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

    // mise: custom env root plus default and legacy locations.
    let mise_dirs = [
        env.mise_installs_dir(&ctx.paths),
        ctx.paths.expand("~/.local/share/mise/installs"),
        ctx.paths.expand("~/.mise/installs"),
    ];
    for installs in distinct_dirs(&mise_dirs) {
        collect_multi_runtime_manager("mise", &installs, &mut copies);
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

    // Homebrew runtimes: <prefix>/Cellar/<formula>/<ver>
    if let Some(prefix) = homebrew_prefix(ctx) {
        collect_homebrew_runtimes(&prefix, &mut copies);
    }

    // rustup: custom RUSTUP_HOME and ~/.rustup/toolchains/<name>
    collect_rustup(ctx, env, &mut copies).await;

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
        if !is_valid_version_name(manager, &version) {
            continue;
        }
        if !has_expected_executable(manager, &runtime, raw_runtime, &command, &path) {
            continue;
        }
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
                .filter(|m| m.file_type().is_dir() || m.file_type().is_symlink())
                .filter(|_| path.is_dir())
                .map(|_| path)
        })
        .collect();
    runtime_dirs.sort();
    for rd in runtime_dirs {
        let raw_tool = rd
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        // These managers also install plain tools (ripgrep, jq). Their command
        // names are unknown here, so a "no use found" row could be wrong.
        if !LANGUAGE_RUNTIMES.contains(&normalize_runtime(&raw_tool).0.as_str()) {
            continue;
        }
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
        if !is_valid_version_name("uv", &dir_name) {
            continue;
        }
        if !has_expected_executable("uv", "python", &dir_name, "python3", &path) {
            continue;
        }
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

/// Resolve Homebrew prefix. When `config.tools.homebrew_prefix` is set, only
/// that prefix is used so tests stay isolated from the host machine.
fn homebrew_prefix(ctx: &ScanCtx) -> Option<PathBuf> {
    match &ctx.config.tools.homebrew_prefix {
        Some(p) => {
            let expanded = ctx.paths.expand(p);
            expanded.join("Cellar").is_dir().then_some(expanded)
        }
        None => crate::scan::brew::brew_prefix(),
    }
}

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
            if !is_valid_version_name("homebrew", &version) {
                continue;
            }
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
    overrides: Vec<(String, String)>,
    unreadable: bool,
}

fn read_rustup_settings(rustup_dir: &Path) -> RustupSettings {
    let path = rustup_dir.join("settings.toml");
    let text = match util::read_regular_text(&path) {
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

/// Parse one line of `rustup toolchain list`, returning `(name, is_default,
/// is_active)` for `(default)`, `(active, default)`, `(active)`, etc.
pub(crate) fn parse_rustup_toolchain_line(line: &str) -> Option<(String, bool, bool)> {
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
    let inner = rest.trim_start_matches('(').trim_end_matches(')');
    let tokens: Vec<&str> = inner.split(',').map(str::trim).collect();
    Some((
        name.to_string(),
        tokens.contains(&"default"),
        tokens.contains(&"active"),
    ))
}

async fn query_rustup_list(
    runner: &dyn CommandRunner,
    token: &CancellationToken,
) -> Option<BTreeMap<String, (bool, bool)>> {
    let out_cmd = tokio::time::timeout(
        MANAGER_QUERY_TIMEOUT,
        runner.run("rustup", &["toolchain", "list"], token),
    )
    .await
    .ok()?
    .ok()?;
    if !out_cmd.success() {
        return None;
    }
    let mut map = BTreeMap::new();
    for line in out_cmd.stdout_str().lines() {
        if let Some((name, is_def, is_act)) = parse_rustup_toolchain_line(line) {
            map.insert(name, (is_def, is_act));
        }
    }
    Some(map)
}

fn build_rustup_meta(
    name: &str,
    settings: &RustupSettings,
    list: Option<&BTreeMap<String, (bool, bool)>>,
    env: &ManagerEnv,
) -> RustupMeta {
    let from_list = list.and_then(|m| m.get(name).copied());
    let from_settings_default = settings
        .default_toolchain
        .as_deref()
        .map(|def| rust_spec_matches(name, def));
    let is_default = match (from_list.map(|(d, _)| d), from_settings_default) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    };
    let from_env_active = env
        .rustup_toolchain
        .as_deref()
        .is_some_and(|tc| rust_spec_matches(name, tc));
    let is_active = if from_env_active {
        Some(true)
    } else {
        from_list.map(|(_, a)| a)
    };
    let matching_overrides: Vec<String> = settings
        .overrides
        .iter()
        .filter(|(_, spec)| rust_spec_matches(name, spec))
        .map(|(dir, spec)| format!("{dir} ({spec})"))
        .collect();

    RustupMeta {
        is_default,
        is_active,
        overrides: matching_overrides,
        settings_unreadable: settings.unreadable,
    }
}

async fn collect_rustup(ctx: &ScanCtx, env: &ManagerEnv, out: &mut Vec<RuntimeCopy>) {
    let homes = [env.rustup_home(&ctx.paths), ctx.paths.expand("~/.rustup")];
    for rustup_dir in distinct_dirs(&homes) {
        collect_rustup_home(ctx, env, &rustup_dir, out).await;
    }
}

async fn collect_rustup_home(
    ctx: &ScanCtx,
    env: &ManagerEnv,
    rustup_dir: &Path,
    out: &mut Vec<RuntimeCopy>,
) {
    let toolchains_dir = rustup_dir.join("toolchains");
    let versions = list_real_versions(&toolchains_dir);
    if versions.is_empty() {
        return;
    }

    let settings = read_rustup_settings(rustup_dir);
    let list = query_rustup_list(ctx.runner.as_ref(), &ctx.token).await;

    for (path, aliases) in versions {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if !is_valid_version_name("rustup", &name) {
            continue;
        }
        if !has_expected_executable("rustup", "rust", &name, "rustc", &path) {
            continue;
        }
        let rustup_meta = build_rustup_meta(&name, &settings, list.as_ref(), env);
        out.push(RuntimeCopy {
            manager: "rustup".to_string(),
            runtime: "rust".to_string(),
            raw_tool: name.clone(),
            command: "rustc".to_string(),
            version: name,
            root: path,
            aliases,
            primary_copy: true,
            rustup: Some(rustup_meta),
        });
    }
}

/// Measure on-disk allocated bytes for one runtime copy. Returns `None` when
/// measurement is incomplete (cancelled, unreadable, or dataless).
pub(crate) async fn measure_copy(ctx: &ScanCtx, path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_dir() {
        let root = path.to_path_buf();
        let token = ctx.token.clone();
        let shared =
            tokio::task::spawn_blocking(move || du_blocks_shared(&root, &|| token.is_cancelled()))
                .await
                .ok()?;
        return shared.complete.then_some(shared.bytes);
    }

    // Single file or symlink (never follow symlinks, never materialize dataless).
    use std::os::unix::fs::MetadataExt;
    let _guard = crate::scan::walk::listing::MaterializationGuard::enter().ok()?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacMetadataExt;
        if meta.st_flags() & 0x4000_0000 != 0 {
            return None;
        }
    }
    Some(meta.blocks().saturating_mul(512))
}
