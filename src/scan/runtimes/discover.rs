//! Discovery of installed runtime copies across version managers, uv-managed
//! Pythons, standalone Bun, Homebrew Cellar/opt, and rustup toolchains.
//!
//! Only real manager-owned installs are accepted: the version directory name
//! must parse for that manager and the expected executable must exist inside it
//! as an executable regular file or a symlink resolving inside the root.
//! Symlinked manager roots below Home are listed as review-only with a reason.

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::config::Paths;
use crate::runner::CommandRunner;
use crate::scan::global_tools::util;
use crate::scan::sizing::{du_blocks_shared, SharedSize};
use crate::scan::ScanCtx;

use super::pins::rust_spec_matches;

const MANAGER_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Process environment overrides that change where `mise` or `rustup` act.
///
/// Captured from the OS environment ONLY when running against a real host
/// (`runner.is_real()`), so unit tests using `MockCommandRunner` stay hermetic
/// and never read the developer's own environment variables.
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

    pub(crate) fn rustup_toolchains_dir(&self, paths: &Paths) -> PathBuf {
        self.rustup_home(paths).join("toolchains")
    }

    /// Returns a reason if `mise` or `rustup` would resolve to a different
    /// root than `root` (e.g. via `MISE_DATA_DIR`, `MISE_INSTALLS_DIR`,
    /// `XDG_DATA_HOME`, `RUSTUP_HOME`, or legacy `~/.mise` when mise uses
    /// `~/.local/share/mise`).
    pub(crate) fn env_mismatch_for(
        &self,
        manager: &str,
        root: &Path,
        paths: &Paths,
    ) -> Option<String> {
        match manager {
            "mise" => {
                let expected = self.mise_installs_dir(paths);
                if !is_physically_under(root, &expected) {
                    return Some(format!(
                        "mise resolves installs to {}, not this copy's root",
                        expected.display()
                    ));
                }
                None
            }
            "rustup" => {
                let expected = self.rustup_toolchains_dir(paths);
                if !is_physically_under(root, &expected) {
                    return Some(format!(
                        "rustup resolves toolchains to {}, not this copy's root",
                        expected.display()
                    ));
                }
                None
            }
            _ => None,
        }
    }
}

fn expand_env_path(path: &Path, paths: &Paths) -> PathBuf {
    if let Some(s) = path.to_str() {
        paths.expand(s)
    } else {
        path.to_path_buf()
    }
}

fn is_physically_under(child: &Path, expected_parent: &Path) -> bool {
    let real_child = std::fs::canonicalize(child).unwrap_or_else(|_| child.to_path_buf());
    let real_parent =
        std::fs::canonicalize(expected_parent).unwrap_or_else(|_| expected_parent.to_path_buf());
    real_child.starts_with(&real_parent)
}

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
    /// Set when the versions root or an ancestor below Home is a symlink
    /// leading elsewhere (or resolves to a different physical path). Kept as
    /// review-only.
    pub relocated_reason: Option<String>,
    /// Set when manager environment variables (`MISE_DATA_DIR`, `RUSTUP_HOME`,
    /// etc.) point to a different root than this copy. Kept as review-only.
    pub env_mismatch_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct RustupMeta {
    pub is_default: Option<bool>,
    pub is_active: Option<bool>,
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

/// Check that `dir` and every ancestor strictly below `home` are real
/// directories (no symlinks leading elsewhere) and that `dir`'s physical path
/// matches the expected location under `canonicalize(home)`.
/// Returns `Some(reason)` when relocated or symlinked.
pub(crate) fn check_root_ancestors_below_home(home: &Path, dir: &Path) -> Option<String> {
    let Ok(rel) = dir.strip_prefix(home) else {
        return Some(format!(
            "versions directory {} is outside Home",
            dir.display()
        ));
    };
    let mut cur = home.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = std::fs::canonicalize(&cur)
                    .or_else(|_| std::fs::read_link(&cur))
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "another location".into());
                return Some(format!(
                    "manager path {} is a symlink to {target}",
                    cur.display()
                ));
            }
            Ok(_) => {}
            Err(e) => {
                return Some(format!(
                    "could not verify manager path {} ({e})",
                    cur.display()
                ));
            }
        }
    }
    let (Ok(real_home), Ok(real_dir)) = (std::fs::canonicalize(home), std::fs::canonicalize(dir))
    else {
        return Some(format!(
            "could not resolve physical path for {}",
            dir.display()
        ));
    };
    let expected = real_home.join(rel);
    if real_dir != expected {
        return Some(format!(
            "physical manager root {} differs from expected {}",
            real_dir.display(),
            expected.display()
        ));
    }
    None
}

fn is_version_chars(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

fn starts_with_semver_like(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_digit() {
        return false;
    }
    is_version_chars(s)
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
/// `manager`. Rejects arbitrary directories such as `Documents` or `notes`.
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
            let Some(impl_name) = parts.next() else {
                return false;
            };
            let Some(ver) = parts.next() else {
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
                    // Target triple like `aarch64-apple-darwin`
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
            // Flavored runtime versions like `temurin-21.0.2+13`, `corretto-21`,
            // `pypy3.10-7.3.15`, `nightly-2025-11-01`, `ref-abc123`.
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

/// True when `candidate` is an executable file physically inside `real_root`,
/// whichever part of its path is a link.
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
                // For generic mise/asdf tool plugins (e.g. `npm-prettier`
                // installing `bin/prettier`), accept any executable regular
                // file or in-root symlink inside `bin/`.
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

/// Validate a runtime install directory (or standalone Bun binary) for cleanup
/// preflight: re-checks real directory/file identity, version name, expected
/// executable inside the root, non-symlinked manager ancestors below Home, and
/// manager environment root match.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_install_for_cleanup(
    manager: &str,
    runtime: &str,
    raw_tool: &str,
    command: &str,
    version: &str,
    root: &Path,
    paths: &Paths,
    bun_home: &Path,
    env: &ManagerEnv,
) -> Result<(), String> {
    if manager == "homebrew" {
        return Err("managed by Homebrew (use the Brew section to manage)".into());
    }

    if manager == "standalone" && runtime == "bun" {
        if let Some(reason) = check_root_ancestors_below_home(&paths.home, &bun_home.join("bin")) {
            return Err(reason);
        }
        if !is_standalone_launcher(root, bun_home) {
            return Err(format!(
                "{} is no longer a standalone Bun executable owned by {}",
                root.display(),
                bun_home.display()
            ));
        }
        return Ok(());
    }

    let dir_name = root
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if !is_valid_version_name(manager, &dir_name) {
        return Err(format!(
            "{} does not match a valid {manager} version/toolchain name",
            dir_name
        ));
    }
    if manager != "uv" && dir_name != version {
        return Err(format!(
            "directory name {dir_name} does not match guarded version {version}"
        ));
    }

    let meta = std::fs::symlink_metadata(root)
        .map_err(|e| format!("could not inspect {} ({e})", root.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!("{} is no longer a real directory", root.display()));
    }

    let parent = root
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", root.display()))?;
    if let Some(reason) = check_root_ancestors_below_home(&paths.home, parent) {
        return Err(reason);
    }

    if !has_expected_executable(manager, runtime, raw_tool, command, root) {
        return Err(format!(
            "{} does not contain an expected {manager} executable inside it",
            root.display()
        ));
    }

    if let Some(mismatch) = env.env_mismatch_for(manager, root, paths) {
        return Err(mismatch);
    }

    Ok(())
}

/// Ask `mise` or `rustup` directly which installation they would act on,
/// refusing unless the manager answers with the exact guarded `root`.
pub(crate) async fn verify_manager_owns_root(
    manager: &str,
    raw_tool: &str,
    version: &str,
    root: &Path,
    runner: &dyn CommandRunner,
    token: &CancellationToken,
) -> Result<(), String> {
    let real_root = std::fs::canonicalize(root)
        .map_err(|e| format!("could not resolve guarded root {} ({e})", root.display()))?;

    match manager {
        "mise" => {
            let spec = format!("{raw_tool}@{version}");
            let out = tokio::time::timeout(
                MANAGER_QUERY_TIMEOUT,
                runner.run("mise", &["where", &spec], token),
            )
            .await
            .map_err(|_| format!("timed out asking `mise where {spec}`"))?
            .map_err(|e| format!("could not run `mise where {spec}` ({e})"))?;
            if !out.success() {
                return Err(format!(
                    "`mise where {spec}` failed (exit {}); refusing to run `mise uninstall`",
                    out.status
                ));
            }
            let reported = out.stdout_str().trim().to_string();
            if reported.is_empty() {
                return Err(format!("`mise where {spec}` returned an empty path"));
            }
            let reported_real = std::fs::canonicalize(&reported).map_err(|e| {
                format!("`mise where {spec}` returned unreadable path {reported} ({e})")
            })?;
            if reported_real != real_root {
                return Err(format!(
                    "`mise where {spec}` resolved to {}, not {}",
                    reported_real.display(),
                    real_root.display()
                ));
            }
            Ok(())
        }
        "rustup" => {
            let out = tokio::time::timeout(
                MANAGER_QUERY_TIMEOUT,
                runner.run("rustup", &["which", "rustc", "--toolchain", version], token),
            )
            .await
            .map_err(|_| format!("timed out asking `rustup which rustc --toolchain {version}`"))?
            .map_err(|e| format!("could not run `rustup which` ({e})"))?;
            if !out.success() {
                return Err(format!(
                    "`rustup which rustc --toolchain {version}` failed (exit {}); refusing to uninstall",
                    out.status
                ));
            }
            let reported = out.stdout_str().trim().to_string();
            if reported.is_empty() {
                return Err(format!(
                    "`rustup which rustc --toolchain {version}` returned an empty path"
                ));
            }
            let reported_real = std::fs::canonicalize(&reported)
                .map_err(|e| format!("`rustup which` returned unreadable path {reported} ({e})"))?;
            if !reported_real.starts_with(&real_root) {
                return Err(format!(
                    "`rustup which rustc --toolchain {version}` resolved to {}, outside {}",
                    reported_real.display(),
                    real_root.display()
                ));
            }
            Ok(())
        }
        _ => Ok(()),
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

/// Find current sibling symlink aliases pointing to `root` in its parent dir.
pub(crate) fn sibling_aliases_for(root: &Path) -> Vec<String> {
    let Some(parent) = root.parent() else {
        return Vec::new();
    };
    let Ok(real_root) = std::fs::canonicalize(root) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut aliases = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if std::fs::symlink_metadata(&path)
            .ok()
            .is_some_and(|m| m.file_type().is_symlink())
            && std::fs::canonicalize(&path).ok().as_deref() == Some(real_root.as_path())
        {
            aliases.push(name);
        }
    }
    aliases.sort();
    aliases.dedup();
    aliases
}

/// A standalone launcher path counts as a copy owned by `owner_home` ONLY when
/// it is an executable regular file or a symlink whose resolved target is an
/// existing executable file inside `owner_home`. Symlinks pointing elsewhere
/// (e.g. `~/.bun/bin/bun -> ~/.local/share/mise/shims/bun`) are not standalone
/// copies.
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

/// The existing directories in `dirs`, each physical one once.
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
    let home = &ctx.paths.home;

    // nvm: ~/.nvm/versions/node/vX.Y.Z
    let nvm_dir = ctx.paths.expand("~/.nvm");
    if nvm_dir.is_dir() {
        collect_versions_dir(
            "nvm",
            "node",
            &nvm_dir.join("versions/node"),
            home,
            &ctx.paths,
            env,
            &mut copies,
        );
    }

    // fnm: ~/.fnm/node-versions/<v> or ~/Library/Application Support/fnm/node-versions/<v>
    for cand in [
        ctx.paths.expand("~/.fnm"),
        ctx.paths.expand("~/Library/Application Support/fnm"),
    ] {
        if cand.is_dir() {
            collect_versions_dir(
                "fnm",
                "node",
                &cand.join("node-versions"),
                home,
                &ctx.paths,
                env,
                &mut copies,
            );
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
            home,
            &ctx.paths,
            env,
            &mut copies,
        );
    }

    // mise: where it installs now, plus its default and legacy locations.
    let mise_dirs = [
        env.mise_installs_dir(&ctx.paths),
        ctx.paths.expand("~/.local/share/mise/installs"),
        ctx.paths.expand("~/.mise/installs"),
    ];
    for installs in distinct_dirs(&mise_dirs) {
        collect_multi_runtime_manager("mise", &installs, home, &ctx.paths, env, &mut copies);
    }

    // asdf: ~/.asdf/installs/<plugin>/<v>
    let asdf_dir = ctx.paths.expand("~/.asdf");
    if asdf_dir.is_dir() {
        collect_multi_runtime_manager(
            "asdf",
            &asdf_dir.join("installs"),
            home,
            &ctx.paths,
            env,
            &mut copies,
        );
    }

    // pyenv: ~/.pyenv/versions/<v>
    let pyenv_dir = ctx.paths.expand("~/.pyenv");
    if pyenv_dir.is_dir() {
        collect_versions_dir(
            "pyenv",
            "python",
            &pyenv_dir.join("versions"),
            home,
            &ctx.paths,
            env,
            &mut copies,
        );
    }

    // uv-managed Pythons: ~/.local/share/uv/python/<name>
    let uv_python_dir = ctx.paths.expand("~/.local/share/uv/python");
    if uv_python_dir.is_dir() {
        collect_uv_pythons(&uv_python_dir, home, &mut copies);
    }

    // Standalone Bun: ~/.bun/bin/bun (and separate ~/.bun/bin/bunx if owned)
    collect_standalone_bun(ctx, &mut copies);

    // Homebrew runtimes (inventory only): <prefix>/Cellar/<formula>/<ver>
    if let Some(prefix) = homebrew_prefix(ctx) {
        collect_homebrew_runtimes(&prefix, &mut copies);
    }

    // rustup: ~/.rustup/toolchains/<name>
    collect_rustup(ctx, env, &mut copies).await;

    copies
}

fn collect_versions_dir(
    manager: &str,
    raw_runtime: &str,
    versions_dir: &Path,
    home: &Path,
    paths: &Paths,
    env: &ManagerEnv,
    out: &mut Vec<RuntimeCopy>,
) {
    let (runtime, command) = normalize_runtime(raw_runtime);
    let relocated_reason = check_root_ancestors_below_home(home, versions_dir);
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
        let env_mismatch_reason = env.env_mismatch_for(manager, &path, paths);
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
            relocated_reason: relocated_reason.clone(),
            env_mismatch_reason,
        });
    }
}

fn collect_multi_runtime_manager(
    manager: &str,
    installs_dir: &Path,
    home: &Path,
    paths: &Paths,
    env: &ManagerEnv,
    out: &mut Vec<RuntimeCopy>,
) {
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
        collect_versions_dir(manager, &raw_tool, &rd, home, paths, env, out);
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

fn collect_uv_pythons(uv_python_dir: &Path, home: &Path, out: &mut Vec<RuntimeCopy>) {
    let relocated_reason = check_root_ancestors_below_home(home, uv_python_dir);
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
            relocated_reason: relocated_reason.clone(),
            env_mismatch_reason: None,
        });
    }
}

fn collect_standalone_bun(ctx: &ScanCtx, out: &mut Vec<RuntimeCopy>) {
    let bun_home = ctx.paths.expand(&ctx.config.tools.bun_home);
    let bin_dir = bun_home.join("bin");
    let relocated_reason = if bin_dir.exists() {
        check_root_ancestors_below_home(&ctx.paths.home, &bin_dir)
    } else {
        None
    };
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
            relocated_reason: relocated_reason.clone(),
            env_mismatch_reason: None,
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
            relocated_reason,
            env_mismatch_reason: None,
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
                relocated_reason: None,
                env_mismatch_reason: None,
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
/// is_active)` for legacy `(default)` and newer `(active, default)` /
/// `(active)` / `(override)` annotations.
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
    let is_default = tokens.contains(&"default");
    let is_active = tokens.contains(&"active");
    Some((name.to_string(), is_default, is_active))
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

/// Inspect one rustup toolchain fresh for cleanup re-validation.
pub(crate) async fn inspect_rustup_toolchain(
    name: &str,
    paths: &Paths,
    env: &ManagerEnv,
    runner: &dyn CommandRunner,
    token: &CancellationToken,
) -> RustupMeta {
    let settings = read_rustup_settings(&env.rustup_home(paths));
    let list = query_rustup_list(runner, token).await;
    build_rustup_meta(name, &settings, list.as_ref(), env)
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

    let relocated_reason = check_root_ancestors_below_home(&ctx.paths.home, &toolchains_dir);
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
        let env_mismatch_reason = env.env_mismatch_for("rustup", &path, &ctx.paths);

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
            relocated_reason: relocated_reason.clone(),
            env_mismatch_reason,
        });
    }
}

/// Measure one copy with exact external hard-link accounting: directory trees
/// always run `du_blocks_shared` (never zeroing `externally_linked` from a
/// cached whole-Home tree), while single-file/symlink entries (standalone
/// Bun/Bunx) read allocated blocks directly from `symlink_metadata`.
pub(crate) async fn measure_copy(ctx: &ScanCtx, path: &Path) -> SharedSize {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return SharedSize::default();
    };
    if meta.file_type().is_dir() {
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
