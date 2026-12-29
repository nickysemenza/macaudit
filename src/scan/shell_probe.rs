//! What `$PATH` each installed shell actually ends up with.
//!
//! **This runs the user's shell startup files.** Every probe starts from the
//! same minimal environment (launchd's system `PATH`, the real `HOME`), is
//! bounded by a deadline, has no stdin, and is killed as a process group when
//! it overruns. `MACAUDIT_SHELL_PROBE=1` is set so a startup file can opt out
//! of side effects.
//!
//! A probe that fails is reported as failed, never as an empty `PATH`:
//! callers that offer a removal must require [`ShellProbes::complete`].

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::config::Paths;
use crate::runner::CommandRunner;
use crate::scan::global_tools::shellpath::{resolve_all, split_path};

pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// The environment every probe starts with; a terminal or launchd job begins
/// from the same system directories.
pub const BASE_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
const MARKER: &str = "__MACAUDIT_PATH__";

/// Standard and Homebrew/Nix locations checked in addition to the account's
/// login shell, `/etc/shells`, and inherited `$PATH`.
const STANDARD_SHELL_PATHS: &[&str] = &[
    "/bin/zsh",
    "/bin/bash",
    "/opt/homebrew/bin/fish",
    "/usr/local/bin/fish",
    "/run/current-system/sw/bin/fish",
    "/opt/homebrew/bin/zsh",
    "/usr/local/bin/zsh",
    "/run/current-system/sw/bin/zsh",
    "/opt/homebrew/bin/bash",
    "/usr/local/bin/bash",
    "/run/current-system/sw/bin/bash",
];

const SUPPORTED_SHELLS: &[&str] = &["fish", "zsh", "bash"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMode {
    /// `-ilc`: what a new terminal window runs.
    Terminal,
    /// `-c`: what agents and scripts commonly run.
    Command,
}

impl ProbeMode {
    pub const ALL: [ProbeMode; 2] = [ProbeMode::Terminal, ProbeMode::Command];

    pub fn flag(self) -> &'static str {
        match self {
            ProbeMode::Terminal => "-ilc",
            ProbeMode::Command => "-c",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ProbeMode::Terminal => "terminal",
            ProbeMode::Command => "command",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ShellProbe {
    pub shell: String,
    pub program: PathBuf,
    pub mode: ProbeMode,
    /// `None` when the probe failed; see `error`.
    pub path: Option<Vec<PathBuf>>,
    pub error: Option<String>,
}

impl ShellProbe {
    /// `fish (terminal)`.
    pub fn label(&self) -> String {
        format!("{} ({})", self.shell, self.mode.label())
    }

    /// The executable this shell runs for `name`.
    pub fn resolve(&self, name: &str) -> Option<PathBuf> {
        resolve_all(name, self.path.as_deref()?).into_iter().next()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ShellProbes {
    pub probes: Vec<ShellProbe>,
}

impl ShellProbes {
    /// At least one shell was probed and none failed. Absence from an
    /// incomplete set proves nothing.
    pub fn complete(&self) -> bool {
        !self.probes.is_empty() && self.probes.iter().all(|p| p.path.is_some())
    }

    /// Shells whose winning `name` is, or resolves through symlinks into,
    /// `root` (a file or a directory).
    pub fn picking<'a>(&'a self, name: &str, root: &Path) -> Vec<&'a ShellProbe> {
        let real_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        self.probes
            .iter()
            .filter(|probe| {
                probe.resolve(name).is_some_and(|hit| {
                    hit.starts_with(root)
                        || std::fs::canonicalize(&hit)
                            .is_ok_and(|real| real.starts_with(&real_root))
                })
            })
            .collect()
    }

    /// Labels of the shells whose `PATH` contains `entry`.
    pub fn containing(&self, entry: &Path) -> Vec<String> {
        self.probes
            .iter()
            .filter(|p| {
                p.path
                    .as_ref()
                    .is_some_and(|path| path.iter().any(|e| e == entry))
            })
            .map(ShellProbe::label)
            .collect()
    }
}

fn classify_shell_name(name: &str) -> Option<&'static str> {
    for &family in SUPPORTED_SHELLS {
        if name == family {
            return Some(family);
        }
        if let Some(rest) = name
            .strip_prefix(family)
            .and_then(|s| s.strip_prefix('-'))
        {
            if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return Some(family);
            }
        }
    }
    None
}

fn shell_family(path: &Path) -> Option<&'static str> {
    if let Some(fam) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(classify_shell_name)
    {
        return Some(fam);
    }
    std::fs::canonicalize(path)
        .ok()
        .and_then(|real| {
            real.file_name()
                .and_then(|n| n.to_str())
                .and_then(classify_shell_name)
        })
}

fn account_login_shell() -> Option<PathBuf> {
    let pw = unsafe { libc::getpwuid(libc::getuid()) };
    if pw.is_null() {
        return None;
    }
    let raw = unsafe { (*pw).pw_shell };
    if raw.is_null() {
        return None;
    }
    let bytes = unsafe { CStr::from_ptr(raw) }.to_bytes();
    if bytes.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(bytes)))
}

fn read_etc_shells(etc_shells: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string(etc_shells) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(PathBuf::from)
        .collect()
}

fn discover_shells(
    login_shells: &[PathBuf],
    etc_shells: &Path,
    path_env: Option<&OsStr>,
    standard_paths: &[PathBuf],
) -> Vec<(&'static str, PathBuf)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.extend(login_shells.iter().cloned());
    candidates.extend(read_etc_shells(etc_shells));
    candidates.extend(standard_paths.iter().cloned());
    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            for &name in SUPPORTED_SHELLS {
                candidates.push(dir.join(name));
            }
        }
    }

    let mut seen_phys: HashSet<(u64, u64)> = HashSet::new();
    let mut out = Vec::new();
    for candidate in candidates {
        let Some(family) = shell_family(&candidate) else {
            continue;
        };
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
            continue;
        }
        if seen_phys.insert((meta.dev(), meta.ino())) {
            out.push((family, candidate));
        }
    }
    out
}

/// Every installed `fish`, `zsh`, and `bash` copy on this Mac that a user
/// could log in with or an agent could spawn, deduplicated by physical file.
/// Other shells (such as `nu` and `tcsh`) are ignored.
pub fn installed_shells() -> Vec<(&'static str, PathBuf)> {
    let mut login_shells = Vec::new();
    if let Some(pw_shell) = account_login_shell() {
        login_shells.push(pw_shell);
    }
    if let Some(env_shell) = std::env::var_os("SHELL") {
        let p = PathBuf::from(env_shell);
        if !p.as_os_str().is_empty() && !login_shells.contains(&p) {
            login_shells.push(p);
        }
    }
    let standard: Vec<PathBuf> = STANDARD_SHELL_PATHS.iter().map(PathBuf::from).collect();
    let path_env = std::env::var_os("PATH");
    discover_shells(
        &login_shells,
        Path::new("/etc/shells"),
        path_env.as_deref(),
        &standard,
    )
}

/// Arguments for `/usr/bin/env` that run one probe.
pub fn probe_args(home: &Path, shell: &str, program: &Path, mode: ProbeMode) -> Vec<String> {
    let script = if shell == "fish" {
        format!("printf '\\n{MARKER}%s\\n' (string join : $PATH)")
    } else {
        format!("printf '\\n{MARKER}%s\\n' \"$PATH\"")
    };
    vec![
        "-i".into(),
        format!("HOME={}", home.display()),
        format!(
            "USER={}",
            home.file_name().unwrap_or_default().to_string_lossy()
        ),
        "TERM=dumb".into(),
        crate::runner::SHELL_PROBE_ENV.into(),
        format!("SHELL={}", program.display()),
        format!("PATH={BASE_PATH}"),
        program.display().to_string(),
        mode.flag().into(),
        script,
    ]
}

fn parse(stdout: &str) -> Option<Vec<PathBuf>> {
    let line = stdout
        .lines()
        .rev()
        .find_map(|l| l.split_once(MARKER).map(|(_, rest)| rest))?;
    let entries = split_path(line.trim());
    (!entries.is_empty()).then_some(entries)
}

/// Probe `shells` in every mode, in parallel, each under `PROBE_TIMEOUT`.
/// When two or more copies of the same shell family are probed, each probe's
/// `shell` display label uses its path so labels stay short and distinct.
pub async fn probe_shells(
    runner: &Arc<dyn CommandRunner>,
    home: &Path,
    shells: &[(&'static str, PathBuf)],
    token: &CancellationToken,
) -> ShellProbes {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for (shell, _) in shells {
        *counts.entry(*shell).or_insert(0) += 1;
    }

    let mut jobs = Vec::new();
    for (shell, program) in shells {
        let display_shell = if counts.get(shell).copied().unwrap_or(0) > 1 {
            program.display().to_string()
        } else {
            (*shell).to_string()
        };
        for mode in ProbeMode::ALL {
            let (runner, token) = (runner.clone(), token.clone());
            let (shell, program, display_shell) = (*shell, program.clone(), display_shell.clone());
            let args = probe_args(home, shell, &program, mode);
            jobs.push(tokio::spawn(async move {
                let (path, error) = match run_probe(runner.as_ref(), &args, &token).await {
                    Ok(path) => (Some(path), None),
                    Err(error) => (None, Some(error)),
                };
                ShellProbe {
                    shell: display_shell,
                    program,
                    mode,
                    path,
                    error,
                }
            }));
        }
    }
    let expected = jobs.len();
    let mut probes = Vec::with_capacity(expected);
    for job in jobs {
        if let Ok(probe) = job.await {
            probes.push(probe);
        }
    }
    if probes.len() != expected {
        // A lost probe must not make the rest look like a full set.
        probes.clear();
    }
    ShellProbes { probes }
}

async fn run_probe(
    runner: &dyn CommandRunner,
    args: &[String],
    token: &CancellationToken,
) -> Result<Vec<PathBuf>, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = runner.run("/usr/bin/env", &args, token);
    let out = tokio::time::timeout(PROBE_TIMEOUT, run)
        .await
        .map_err(|_| format!("timed out after {}s", PROBE_TIMEOUT.as_secs()))?
        .map_err(|e| format!("{e:#}"))?;
    // A startup file's last command can leave a non-zero status; the marker
    // line is what proves the probe ran.
    parse(&out.stdout_str()).ok_or_else(|| format!("no PATH printed (exit status {})", out.status))
}

/// This run's probes: executed once, shared by every scanner in the run.
pub async fn shared(
    runner: &Arc<dyn CommandRunner>,
    paths: &Paths,
    token: &CancellationToken,
) -> Arc<ShellProbes> {
    paths
        .shell_probes
        .get_or_init(|| async {
            Arc::new(probe_shells(runner, &paths.home, &installed_shells(), token).await)
        })
        .await
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{MockCommandRunner, RealCommandRunner};

    #[tokio::test]
    async fn failed_probe_is_an_error_and_makes_the_set_incomplete() {
        let home = Path::new("/Users/dev");
        let zsh = PathBuf::from("/bin/zsh");
        let ok = probe_args(home, "zsh", &zsh, ProbeMode::Terminal);
        let ok: Vec<&str> = ok.iter().map(String::as_str).collect();
        let mock: Arc<dyn CommandRunner> = Arc::new(MockCommandRunner::new().on(
            "/usr/bin/env",
            &ok,
            "banner\n\n__MACAUDIT_PATH__/a:/b\ntrailing\n",
        ));
        let got = probe_shells(&mock, home, &[("zsh", zsh)], &CancellationToken::new()).await;
        assert_eq!(
            got.probes[0].path,
            Some(vec![PathBuf::from("/a"), PathBuf::from("/b")])
        );
        assert!(got.probes[1].path.is_none() && got.probes[1].error.is_some());
        assert!(!got.complete());
        assert_eq!(got.containing(Path::new("/a")), vec!["zsh (terminal)"]);
        assert!(!ShellProbes::default().complete());
    }

    #[tokio::test]
    async fn modes_read_different_startup_files_and_resolve_through_links() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let install = home.join("installs/tool-1/bin");
        let shims = home.join("shims");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(&shims).unwrap();
        std::fs::write(install.join("tool"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(install.join("tool"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::os::unix::fs::symlink(install.join("tool"), shims.join("tool")).unwrap();
        std::fs::write(
            home.join(".zshrc"),
            format!("export PATH=\"{}:$PATH\"\n", shims.display()),
        )
        .unwrap();
        let runner: Arc<dyn CommandRunner> = Arc::new(RealCommandRunner);
        let got = probe_shells(
            &runner,
            &home,
            &[("zsh", PathBuf::from("/bin/zsh"))],
            &CancellationToken::new(),
        )
        .await;
        assert!(got.complete(), "{got:?}");
        let picking = got.picking("tool", &home.join("installs/tool-1"));
        assert_eq!(picking.len(), 1);
        assert_eq!(picking[0].mode, ProbeMode::Terminal);
    }

    #[tokio::test]
    async fn probes_lead_their_own_session() {
        // `s` in ps state marks a session leader: no terminal to fight over.
        let args = [
            "-i",
            crate::runner::SHELL_PROBE_ENV,
            "/bin/sh",
            "-c",
            "/bin/ps -o stat= -p $$; :",
        ];
        let out = RealCommandRunner
            .run("/usr/bin/env", &args, &CancellationToken::new())
            .await
            .unwrap();
        assert!(out.stdout_str().trim().contains('s'), "{out:?}");
    }

    #[tokio::test]
    async fn duplicate_shell_copies_get_distinct_short_labels() {
        let home = Path::new("/Users/dev");
        let sys_bash = PathBuf::from("/bin/bash");
        let brew_bash = PathBuf::from("/opt/homebrew/bin/bash");
        let sys_zsh = PathBuf::from("/bin/zsh");

        let mut mock = MockCommandRunner::new();
        for (shell, prog, out) in [
            ("bash", &sys_bash, "\n__MACAUDIT_PATH__/sys-only:/usr/bin\n"),
            ("bash", &brew_bash, "\n__MACAUDIT_PATH__/brew-only:/usr/bin\n"),
            ("zsh", &sys_zsh, "\n__MACAUDIT_PATH__/zsh-only:/usr/bin\n"),
        ] {
            for mode in ProbeMode::ALL {
                let args = probe_args(home, shell, prog, mode);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                mock = mock.on("/usr/bin/env", &refs, out);
            }
        }
        let mock: Arc<dyn CommandRunner> = Arc::new(mock);
        let got = probe_shells(
            &mock,
            home,
            &[("bash", sys_bash), ("bash", brew_bash), ("zsh", sys_zsh)],
            &CancellationToken::new(),
        )
        .await;

        assert!(got.complete(), "{got:?}");
        assert_eq!(
            got.containing(Path::new("/zsh-only")),
            vec!["zsh (terminal)", "zsh (command)"]
        );
        let sys_labels = got.containing(Path::new("/sys-only"));
        let brew_labels = got.containing(Path::new("/brew-only"));
        assert_eq!(sys_labels.len(), 2);
        assert_eq!(brew_labels.len(), 2);
        assert_ne!(sys_labels, brew_labels);
        assert!(sys_labels[0].contains("/bin/bash"), "{sys_labels:?}");
        assert!(
            brew_labels[0].contains("/opt/homebrew/bin/bash"),
            "{brew_labels:?}"
        );
    }

    #[test]
    fn discovers_login_etc_standard_and_path_shells_deduped_by_physical_file() {
        let tmp = tempfile::tempdir().unwrap();
        let mk_exe = |rel: &str| {
            let p = tmp.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        let login_zsh = mk_exe("login/zsh");
        let brew_bash = mk_exe("homebrew/bash");
        let alias_dir = tmp.path().join("alias");
        std::fs::create_dir_all(&alias_dir).unwrap();
        let alias_bash = alias_dir.join("bash");
        std::os::unix::fs::symlink(&brew_bash, &alias_bash).unwrap();
        let tcsh = mk_exe("other/tcsh");
        let nu = mk_exe("other/nu");
        let std_bash = mk_exe("std/bash");
        let path_fish = mk_exe("path_bin/fish");

        let etc_shells = tmp.path().join("etc_shells");
        std::fs::write(
            &etc_shells,
            format!(
                "# comment\n{}\n{}\n{}\n{}\n/nonexistent/fish\n",
                brew_bash.display(),
                alias_bash.display(),
                tcsh.display(),
                nu.display()
            ),
        )
        .unwrap();

        let path_env = std::env::join_paths([path_fish.parent().unwrap()]).unwrap();
        let found = discover_shells(
            std::slice::from_ref(&login_zsh),
            &etc_shells,
            Some(path_env.as_os_str()),
            std::slice::from_ref(&std_bash),
        );

        assert_eq!(
            found,
            vec![
                ("zsh", login_zsh),
                ("bash", brew_bash),
                ("bash", std_bash),
                ("fish", path_fish),
            ]
        );
    }
}
