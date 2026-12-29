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

/// Shells probed, with where each may live. The first existing path wins.
const SHELLS: &[(&str, &[&str])] = &[
    (
        "fish",
        &[
            "/opt/homebrew/bin/fish",
            "/usr/local/bin/fish",
            "/run/current-system/sw/bin/fish",
        ],
    ),
    ("zsh", &["/bin/zsh"]),
    ("bash", &["/bin/bash"]),
];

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

/// The shells present on this Mac.
pub fn installed_shells() -> Vec<(&'static str, PathBuf)> {
    SHELLS
        .iter()
        .filter_map(|(name, places)| {
            places
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
                .map(|p| (*name, p))
        })
        .collect()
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
pub async fn probe_shells(
    runner: &Arc<dyn CommandRunner>,
    home: &Path,
    shells: &[(&'static str, PathBuf)],
    token: &CancellationToken,
) -> ShellProbes {
    let mut jobs = Vec::new();
    for (shell, program) in shells {
        for mode in ProbeMode::ALL {
            let (runner, token) = (runner.clone(), token.clone());
            let (shell, program) = (*shell, program.clone());
            let args = probe_args(home, shell, &program, mode);
            jobs.push(tokio::spawn(async move {
                let (path, error) = match run_probe(runner.as_ref(), &args, &token).await {
                    Ok(path) => (Some(path), None),
                    Err(error) => (None, Some(error)),
                };
                ShellProbe {
                    shell: shell.to_string(),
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
}
