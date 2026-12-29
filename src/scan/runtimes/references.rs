//! What still depends on a runtime copy even when no shell's main command
//! (`node`, `python3`, …) comes from it: other commands it provides, links,
//! virtual environments, and launchd jobs. The scan uses it to decide whether
//! to offer removal, and cleanup asks again right before acting.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::config::{Paths, ToolsConfig};
use crate::scan::shell_probe::ShellProbes;
use crate::scan::walk::DirTree;

use super::policy::shim_manager_for_hit;

/// Directory names virtual environments usually have. The disk walk may keep
/// such a directory as one sized leaf, hiding its children.
const VENV_NAMES: &[&str] = &[".venv", "venv", ".env", "env", ".virtualenv", "virtualenv"];

const MAX_LAUNCHD_PLIST_BYTES: usize = 256 * 1024;

pub(crate) struct References {
    /// `(link, real target)` for links in every shell's PATH folders.
    links: Vec<(PathBuf, PathBuf)>,
    /// `(environment, real folder of its base Python)`.
    venvs: Vec<(PathBuf, PathBuf)>,
    launchd: Vec<(PathBuf, String)>,
}

impl References {
    /// Blocking. `venv_dirs` are extra folders to check, on top of the uv and
    /// pipx tool environments that are always read.
    pub(crate) fn collect(
        probes: &ShellProbes,
        paths: &Paths,
        config: &ToolsConfig,
        venv_dirs: &[PathBuf],
    ) -> Self {
        let mut link_dirs: BTreeSet<PathBuf> = probes
            .probes
            .iter()
            .flat_map(|p| p.path.iter().flatten().cloned())
            .collect();
        link_dirs.insert(paths.home.join(".local/bin"));
        link_dirs.insert(paths.home.join(".fnm/aliases"));
        link_dirs.insert(paths.home.join("Library/Application Support/fnm/aliases"));
        let links = link_dirs
            .iter()
            .flat_map(|dir| children(dir))
            .filter(|p| p.is_symlink())
            .filter_map(|p| std::fs::canonicalize(&p).ok().map(|real| (p, real)))
            .collect();

        let tool_envs = [
            paths.expand(&config.uv_tool_dir),
            paths.expand(&config.pipx_home).join("venvs"),
            paths.home.join("Library/Application Support/pipx/venvs"),
            paths.home.join(".local/share/pipx/venvs"),
        ];
        let venvs = tool_envs
            .iter()
            .flat_map(|dir| children(dir))
            .chain(venv_dirs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|dir| base_python(&dir).map(|base| (dir, base)))
            .collect();

        let mut launchd_dirs = vec![paths.home.join("Library/LaunchAgents")];
        launchd_dirs.push("/Library/LaunchAgents".into());
        launchd_dirs.push("/Library/LaunchDaemons".into());
        let launchd = launchd_dirs
            .iter()
            .flat_map(|dir| children(dir))
            .filter(|p| p.extension().is_some_and(|e| e == "plist"))
            .filter_map(|p| {
                // Paths are plain text in XML and ASCII in binary plists.
                let bytes = std::fs::read(&p).ok()?;
                let bytes = &bytes[..bytes.len().min(MAX_LAUNCHD_PLIST_BYTES)];
                Some((p, String::from_utf8_lossy(bytes).into_owned()))
            })
            .collect();
        Self {
            links,
            venvs,
            launchd,
        }
    }

    /// Why `root` is still needed, or `None`. `aliases` are sibling links to
    /// it, whose paths configuration may name instead.
    pub(crate) fn holding(
        &self,
        root: &Path,
        aliases: &[String],
        probes: &ShellProbes,
        paths: &Paths,
        config: &ToolsConfig,
    ) -> Option<String> {
        let real = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

        for probe in &probes.probes {
            let entry = probe.path.iter().flatten().find(|e| {
                e.starts_with(root) || std::fs::canonicalize(e).is_ok_and(|e| e.starts_with(&real))
            });
            if let Some(entry) = entry {
                return Some(format!("{} has {} in PATH", probe.label(), entry.display()));
            }
        }
        // A link beside the copy (`bunx -> bun`) is part of it, unless a shell
        // runs that link.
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
            target.starts_with(&real) && !link.starts_with(root) && outside(link)
        }) {
            return Some(format!("{} links into it", link.display()));
        }
        if let Some((env, _)) = self.venvs.iter().find(|(_, base)| base.starts_with(&real)) {
            return Some(format!("virtual environment {} uses it", env.display()));
        }

        let mut names = vec![root.to_path_buf()];
        if let Some(parent) = root.parent() {
            names.extend(aliases.iter().map(|a| parent.join(a)));
        }
        for name in &names {
            let name = name.display().to_string();
            if let Some((plist, _)) = self.launchd.iter().find(|(_, text)| mentions(text, &name)) {
                return Some(format!("launchd job {} runs it", plist.display()));
            }
        }

        // A manager's shim runs whichever version it selects, so a shim for
        // any command this copy provides counts for the copy.
        let manager = managing(root, paths)?;
        for command in children(&root.join("bin")) {
            let Some(command) = command.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            for probe in &probes.probes {
                let shim = probe
                    .resolve(command)
                    .and_then(|hit| shim_manager_for_hit(&hit, command, paths, config));
                if shim == Some(manager) {
                    return Some(format!(
                        "{} runs {command} through {manager}",
                        probe.label()
                    ));
                }
            }
        }
        None
    }
}

/// The shim-based manager that owns `root`.
fn managing(root: &Path, paths: &Paths) -> Option<&'static str> {
    [
        ("mise", ".local/share/mise"),
        ("mise", ".mise"),
        ("asdf", ".asdf"),
        ("volta", ".volta"),
        ("pyenv", ".pyenv"),
    ]
    .into_iter()
    .find(|(_, dir)| root.starts_with(paths.home.join(dir)))
    .map(|(manager, _)| manager)
}

/// Whether `text` names `path` itself or something inside it, not a sibling
/// that merely starts with the same characters.
fn mentions(text: &str, path: &str) -> bool {
    text.match_indices(path).any(|(at, _)| {
        !text[at + path.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    })
}

fn children(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default()
}

/// The folder of the Python that virtual environment `dir` was made from.
fn base_python(dir: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(dir.join("pyvenv.cfg")).ok()?;
    let home = text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "home").then(|| value.trim())
    })?;
    std::fs::canonicalize(home).ok()
}

/// Folders in the finished disk walk that look like virtual environments.
/// `None` when no walk covers `home`, so absence would prove nothing.
pub(crate) fn venv_candidates(
    trees: &[std::sync::Arc<DirTree>],
    home: &Path,
) -> Option<Vec<PathBuf>> {
    let real_home = std::fs::canonicalize(home).ok();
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
            let venvs: Vec<PathBuf> = venvs.iter().map(|v| self.paths.home.join(v)).collect();
            let aliases: Vec<String> = aliases.iter().map(|a| a.to_string()).collect();
            References::collect(&probes, &self.paths, &config, &venvs).holding(
                &self.paths.home.join(root),
                &aliases,
                &probes,
                &self.paths,
                &config,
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
            f.holding(&format!("{UV}/cpython-3.13"), &[], &["bin"], &[]),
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
            let why = f.holding(&format!("{UV}/cpython-3.13.1"), &[], &[], &extra);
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
            .holding(&format!("{UV}/cpython-3.13"), &[], &[], &[])
            .is_some());

        f.exe(".nvm/versions/node/v20/bin/node");
        assert!(f
            .holding(
                ".nvm/versions/node/v20",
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
        std::fs::write(
            agents.join("job.plist"),
            format!("<string>{}</string>", node.display()),
        )
        .unwrap();
        assert!(f
            .holding(".nvm/versions/node/v20.1", &[], &[], &[])
            .is_some());
        assert_eq!(f.holding(".nvm/versions/node/v20", &[], &[], &[]), None);
        assert!(f
            .holding(".nvm/versions/node/v20.1.0", &["v20.1"], &[], &[])
            .is_some());
    }

    #[test]
    fn tool_whose_command_differs_from_its_name_is_held_by_its_shim() {
        let f = Fixture::new();
        f.exe(".local/share/mise/installs/npm-prettier/3.0/bin/prettier");
        f.exe(".local/share/mise/shims/prettier");
        let root = ".local/share/mise/installs/npm-prettier/3.0";
        assert!(f
            .holding(root, &[], &[".local/share/mise/shims"], &[])
            .is_some());
        assert_eq!(f.holding(root, &[], &["bin"], &[]), None);
    }
}
