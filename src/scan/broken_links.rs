//! Find broken symlinks one level deep in common binary, plugin, and shell
//! completion directories.
//!
//! Only targets that fail `stat` with [`std::io::ErrorKind::NotFound`] count as
//! broken; permission errors are ignored. Targets on unmounted `/Volumes/<name>`
//! volumes and links/directories the user cannot write are reported without a
//! destructive Trash remedy.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use serde_json::json;

use crate::config::{Paths, ToolsConfig};
use crate::model::{Finding, FindingKind, Guard, Remedy, RemedyCommand, Severity};
use crate::scan::global_tools::launchers;
use crate::scan::global_tools::util::{read_json, read_toml};
use crate::scan::usage::current_uid;
use crate::scan::walk::listing::MaterializationGuard;
use crate::scan::ScanCtx;

/// Directories scanned one level deep for broken symlinks.
pub fn candidate_dirs(paths: &Paths) -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/local/sbin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/opt/homebrew/sbin"),
        paths.home.join(".local/bin"),
        paths.home.join("bin"),
        paths.home.join(".bun/bin"),
        paths.home.join(".cargo/bin"),
        paths.home.join(".docker/bin"),
        paths.home.join(".docker/cli-plugins"),
        PathBuf::from("/usr/local/lib/docker/cli-plugins"),
        PathBuf::from("/usr/local/cli-plugins"),
        paths.home.join(".config/fish/completions"),
        PathBuf::from("/opt/homebrew/share/fish/vendor_completions.d"),
        PathBuf::from("/opt/homebrew/share/zsh/site-functions"),
        PathBuf::from("/usr/local/share/zsh/site-functions"),
        PathBuf::from("/opt/homebrew/etc/bash_completion.d"),
    ]
}

/// Scan the standard directories and emit [`FindingKind::BrokenLink`] findings.
pub async fn scan(ctx: &ScanCtx) {
    let dirs = candidate_dirs(&ctx.paths);
    let paths = ctx.paths.clone();
    let tools_cfg = ctx.config.tools.clone();
    let token = ctx.token.clone();
    let findings = tokio::task::spawn_blocking(move || {
        find_broken_links(&dirs, &paths, &tools_cfg, Path::new("/Volumes"), &|| {
            token.is_cancelled()
        })
    })
    .await
    .unwrap_or_default();

    for finding in findings {
        if ctx.cancelled() {
            break;
        }
        ctx.emit(finding).await;
    }
}

/// Pure filesystem scan of `dirs` (one level deep) for broken symlinks.
pub fn find_broken_links(
    dirs: &[PathBuf],
    paths: &Paths,
    tools_cfg: &ToolsConfig,
    volumes_root: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Vec<Finding> {
    let _materialization = MaterializationGuard::enter().ok();
    let uid = current_uid();
    let volumes_root =
        std::fs::canonicalize(volumes_root).unwrap_or_else(|_| volumes_root.to_path_buf());
    let mut findings = Vec::new();
    let mut seen_dirs = Vec::new();

    for dir in dirs {
        if cancelled() {
            break;
        }
        if seen_dirs.contains(dir) {
            continue;
        }
        seen_dirs.push(dir.clone());

        let Ok(dir_meta) = std::fs::metadata(dir) else {
            continue;
        };
        if !dir_meta.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut entry_paths: Vec<PathBuf> =
            entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        entry_paths.sort();

        for link in entry_paths {
            if cancelled() {
                break;
            }
            let Ok(link_meta) = std::fs::symlink_metadata(&link) else {
                continue;
            };
            if !link_meta.file_type().is_symlink() {
                continue;
            }
            let Ok(raw_target) = std::fs::read_link(&link) else {
                continue;
            };
            // Only a NotFound target is broken; permission errors and other
            // stat failures do not prove the target is missing.
            match std::fs::metadata(&link) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => continue,
            }

            let resolved_target = if raw_target.is_absolute() {
                launchers::normalize(&raw_target)
            } else {
                launchers::normalize(&dir.join(&raw_target))
            };

            if owned_by_global_tools(&link, &resolved_target, paths, tools_cfg) {
                continue;
            }

            let Some(missing) = missing_target(&link) else {
                continue;
            };
            let unmounted = unmounted_volume(&missing, &volumes_root);
            let writable = is_removable_by_user(dir, &dir_meta, &link_meta, uid);

            findings.push(build_finding(
                &link,
                dir,
                &raw_target,
                &resolved_target,
                unmounted.as_deref(),
                writable,
            ));
        }
    }

    findings
}

fn build_finding(
    link: &Path,
    dir: &Path,
    raw_target: &Path,
    resolved_target: &Path,
    unmounted_vol: Option<&str>,
    writable: bool,
) -> Finding {
    let link_str = link.display().to_string();
    let target_str = raw_target.display().to_string();

    let (severity, detail, remedy) = if let Some(vol) = unmounted_vol {
        (
            Severity::Info,
            format!("points to {target_str} (volume {vol} is not mounted; review before removing)"),
            None,
        )
    } else if !writable {
        (
            Severity::Attention,
            format!(
                "points to missing target {target_str} (not writable by current user; remove manually)"
            ),
            Some(Remedy::new(
                "Reveal in Finder",
                RemedyCommand::RevealInFinder {
                    path: link.to_path_buf(),
                },
            )),
        )
    } else {
        (
            Severity::Attention,
            format!("points to missing target {target_str}"),
            Some(
                Remedy::new(
                    "Move broken link to Trash",
                    RemedyCommand::Trash {
                        path: link.to_path_buf(),
                    },
                )
                .destructive()
                .guard(Guard::BrokenLink {
                    path: link.to_path_buf(),
                    expected_target: raw_target.to_path_buf(),
                }),
            ),
        )
    };

    let mut finding = Finding::new(FindingKind::BrokenLink, &link_str, link_str.clone())
        .detail(detail)
        .path(link.to_path_buf())
        .severity(severity)
        .provenance("filesystem symlink check")
        .meta(json!({
            "link": link_str,
            "target": target_str,
            "resolved_target": resolved_target.display().to_string(),
            "directory": dir.display().to_string(),
            "writable": writable,
            "unmounted_volume": unmounted_vol,
            "group": "Broken links",
        }));

    if let Some(remedy) = remedy {
        finding = finding.remedy(remedy);
    }
    finding
}

/// The missing path that makes `link` dangle, after following every link on
/// the way: `tool -> ~/ext/tool` with `~/ext -> /Volumes/Backup` ends on the
/// volume. `None` when the chain cannot be followed.
fn missing_target(link: &Path) -> Option<PathBuf> {
    let mut path = link.to_path_buf();
    'follow: for _ in 0..40 {
        let mut at = PathBuf::new();
        let mut rest = path.components();
        while let Some(component) = rest.next() {
            if component == Component::ParentDir {
                // `at` is link-free here, so its parent is the real parent.
                at.pop();
                continue;
            }
            at.push(component);
            match std::fs::symlink_metadata(&at) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = std::fs::read_link(&at).ok()?;
                    at.pop();
                    path = at.join(target).join(rest.as_path());
                    continue 'follow;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Some(at.join(rest.as_path()));
                }
                Err(_) => return None,
            }
        }
        return None;
    }
    None
}

/// The volume `missing` is on, when that volume is not mounted.
fn unmounted_volume(missing: &Path, volumes_root: &Path) -> Option<String> {
    let rest = missing.strip_prefix(volumes_root).ok()?;
    let Component::Normal(vol) = rest.components().next()? else {
        return None;
    };
    let mount_point = volumes_root.join(vol);
    match std::fs::symlink_metadata(&mount_point) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Some(vol.to_string_lossy().into_owned())
        }
        _ => None,
    }
}

/// Whether the current user owns `link` and has write access to its parent
/// directory `dir` so moving `link` to Trash can succeed without elevation.
fn is_removable_by_user(
    dir: &Path,
    dir_meta: &std::fs::Metadata,
    link_meta: &std::fs::Metadata,
    uid: u32,
) -> bool {
    if link_meta.uid() != uid {
        return false;
    }
    // Reject directories with no write permission bits at all (even if tests
    // run with elevated privileges).
    if dir_meta.mode() & 0o222 == 0 {
        return false;
    }
    // If another user (e.g. root) owns the directory and neither group nor
    // other write bits are set, the user cannot modify it.
    if dir_meta.uid() != uid && dir_meta.mode() & 0o022 == 0 {
        return false;
    }
    access_writable(dir)
}

fn access_writable(path: &Path) -> bool {
    let Ok(cstr) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(cstr.as_ptr(), libc::W_OK) == 0 }
}

/// True when `src/scan/global_tools` already discovers and offers removal for
/// this dangling launcher, so we avoid offering the same link twice.
fn owned_by_global_tools(
    link: &Path,
    resolved_target: &Path,
    paths: &Paths,
    tools_cfg: &ToolsConfig,
) -> bool {
    let Some(parent) = link.parent() else {
        return false;
    };
    let Some(cmd_name) = link.file_name().and_then(|n| n.to_str()) else {
        return false;
    };

    // 1. npm: `<prefix>/bin/<cmd>` pointing into `<prefix>/lib/node_modules/<pkg>/...`
    //    when `<prefix>/lib/node_modules` exists (see `global_tools/npm.rs::bin_links`).
    if parent.file_name().and_then(|n| n.to_str()) == Some("bin") {
        if let Some(prefix) = parent.parent() {
            let node_modules = prefix.join("lib/node_modules");
            if node_modules.is_dir() && launchers::under(resolved_target, &node_modules) {
                let rel = resolved_target
                    .strip_prefix(launchers::normalize(&node_modules))
                    .ok();
                let has_pkg = rel.is_some_and(|r| {
                    let mut comps = r.components().filter_map(|c| c.as_os_str().to_str());
                    match comps.next() {
                        Some(first) if first.starts_with('@') => comps.next().is_some(),
                        Some(_) => true,
                        None => false,
                    }
                });
                if has_pkg {
                    return true;
                }
            }
        }
    }

    // 2. pipx & uv in `~/.local/bin`: claimed only when the owning venv/tool
    //    directory still exists and its metadata lists this command.
    let local_bin = paths.home.join(".local/bin");
    if parent == local_bin {
        let pipx_roots = [
            paths.expand(&tools_cfg.pipx_home).join("venvs"),
            paths.home.join("Library/Application Support/pipx/venvs"),
            paths.home.join(".local/share/pipx/venvs"),
        ];
        for venvs in pipx_roots {
            if launchers::under(resolved_target, &venvs) {
                if let Ok(rel) = resolved_target.strip_prefix(launchers::normalize(&venvs)) {
                    if let Some(Component::Normal(venv_name)) = rel.components().next() {
                        let venv_dir = venvs.join(venv_name);
                        if pipx_claims(&venv_dir, cmd_name) {
                            return true;
                        }
                    }
                }
            }
        }

        let uv_tools = paths.expand(&tools_cfg.uv_tool_dir);
        if launchers::under(resolved_target, &uv_tools) {
            if let Ok(rel) = resolved_target.strip_prefix(launchers::normalize(&uv_tools)) {
                if let Some(Component::Normal(tool_name)) = rel.components().next() {
                    let tool_dir = uv_tools.join(tool_name);
                    if uv_claims(&tool_dir, link) {
                        return true;
                    }
                }
            }
        }
    }

    // 3. bun in `<bun_home>/bin`: claimed when `<bun_home>/install/global/package.json`
    //    exists and the target points into its `node_modules/<pkg>`.
    let bun_home = paths.expand(&tools_cfg.bun_home);
    if parent == bun_home.join("bin") && cmd_name != "bun" && cmd_name != "bunx" {
        let global = bun_home.join("install/global");
        let node_modules = global.join("node_modules");
        if global.join("package.json").is_file() && launchers::under(resolved_target, &node_modules)
        {
            if let Ok(rel) = resolved_target.strip_prefix(launchers::normalize(&node_modules)) {
                let mut comps = rel.components().filter_map(|c| c.as_os_str().to_str());
                let pkg = match comps.next() {
                    Some(first) if first.starts_with('@') => {
                        comps.next().map(|second| format!("{first}/{second}"))
                    }
                    Some(first) => Some(first.to_string()),
                    None => None,
                };
                if let Some(pkg) = pkg {
                    if bun_claims(&global, &pkg) {
                        return true;
                    }
                }
            }
        }
    }

    // 4. cargo in `<cargo_home>/bin`: claimed if `.crates2.json` or `.crates.toml`
    //    records `cmd_name` (and it isn't a rustup proxy).
    let cargo_home = paths.expand(&tools_cfg.cargo_home);
    parent == cargo_home.join("bin")
        && resolved_target.file_name().and_then(|n| n.to_str()) != Some("rustup")
        && cargo_claims(&cargo_home, cmd_name)
}

fn pipx_claims(venv_dir: &Path, cmd_name: &str) -> bool {
    let Some(meta) = read_json(&venv_dir.join("pipx_metadata.json")) else {
        return false;
    };
    meta.get("main_package")
        .and_then(|m| m.get("apps"))
        .and_then(|a| a.as_array())
        .is_some_and(|apps| apps.iter().any(|a| a.as_str() == Some(cmd_name)))
}

fn uv_claims(tool_dir: &Path, link: &Path) -> bool {
    let Some(receipt) = read_toml(&tool_dir.join("uv-receipt.toml")) else {
        return false;
    };
    receipt
        .get("tool")
        .and_then(|t| t.get("entrypoints"))
        .and_then(|e| e.as_array())
        .is_some_and(|eps| {
            eps.iter().any(|ep| {
                ep.get("install-path")
                    .and_then(|p| p.as_str())
                    .is_some_and(|p| Path::new(p) == link)
            })
        })
}

fn bun_claims(global_dir: &Path, pkg: &str) -> bool {
    let Some(pkg_json) = read_json(&global_dir.join("package.json")) else {
        return false;
    };
    let listed = pkg_json
        .get("dependencies")
        .and_then(|d| d.as_object())
        .is_some_and(|deps| deps.contains_key(pkg));
    listed
        && global_dir
            .join("node_modules")
            .join(pkg)
            .join("package.json")
            .is_file()
}

fn cargo_claims(cargo_home: &Path, cmd_name: &str) -> bool {
    if let Some(v) = read_json(&cargo_home.join(".crates2.json")) {
        return v
            .get("installs")
            .and_then(|i| i.as_object())
            .is_some_and(|installs| {
                installs.values().any(|rec| {
                    rec.get("bins")
                        .and_then(|b| b.as_array())
                        .is_some_and(|bins| bins.iter().any(|b| b.as_str() == Some(cmd_name)))
                })
            });
    }
    if let Some(v) = read_toml(&cargo_home.join(".crates.toml")) {
        return v.get("v1").and_then(|t| t.as_table()).is_some_and(|tbl| {
            tbl.values().any(|bins| {
                bins.as_array()
                    .is_some_and(|arr| arr.iter().any(|b| b.as_str() == Some(cmd_name)))
            })
        });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn broken_link_gets_trash_and_raw_target_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();

        let broken = bin.join("docker-leftover");
        let raw_target = PathBuf::from("../Applications/RemovedApp.app/Contents/bin/tool");
        symlink(&raw_target, &broken).unwrap();

        let valid_target = tmp.path().join("real-bin");
        std::fs::write(&valid_target, "#!/bin/sh\n").unwrap();
        symlink(&valid_target, bin.join("good-link")).unwrap();

        // Regular file is ignored.
        std::fs::write(bin.join("regular"), "hi").unwrap();

        let paths = Paths::from_home(tmp.path());
        let findings = find_broken_links(
            &[bin],
            &paths,
            &ToolsConfig::default(),
            &tmp.path().join("Volumes"),
            &|| false,
        );

        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.kind, FindingKind::BrokenLink);
        assert_eq!(f.severity, Severity::Attention);
        assert_eq!(f.path.as_deref(), Some(broken.as_path()));
        assert_eq!(
            f.meta["target"],
            "../Applications/RemovedApp.app/Contents/bin/tool"
        );
        assert_eq!(f.remedies.len(), 1);
        let r = &f.remedies[0];
        assert!(r.destructive);
        assert_eq!(
            r.command,
            RemedyCommand::Trash {
                path: broken.clone()
            }
        );
        assert_eq!(
            r.guard,
            Some(Guard::BrokenLink {
                path: broken,
                expected_target: raw_target,
            })
        );
    }

    #[test]
    fn permission_denied_target_is_not_reported_as_broken() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        let secret = tmp.path().join("secret");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        let target = secret.join("tool");
        std::fs::write(&target, "hi").unwrap();
        symlink(&target, bin.join("private-tool")).unwrap();

        // Strip search permission from parent so stat fails with PermissionDenied.
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
        let paths = Paths::from_home(tmp.path());
        let findings = find_broken_links(
            &[bin],
            &paths,
            &ToolsConfig::default(),
            &tmp.path().join("Volumes"),
            &|| false,
        );
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o755)).unwrap();

        // If running as root, stat succeeds (also not broken). Either way, no finding.
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn unmounted_volume_target_reports_for_review_without_trash() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        let volumes = tmp.path().join("Volumes");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&volumes).unwrap();

        let target = volumes.join("ExternalDrive/tools/cli");
        let link = bin.join("ext-cli");
        symlink(&target, &link).unwrap();

        let paths = Paths::from_home(tmp.path());
        let findings =
            find_broken_links(&[bin], &paths, &ToolsConfig::default(), &volumes, &|| false);

        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.kind, FindingKind::BrokenLink);
        assert_eq!(f.meta["unmounted_volume"], "ExternalDrive");
        assert!(f.detail.contains("not mounted"));
        assert!(!f
            .remedies
            .iter()
            .any(|r| matches!(r.command, RemedyCommand::Trash { .. })));
    }

    #[test]
    fn unmounted_volume_is_found_through_other_links() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        let volumes = tmp.path().join("Volumes");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&volumes).unwrap();
        symlink(volumes.join("Backup/tools"), tmp.path().join("ext")).unwrap();
        symlink("../ext/cli", bin.join("cli")).unwrap();

        let paths = Paths::from_home(tmp.path());
        let findings =
            find_broken_links(&[bin], &paths, &ToolsConfig::default(), &volumes, &|| false);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].meta["unmounted_volume"], "Backup");
        assert!(findings[0].remedies.is_empty());
    }

    #[test]
    fn non_writable_directory_offers_reveal_without_trash() {
        let tmp = tempfile::tempdir().unwrap();
        let ro_bin = tmp.path().join("ro_bin");
        std::fs::create_dir_all(&ro_bin).unwrap();
        let link = ro_bin.join("root-tool");
        symlink("/nonexistent/app/tool", &link).unwrap();

        std::fs::set_permissions(&ro_bin, std::fs::Permissions::from_mode(0o555)).unwrap();
        let paths = Paths::from_home(tmp.path());
        let findings = find_broken_links(
            std::slice::from_ref(&ro_bin),
            &paths,
            &ToolsConfig::default(),
            &tmp.path().join("Volumes"),
            &|| false,
        );
        std::fs::set_permissions(&ro_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.meta["writable"], false);
        assert_eq!(f.remedies.len(), 1);
        assert!(!f.remedies[0].destructive);
        assert_eq!(
            f.remedies[0].command,
            RemedyCommand::RevealInFinder { path: link }
        );
    }

    #[test]
    fn skips_dangling_npm_launcher_already_reported_by_global_tools() {
        let tmp = tempfile::tempdir().unwrap();
        let prefix = tmp.path().join("prefix");
        let bin = prefix.join("bin");
        let node_modules = prefix.join("lib/node_modules");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&node_modules).unwrap();

        // Dangling npm launcher -> skipped (global_tools/npm owns it).
        symlink(
            "../lib/node_modules/removed-pkg/bin/cli.js",
            bin.join("cli"),
        )
        .unwrap();
        // Unrelated broken symlink in the same bin -> still reported.
        let other = bin.join("other-tool");
        symlink("/Applications/Gone.app/bin/other", &other).unwrap();

        let paths = Paths::from_home(tmp.path());
        let findings = find_broken_links(
            &[bin],
            &paths,
            &ToolsConfig::default(),
            &tmp.path().join("Volumes"),
            &|| false,
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path.as_deref(), Some(other.as_path()));
    }

    #[test]
    fn one_level_deep_does_not_descend_into_subdirectories() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        let nested = bin.join("sub");
        std::fs::create_dir_all(&nested).unwrap();
        symlink("/nonexistent/nested", nested.join("deep-link")).unwrap();

        let paths = Paths::from_home(tmp.path());
        let findings = find_broken_links(
            &[bin],
            &paths,
            &ToolsConfig::default(),
            &tmp.path().join("Volumes"),
            &|| false,
        );
        assert!(findings.is_empty());
    }
}
