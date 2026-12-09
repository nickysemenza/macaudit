//! Direct `.git` filesystem metadata reader for `GitScanner`.
//!
//! Reads last-commit timestamp (from `.git/logs/HEAD`) and stash count (from
//! `refs/stash`, `packed-refs`, and `logs/refs/stash`) directly from disk so
//! `GitScanner` avoids spawning `git log -1` and `git stash list` subprocesses
//! on every repository. Returns `None` for any field that cannot be determined
//! directly (e.g. reflogs disabled or unusual gitdir layout), allowing
//! `GitScanner` to fall back cleanly to the `git` CLI.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Direct metadata read from a repository's `.git` directory.
#[derive(Debug, Default)]
pub(crate) struct GitDiskMeta {
    pub last_used: Option<SystemTime>,
    pub stash_count: Option<usize>,
}

/// Read `last_used` and `stash_count` directly from `<repo_root>/.git`.
pub(crate) fn read_repo_meta(repo_root: &Path) -> GitDiskMeta {
    let Some((git_dir, common_dir)) = resolve_git_dirs(repo_root) else {
        return GitDiskMeta::default();
    };
    GitDiskMeta {
        last_used: read_last_head_timestamp(&git_dir),
        stash_count: read_stash_count(&common_dir),
    }
}

/// Resolve `(git_dir, common_dir)` for both normal repos (`.git/` directory)
/// and linked worktrees / submodules (`.git` file with `gitdir: ...`).
fn resolve_git_dirs(repo_root: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot_git = repo_root.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    let git_dir = if meta.is_dir() {
        dot_git
    } else if meta.is_file() {
        let content = std::fs::read_to_string(&dot_git).ok()?;
        let rest = content.lines().next()?.strip_prefix("gitdir:")?.trim();
        if rest.is_empty() {
            return None;
        }
        let p = PathBuf::from(rest);
        let abs = if p.is_relative() {
            repo_root.join(p)
        } else {
            p
        };
        normalize_lexical(&abs)
    } else {
        return None;
    };

    let common_dir = match std::fs::read_to_string(git_dir.join("commondir")) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                git_dir.clone()
            } else {
                let p = PathBuf::from(trimmed);
                normalize_lexical(&if p.is_relative() { git_dir.join(p) } else { p })
            }
        }
        Err(_) => git_dir.clone(),
    };

    Some((git_dir, common_dir))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Read the timestamp of the latest reflog entry in `<git_dir>/logs/HEAD`.
///
/// Git reflog line format:
/// `<old-sha> <new-sha> <name> <<email>> <unix-secs> <tz>\t<message>`
fn read_last_head_timestamp(git_dir: &Path) -> Option<SystemTime> {
    let mut file = File::open(git_dir.join("logs/HEAD")).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    // Only read the last 8 KiB — avoids reading multi-megabyte reflogs.
    let start = len.saturating_sub(8192);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let last_line = text.lines().rev().find(|l| !l.trim().is_empty())?;
    let secs = parse_reflog_timestamp(last_line)?;
    Some(UNIX_EPOCH + Duration::from_secs(secs))
}

fn parse_reflog_timestamp(line: &str) -> Option<u64> {
    // Strip the `\t<message>` suffix; the timestamp sits right after `> `.
    let header = line.split('\t').next()?;
    let after_email = header.rsplit_once("> ")?.1;
    let ts_str = after_email.split_whitespace().next()?;
    ts_str.parse::<u64>().ok()
}

/// Count stashes in `<common_dir>` without spawning `git stash list`.
fn read_stash_count(common_dir: &Path) -> Option<usize> {
    let loose_exists = common_dir.join("refs/stash").is_file();
    let packed_exists = !loose_exists && packed_refs_has_stash(&common_dir.join("packed-refs"));
    if !loose_exists && !packed_exists {
        return Some(0);
    }
    let log_path = common_dir.join("logs/refs/stash");
    if let Ok(content) = std::fs::read_to_string(&log_path) {
        let count = content.lines().filter(|l| !l.trim().is_empty()).count();
        return Some(count.max(1));
    }
    Some(1)
}

fn packed_refs_has_stash(path: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string(path) else {
        return false;
    };
    content.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#')
            && !line.starts_with('^')
            && line.split_whitespace().nth(1) == Some("refs/stash")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_git_reflog_timestamp() {
        let line = "0000000000000000000000000000000000000000 1234567890abcdef1234567890abcdef12345678 Alice <alice@example.com> 1700000123 -0800\tcommit (initial): hello";
        assert_eq!(parse_reflog_timestamp(line), Some(1_700_000_123));
    }

    #[test]
    fn reads_head_timestamp_and_stash_count_from_git_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let git = tmp.path().join(".git");
        std::fs::create_dir_all(git.join("logs/refs")).unwrap();
        std::fs::create_dir_all(git.join("refs")).unwrap();
        std::fs::write(
            git.join("logs/HEAD"),
            "0000 1111 Dev <d@e> 1700000000 +0000\tcommit: first\n\
             1111 2222 Dev <d@e> 1700000500 -0700\tcommit: second\n",
        )
        .unwrap();

        let meta = read_repo_meta(tmp.path());
        assert_eq!(
            meta.last_used,
            Some(UNIX_EPOCH + Duration::from_secs(1_700_000_500))
        );
        assert_eq!(meta.stash_count, Some(0));

        // Add two stashes.
        std::fs::write(git.join("refs/stash"), "2222\n").unwrap();
        std::fs::write(
            git.join("logs/refs/stash"),
            "0000 3333 Dev <d@e> 1700000600 +0000\tWIP on main: one\n\
             3333 4444 Dev <d@e> 1700000700 +0000\tWIP on main: two\n",
        )
        .unwrap();
        let meta = read_repo_meta(tmp.path());
        assert_eq!(meta.stash_count, Some(2));
    }

    #[test]
    fn follows_worktree_gitdir_and_commondir() {
        let tmp = tempfile::tempdir().unwrap();
        let common = tmp.path().join("main/.git");
        let wt_admin = common.join("worktrees/feat");
        let wt_checkout = tmp.path().join("wt-feat");
        std::fs::create_dir_all(wt_admin.join("logs")).unwrap();
        std::fs::create_dir_all(common.join("refs")).unwrap();
        std::fs::create_dir_all(&wt_checkout).unwrap();
        std::fs::write(
            wt_checkout.join(".git"),
            format!("gitdir: {}\n", wt_admin.display()),
        )
        .unwrap();
        std::fs::write(wt_admin.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            wt_admin.join("logs/HEAD"),
            "0000 1111 Dev <d@e> 1712345678 +0000\tcheckout: moving\n",
        )
        .unwrap();
        std::fs::write(common.join("refs/stash"), "aaaa\n").unwrap();

        let meta = read_repo_meta(&wt_checkout);
        assert_eq!(
            meta.last_used,
            Some(UNIX_EPOCH + Duration::from_secs(1_712_345_678))
        );
        assert_eq!(meta.stash_count, Some(1));
    }
}
