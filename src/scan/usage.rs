//! Evidence that something on disk is still in use, for findings that offer
//! to delete it. Everything here fails closed: an unreadable directory, a
//! failed `lsof`, or a Spotlight index that cannot answer is an error or an
//! incomplete result, never "unused".

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio_util::sync::CancellationToken;

use crate::runner::CommandRunner;

pub const SCRATCH_IDLE: Duration = Duration::from_secs(24 * 60 * 60);
pub const ORPHAN_IDLE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Bounds for one `inspect_tree`; exceeding either leaves `complete` false.
pub const INSPECT_MAX_ENTRIES: u64 = 2_000_000;
pub const INSPECT_TIME: Duration = Duration::from_secs(30);

const LSOF_TIMEOUT: Duration = Duration::from_secs(20);
const SPOTLIGHT_TIMEOUT: Duration = Duration::from_secs(10);

/// Every path this user's processes hold: open files, working directories,
/// executables and mapped libraries.
#[derive(Clone, Debug, Default)]
pub struct InUse {
    paths: std::collections::BTreeSet<PathBuf>,
}

impl InUse {
    pub fn from_paths(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            paths: paths.into_iter().collect(),
        }
    }

    /// A held path at or under `root`, if any.
    pub fn holder(&self, root: &Path) -> Option<&Path> {
        self.first_under(root).or_else(|| {
            let real = std::fs::canonicalize(root).ok()?;
            self.first_under(&real)
        })
    }

    fn first_under(&self, root: &Path) -> Option<&Path> {
        self.paths
            .range(root.to_path_buf()..)
            .next()
            .filter(|p| p.starts_with(root))
            .map(PathBuf::as_path)
    }
}

/// `lsof` arguments; public so tests can register a fixture.
pub fn lsof_args(uid: u32) -> Vec<String> {
    ["-w", "-n", "-P", "-u", &uid.to_string(), "-F", "pfn"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

/// Snapshot what this user's processes hold. Processes owned by other users
/// are not visible without admin rights.
pub async fn capture_in_use(
    runner: &dyn CommandRunner,
    token: &CancellationToken,
) -> anyhow::Result<InUse> {
    let args = lsof_args(current_uid());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = tokio::time::timeout(LSOF_TIMEOUT, runner.run("lsof", &args, token))
        .await
        .map_err(|_| anyhow::anyhow!("lsof timed out"))??;
    // lsof exits 1 for partial results too, so require success outright.
    anyhow::ensure!(out.success(), "lsof exited with status {}", out.status);
    let paths: std::collections::BTreeSet<PathBuf> = out
        .stdout_str()
        .lines()
        .filter_map(|l| l.strip_prefix("n/"))
        .map(|rest| PathBuf::from(format!("/{rest}")))
        .collect();
    anyhow::ensure!(!paths.is_empty(), "lsof reported no open files");
    Ok(InUse { paths })
}

/// What a walk of one candidate directory found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeFacts {
    /// Newest modification or status change anywhere inside, root included.
    /// Status change matters: unpacking an archive keeps old modification
    /// times but sets a fresh status-change time.
    pub newest: SystemTime,
    /// A `.git` entry (checkout or linked worktree) or a bare repository.
    pub git: Option<PathBuf>,
    /// An entry owned by another user.
    pub foreign: Option<PathBuf>,
    /// False when anything was unreadable, on another volume, cancelled or
    /// over a bound. An incomplete tree is never eligible for removal.
    pub complete: bool,
}

impl TreeFacts {
    pub fn idle_for(&self, now: SystemTime) -> Duration {
        // A timestamp in the future counts as "just changed".
        now.duration_since(self.newest).unwrap_or_default()
    }
}

/// Walk `root` without following symlinks or leaving its volume.
pub fn inspect_tree(root: &Path, cancelled: &dyn Fn() -> bool) -> std::io::Result<TreeFacts> {
    inspect_tree_bounded(root, INSPECT_MAX_ENTRIES, INSPECT_TIME, cancelled)
}

pub fn inspect_tree_bounded(
    root: &Path,
    max_entries: u64,
    time: Duration,
    cancelled: &dyn Fn() -> bool,
) -> std::io::Result<TreeFacts> {
    let _materialization = super::walk::listing::MaterializationGuard::enter()?;
    let deadline = Instant::now() + time;
    let uid = current_uid();
    let meta = std::fs::symlink_metadata(root)?;
    let device = meta.dev();
    let mut newest = changed_secs(&meta);
    let mut facts = TreeFacts {
        newest: UNIX_EPOCH,
        git: None,
        foreign: (meta.uid() != uid).then(|| root.to_path_buf()),
        complete: true,
    };
    let mut stack = if meta.is_dir() {
        vec![root.to_path_buf()]
    } else {
        Vec::new()
    };
    let mut seen = 0u64;
    'walk: while let Some(dir) = stack.pop() {
        if cancelled() || Instant::now() > deadline {
            facts.complete = false;
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            facts.complete = false;
            continue;
        };
        let (mut head, mut objects, mut refs) = (false, false, false);
        for entry in entries {
            seen += 1;
            if seen > max_entries {
                facts.complete = false;
                break 'walk;
            }
            let Ok(entry) = entry else {
                facts.complete = false;
                continue;
            };
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                facts.complete = false;
                continue;
            };
            newest = newest.max(changed_secs(&meta));
            if meta.uid() != uid && facts.foreign.is_none() {
                facts.foreign = Some(path.clone());
            }
            match entry.file_name().to_str() {
                Some(".git") => {
                    facts.git.get_or_insert_with(|| dir.clone());
                }
                Some("HEAD") => head = true,
                Some("objects") => objects = true,
                Some("refs") => refs = true,
                _ => {}
            }
            if meta.is_dir() {
                if meta.dev() == device {
                    stack.push(path);
                } else {
                    facts.complete = false;
                }
            }
        }
        if head && objects && refs {
            facts.git.get_or_insert(dir);
        }
    }
    facts.newest = UNIX_EPOCH + Duration::from_secs(newest.max(0) as u64);
    Ok(facts)
}

fn changed_secs(meta: &std::fs::Metadata) -> i64 {
    meta.mtime().max(meta.ctime())
}

/// A reverse-DNS app identifier (`com.vendor.app`), safe to embed in a
/// Spotlight query. Apple's own identifiers are rejected.
pub fn is_third_party_bundle_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    parts.len() >= 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        && parts[0].len() >= 2
        && parts[0].chars().all(|c| c.is_ascii_alphabetic())
        && !(parts[0].eq_ignore_ascii_case("com") && parts[1].eq_ignore_ascii_case("apple"))
}

pub fn spotlight_query(bundle_id: &str) -> String {
    format!("kMDItemCFBundleIdentifier == '{bundle_id}'c")
}

/// Whether Spotlight can answer app lookups at all: it must find Finder.
/// Check once before trusting any [`installed_copies`] result.
pub async fn spotlight_works(runner: &dyn CommandRunner, token: &CancellationToken) -> bool {
    mdfind(runner, "com.apple.finder", token)
        .await
        .is_ok_and(|hits| !hits.is_empty())
}

/// Every copy of an app macOS knows about, wherever it lives. Meaningful
/// only when [`spotlight_works`]; volumes that are not mounted are invisible.
pub async fn installed_copies(
    runner: &dyn CommandRunner,
    bundle_id: &str,
    token: &CancellationToken,
) -> anyhow::Result<Vec<PathBuf>> {
    anyhow::ensure!(
        is_third_party_bundle_id(bundle_id),
        "not a third-party app identifier: {bundle_id}"
    );
    mdfind(runner, bundle_id, token).await
}

async fn mdfind(
    runner: &dyn CommandRunner,
    bundle_id: &str,
    token: &CancellationToken,
) -> anyhow::Result<Vec<PathBuf>> {
    let query = spotlight_query(bundle_id);
    let out = tokio::time::timeout(SPOTLIGHT_TIMEOUT, runner.run("mdfind", &[&query], token))
        .await
        .map_err(|_| anyhow::anyhow!("mdfind timed out"))??;
    anyhow::ensure!(out.success(), "mdfind exited with status {}", out.status);
    Ok(out
        .stdout_str()
        .lines()
        .filter(|l| l.starts_with('/'))
        .map(PathBuf::from)
        .collect())
}

/// Why `path` may not be removed as abandoned, or `Ok` when every check
/// passes. The scan uses it to decide whether to offer Trash, and cleanup
/// runs it again right before acting.
pub fn check_idle(
    path: &Path,
    min_idle: Duration,
    in_use: &InUse,
    cancelled: &dyn Fn() -> bool,
) -> Result<TreeFacts, String> {
    if let Some(held) = in_use.holder(path) {
        return Err(format!("in use by a running process: {}", held.display()));
    }
    let facts = inspect_tree(path, cancelled).map_err(|e| format!("cannot inspect: {e}"))?;
    if !facts.complete {
        return Err("could not inspect every file inside".into());
    }
    if let Some(p) = &facts.foreign {
        return Err(format!(
            "contains files owned by another user: {}",
            p.display()
        ));
    }
    if let Some(p) = &facts.git {
        return Err(format!("contains a Git checkout: {}", p.display()));
    }
    if facts.idle_for(SystemTime::now()) < min_idle {
        let hours = min_idle.as_secs() / 3600;
        return Err(if hours > 48 {
            format!("changed within the last {} days", hours / 24)
        } else {
            format!("changed within the last {hours} hours")
        });
    }
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{MockCommandRunner, RealCommandRunner};

    #[test]
    fn holder_matches_children_but_not_name_prefixes() {
        let used = InUse::from_paths([PathBuf::from("/t/ab/file"), PathBuf::from("/t/a-b")]);
        assert!(used.holder(Path::new("/t/ab")).is_some());
        assert!(used.holder(Path::new("/t/a")).is_none());
        assert!(used.holder(Path::new("/t/ab/file")).is_some());
    }

    #[test]
    fn git_checkouts_worktrees_and_bare_repos_are_found_at_depth() {
        for make in ["dir", "file", "bare"] {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("a/b/repo");
            std::fs::create_dir_all(&repo).unwrap();
            match make {
                "dir" => std::fs::create_dir(repo.join(".git")).unwrap(),
                "file" => std::fs::write(repo.join(".git"), "gitdir: /x\n").unwrap(),
                _ => {
                    std::fs::write(repo.join("HEAD"), "ref: x\n").unwrap();
                    std::fs::create_dir(repo.join("objects")).unwrap();
                    std::fs::create_dir(repo.join("refs")).unwrap();
                }
            }
            let facts = inspect_tree(tmp.path(), &|| false).unwrap();
            assert_eq!(facts.git, Some(repo), "{make}");
            assert!(check_idle(tmp.path(), Duration::ZERO, &InUse::default(), &|| false).is_err());
        }
    }

    #[test]
    fn old_modification_times_do_not_hide_a_recent_change() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("unpacked");
        std::fs::write(&f, "x").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(1_000_000))
            .unwrap();
        let err = check_idle(&f, SCRATCH_IDLE, &InUse::default(), &|| false).unwrap_err();
        assert!(err.contains("changed within"), "{err}");
        assert!(check_idle(&f, Duration::ZERO, &InUse::default(), &|| false).is_ok());
    }

    #[test]
    fn bounded_cancelled_or_unreadable_trees_are_incomplete() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..5 {
            std::fs::write(tmp.path().join(i.to_string()), "").unwrap();
        }
        let time = Duration::from_secs(5);
        assert!(
            !inspect_tree_bounded(tmp.path(), 2, time, &|| false)
                .unwrap()
                .complete
        );
        assert!(
            !inspect_tree_bounded(tmp.path(), 99, time, &|| true)
                .unwrap()
                .complete
        );
        let locked = tmp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let facts = inspect_tree(tmp.path(), &|| false).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!facts.complete);
    }

    #[test]
    fn only_third_party_reverse_dns_names_are_app_identifiers() {
        for ok in ["com.google.Chrome", "dev.zed.Zed-Preview", "org.a.b.c"] {
            assert!(is_third_party_bundle_id(ok), "{ok}");
        }
        for bad in [
            "com.apple.Safari",
            "Com.Apple.x",
            "ghostty",
            "node.js",
            "a.b.c",
            "com..x",
            "com.x.'; y",
            "1.2.3",
        ] {
            assert!(!is_third_party_bundle_id(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn lsof_failure_or_silence_is_an_error() {
        let args = lsof_args(current_uid());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let token = CancellationToken::new();
        for mock in [
            MockCommandRunner::new(),
            MockCommandRunner::new().on("lsof", &args, ""),
            MockCommandRunner::new().on_fail("lsof", &args, 1, "nope"),
        ] {
            assert!(capture_in_use(&mock, &token).await.is_err());
        }
    }

    #[tokio::test]
    async fn real_lsof_sees_a_file_this_process_holds() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("held");
        let _file = std::fs::File::create(&path).unwrap();
        let used = capture_in_use(&RealCommandRunner, &CancellationToken::new())
            .await
            .unwrap();
        assert!(used.holder(tmp.path()).is_some());
    }
}
