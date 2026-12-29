//! Evidence that something on disk is still in use, for findings that offer
//! to delete it. Everything here fails closed: an unreadable directory, a
//! failed `lsof`, or a Spotlight index that cannot answer is an error or an
//! incomplete result, never "unused".

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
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
/// Maximum ambiguous `^X` sequences expanded per `lsof` path (2^4 = 16 variants);
/// beyond this, fall back to conservative prefix matching.
const MAX_CARET_AMBIGUITIES: usize = 4;

/// Normalize macOS `/var`, `/tmp`, and `/etc` symlinks to `/private/...` so
/// paths from `lsof` (which mixes `/var` for Unix sockets with `/private/var`
/// for regular files) match candidates regardless of spelling.
fn normalize_macos_private(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    for prefix in [b"/var".as_slice(), b"/tmp".as_slice(), b"/etc".as_slice()] {
        if bytes == prefix || (bytes.starts_with(prefix) && bytes.get(prefix.len()) == Some(&b'/'))
        {
            let mut out = Vec::with_capacity(b"/private".len() + bytes.len());
            out.extend_from_slice(b"/private");
            out.extend_from_slice(bytes);
            return PathBuf::from(OsString::from_vec(out));
        }
    }
    path.to_path_buf()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode one `lsof -F` `n` path field (starting with `/`) according to macOS
/// `lsof` (`safestrprt`) rules:
/// - `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, `\xNN`
/// - `^@`..`^_` (ambiguous with literal `^X`, so both interpretations are kept)
///
/// Returns `(exact_paths, conservative_prefixes)`. Any unknown or truncated
/// escape (or excessive `^X` ambiguity) returns the normalized prefix before
/// the undecodable point in `conservative_prefixes`.
fn decode_lsof_path(raw: &[u8]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut variants: Vec<Vec<u8>> = vec![Vec::with_capacity(raw.len())];
    let mut caret_branches = 0usize;
    let mut i = 0usize;

    while i < raw.len() {
        let b = raw[i];
        if b == b'\\' {
            if i + 1 >= raw.len() {
                return (Vec::new(), normalize_variants(variants));
            }
            let decoded = match raw[i + 1] {
                b'\\' => {
                    i += 2;
                    Some(b'\\')
                }
                b'b' => {
                    i += 2;
                    Some(0x08)
                }
                b'f' => {
                    i += 2;
                    Some(0x0c)
                }
                b'n' => {
                    i += 2;
                    Some(b'\n')
                }
                b'r' => {
                    i += 2;
                    Some(b'\r')
                }
                b't' => {
                    i += 2;
                    Some(b'\t')
                }
                b'x' if i + 3 < raw.len() => {
                    match (hex_nibble(raw[i + 2]), hex_nibble(raw[i + 3])) {
                        (Some(hi), Some(lo)) => {
                            i += 4;
                            Some((hi << 4) | lo)
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            match decoded {
                Some(byte) => {
                    for v in &mut variants {
                        v.push(byte);
                    }
                }
                None => return (Vec::new(), normalize_variants(variants)),
            }
        } else if b == b'^' && matches!(raw.get(i + 1), Some(b'\\' | b'^')) {
            // A real caret before another escape reads the same as a control
            // character, so the two cannot be told apart: match by prefix.
            return (Vec::new(), normalize_variants(variants));
        } else if b == b'^' && i + 1 < raw.len() && (b'@'..=b'_').contains(&raw[i + 1]) {
            if caret_branches >= MAX_CARET_AMBIGUITIES {
                return (Vec::new(), normalize_variants(variants));
            }
            caret_branches += 1;
            let next = raw[i + 1];
            let ctrl = next - 0x40;
            let prev_len = variants.len();
            for idx in 0..prev_len {
                let mut literal = variants[idx].clone();
                literal.push(b'^');
                literal.push(next);
                variants[idx].push(ctrl);
                variants.push(literal);
            }
            i += 2;
        } else {
            for v in &mut variants {
                v.push(b);
            }
            i += 1;
        }
    }

    (normalize_variants(variants), Vec::new())
}

fn normalize_variants(variants: Vec<Vec<u8>>) -> Vec<PathBuf> {
    variants
        .into_iter()
        .map(|bytes| normalize_macos_private(&PathBuf::from(OsString::from_vec(bytes))))
        .collect()
}

fn strip_trailing_slash(bytes: &[u8]) -> &[u8] {
    if bytes.len() > 1 {
        bytes.strip_suffix(b"/").unwrap_or(bytes)
    } else {
        bytes
    }
}

/// Every path this user's processes hold: open files, working directories,
/// executables and mapped libraries.
#[derive(Clone, Debug, Default)]
pub struct InUse {
    paths: std::collections::BTreeSet<PathBuf>,
    conservative_prefixes: Vec<PathBuf>,
}

impl InUse {
    pub fn from_paths(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            paths: paths
                .into_iter()
                .map(|p| normalize_macos_private(&p))
                .collect(),
            conservative_prefixes: Vec::new(),
        }
    }

    /// A held path at or under `root`, if any.
    pub fn holder(&self, root: &Path) -> Option<&Path> {
        let norm = normalize_macos_private(root);
        self.match_normalized(&norm).or_else(|| {
            let real = std::fs::canonicalize(root).ok()?;
            let real_norm = normalize_macos_private(&real);
            self.match_normalized(&real_norm)
        })
    }

    /// Iterate over every decoded held path in this snapshot.
    pub fn iter_paths(&self) -> impl Iterator<Item = &Path> {
        self.paths.iter().map(PathBuf::as_path)
    }

    fn match_normalized(&self, norm_root: &Path) -> Option<&Path> {
        self.first_under(norm_root)
            .or_else(|| self.first_conservative(norm_root))
    }

    fn first_under(&self, root: &Path) -> Option<&Path> {
        self.paths
            .range(root.to_path_buf()..)
            .next()
            .filter(|p| p.starts_with(root))
            .map(PathBuf::as_path)
    }

    fn first_conservative(&self, root: &Path) -> Option<&Path> {
        let rb = strip_trailing_slash(root.as_os_str().as_bytes());
        self.conservative_prefixes
            .iter()
            .find(|prefix| {
                let pb = prefix.as_os_str().as_bytes();
                let prefix_under_root = pb == rb
                    || (rb == b"/" && pb.starts_with(b"/"))
                    || (pb.len() > rb.len() && pb.starts_with(rb) && pb[rb.len()] == b'/');
                let root_extends_prefix = rb.starts_with(pb);
                prefix_under_root || root_extends_prefix
            })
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
    let mut paths = std::collections::BTreeSet::new();
    let mut conservative_prefixes = Vec::new();
    for line in out.stdout.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"n/") {
            let mut raw = Vec::with_capacity(rest.len() + 1);
            raw.push(b'/');
            raw.extend_from_slice(rest);
            let (exact, conservative) = decode_lsof_path(&raw);
            paths.extend(exact);
            conservative_prefixes.extend(conservative);
        }
    }
    anyhow::ensure!(
        !paths.is_empty() || !conservative_prefixes.is_empty(),
        "lsof reported no open files"
    );
    Ok(InUse {
        paths,
        conservative_prefixes,
    })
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
    /// A Unix socket or FIFO anywhere inside the tree.
    pub special: Option<PathBuf>,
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
    let root_ft = meta.file_type();
    let mut facts = TreeFacts {
        newest: UNIX_EPOCH,
        git: None,
        foreign: (meta.uid() != uid).then(|| root.to_path_buf()),
        special: (root_ft.is_socket() || root_ft.is_fifo()).then(|| root.to_path_buf()),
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
            let ft = meta.file_type();
            if (ft.is_socket() || ft.is_fifo()) && facts.special.is_none() {
                facts.special = Some(path.clone());
            }
            if let Some(name) = entry.file_name().to_str() {
                if name.eq_ignore_ascii_case(".git") {
                    facts.git.get_or_insert_with(|| dir.clone());
                } else if name.eq_ignore_ascii_case("HEAD") {
                    head = true;
                } else if name.eq_ignore_ascii_case("objects") {
                    objects = true;
                } else if name.eq_ignore_ascii_case("refs") {
                    refs = true;
                }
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
    if let Some(p) = &facts.special {
        return Err(format!("contains a socket or FIFO: {}", p.display()));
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

    #[tokio::test]
    async fn lsof_decodes_escapes_normalizes_private_and_matches_undecodable_conservatively() {
        let args = lsof_args(current_uid());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let token = CancellationToken::new();
        let lsof_out = concat!(
            "p10\nf3\nn/private/tmp/dir\\\\bs/open.txt\n",
            "f4\nn/private/tmp/dir\\nnl/open.txt\n",
            "f5\nn/private/tmp/dir\\ttab/open.txt\n",
            "f6\nn/private/tmp/dir^Actrl/open.txt\n",
            "f7\nn/private/tmp/caf\\xc3\\xa9/open.txt\n",
            "f8\nn/var/folders/x/sockdir/ipc.sock\n",
            "f9\nn/tmp/short-tmp/f\n",
            "f10\nn/etc/some-etc/f\n",
            "f11\nn/private/tmp/bad\\zdir/f\n",
        );
        let mock = MockCommandRunner::new().on("lsof", &args, lsof_out);
        let used = capture_in_use(&mock, &token).await.unwrap();

        assert!(used.holder(Path::new(r"/private/tmp/dir\bs")).is_some());
        assert!(used.holder(Path::new(r"/tmp/dir\bs")).is_some());
        assert!(used.holder(Path::new("/private/tmp/dir\nnl")).is_some());
        assert!(used.holder(Path::new("/private/tmp/dir\ttab")).is_some());
        // ^A is ambiguous in lsof output: matches both control byte 0x01 and literal "^A".
        assert!(used.holder(Path::new("/private/tmp/dir\x01ctrl")).is_some());
        assert!(used.holder(Path::new("/private/tmp/dir^Actrl")).is_some());
        assert!(used.holder(Path::new("/private/tmp/café")).is_some());
        // /var, /tmp, /etc normalize against /private in both directions.
        assert!(used
            .holder(Path::new("/private/var/folders/x/sockdir"))
            .is_some());
        assert!(used.holder(Path::new("/var/folders/x/sockdir")).is_some());
        assert!(used.holder(Path::new("/private/tmp/short-tmp")).is_some());
        assert!(used.holder(Path::new("/private/etc/some-etc")).is_some());
        // Undecodable escape matches conservatively without false-matching siblings.
        assert!(used.holder(Path::new(r"/private/tmp/bad\zdir")).is_some());
        assert!(used.holder(Path::new("/private/tmp")).is_some());
        assert!(used.holder(Path::new("/private/tmp/unrelated")).is_none());
    }

    #[tokio::test]
    async fn real_lsof_sees_backslash_path_and_listening_unix_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = tmp.path().canonicalize().unwrap();
        let bs_dir = canon.join(r"a\b");
        std::fs::create_dir(&bs_dir).unwrap();
        let _file = std::fs::File::create(bs_dir.join("held")).unwrap();

        let sock_dir = canon.join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(sock_dir.join("s.sock")).unwrap();

        let used = capture_in_use(&RealCommandRunner, &CancellationToken::new())
            .await
            .unwrap();
        assert!(
            used.holder(&bs_dir).is_some(),
            "expected lsof holder for backslash dir {}",
            bs_dir.display()
        );
        assert!(
            used.holder(&sock_dir).is_some(),
            "expected lsof holder for socket dir {}",
            sock_dir.display()
        );
    }

    #[test]
    fn nested_socket_and_fifo_fail_check_idle() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let sock_root = tmp.path().join("with-sock");
        let sock_sub = sock_root.join("deep/sub");
        std::fs::create_dir_all(&sock_sub).unwrap();
        let sock = sock_sub.join("ipc.sock");
        {
            let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        }
        let err = check_idle(&sock_root, Duration::ZERO, &InUse::default(), &|| false).unwrap_err();
        assert!(err.contains("socket") || err.contains("FIFO"), "{err}");

        let fifo_root = tmp.path().join("with-fifo");
        let fifo_sub = fifo_root.join("deep/sub");
        std::fs::create_dir_all(&fifo_sub).unwrap();
        let fifo = fifo_sub.join("pipe.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let err = check_idle(&fifo_root, Duration::ZERO, &InUse::default(), &|| false).unwrap_err();
        assert!(err.contains("socket") || err.contains("FIFO"), "{err}");
    }

    #[test]
    fn case_insensitive_git_markers_are_detected() {
        for make in ["upper_file", "mixed_dir", "mixed_bare"] {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("sub/repo");
            std::fs::create_dir_all(&repo).unwrap();
            match make {
                "upper_file" => std::fs::write(repo.join(".GIT"), "gitdir: /x\n").unwrap(),
                "mixed_dir" => std::fs::create_dir(repo.join(".Git")).unwrap(),
                _ => {
                    std::fs::write(repo.join("head"), "ref: x\n").unwrap();
                    std::fs::create_dir(repo.join("OBJECTS")).unwrap();
                    std::fs::create_dir(repo.join("Refs")).unwrap();
                }
            }
            let facts = inspect_tree(tmp.path(), &|| false).unwrap();
            assert_eq!(facts.git, Some(repo), "{make}");
            assert!(
                check_idle(tmp.path(), Duration::ZERO, &InUse::default(), &|| false).is_err(),
                "{make}"
            );
        }
    }

    #[tokio::test]
    async fn a_caret_before_an_escape_still_marks_the_folder_in_use() {
        for name in ["a^\\n", "a^\\t", "a^\\x41", "a^\u{7}", "a^^b", "a^b"] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            let _held = std::fs::File::create(dir.join("held")).unwrap();
            let used = capture_in_use(&RealCommandRunner, &CancellationToken::new())
                .await
                .unwrap();
            assert!(used.holder(&dir).is_some(), "{name:?}");
        }
    }
}
