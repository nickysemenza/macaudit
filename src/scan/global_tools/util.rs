//! Small filesystem helpers shared by the manager probes. All read-only.

use std::path::{Path, PathBuf};

use serde_json::Value;

const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

/// Read a small configuration file without ever blocking on it: a FIFO or
/// device in its place is an error, not a wait.
pub fn read_regular(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind, Read};
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(Error::new(ErrorKind::InvalidData, "file is too large"));
    }
    Ok(bytes)
}

pub fn read_regular_text(path: &Path) -> std::io::Result<String> {
    String::from_utf8(read_regular(path)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// `canonicalize`, without the data volume's second name for the same files:
/// `/System/Volumes/Data/Users/x` is `/Users/x`.
pub fn real_path(path: &Path) -> std::io::Result<PathBuf> {
    let real = std::fs::canonicalize(path)?;
    Ok(without_data_volume(&real))
}

/// Drop a leading `/System/Volumes/Data`, in any case, for a path that may
/// not exist.
pub fn without_data_volume(path: &Path) -> PathBuf {
    let mut rest = path.components();
    for want in ["/", "System", "Volumes", "Data"] {
        match rest.next() {
            Some(c) if c.as_os_str().eq_ignore_ascii_case(want) => {}
            _ => return path.to_path_buf(),
        }
    }
    if rest.clone().next().is_none() {
        return path.to_path_buf();
    }
    Path::new("/").join(rest.as_path())
}

pub fn read_json(path: &Path) -> Option<Value> {
    let text = read_regular_text(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Parse a TOML *document* (`toml::Value::from_str` parses a bare value).
pub fn read_toml(path: &Path) -> Option<toml::Table> {
    let text = read_regular_text(path).ok()?;
    toml::from_str::<toml::Table>(&text).ok()
}

/// Sorted directory entries (names only), empty when unreadable.
pub fn list_dir(path: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    v.sort();
    v
}

pub fn file_name(p: &Path) -> String {
    p.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string()
}

/// `package.json` `bin` field → (command, relative target) pairs. A string
/// `bin` names one command after the package (scope stripped).
pub fn package_bins(pkg_json: &Value, package_name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match pkg_json.get("bin") {
        Some(Value::String(target)) => {
            let cmd = package_name.rsplit('/').next().unwrap_or(package_name);
            out.push((cmd.to_string(), target.clone()));
        }
        Some(Value::Object(map)) => {
            for (cmd, target) in map {
                if let Some(t) = target.as_str() {
                    out.push((cmd.clone(), t.to_string()));
                }
            }
        }
        _ => {}
    }
    out.sort();
    out
}

/// Size of a directory tree on disk, bounded so a huge venv cannot stall the
/// scan; `None` when the walk was cut short.
pub fn bounded_size(path: &Path) -> Option<u64> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let r = crate::scan::sizing::du_blocks_bounded(path, 200_000, deadline, &|| false);
    r.complete.then_some(r.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn package_bins_handles_string_and_map() {
        assert_eq!(
            package_bins(&json!({"bin": "cli.js"}), "@openai/codex"),
            vec![("codex".to_string(), "cli.js".to_string())]
        );
        assert_eq!(
            package_bins(&json!({"bin": {"b": "b.js", "a": "a.js"}}), "x"),
            vec![
                ("a".to_string(), "a.js".to_string()),
                ("b".to_string(), "b.js".to_string())
            ]
        );
        assert!(package_bins(&json!({}), "x").is_empty());
    }
}
