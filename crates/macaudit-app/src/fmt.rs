use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use humansize::{format_size, BINARY};

pub fn bytes(b: u64) -> String {
    format_size(b, BINARY)
}

pub fn opt_bytes(b: Option<u64>) -> String {
    b.map(bytes).unwrap_or_else(|| "-".into())
}

pub fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn duration_short(d: Duration) -> String {
    let ms = d.as_millis();
    if ms < 1_000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", d.as_secs_f64())
    }
}

pub fn age(time: Option<SystemTime>) -> String {
    let Some(t) = time else {
        return "-".into();
    };
    let Ok(elapsed) = SystemTime::now().duration_since(t) else {
        return "just now".into();
    };
    let secs = elapsed.as_secs();
    if secs < 60 {
        "just now".into()
    } else if secs < 3_600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3_600)
    } else if secs < 86_400 * 30 {
        format!("{}d ago", secs / 86_400)
    } else if secs < 86_400 * 365 {
        format!("{}mo ago", secs / (86_400 * 30))
    } else {
        format!("{}y ago", secs / (86_400 * 365))
    }
}

pub fn abbreviate_home(path: &Path, home: &Path) -> String {
    if path == home {
        return "~".into();
    }
    if let Ok(rel) = path.strip_prefix(home) {
        return format!("~/{}", rel.display());
    }
    path.display().to_string()
}

pub fn breadcrumbs(current: &Path, root: &Path, home: &Path) -> Vec<(String, std::path::PathBuf)> {
    let mut crumbs = Vec::new();
    let root_label = if root == home {
        "~".to_string()
    } else if root == Path::new("/") {
        "/".to_string()
    } else {
        root.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| root.display().to_string())
    };
    crumbs.push((root_label, root.to_path_buf()));

    if let Ok(rel) = current.strip_prefix(root) {
        let mut acc = root.to_path_buf();
        for comp in rel.components() {
            let name = comp.as_os_str().to_string_lossy().into_owned();
            acc = acc.join(&name);
            crumbs.push((name, acc.clone()));
        }
    }
    crumbs
}

pub fn reveal_in_finder(path: &Path) {
    let _ = Command::new("open").arg("-R").arg(path).spawn();
}

pub fn open_full_disk_access_settings() {
    let _ = Command::new("open")
        .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_counts_with_commas() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1_234), "1,234");
        assert_eq!(count(12_345_678), "12,345,678");
    }

    #[test]
    fn abbreviates_home_paths() {
        let home = Path::new("/Users/nicky");
        assert_eq!(abbreviate_home(Path::new("/Users/nicky"), home), "~");
        assert_eq!(
            abbreviate_home(Path::new("/Users/nicky/dev/macaudit"), home),
            "~/dev/macaudit"
        );
        assert_eq!(
            abbreviate_home(Path::new("/opt/homebrew"), home),
            "/opt/homebrew"
        );
    }

    #[test]
    fn builds_relative_breadcrumbs() {
        let home = Path::new("/Users/nicky");
        let crumbs = breadcrumbs(Path::new("/Users/nicky/dev/app"), home, home);
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[0].0, "~");
        assert_eq!(crumbs[1].0, "dev");
        assert_eq!(crumbs[2].0, "app");
    }
}
