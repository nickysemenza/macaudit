//! Audit `$PATH` across the inherited process environment and probed installed
//! shells (`crate::scan::shell_probe`), report where entries come from
//! (`~/.config/fish/fish_variables`, `/etc/paths`, `/etc/paths.d`), and scan
//! common tool/completion directories for broken symlinks.
//!
//! Source files are parsed purely as text — this module never evaluates shell
//! rc files itself and never edits shell configuration.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::json;

use crate::model::{Finding, FindingKind, Remedy, RemedyCommand, ScannerId, Severity};
use crate::scan::broken_links;
use crate::scan::global_tools::shellpath::{self, ShellPath};
use crate::scan::shell_probe::{self, ShellProbes};
use crate::scan::{read_head, ScanCtx, Scanner};

#[derive(Default)]
pub struct ShellEnvScanner;

/// Directories that ship with the OS. If one of these precedes a
/// brew/local bin directory in `$PATH`, binaries installed there shadow the
/// user's brew-managed versions of the same name.
const SYSTEM_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const BREW_DIRS: &[&str] = &[
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];

const FISH_UVAR_SOURCE: &str = "~/.config/fish/fish_variables (fish_user_paths)";
const MAX_SOURCE_FILE_BYTES: usize = 512 * 1024;

#[async_trait]
impl Scanner for ShellEnvScanner {
    fn id(&self) -> ScannerId {
        ScannerId::ShellEnv
    }

    async fn scan(&self, ctx: ScanCtx) -> anyhow::Result<()> {
        let sp = shellpath::detect(&ctx).await;
        let probes = shell_probe::shared(&ctx.runner, &ctx.paths, &ctx.token).await;
        scan_path_with(&ctx, &sp, &probes, Path::new("/etc")).await;
        broken_links::scan(&ctx).await;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct PathSources {
    etc_sources: HashMap<String, Vec<String>>,
    fish_uvar_entries: HashMap<String, String>,
}

#[derive(Debug)]
struct EntrySources {
    sources: Vec<String>,
    system_sources: Vec<String>,
    fish_uvar_entry: Option<String>,
}

impl PathSources {
    fn load(home: &Path, etc_root: &Path) -> Self {
        let mut out = Self::default();

        // /etc/paths
        let etc_paths = etc_root.join("paths");
        if let Some(text) = read_head(&etc_paths, MAX_SOURCE_FILE_BYTES) {
            out.record_etc_lines(&text, "/etc/paths");
        }

        // /etc/paths.d/*
        let paths_d = etc_root.join("paths.d");
        if let Ok(entries) = std::fs::read_dir(&paths_d) {
            let mut files: Vec<(String, PathBuf)> = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_str()?.to_string();
                    if name.starts_with('.') {
                        return None;
                    }
                    let path = e.path();
                    path.is_file().then_some((name, path))
                })
                .collect();
            files.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, path) in files {
                if let Some(text) = read_head(&path, MAX_SOURCE_FILE_BYTES) {
                    out.record_etc_lines(&text, &format!("/etc/paths.d/{name}"));
                }
            }
        }

        // ~/.config/fish/fish_variables
        let fish_vars = home.join(".config/fish/fish_variables");
        if let Some(text) = read_head(&fish_vars, MAX_SOURCE_FILE_BYTES) {
            for item in parse_fish_user_paths(&text) {
                let key = norm_key(&item).to_string();
                out.fish_uvar_entries.entry(key).or_insert(item);
            }
        }

        out
    }

    fn record_etc_lines(&mut self, text: &str, label: &str) {
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let key = norm_key(trimmed).to_string();
            let list = self.etc_sources.entry(key).or_default();
            if !list.iter().any(|s| s == label) {
                list.push(label.to_string());
            }
        }
    }

    fn lookup(&self, entry: &str) -> EntrySources {
        let key = norm_key(entry);
        let fish_uvar_entry = self.fish_uvar_entries.get(key).cloned();
        let system_sources = self.etc_sources.get(key).cloned().unwrap_or_default();
        let mut sources = Vec::new();
        if fish_uvar_entry.is_some() {
            sources.push(FISH_UVAR_SOURCE.to_string());
        }
        for s in &system_sources {
            if !sources.contains(s) {
                sources.push(s.clone());
            }
        }
        if sources.is_empty() {
            sources.push("unknown".to_string());
        }
        EntrySources {
            sources,
            system_sources,
            fish_uvar_entry,
        }
    }
}

fn norm_key(entry: &str) -> &str {
    if entry == "/" {
        "/"
    } else {
        entry.trim_end_matches('/')
    }
}

/// Parse `SETUVAR ... fish_user_paths:<value>` from `~/.config/fish/fish_variables`.
/// Items are separated by `\x1e`; byte escapes like `\x2e` (`.`), `\x20` (` `),
/// multi-byte UTF-8 `\xNN` sequences, `\uNNNN`, `\UNNNNNNNN`, and standard
/// backslash escapes are decoded without executing fish.
pub(crate) fn parse_fish_user_paths(text: &str) -> Vec<String> {
    let mut last_raw: Option<&str> = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let Some(rest) = line.strip_prefix("SETUVAR") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let mut rest = rest.trim_start();
        while rest.starts_with('-') {
            match rest.find(char::is_whitespace) {
                Some(idx) => rest = rest[idx..].trim_start(),
                None => {
                    rest = "";
                    break;
                }
            }
        }
        if let Some(val) = rest.strip_prefix("fish_user_paths:") {
            last_raw = Some(val);
        }
    }
    match last_raw {
        Some(raw) => decode_fish_uvar_list(raw),
        None => Vec::new(),
    }
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn parse_hex(bytes: &[u8]) -> Option<u32> {
    let mut acc = 0u32;
    for &b in bytes {
        acc = (acc << 4) | hex_val(b)?;
    }
    Some(acc)
}

fn decode_fish_uvar_list(raw: &str) -> Vec<String> {
    let bytes = raw.as_bytes();
    let mut items = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut i = 0;

    let flush = |buf: &mut Vec<u8>, items: &mut Vec<String>| {
        if !buf.is_empty() {
            items.push(String::from_utf8_lossy(buf).into_owned());
            buf.clear();
        }
    };

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1e {
            flush(&mut buf, &mut items);
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let esc = bytes[i + 1];
            match esc {
                b'x' | b'X' if i + 3 < bytes.len() => {
                    if let Some(val) = parse_hex(&bytes[i + 2..i + 4]) {
                        let byte = val as u8;
                        if byte == 0x1e {
                            flush(&mut buf, &mut items);
                        } else {
                            buf.push(byte);
                        }
                        i += 4;
                        continue;
                    }
                    buf.push(esc);
                    i += 2;
                }
                b'u' if i + 5 < bytes.len() => {
                    if let Some(cp) = parse_hex(&bytes[i + 2..i + 6]).and_then(char::from_u32) {
                        let mut tmp = [0u8; 4];
                        buf.extend_from_slice(cp.encode_utf8(&mut tmp).as_bytes());
                        i += 6;
                        continue;
                    }
                    buf.push(esc);
                    i += 2;
                }
                b'U' if i + 9 < bytes.len() => {
                    if let Some(cp) = parse_hex(&bytes[i + 2..i + 10]).and_then(char::from_u32) {
                        let mut tmp = [0u8; 4];
                        buf.extend_from_slice(cp.encode_utf8(&mut tmp).as_bytes());
                        i += 10;
                        continue;
                    }
                    buf.push(esc);
                    i += 2;
                }
                b'n' => {
                    buf.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    buf.push(b'\r');
                    i += 2;
                }
                b't' => {
                    buf.push(b'\t');
                    i += 2;
                }
                b'e' => {
                    buf.push(0x1b);
                    i += 2;
                }
                b'a' => {
                    buf.push(0x07);
                    i += 2;
                }
                b'b' => {
                    buf.push(0x08);
                    i += 2;
                }
                b'f' => {
                    buf.push(0x0c);
                    i += 2;
                }
                b'v' => {
                    buf.push(0x0b);
                    i += 2;
                }
                b'\\' => {
                    buf.push(b'\\');
                    i += 2;
                }
                other => {
                    buf.push(other);
                    i += 2;
                }
            }
        } else {
            buf.push(b);
            i += 1;
        }
    }
    flush(&mut buf, &mut items);
    items
}

/// Single-quote `s` using fish shell rules (inside `'...'`, only `\` and `'`
/// are escaped).
pub(crate) fn fish_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '\'' => out.push_str(r"\'"),
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

/// Fish command that removes every occurrence of `entry` from every scope
/// where `fish_user_paths` exists (global and universal), keeping all other
/// entries in order and never hanging even when a global copy shadows the
/// universal variable.
pub(crate) fn fish_remove_user_path_cmd(entry: &str) -> String {
    format!(
"begin; if set -ql fish_user_paths; or set -qf fish_user_paths; echo 'A local fish_user_paths hides the saved one. Run this in a new terminal.' >&2; else; set -l p {}; set -l g; set -l scope; if set -qg fish_user_paths; set scope -g; set -qgx fish_user_paths; and set -a scope -x; set g $fish_user_paths; set -e -g fish_user_paths; end; if set -qU fish_user_paths; while set -l i (contains -i -- $p $fish_user_paths); set -e -U fish_user_paths[$i]; end; end; if set -q scope[1]; while set -l i (contains -i -- $p $g); set -e g[$i]; end; if set -q g[1]; set $scope fish_user_paths $g; end; end; end; end",
        fish_quote(entry)
    )
}

struct PathStats<'a> {
    counts: HashMap<&'a str, u32>,
    first_index: HashMap<&'a str, usize>,
}

fn count_and_index(entries: &[String]) -> PathStats<'_> {
    let mut counts: HashMap<&str, u32> = HashMap::new();
    let mut first_index: HashMap<&str, usize> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        *counts.entry(e.as_str()).or_insert(0) += 1;
        first_index.entry(e.as_str()).or_insert(i);
    }
    PathStats {
        counts,
        first_index,
    }
}

fn shadowed_in(entry: &str, first_index: &HashMap<&str, usize>) -> Option<String> {
    if !BREW_DIRS.contains(&entry) {
        return None;
    }
    let idx = *first_index.get(entry)?;
    SYSTEM_DIRS
        .iter()
        .filter_map(|sd| first_index.get(sd).map(|si| (*sd, *si)))
        .filter(|(_, si)| *si < idx)
        .min_by_key(|(_, si)| *si)
        .map(|(sd, _)| sd.to_string())
}

async fn scan_path_with(ctx: &ScanCtx, sp: &ShellPath, probes: &ShellProbes, etc_root: &Path) {
    // Emit one visible finding for every failed shell probe so a failure never
    // looks like an empty PATH.
    for probe in &probes.probes {
        if probe.path.is_some() {
            continue;
        }
        let label = probe.label();
        let err = probe.error.as_deref().unwrap_or("probe failed");
        let key = format!(
            "__shell_probe_failed__:{}:{}",
            probe.program.display(),
            probe.mode.label()
        );
        let program_str = probe.program.display().to_string();
        let detail = if label.starts_with(&program_str) {
            format!("{label} — {err}")
        } else {
            format!("{label} ({program_str}) — {err}")
        };
        let finding = Finding::new(
            FindingKind::PathEntry,
            &key,
            format!("{label} probe failed"),
        )
        .detail(detail)
        .severity(Severity::Attention)
        .provenance("shell probe (/usr/bin/env -i)")
        .meta(json!({
            "probe_failed": true,
            "shell": probe.shell,
            "mode": probe.mode.label(),
            "label": label,
            "program": probe.program,
            "error": err,
            "group": "Shell probes",
        }));
        ctx.emit(finding).await;
    }

    let (base_paths, base_source, from_shell): (Vec<PathBuf>, String, bool) = match &sp.shell_path {
        Some(p) => (p.clone(), sp.source.clone(), true),
        None => (sp.process_path.clone(), "process PATH".into(), false),
    };
    let shell_name = sp.shell_name().map(str::to_string);
    let base_entries: Vec<String> = base_paths.iter().map(|p| p.display().to_string()).collect();
    let process: HashSet<String> = sp
        .process_path
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    // Per-probe string lists so we can merge shell-only entries and detect
    // duplicates/shadowing inside each probed shell.
    let probe_lists: Vec<Vec<String>> = probes
        .probes
        .iter()
        .filter_map(|p| {
            p.path
                .as_ref()
                .map(|list| list.iter().map(|e| e.display().to_string()).collect())
        })
        .collect();

    let base_stats = count_and_index(&base_entries);
    let probe_stats: Vec<PathStats<'_>> = probe_lists
        .iter()
        .map(|list| count_and_index(list))
        .collect();

    let mut ordered_entries: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for entry in base_entries
        .iter()
        .chain(probe_lists.iter().flat_map(|list| list.iter()))
    {
        if seen.insert(entry.clone()) {
            ordered_entries.push(entry.clone());
        }
    }
    if ordered_entries.is_empty() {
        return;
    }

    let sources_index = PathSources::load(&ctx.paths.home, etc_root);

    for entry in &ordered_entries {
        let entry = entry.as_str();
        let exists = Path::new(entry).is_dir();
        let in_process = process.contains(entry);
        let index = base_stats.first_index.get(entry).copied();

        let base_count = base_stats.counts.get(entry).copied().unwrap_or(0);
        let max_probe_count = probe_stats
            .iter()
            .filter_map(|stats| stats.counts.get(entry).copied())
            .max()
            .unwrap_or(0);
        let occurrences = base_count.max(max_probe_count).max(1);

        let shadowed_by = if base_stats.first_index.contains_key(entry) {
            shadowed_in(entry, &base_stats.first_index)
        } else {
            probe_stats
                .iter()
                .find_map(|stats| shadowed_in(entry, &stats.first_index))
        };

        let shells = probes.containing(Path::new(entry));
        let entry_sources = sources_index.lookup(entry);
        let from_fish = entry_sources.fish_uvar_entry.is_some();
        let system_only_missing = !exists && !entry_sources.system_sources.is_empty() && !from_fish;

        let mut attention_issues = Vec::new();
        let mut info_notes = Vec::new();
        if !exists {
            if system_only_missing {
                info_notes.push(format!(
                    "directory does not exist (listed by macOS or an installer in {})",
                    entry_sources.system_sources.join(", ")
                ));
            } else {
                attention_issues.push("directory does not exist".to_string());
            }
        }
        if occurrences > 1 {
            attention_issues.push(format!("duplicated {occurrences}x in PATH"));
        }
        if let Some(sd) = &shadowed_by {
            attention_issues.push(format!("shadowed by earlier system directory {sd}"));
        }

        let severity = if attention_issues.is_empty() {
            Severity::Info
        } else {
            Severity::Attention
        };
        let mut detail_parts = attention_issues;
        detail_parts.extend(info_notes);
        let detail = if detail_parts.is_empty() {
            format!("{entry} — OK")
        } else {
            format!("{entry} — {}", detail_parts.join("; "))
        };

        let provenance = match (in_process, shells.is_empty()) {
            (true, true) => base_source.clone(),
            (true, false) => "process PATH + shell probes".to_string(),
            (false, false) => format!("shell probe ({})", shells.join(", ")),
            (false, true) => base_source.clone(),
        };

        let meta = json!({
            "entry": entry,
            "index": index,
            "occurrences": occurrences,
            "exists": exists,
            "shadowed_by": shadowed_by,
            "shell": shell_name,
            "shells": shells,
            "sources": entry_sources.sources,
            "from_login_shell": from_shell || !in_process,
            "in_process_path": in_process,
            "group": "$PATH entries",
        });

        let mut finding = Finding::new(FindingKind::PathEntry, entry, entry.to_string())
            .detail(detail)
            .path(entry)
            .severity(severity)
            .provenance(provenance)
            .meta(meta);

        // Missing PATH entry remedies (never edit shell configuration):
        // - Fish universal variable: copy a fish command removing only this entry.
        // - System `/etc/paths` or `/etc/paths.d` only: informational, no remedy.
        // - Unknown source: copy the path so the user can grep their dotfiles.
        if !exists {
            if let Some(fish_entry) = &entry_sources.fish_uvar_entry {
                finding = finding.remedy(Remedy::new(
                    "Copy fish removal command",
                    RemedyCommand::CopyToClipboard {
                        text: fish_remove_user_path_cmd(fish_entry),
                    },
                ));
            } else if !system_only_missing {
                finding = finding.remedy(Remedy::new(
                    "Copy path to clipboard",
                    RemedyCommand::CopyToClipboard {
                        text: entry.to_string(),
                    },
                ));
            }
        }

        ctx.emit(finding).await;
    }

    // Explicit login shell vs this process comparison (when supplied).
    if from_shell {
        let (only_shell, only_process) = sp.diff();
        let differs = !only_shell.is_empty() || !only_process.is_empty();
        let name = shell_name.clone().unwrap_or_else(|| "login shell".into());
        let detail = if differs {
            format!(
                "{name} PATH has {} entr{} this process lacks; this process has {} the shell lacks",
                only_shell.len(),
                if only_shell.len() == 1 { "y" } else { "ies" },
                only_process.len()
            )
        } else {
            format!("{name} PATH and this process PATH match")
        };
        ctx.emit(
            Finding::new(
                FindingKind::PathEntry,
                "__path_diff__",
                "Login shell vs process PATH",
            )
            .detail(detail)
            .severity(if differs {
                Severity::Attention
            } else {
                Severity::Info
            })
            .provenance(sp.source.clone())
            .coverage("Tools launched by an agent or app inherit the process PATH, not the login shell's; command resolution can differ between the two.")
            .meta(json!({
                "login_shell": sp.login_shell,
                "shell": shell_name,
                "source": sp.source,
                "only_in_shell": only_shell,
                "only_in_process": only_process,
                "shell_entries": base_entries.len(),
                "process_entries": sp.process_path.len(),
                "notes": sp.notes,
                "group": "Comparison",
            })),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScanEvent;
    use crate::scan::shell_probe::{ProbeMode, ShellProbe};

    fn ctx_with(
        tmp: &tempfile::TempDir,
        mock: std::sync::Arc<crate::runner::MockCommandRunner>,
    ) -> (ScanCtx, tokio::sync::mpsc::Receiver<ScanEvent>) {
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        let ctx = ScanCtx {
            tx,
            token: tokio_util::sync::CancellationToken::new(),
            gen: 1,
            config: std::sync::Arc::new(crate::config::Config::default()),
            paths: std::sync::Arc::new(crate::config::Paths::from_home(tmp.path())),
            runner: mock,
            current: ScannerId::ShellEnv,
            repo_tx: None,
            repo_rx: None,
            fs_discovery_only: false,
        };
        (ctx, rx)
    }

    async fn drain(rx: &mut tokio::sync::mpsc::Receiver<ScanEvent>) -> Vec<crate::model::Finding> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ScanEvent::Finding { finding, .. } = ev {
                out.push(*finding);
            }
        }
        out
    }

    #[test]
    fn parses_fish_variables_with_separators_flags_and_escapes() {
        let text = "\
# This file contains fish universal variable definitions.
SETUVAR __fish_initialized:3700
SETUVAR --export fish_user_paths:/opt/homebrew/opt/rustup/bin\\x1e/Users/dev/\\x2elocal/bin\\x1e/Applications/My\\x20App\\x2eapp/Contents/MacOS\\x1e/tmp/caf\\xc3\\xa9/bin\\x1e/tmp/a\\\\b
";
        let got = parse_fish_user_paths(text);
        assert_eq!(
            got,
            vec![
                "/opt/homebrew/opt/rustup/bin",
                "/Users/dev/.local/bin",
                "/Applications/My App.app/Contents/MacOS",
                "/tmp/café/bin",
                r"/tmp/a\b",
            ]
        );
    }

    #[tokio::test]
    async fn detects_duplicate_missing_and_shadowed_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = tmp.path().join("etc");
        let real_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&real_dir).unwrap();
        let real = real_dir.to_str().unwrap();

        let path_value = format!("/usr/bin:{real}:/opt/homebrew/bin:/does/not/exist:{real}");

        let mock = std::sync::Arc::new(crate::runner::MockCommandRunner::new());
        let (ctx, mut rx) = ctx_with(&tmp, mock.clone());
        let sp = ShellPath {
            process_path: shellpath::split_path(&path_value),
            source: "process PATH".into(),
            ..Default::default()
        };
        scan_path_with(&ctx, &sp, &ShellProbes::default(), &etc).await;
        assert!(mock.calls().is_empty());
        let findings = drain(&mut rx).await;

        assert_eq!(findings.len(), 4);

        let by_entry = |e: &str| {
            findings
                .iter()
                .find(|f| f.meta.get("entry").and_then(|v| v.as_str()) == Some(e))
                .unwrap_or_else(|| panic!("no finding for {e}"))
        };

        let dup = by_entry(real);
        assert_eq!(dup.severity, Severity::Attention);
        assert_eq!(dup.meta["occurrences"], 2);
        assert_eq!(dup.meta["sources"], json!(["unknown"]));

        let missing = by_entry("/does/not/exist");
        assert_eq!(missing.severity, Severity::Attention);
        assert_eq!(missing.meta["exists"], false);
        assert_eq!(missing.meta["sources"], json!(["unknown"]));
        assert!(matches!(
            missing.remedies.as_slice(),
            [Remedy {
                command: RemedyCommand::CopyToClipboard { text },
                destructive: false,
                ..
            }] if text == "/does/not/exist"
        ));

        let shadowed = by_entry("/opt/homebrew/bin");
        assert_eq!(shadowed.severity, Severity::Attention);
        assert_eq!(shadowed.meta["shadowed_by"], "/usr/bin");

        let sys = by_entry("/usr/bin");
        assert_eq!(sys.severity, Severity::Info);
        assert!(sys.remedies.is_empty());
        assert_eq!(sys.meta["from_login_shell"], false);
    }

    #[tokio::test]
    async fn etc_paths_and_paths_d_downgrade_missing_entries_to_info() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = tmp.path().join("etc");
        std::fs::create_dir_all(etc.join("paths.d")).unwrap();
        std::fs::write(etc.join("paths"), "/missing/from/etc_paths\n/usr/bin\n").unwrap();
        std::fs::write(etc.join("paths.d/10-cryptex"), "/missing/from/paths_d\n").unwrap();

        let mock = std::sync::Arc::new(crate::runner::MockCommandRunner::new());
        let (ctx, mut rx) = ctx_with(&tmp, mock);
        let sp = ShellPath {
            process_path: vec![
                PathBuf::from("/missing/from/etc_paths"),
                PathBuf::from("/missing/from/paths_d"),
                PathBuf::from("/missing/unknown"),
            ],
            source: "process PATH".into(),
            ..Default::default()
        };
        scan_path_with(&ctx, &sp, &ShellProbes::default(), &etc).await;
        let findings = drain(&mut rx).await;

        let by_entry = |e: &str| {
            findings
                .iter()
                .find(|f| f.meta_str("entry") == Some(e))
                .unwrap()
        };

        let etc_entry = by_entry("/missing/from/etc_paths");
        assert_eq!(etc_entry.severity, Severity::Info);
        assert!(etc_entry.detail.contains("macOS or an installer"));
        assert_eq!(etc_entry.meta["sources"], json!(["/etc/paths"]));
        assert!(etc_entry.remedies.is_empty());

        let paths_d_entry = by_entry("/missing/from/paths_d");
        assert_eq!(paths_d_entry.severity, Severity::Info);
        assert!(paths_d_entry.detail.contains("macOS or an installer"));
        assert_eq!(
            paths_d_entry.meta["sources"],
            json!(["/etc/paths.d/10-cryptex"])
        );
        assert!(paths_d_entry.remedies.is_empty());

        let unknown_entry = by_entry("/missing/unknown");
        assert_eq!(unknown_entry.severity, Severity::Attention);
        assert_eq!(unknown_entry.meta["sources"], json!(["unknown"]));
    }

    #[tokio::test]
    async fn fish_uvar_missing_entry_stays_attention_with_quoted_command() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = tmp.path().join("etc");
        std::fs::create_dir_all(etc.join("paths.d")).unwrap();
        std::fs::create_dir_all(tmp.path().join(".config/fish")).unwrap();

        let uninstalled = "/Applications/It's Gone\\App.app/Contents/MacOS";
        // Also put it in /etc/paths.d to verify fish universal variable keeps it Attention.
        std::fs::write(etc.join("paths.d/99-app"), format!("{uninstalled}\n")).unwrap();
        std::fs::write(
            tmp.path().join(".config/fish/fish_variables"),
            "SETUVAR fish_user_paths:/Applications/It\\x27s\\x20Gone\\\\App\\x2eapp/Contents/MacOS\\x1e/usr/bin\n",
        )
        .unwrap();

        let mock = std::sync::Arc::new(crate::runner::MockCommandRunner::new());
        let (ctx, mut rx) = ctx_with(&tmp, mock);
        let sp = ShellPath {
            process_path: vec![PathBuf::from(uninstalled)],
            source: "process PATH".into(),
            ..Default::default()
        };
        scan_path_with(&ctx, &sp, &ShellProbes::default(), &etc).await;
        let findings = drain(&mut rx).await;

        let f = findings
            .iter()
            .find(|f| f.meta_str("entry") == Some(uninstalled))
            .unwrap();
        assert_eq!(f.severity, Severity::Attention);
        assert_eq!(
            f.meta["sources"],
            json!([FISH_UVAR_SOURCE, "/etc/paths.d/99-app"])
        );
        assert_eq!(f.remedies.len(), 1);
        assert!(!f.remedies[0].destructive);
        let RemedyCommand::CopyToClipboard { text } = &f.remedies[0].command else {
            panic!("expected CopyToClipboard remedy");
        };
        assert_eq!(text, &fish_remove_user_path_cmd(uninstalled));
        assert!(text.contains(r"'/Applications/It\'s Gone\\App.app/Contents/MacOS'"));
    }

    #[tokio::test]
    async fn failed_probe_is_reported_and_shell_only_entry_gets_a_row() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = tmp.path().join("etc");
        let shell_only_dir = tmp.path().join("fish-only/bin");
        std::fs::create_dir_all(&shell_only_dir).unwrap();
        let shell_only = shell_only_dir.display().to_string();

        let probes = ShellProbes {
            probes: vec![
                ShellProbe {
                    shell: "fish".into(),
                    program: PathBuf::from("/opt/homebrew/bin/fish"),
                    mode: ProbeMode::Terminal,
                    path: Some(vec![shell_only_dir.clone(), PathBuf::from("/usr/bin")]),
                    error: None,
                },
                ShellProbe {
                    shell: "zsh".into(),
                    program: PathBuf::from("/bin/zsh"),
                    mode: ProbeMode::Terminal,
                    path: None,
                    error: Some("timed out after 5s".into()),
                },
            ],
        };

        let mock = std::sync::Arc::new(crate::runner::MockCommandRunner::new());
        let (ctx, mut rx) = ctx_with(&tmp, mock);
        let sp = ShellPath {
            process_path: vec![PathBuf::from("/usr/bin")],
            source: "process PATH".into(),
            ..Default::default()
        };
        scan_path_with(&ctx, &sp, &probes, &etc).await;
        let findings = drain(&mut rx).await;

        let failed = findings
            .iter()
            .find(|f| f.meta["probe_failed"] == true)
            .expect("failed probe finding missing");
        assert_eq!(failed.severity, Severity::Attention);
        assert!(failed.title.contains("zsh (terminal)"));
        assert!(failed.detail.contains("timed out after 5s"));

        let only = findings
            .iter()
            .find(|f| f.meta_str("entry") == Some(shell_only.as_str()))
            .expect("shell-only entry missing");
        assert_eq!(only.meta["in_process_path"], false);
        assert_eq!(only.meta["shells"], json!(["fish (terminal)"]));
        assert_eq!(only.severity, Severity::Info);

        let usr_bin = findings
            .iter()
            .find(|f| f.meta_str("entry") == Some("/usr/bin"))
            .unwrap();
        assert_eq!(usr_bin.meta["in_process_path"], true);
        assert_eq!(usr_bin.meta["shells"], json!(["fish (terminal)"]));
    }

    #[tokio::test]
    async fn automatic_scan_probes_shells_via_runner_with_minimal_env_and_never_edits_rc() {
        let tmp = tempfile::tempdir().unwrap();
        let sentinel = tmp.path().join("rc-was-executed");
        let rc = format!("printf executed > '{}'\n", sentinel.display());
        let rc_files = [
            ".zshrc",
            ".zprofile",
            ".bashrc",
            ".bash_profile",
            ".config/fish/config.fish",
        ];
        for rel in rc_files {
            let path = tmp.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, &rc).unwrap();
        }

        let installed = shell_probe::installed_shells();
        let mut mock = crate::runner::MockCommandRunner::new();
        for (shell, program) in &installed {
            for mode in ProbeMode::ALL {
                let args = shell_probe::probe_args(tmp.path(), shell, program, mode);
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                mock = mock.on(
                    "/usr/bin/env",
                    &arg_refs,
                    "\n__MACAUDIT_PATH__/usr/bin:/bin\n",
                );
            }
        }
        let mock = std::sync::Arc::new(mock);
        let (ctx, mut rx) = ctx_with(&tmp, mock.clone());

        ShellEnvScanner.scan(ctx).await.unwrap();
        let findings = drain(&mut rx).await;

        let calls = mock.calls();
        assert_eq!(calls.len(), installed.len() * ProbeMode::ALL.len());
        let expected_home = format!("HOME={}", tmp.path().display());
        let expected_path = format!("PATH={}", shell_probe::BASE_PATH);
        for argv in &calls {
            assert_eq!(argv.first().map(String::as_str), Some("/usr/bin/env"));
            let args = &argv[1..];
            assert_eq!(args.first().map(String::as_str), Some("-i"));
            assert!(args.contains(&expected_home), "{args:?}");
            assert!(
                args.contains(&"MACAUDIT_SHELL_PROBE=1".to_string()),
                "{args:?}"
            );
            assert!(args.contains(&expected_path), "{args:?}");
            assert!(args.contains(&"TERM=dumb".to_string()), "{args:?}");
        }

        // Mock runner did not execute real shells, and no rc file was touched.
        assert!(!sentinel.exists());
        for rel in rc_files {
            assert_eq!(std::fs::read_to_string(tmp.path().join(rel)).unwrap(), rc);
        }
        assert!(findings
            .iter()
            .filter(|f| f.kind == FindingKind::PathEntry && f.meta.get("entry").is_some())
            .all(|f| f.meta.get("shells").is_some() && f.meta.get("sources").is_some()));
    }

    #[test]
    fn fish_removal_command_preserves_other_entries_in_both_scopes_in_real_fish() {
        let Some(fish) = ["/opt/homebrew/bin/fish", "/usr/local/bin/fish"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        else {
            return;
        };

        let run_case = |setup: &str, target: &str| -> (String, String) {
            let tmp = tempfile::tempdir().unwrap();
            let xdg_cfg = tmp.path().join("xdg_config");
            let xdg_data = tmp.path().join("xdg_data");
            let cmd = fish_remove_user_path_cmd(target);
            let inspect = r#"
set -e -l fish_user_paths
if set -qg fish_user_paths
    printf 'G:%s\n' (string join '|' -- $fish_user_paths)
    set -e -g fish_user_paths
else
    printf 'G:UNSET\n'
end
if set -qU fish_user_paths
    printf 'U:%s\n' (string join '|' -- $fish_user_paths)
else
    printf 'U:UNSET\n'
end
"#;
            let script = format!("{setup}\n{cmd}\n{inspect}");
            let out = std::process::Command::new(&fish)
                .arg("-c")
                .arg(&script)
                .env_clear()
                .env("HOME", tmp.path())
                .env("XDG_CONFIG_HOME", &xdg_cfg)
                .env("XDG_DATA_HOME", &xdg_data)
                .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
                .env("TERM", "dumb")
                .output()
                .expect("run fish");
            assert!(
                out.status.success(),
                "fish failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut g = String::new();
            let mut u = String::new();
            for line in stdout.lines() {
                if let Some(rest) = line.strip_prefix("G:") {
                    g = rest.to_string();
                } else if let Some(rest) = line.strip_prefix("U:") {
                    u = rest.to_string();
                }
            }
            (g, u)
        };

        // 1. Only universal
        assert_eq!(
            run_case("set -U fish_user_paths /a /bad /b /bad /c", "/bad"),
            ("UNSET".into(), "/a|/b|/c".into())
        );
        // A local variable hides both: change nothing, and do not hang.
        assert_eq!(
            run_case(
                "set -U fish_user_paths /keep /bad; set -l fish_user_paths /bad /local",
                "/bad"
            ),
            ("UNSET".into(), "/keep|/bad".into())
        );
        // An exported global stays exported.
        let exported = format!(
            "set -gx fish_user_paths /g1 /bad; {}; set -qgx fish_user_paths; or set -g fish_user_paths LOST",
            fish_remove_user_path_cmd("/bad")
        );
        assert_eq!(run_case(&exported, "/none").0, "/g1");
        // 2. Only global
        assert_eq!(
            run_case("set -g fish_user_paths /g1 /bad /g2", "/bad"),
            ("/g1|/g2".into(), "UNSET".into())
        );
        // 3. Both scopes contain target
        assert_eq!(
            run_case(
                "set -U fish_user_paths /u1 /bad /u2; set -g fish_user_paths /g1 /bad /g2",
                "/bad"
            ),
            ("/g1|/g2".into(), "/u1|/u2".into())
        );
        // 4. Both scopes, global does NOT contain target (must keep global intact!)
        assert_eq!(
            run_case(
                "set -U fish_user_paths /u1 /bad /u2; set -g fish_user_paths /global-only /g2",
                "/bad"
            ),
            ("/global-only|/g2".into(), "/u1|/u2".into())
        );
        // 5. Entry absent in both scopes
        assert_eq!(
            run_case(
                "set -U fish_user_paths /u1 /u2; set -g fish_user_paths /g1 /g2",
                "/missing"
            ),
            ("/g1|/g2".into(), "/u1|/u2".into())
        );
        // 6. Path with spaces, single quotes, and backslashes
        let tricky = "/Applications/It's Gone\\App 1.app/Contents/MacOS";
        let q = fish_quote(tricky);
        assert_eq!(
            run_case(
                &format!("set -U fish_user_paths /u1 {q} /u2; set -g fish_user_paths /g1 {q} /g2"),
                tricky
            ),
            ("/g1|/g2".into(), "/u1|/u2".into())
        );
    }
}
