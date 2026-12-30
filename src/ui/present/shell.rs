//! Shell: `$PATH` entries across inherited and probed shells (with sources),
//! failed shell probes, and broken symlinks in tool/completion directories.
//! The entry *is* the path, so there is no separate Path column.

use ratatui::layout::Constraint;
use ratatui::style::Color;

use super::*;
use crate::model::{FindingKind, Severity};

fn entry(f: &Finding, ctx: &CellCtx) -> CellText {
    let mut c = name_cell(f, ctx);
    if f.path.is_some() {
        c.text = fmt::abbrev_home(std::path::Path::new(&f.title));
    }
    c
}

fn status(f: &Finding, _: &CellCtx) -> CellText {
    if f.kind == FindingKind::BrokenLink {
        if meta_str(f, "unmounted_volume").is_some() {
            return dim("unmounted");
        }
        if meta_str(f, "network_or_autofs").is_some() {
            return dim("network");
        }
        if meta_bool(f, "writable") == Some(false) {
            return colored("broken (ro)", theme::severity_color(f.severity));
        }
        return colored("broken", theme::severity_color(f.severity));
    }
    if meta_bool(f, "probe_failed") == Some(true) {
        return colored("probe failed", theme::severity_color(f.severity));
    }
    if let Some(only) = f.meta.get("only_in_shell").and_then(|v| v.as_array()) {
        let only_proc = meta_len(f, "only_in_process");
        return if only.is_empty() && only_proc == 0 {
            dim("same")
        } else {
            colored(
                format!("differs (+{} / -{})", only.len(), only_proc),
                theme::severity_color(Severity::Attention),
            )
        };
    }
    if let Some(ms) = meta_f64(f, "median_ms") {
        return colored(format!("{ms:.0} ms"), theme::severity_color(f.severity));
    }
    let attention = theme::severity_color(Severity::Attention);
    if meta_bool(f, "exists") == Some(false) {
        return if f.severity == Severity::Info {
            dim("missing")
        } else {
            colored("missing", attention)
        };
    }
    if meta_str(f, "shadowed_by").is_some() {
        return colored("shadowed", attention);
    }
    match meta_u64(f, "occurrences") {
        Some(n) if n > 1 => colored(format!("dup ×{n}"), attention),
        _ => dim("ok"),
    }
}

fn shadowed_by(f: &Finding, _: &CellCtx) -> CellText {
    if f.kind == FindingKind::BrokenLink {
        return dim(meta_str(f, "target")
            .map(|s| format!("→ {}", fmt::abbrev_home(std::path::Path::new(s))))
            .unwrap_or_default());
    }
    if meta_bool(f, "probe_failed") == Some(true) {
        return dim(meta_str(f, "error").unwrap_or_default());
    }
    dim(meta_str(f, "shadowed_by")
        .map(|s| fmt::abbrev_home(std::path::Path::new(s)))
        .unwrap_or_default())
}

fn key_status(f: &Finding) -> SortKey {
    // Problems first: failed probes, actionable broken links, attention missing,
    // shadowed, duplicate, review/info missing, then ok.
    SortKey::Int(if meta_bool(f, "probe_failed") == Some(true) {
        0
    } else if f.kind == FindingKind::BrokenLink {
        if meta_str(f, "unmounted_volume").is_some() || meta_str(f, "network_or_autofs").is_some() {
            5
        } else {
            1
        }
    } else if meta_bool(f, "exists") == Some(false) {
        if f.severity == Severity::Info {
            6
        } else {
            2
        }
    } else if meta_str(f, "shadowed_by").is_some() {
        3
    } else if meta_u64(f, "occurrences").unwrap_or(1) > 1 {
        4
    } else {
        7
    })
}
fn key_index(f: &Finding) -> SortKey {
    key_meta_int(f, "index")
}

fn detail(f: &Finding, m: &mut MetaView<'_>, _ctx: &DetailCtx) -> Vec<Field> {
    let mut out = Vec::new();
    if f.kind == FindingKind::BrokenLink {
        m.skip("link");
        out.extend(kv_str(m, "target", "Target"));
        out.extend(kv_str(m, "resolved_target", "Resolved target"));
        out.extend(kv_str(m, "directory", "Directory"));
        if let Some(vol) = m.str("unmounted_volume") {
            out.push(kv("Volume", format!("{vol} (not mounted)")));
        }
        if let Some(net) = m.str("network_or_autofs") {
            out.push(kv("Mount", format!("{net} (network or automounted)")));
        }
        if let Some(w) = m.bool("writable") {
            out.push(if w {
                kv("Writable", "yes")
            } else {
                kv_styled(
                    "Writable",
                    "no — requires elevated permissions",
                    Color::Yellow,
                )
            });
        }
        return out;
    }
    if m.bool("probe_failed") == Some(true) {
        out.extend(kv_str(m, "label", "Probe"));
        m.skip("shell");
        m.skip("mode");
        out.extend(kv_str(m, "program", "Program"));
        if let Some(err) = m.str("error") {
            out.push(kv_styled("Error", err, Color::Yellow));
        }
        return out;
    }
    if f.meta.get("only_in_shell").is_some() {
        out.extend(kv_str(m, "login_shell", "Login shell"));
        out.extend(kv_str(m, "source", "PATH read via"));
        m.skip("shell");
        out.extend(kv_u64(m, "shell_entries", "Shell PATH entries"));
        out.extend(kv_u64(m, "process_entries", "Process PATH entries"));
        out.extend(kv_list(m, "only_in_shell", "Only in login shell"));
        out.extend(kv_list(m, "only_in_process", "Only in this process"));
        out.extend(kv_list(m, "notes", "Notes"));
        return out;
    }
    if let Some(ms) = m.f64("median_ms") {
        out.extend(kv_str(m, "shell", "Shell"));
        out.push(kv("Median startup", format!("{ms:.0} ms")));
        if let Some(runs) = m.list("runs_ms") {
            let runs: Vec<String> = runs
                .iter()
                .map(|r| format!("{:.0}", r.parse::<f64>().unwrap_or(0.0)))
                .collect();
            out.push(kv("Runs (ms)", runs.join(", ")));
        }
        return out;
    }
    m.skip("entry");
    out.extend(kv_str(m, "shell", "Login shell"));
    out.extend(kv_list(m, "shells", "In shells"));
    out.extend(kv_list(m, "sources", "Sources"));
    out.extend(kv_u64(m, "index", "Position in $PATH"));
    if let Some(in_proc) = m.bool("in_process_path") {
        out.push(if in_proc {
            kv("In process PATH", "yes")
        } else {
            kv_styled(
                "In process PATH",
                "no — this process cannot see it",
                Color::Yellow,
            )
        });
    }
    m.skip("from_login_shell");
    if let Some(exists) = m.bool("exists") {
        out.push(if exists {
            kv("Exists", "yes")
        } else if f.severity == Severity::Info {
            kv("Exists", "no — listed by macOS or an installer")
        } else {
            kv_styled("Exists", "no — directory is missing", Color::Yellow)
        });
    }
    if let Some(n) = m.u64("occurrences") {
        out.push(if n > 1 {
            kv_styled("Occurrences", format!("{n} (duplicate)"), Color::Yellow)
        } else {
            kv("Occurrences", "1")
        });
    }
    if let Some(by) = m.str("shadowed_by") {
        out.push(kv_styled("Shadowed by", by, Color::Yellow));
    }
    out
}

static COLUMNS: &[Column] = &[
    Column::new(ColumnId::Name, "Entry", Constraint::Fill(2), entry)
        .primary()
        .middle()
        .sortable(key_index, SortDir::Asc),
    Column::new(ColumnId::Status, "Status", Constraint::Length(12), status)
        .sortable(key_status, SortDir::Asc),
    Column::new(
        ColumnId::ShadowedBy,
        "Shadowed by",
        Constraint::Fill(1),
        shadowed_by,
    )
    .middle(),
];

pub static PRESENTER: SectionPresenter = SectionPresenter {
    columns: COLUMNS,
    default_sort: SortSpec::col(ColumnId::Status, SortDir::Asc),
    detail,
};
