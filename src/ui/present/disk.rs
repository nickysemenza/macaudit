//! Disk: build artifacts, caches, large files, iOS backups and bounded disk
//! categories, grouped by `meta.group` and ordered by size.

use ratatui::layout::Constraint;

use super::*;

fn detail(_: &Finding, m: &mut MetaView<'_>, _ctx: &DetailCtx) -> Vec<Field> {
    let mut out = Vec::new();
    m.skip("group");
    m.skip("context");
    m.skip("summary_row");
    out.extend(kv_str(m, "artifact", "Artifact"));
    out.extend(kv_str(m, "category", "Category"));
    out.extend(kv_str(m, "temp_root", "Temp root"));
    out.extend(kv_str(m, "last_changed", "Last changed"));
    out.extend(kv_str(m, "kept_because", "Kept because"));
    if let Some(b) = m.bytes("total_bytes") {
        out.push(kv("Total size", b));
    }
    out.extend(kv_u64(m, "entry_count", "Items"));
    out.extend(kv_u64(m, "eligible_count", "Eligible"));
    if let Some(b) = m.bytes("eligible_bytes") {
        out.push(kv("Eligible size", b));
    }
    out.extend(kv_u64(m, "review_count", "Review only"));
    if let Some(b) = m.bytes("review_bytes") {
        out.push(kv("Review size", b));
    }
    if let Some(check) = m.str("in_use_check") {
        out.push(kv("Open-file check", check));
    }
    if let Some(ext) = m.u64("externally_linked_bytes") {
        if ext > 0 {
            out.push(kv_styled(
                "Hard-linked outside",
                fmt::bytes(ext),
                ratatui::style::Color::Yellow,
            ));
        }
    }
    let roots = m.list("roots").unwrap_or_default();
    if roots.len() > 1 {
        let formatted: Vec<String> = roots
            .iter()
            .map(|r| fmt::abbrev_home(std::path::Path::new(r)))
            .collect();
        out.push(kv("Roots", formatted.join(", ")));
    }
    if let Some(stale) = m.bool("stale") {
        out.push(kv("Stale", yes_no(stale)));
    }
    if let Some(complete) = m.bool("complete") {
        out.push(kv(
            "Measurement",
            if complete {
                "complete"
            } else {
                "bounded (partial)"
            },
        ));
    }
    out.extend(kv_u64(m, "entries", "Entries"));
    out.extend(kv_str(m, "marker", "Recognised by"));
    if let Some(main) = m.str("worktree_of") {
        let name = m.str("worktree_name").unwrap_or("?");
        out.push(kv("Worktree", format!("{name} of {main}")));
    }
    out.extend(kv_str(m, "repo_root", "Repository"));
    if let Some(layout) = m.str("layout") {
        out.push(kv("Layout", layout));
        out.extend(kv_str(m, "store_dir", "pnpm store"));
        out.extend(kv_str(m, "import_method", "Import method"));
        match m.u64("shared_hardlink_bytes") {
            Some(b) => out.push(kv_styled(
                "Hard-linked from store",
                fmt::bytes(b),
                ratatui::style::Color::Yellow,
            )),
            None => out.push(kv_styled(
                "Hard-linked from store",
                "not measured",
                ratatui::style::Color::DarkGray,
            )),
        }
        if let Some(r) = m.u64("estimated_reclaim_bytes") {
            out.push(kv("Reclaim (at most)", fmt::bytes(r)));
        }
    } else if let Some(r) = m.u64("estimated_reclaim_bytes") {
        out.push(kv("Reclaim (at most)", fmt::bytes(r)));
    }
    out
}

static COLUMNS: &[Column] = &[
    Column::new(ColumnId::Name, "Name", Constraint::Fill(2), name_cell)
        .primary()
        .sortable(key_title, SortDir::Asc),
    Column::new(ColumnId::Size, "Size", Constraint::Length(10), size_cell)
        .right()
        .sortable(key_size, SortDir::Desc),
    Column::new(ColumnId::Age, "Used", Constraint::Length(8), age_cell)
        .right()
        .sortable(key_age, SortDir::Desc),
    Column::new(ColumnId::Path, "Path", Constraint::Fill(3), path_cell)
        .middle()
        .sortable(key_path, SortDir::Asc),
];

pub static PRESENTER: SectionPresenter = SectionPresenter {
    columns: COLUMNS,
    default_sort: SortSpec::col(ColumnId::Size, SortDir::Desc),
    detail,
};
