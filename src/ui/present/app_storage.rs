//! App Storage: one row per app/formula/Homebrew/tool owner, with the
//! exclusive/shared/reach numbers and a detail pane breaking down what the
//! owner actually touches (see `super::attribution_detail`). The three
//! synthetic bucket rows (Baseline/Unattributed/Coverage, `FindingKind::
//! AppStorageBucket`) render dim and sort to the bottom regardless of
//! column — `bucket_aware_name_cell`/`key_name_bucket_last` in
//! `present/mod.rs`.

use ratatui::layout::Constraint;
use ratatui::style::Color;

use crate::model::Severity;

use super::*;

fn kind_cell(f: &Finding, _: &CellCtx) -> CellText {
    if f.kind == FindingKind::OrphanedAppData {
        return match f.severity {
            Severity::Reclaimable => {
                colored("Orphan", theme::severity_color(Severity::Reclaimable))
            }
            _ => dim("Review"),
        };
    }
    match meta_str(f, "owner_kind") {
        Some(k) => plain(k),
        None => plain(""),
    }
}
fn key_kind(f: &Finding) -> SortKey {
    if f.kind == FindingKind::OrphanedAppData {
        return match f.severity {
            Severity::Reclaimable => SortKey::Text("orphan".into()),
            _ => SortKey::Text("review".into()),
        };
    }
    key_meta_text(f, "owner_kind")
}

fn excl_or_orphan_size_cell(f: &Finding, ctx: &CellCtx) -> CellText {
    if f.kind == FindingKind::OrphanedAppData {
        size_cell(f, ctx)
    } else {
        excl_cell(f, ctx)
    }
}
fn key_excl_or_orphan_size(f: &Finding) -> SortKey {
    if f.kind == FindingKind::OrphanedAppData {
        match f.size_bytes {
            Some(b) => SortKey::Bytes(b),
            None => SortKey::None,
        }
    } else {
        key_excl(f)
    }
}

fn detail(f: &Finding, m: &mut MetaView<'_>, ctx: &DetailCtx) -> Vec<Field> {
    if f.kind == FindingKind::OrphanedAppData {
        return orphan_detail(m);
    }
    attribution_detail(f, m, Axis::AppStorage, ctx)
}

fn orphan_detail(m: &mut MetaView<'_>) -> Vec<Field> {
    m.skip("group");
    let mut out = Vec::new();
    out.extend(kv_str(m, "bundle_id", "Bundle ID"));
    out.extend(kv_str(m, "location", "Location"));
    out.extend(kv_str(m, "last_changed", "Last changed"));
    if let Some(may_hold) = m.bool("may_hold_user_data") {
        if may_hold {
            out.push(kv_styled(
                "User data",
                "May hold your only copy",
                Color::Yellow,
            ));
        } else {
            out.push(kv("User data", "Regenerable cache/state"));
        }
    }
    if let Some(reason) = m.str("review_reason") {
        out.push(kv_styled(
            "Review reason",
            reason.to_string(),
            Color::Yellow,
        ));
    }
    if let Some(ext) = m.bytes("externally_linked_bytes") {
        out.push(kv(
            "Hard-linked elsewhere",
            format!("{ext} (excluded from reclaimable bytes)"),
        ));
    }
    out
}

static COLUMNS: &[Column] = &[
    Column::new(
        ColumnId::Name,
        "Owner",
        Constraint::Fill(2),
        bucket_aware_name_cell,
    )
    .primary()
    .sortable(key_name_bucket_last, SortDir::Asc),
    Column::new(
        ColumnId::Classification,
        "Kind",
        Constraint::Length(10),
        kind_cell,
    )
    .sortable(key_kind, SortDir::Asc),
    Column::new(
        ColumnId::Size,
        "Excl",
        Constraint::Length(10),
        excl_or_orphan_size_cell,
    )
    .right()
    .sortable(key_excl_or_orphan_size, SortDir::Desc),
    Column::new(
        ColumnId::Shared,
        "Shared",
        Constraint::Length(10),
        shared_cell,
    )
    .right()
    .sortable(key_shared, SortDir::Desc),
    Column::new(ColumnId::Reach, "Reach", Constraint::Length(10), reach_cell)
        .right()
        .sortable(key_reach, SortDir::Desc),
    Column::new(ColumnId::Path, "Path", Constraint::Fill(3), path_cell)
        .middle()
        .sortable(key_path, SortDir::Asc),
];

pub static PRESENTER: SectionPresenter = SectionPresenter {
    columns: COLUMNS,
    default_sort: SortSpec::col(ColumnId::Size, SortDir::Desc),
    detail,
};
