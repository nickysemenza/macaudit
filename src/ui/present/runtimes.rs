//! Runtimes: language versions per version manager, standalone Bun, Homebrew
//! runtimes, uv-managed Pythons, rustup toolchains, and cross-manager
//! duplicate findings.

use ratatui::layout::Constraint;

use super::*;

fn runtime(f: &Finding, ctx: &CellCtx) -> CellText {
    let mut c = name_cell(f, ctx);
    if let Some(rt) = meta_str(f, "runtime") {
        if meta_str(f, "version").is_some() {
            c.text = rt.to_string();
        }
    }
    c
}

fn version(f: &Finding, _: &CellCtx) -> CellText {
    plain(meta_str(f, "version").unwrap_or(""))
}

fn manager(f: &Finding, _: &CellCtx) -> CellText {
    dim(meta_str(f, "manager").unwrap_or(""))
}

fn default(f: &Finding, _: &CellCtx) -> CellText {
    let active = meta_bool(f, "is_default").unwrap_or(false)
        || meta_bool(f, "is_active").unwrap_or(false)
        || !f.meta_strs("picked_by").is_empty();
    check(active)
}

fn key_runtime(f: &Finding) -> SortKey {
    key_meta_text(f, "runtime")
}
fn key_version(f: &Finding) -> SortKey {
    key_meta_text(f, "version")
}
fn key_manager(f: &Finding) -> SortKey {
    key_meta_text(f, "manager")
}

fn detail(f: &Finding, m: &mut MetaView<'_>, _ctx: &DetailCtx) -> Vec<Field> {
    let mut out = Vec::new();
    out.extend(kv_str(m, "runtime", "Runtime"));
    out.extend(kv_str(m, "version", "Version"));
    out.extend(kv_str(m, "manager", "Manager"));
    out.extend(kv_str(m, "formula", "Formula"));
    out.extend(kv_list(m, "aliases", "Aliases"));
    out.extend(kv_list(m, "picked_by", "Picked by"));
    out.extend(kv_list(m, "pinned_by", "Pinned by"));
    out.extend(kv_list(m, "overridden_by", "Overrides"));
    out.extend(kv_bool(m, "is_default", "Default toolchain"));
    out.extend(kv_bool(m, "is_active", "Active toolchain"));
    if let Some(total) = m.bytes("total_bytes") {
        out.push(kv("Total size", total));
    }
    if let Some(ext) = m.u64("externally_linked_bytes") {
        if ext > 0 {
            out.push(kv_styled(
                "Hard-linked outside",
                format!("{} (excluded from reclaimable bytes)", fmt::bytes(ext)),
                ratatui::style::Color::Yellow,
            ));
        }
    }
    out.extend(kv_str(m, "kept_because", "Kept because"));
    out.extend(kv_list(m, "managers", "Managers present"));
    if let Some(copies) = f.meta.get("copies").and_then(|v| v.as_array()) {
        m.skip("copies");
        if !copies.is_empty() {
            out.push(Field::Blank);
            out.push(Field::Header("Copies"));
            for copy in copies {
                let mgr = copy.get("manager").and_then(|v| v.as_str()).unwrap_or("?");
                let ver = copy.get("version").and_then(|v| v.as_str()).unwrap_or("?");
                let picked: Vec<&str> = copy
                    .get("picked_by")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                let picked_str = if picked.is_empty() {
                    "not picked".to_string()
                } else {
                    format!("picked by {}", picked.join(", "))
                };
                out.push(kv(format!("{mgr} {ver}"), picked_str));
            }
        }
    }
    m.skip("command");
    m.skip("complete");
    m.skip("size_bytes"); // shown as the finding's size
    out
}

static COLUMNS: &[Column] = &[
    Column::new(ColumnId::Runtime, "Runtime", Constraint::Fill(1), runtime)
        .primary()
        .sortable(key_runtime, SortDir::Asc),
    Column::new(
        ColumnId::Version,
        "Version",
        Constraint::Length(14),
        version,
    )
    .sortable(key_version, SortDir::Asc),
    Column::new(
        ColumnId::Manager,
        "Manager",
        Constraint::Length(10),
        manager,
    )
    .sortable(key_manager, SortDir::Asc),
    Column::new(ColumnId::Default, "Default", Constraint::Length(7), default),
    Column::new(ColumnId::Size, "Size", Constraint::Length(10), size_cell)
        .right()
        .sortable(key_size, SortDir::Desc),
];

pub static PRESENTER: SectionPresenter = SectionPresenter {
    columns: COLUMNS,
    default_sort: SortSpec::col(ColumnId::Size, SortDir::Desc),
    detail,
};
