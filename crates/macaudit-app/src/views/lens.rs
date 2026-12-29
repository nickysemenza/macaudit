use gpui::{div, prelude::*, px, relative, uniform_list, AnyElement, Context, SharedString};
use macaudit::attribution::model::{Axis, Footprint};
use macaudit::model::ScannerId;

use crate::app::MacAuditApp;
use crate::fmt;
use crate::squarify::{self, RectF, TreemapInput};
use crate::store::{LensSortCol, SectionStatus, ViewMode};
use crate::theme::Theme;
use crate::views::section::render_section;
use crate::views::{badge, card, empty_state, kv_row};

const TREEMAP_W: f32 = 1000.0;
const TREEMAP_H: f32 = 420.0;

enum OwnerDetailRow {
    GroupHeader {
        label: &'static str,
        count: usize,
        bytes: u64,
    },
    Entry {
        group_idx: usize,
        entry_idx: usize,
    },
}

pub fn render_lens(
    app: &MacAuditApp,
    axis: Axis,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let scanner = match axis {
        Axis::Projects => ScannerId::Projects,
        Axis::AppStorage => ScannerId::AppStorage,
    };
    let title = match axis {
        Axis::Projects => "Projects",
        Axis::AppStorage => "App Storage",
    };

    if axis == Axis::AppStorage && store.lens_view == ViewMode::Leftovers {
        return render_section(app, ScannerId::AppStorage, theme, cx);
    }

    if let Some(owner) = store.current_owner(axis) {
        return render_owner_detail(app, axis, owner, theme, cx);
    }

    let Some(set) = store.footprints.get(&axis) else {
        let subtitle = match store.status.get(&scanner) {
            Some(SectionStatus::Scanning { msg, .. }) if !msg.is_empty() => msg.clone(),
            Some(SectionStatus::Failed(err)) => err.clone(),
            _ => format!("Attributing {title} storage..."),
        };
        return empty_state(format!("Loading {title}"), subtitle, theme).into_any_element();
    };

    let owner_indices = store.cached_lens_owners(axis);

    let mut root = div()
        .size_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(theme.bg)
        .overflow_hidden();

    // Header
    root = root.child(
        div()
            .flex_shrink_0()
            .px_4()
            .py_3()
            .bg(theme.surface)
            .border_b_1()
            .border_color(theme.border_subtle)
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(theme.text)
                                    .child(title),
                            )
                            .child(badge(
                                format!("{} owners", owner_indices.len()),
                                theme.text_muted,
                                theme.surface_alt,
                            )),
                    )
                    .child(div().text_xs().text_color(theme.text_muted).child({
                        let baseline_total: u64 = set.baseline.iter().map(|e| e.bytes).sum();
                        let unattributed_total: u64 =
                            set.unattributed.iter().map(|e| e.bytes).sum();
                        format!(
                            "Attributed: {} · Baseline: {} · Unattributed: {}",
                            fmt::bytes(set.attributed_total),
                            fmt::bytes(baseline_total),
                            fmt::bytes(unattributed_total)
                        )
                    })),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(mode_pill(
                        "lens-table",
                        "Table",
                        store.lens_view == ViewMode::Table,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.lens_view = ViewMode::Table;
                            cx.notify();
                        }),
                    ))
                    .child(mode_pill(
                        "lens-treemap",
                        "Treemap",
                        store.lens_view == ViewMode::Treemap,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.lens_view = ViewMode::Treemap;
                            cx.notify();
                        }),
                    ))
                    .when(axis == Axis::AppStorage, |el| {
                        el.child(mode_pill(
                            "lens-leftovers",
                            "Leftovers",
                            false,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.store.lens_view = ViewMode::Leftovers;
                                cx.notify();
                            }),
                        ))
                    }),
            ),
    );

    if owner_indices.is_empty() {
        return root
            .child(empty_state(
                format!("No {title} found"),
                "Nothing matched this attribution lens.",
                theme,
            ))
            .into_any_element();
    }

    if store.lens_view == ViewMode::Treemap {
        let inputs: Vec<TreemapInput> = owner_indices
            .iter()
            .take(36)
            .filter_map(|&idx| set.footprints.get(idx))
            .enumerate()
            .map(|(i, fp)| TreemapInput {
                id: fp.owner.key.clone(),
                label: fp.owner.name.clone(),
                value: fp.exclusive.max(fp.reach),
                color_index: i,
                is_residual: false,
            })
            .collect();
        let tiles = squarify::layout(&inputs, RectF::new(0.0, 0.0, TREEMAP_W, TREEMAP_H));
        let mut canvas = div()
            .relative()
            .flex_1()
            .m_4()
            .rounded_lg()
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border_subtle)
            .overflow_hidden();

        for (idx, tile) in tiles.into_iter().enumerate() {
            let is_hovered = store.hovered_tile.as_deref() == Some(tile.id.as_str());
            let fill = theme.treemap_fill(tile.color_index, false, is_hovered);
            let show_title = tile.rect.w >= 64.0 && tile.rect.h >= 24.0;
            let show_size = tile.rect.w >= 64.0 && tile.rect.h >= 44.0;
            let key_hover = tile.id.clone();
            let key_click = tile.id.clone();
            let txt: gpui::Hsla = if theme.is_dark {
                gpui::rgb(0xf8fafc).into()
            } else {
                gpui::rgb(0x0f172a).into()
            };
            canvas = canvas.child(
                div()
                    .id(SharedString::from(format!("lens-tm-{idx}")))
                    .absolute()
                    .left(relative(tile.rect.x / TREEMAP_W))
                    .top(relative(tile.rect.y / TREEMAP_H))
                    .w(relative(tile.rect.w / TREEMAP_W))
                    .h(relative(tile.rect.h / TREEMAP_H))
                    .p(px(2.0))
                    .cursor_pointer()
                    .on_hover(cx.listener(move |this, h: &bool, _, cx| {
                        let changed = if *h {
                            if this.store.hovered_tile.as_deref() != Some(key_hover.as_str()) {
                                this.store.hovered_tile = Some(key_hover.clone());
                                true
                            } else {
                                false
                            }
                        } else if this.store.hovered_tile.as_deref() == Some(key_hover.as_str()) {
                            this.store.hovered_tile = None;
                            true
                        } else {
                            false
                        };
                        if changed {
                            cx.notify();
                        }
                    }))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.store.open_owner(axis, key_click.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .size_full()
                            .rounded(px(5.0))
                            .bg(fill)
                            .border_1()
                            .border_color(if is_hovered { theme.accent } else { theme.bg })
                            .px(px(6.0))
                            .py(px(4.0))
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .justify_between()
                            .when(show_title, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(txt)
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .child(tile.label.clone()),
                                )
                            })
                            .when(show_size, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(txt)
                                        .whitespace_nowrap()
                                        .child(fmt::bytes(tile.value)),
                                )
                            }),
                    ),
            );
        }
        return root.child(canvas).into_any_element();
    }

    // Table header
    let header = div()
        .flex_shrink_0()
        .px_4()
        .py_2()
        .bg(theme.surface_alt)
        .border_b_1()
        .border_color(theme.border_subtle)
        .flex()
        .items_center()
        .gap_3()
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .child(lens_sort_hdr(
            "ls-name",
            "Owner",
            LensSortCol::Name,
            store.lens_sort,
            store.lens_sort_asc,
            theme,
            cx,
        ))
        .child(div().flex_1())
        .child(div().w(px(100.0)).flex().justify_end().child(lens_sort_hdr(
            "ls-excl",
            "Exclusive",
            LensSortCol::Exclusive,
            store.lens_sort,
            store.lens_sort_asc,
            theme,
            cx,
        )))
        .child(div().w(px(90.0)).flex().justify_end().child(lens_sort_hdr(
            "ls-shared",
            "Shared",
            LensSortCol::Shared,
            store.lens_sort,
            store.lens_sort_asc,
            theme,
            cx,
        )))
        .child(div().w(px(100.0)).flex().justify_end().child(lens_sort_hdr(
            "ls-reach",
            "Reach",
            LensSortCol::Reach,
            store.lens_sort,
            store.lens_sort_asc,
            theme,
            cx,
        )));

    let row_count = owner_indices.len();
    let theme = *theme;

    let rows = uniform_list(
        SharedString::from(format!("lens-rows-{axis:?}")),
        row_count,
        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
            let app: &MacAuditApp = this;
            let set = app.store.footprints.get(&axis);
            let home = app.store.home();
            let mut items = Vec::with_capacity(range.len());

            for ix in range {
                let Some(fp) = owner_indices
                    .get(ix)
                    .and_then(|&fp_idx| set.and_then(|s| s.footprints.get(fp_idx)))
                else {
                    items.push(div().w_full().h(px(46.0)).into_any_element());
                    continue;
                };
                let key = fp.owner.key.clone();
                let subtitle = fp
                    .owner
                    .path
                    .as_ref()
                    .map(|p| fmt::abbreviate_home(p, home))
                    .unwrap_or_default();
                let live_count = fp.processes.len() + fp.ports.len();

                items.push(
                    div()
                        .id(SharedString::from(format!("lens-row-{ix}")))
                        .w_full()
                        .h(px(46.0))
                        .px_4()
                        .overflow_hidden()
                        .border_b_1()
                        .border_color(theme.border_subtle)
                        .hover(move |s| s.bg(theme.surface_hover))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .gap_3()
                        .text_xs()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.store.open_owner(axis, key.clone());
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(8.0))
                                .h(px(8.0))
                                .rounded(px(2.0))
                                .bg(theme.palette(ix)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .justify_center()
                                .gap(px(1.0))
                                .child(
                                    div()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(theme.text)
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .child(fp.owner.name.clone()),
                                )
                                .when(!subtitle.is_empty(), |el| {
                                    el.child(
                                        div()
                                            .text_color(theme.text_dim)
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .child(subtitle),
                                    )
                                }),
                        )
                        .when(live_count > 0, |el| {
                            el.child(div().flex_shrink_0().child(badge(
                                format!("{live_count} live"),
                                theme.ok,
                                theme.ok_bg,
                            )))
                        })
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(100.0))
                                .text_right()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text)
                                .child(fmt::bytes(fp.exclusive)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(90.0))
                                .text_right()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_color(theme.text_muted)
                                .child(fmt::bytes(fp.shared)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(100.0))
                                .text_right()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_color(theme.text_muted)
                                .child(fmt::bytes(fp.reach)),
                        )
                        .into_any_element(),
                );
            }

            items
        }),
    )
    .flex_1()
    .w_full();

    root.child(header).child(rows).into_any_element()
}

fn render_owner_detail(
    app: &MacAuditApp,
    axis: Axis,
    fp: &Footprint,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let back_label = match axis {
        Axis::Projects => "← All Projects",
        Axis::AppStorage => "← All App Storage",
    };

    let mut root = div()
        .size_full()
        .min_h_0()
        .bg(theme.bg)
        .flex()
        .flex_col()
        .overflow_hidden();

    // Non-scrolling top section: header + summary metrics + worktrees + live processes/ports
    let mut top = div()
        .flex_shrink_0()
        .px_5()
        .pt_5()
        .pb_3()
        .flex()
        .flex_col()
        .gap_3();

    // Header bar
    let root_path = fp.owner.path.clone();
    top = top.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .id("owner-back")
                            .px_2()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(theme.surface)
                            .border_1()
                            .border_color(theme.border)
                            .text_xs()
                            .text_color(theme.text)
                            .cursor_pointer()
                            .hover(|s| s.bg(theme.surface_hover))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store.close_owner(axis);
                                cx.notify();
                            }))
                            .child(back_label),
                    )
                    .child(
                        div()
                            .text_lg()
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text)
                            .child(fp.owner.name.clone()),
                    ),
            )
            .when_some(root_path, |el, p| {
                let p_reveal = p.clone();
                let p_explore = p;
                el.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .id("owner-explore-root")
                                .px_2()
                                .py_1()
                                .rounded(px(5.0))
                                .bg(theme.surface)
                                .border_1()
                                .border_color(theme.border)
                                .text_xs()
                                .text_color(theme.accent)
                                .cursor_pointer()
                                .hover(|s| s.bg(theme.surface_hover))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.navigate_explore(p_explore.clone(), true, cx);
                                }))
                                .child("Explore"),
                        )
                        .child(
                            div()
                                .id("owner-reveal-root")
                                .px_2()
                                .py_1()
                                .rounded(px(5.0))
                                .bg(theme.surface)
                                .border_1()
                                .border_color(theme.border)
                                .text_xs()
                                .text_color(theme.text)
                                .cursor_pointer()
                                .hover(|s| s.bg(theme.surface_hover))
                                .on_click(move |_, _, _| fmt::reveal_in_finder(&p_reveal))
                                .child("Reveal in Finder"),
                        ),
                )
            }),
    );

    // Summary metrics card
    top = top.child(
        card(theme)
            .child(
                div()
                    .grid()
                    .grid_cols(4)
                    .gap_3()
                    .child(kv_row("Exclusive", fmt::bytes(fp.exclusive), theme))
                    .child(kv_row("Shared", fmt::bytes(fp.shared), theme))
                    .child(kv_row("Reach", fmt::bytes(fp.reach), theme))
                    .child(kv_row("Baseline share", fmt::bytes(fp.baseline_share), theme)),
            )
            .when(fp.clone_note, |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(theme.attention)
                        .child("Includes APFS copy-on-write clones; deleting one copy may not free all apparent bytes."),
                )
            }),
    );

    // Linked worktrees strip (if any)
    if !fp.worktrees.is_empty() {
        let mut wt_list = div().flex().flex_wrap().items_center().gap_2();
        for (w_idx, wt) in fp.worktrees.iter().take(8).enumerate() {
            let disp = fmt::abbreviate_home(wt, store.home());
            let p_explore = wt.clone();
            wt_list = wt_list.child(
                div()
                    .id(SharedString::from(format!("owner-wt-{w_idx}")))
                    .px_2()
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .bg(theme.surface_alt)
                    .border_1()
                    .border_color(theme.border_subtle)
                    .text_xs()
                    .text_color(theme.text)
                    .cursor_pointer()
                    .hover(|s| s.bg(theme.surface_hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.navigate_explore(p_explore.clone(), true, cx);
                    }))
                    .child(disp),
            );
        }
        if fp.worktrees.len() > 8 {
            wt_list = wt_list.child(badge(
                format!("+{} more", fp.worktrees.len() - 8),
                theme.text_muted,
                theme.surface_alt,
            ));
        }
        top = top.child(
            div()
                .px_4()
                .py_2()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text_muted)
                        .child("Worktrees")
                        .child(badge(
                            fp.worktrees.len().to_string(),
                            theme.text_muted,
                            theme.surface_alt,
                        )),
                )
                .child(wt_list),
        );
    }

    // Live processes & ports strip (if any)
    if !fp.processes.is_empty() || !fp.ports.is_empty() {
        let mut live_row = div().flex().flex_wrap().items_center().gap_2();
        for proc_info in fp.processes.iter().take(6) {
            live_row = live_row.child(badge(
                format!("{} ({})", proc_info.name, proc_info.pid),
                theme.ok,
                theme.ok_bg,
            ));
        }
        if fp.processes.len() > 6 {
            live_row = live_row.child(badge(
                format!("+{} procs", fp.processes.len() - 6),
                theme.text_muted,
                theme.surface_alt,
            ));
        }
        for port in fp.ports.iter().take(8) {
            live_row = live_row.child(badge(format!(":{port}"), theme.accent, theme.accent_bg));
        }
        top = top.child(
            div()
                .px_4()
                .py_2()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .flex_shrink_0()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text_muted)
                        .child("Live"),
                )
                .child(live_row),
        );
    }

    root = root.child(top);

    // Flatten groups + entries into uniform-height rows for virtualization
    let mut detail_rows: Vec<OwnerDetailRow> = Vec::new();
    for (g_idx, group) in fp.groups.iter().enumerate() {
        detail_rows.push(OwnerDetailRow::GroupHeader {
            label: group.kind.label(),
            count: group.entries.len(),
            bytes: group.bytes,
        });
        for e_idx in 0..group.entries.len() {
            detail_rows.push(OwnerDetailRow::Entry {
                group_idx: g_idx,
                entry_idx: e_idx,
            });
        }
    }

    let entries_frame = if detail_rows.is_empty() {
        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .px_5()
            .pb_5()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(empty_state(
                "No attributed entries",
                "This owner has no individual filesystem entries.",
                theme,
            ))
    } else {
        let row_count = detail_rows.len();
        let theme = *theme;
        let list = uniform_list(
            SharedString::from(format!("lens-owner-entries:{axis:?}:{}", fp.owner.key)),
            row_count,
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let app: &MacAuditApp = this;
                let owner = app.store.current_owner(axis);
                let home = app.store.home();
                let selected_entry = app.store.selected_entry.as_ref();
                let mut items = Vec::with_capacity(range.len());

                for ix in range {
                    let Some(row) = detail_rows.get(ix) else {
                        items.push(div().w_full().h(px(40.0)).into_any_element());
                        continue;
                    };
                    match row {
                        OwnerDetailRow::GroupHeader {
                            label,
                            count,
                            bytes,
                        } => {
                            let label = *label;
                            let count = *count;
                            let bytes = *bytes;
                            items.push(
                                div()
                                    .id(SharedString::from(format!("fp-grp-{ix}")))
                                    .w_full()
                                    .h(px(40.0))
                                    .px_4()
                                    .overflow_hidden()
                                    .bg(theme.surface_alt)
                                    .border_b_1()
                                    .border_color(theme.border_subtle)
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .text_xs()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(theme.text)
                                                    .whitespace_nowrap()
                                                    .child(label),
                                            )
                                            .child(
                                                div()
                                                    .text_color(theme.text_dim)
                                                    .whitespace_nowrap()
                                                    .child(format!("({count})")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(theme.text_muted)
                                            .child(fmt::bytes(bytes)),
                                    )
                                    .into_any_element(),
                            );
                        }
                        OwnerDetailRow::Entry {
                            group_idx,
                            entry_idx,
                        } => {
                            let Some(entry) = owner
                                .and_then(|fp| fp.groups.get(*group_idx))
                                .and_then(|g| g.entries.get(*entry_idx))
                            else {
                                items.push(div().w_full().h(px(40.0)).into_any_element());
                                continue;
                            };
                            let entry_clone = entry.clone();
                            let is_sel = selected_entry
                                .is_some_and(|s| s.path == entry.path && s.label == entry.label);
                            let path_text = fmt::abbreviate_home(&entry.path, home);
                            items.push(
                                div()
                                    .id(SharedString::from(format!("fp-entry-{ix}")))
                                    .w_full()
                                    .h(px(40.0))
                                    .px_4()
                                    .overflow_hidden()
                                    .border_b_1()
                                    .border_color(theme.border_subtle)
                                    .bg(if is_sel {
                                        theme.surface_selected
                                    } else {
                                        gpui::transparent_black()
                                    })
                                    .hover(
                                        move |s| {
                                            if is_sel {
                                                s
                                            } else {
                                                s.bg(theme.surface_hover)
                                            }
                                        },
                                    )
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .text_xs()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.selected_entry = Some(entry_clone.clone());
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .flex()
                                            .flex_col()
                                            .justify_center()
                                            .gap(px(1.0))
                                            .child(
                                                div()
                                                    .overflow_hidden()
                                                    .whitespace_nowrap()
                                                    .text_color(theme.text)
                                                    .font_weight(gpui::FontWeight::MEDIUM)
                                                    .child(entry.label.clone()),
                                            )
                                            .child(
                                                div()
                                                    .text_color(theme.text_dim)
                                                    .overflow_hidden()
                                                    .whitespace_nowrap()
                                                    .child(path_text),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(theme.text)
                                            .child(fmt::bytes(entry.bytes)),
                                    )
                                    .into_any_element(),
                            );
                        }
                    }
                }

                items
            }),
        )
        .flex_1()
        .w_full();

        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .px_5()
            .pb_5()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .rounded_lg()
                    .bg(theme.surface)
                    .border_1()
                    .border_color(theme.border_subtle)
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .child(list),
            )
    };

    root.child(entries_frame).into_any_element()
}

fn mode_pill(
    id: &'static str,
    label: &'static str,
    active: bool,
    theme: &Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .px_2()
        .py_1()
        .rounded(px(5.0))
        .bg(if active {
            theme.accent_bg
        } else {
            theme.surface_alt
        })
        .border_1()
        .border_color(if active { theme.accent } else { theme.border })
        .text_xs()
        .text_color(if active {
            theme.accent
        } else {
            theme.text_muted
        })
        .cursor_pointer()
        .on_click(on_click)
        .child(label)
        .into_any_element()
}

fn lens_sort_hdr(
    id: &'static str,
    label: &'static str,
    col: LensSortCol,
    curr: LensSortCol,
    asc: bool,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let text = if curr == col {
        format!("{label} {}", if asc { "↑" } else { "↓" })
    } else {
        label.to_string()
    };
    div()
        .id(id)
        .cursor_pointer()
        .text_color(if curr == col {
            theme.text
        } else {
            theme.text_muted
        })
        .on_click(cx.listener(move |this, _, _, cx| {
            if this.store.lens_sort == col {
                this.store.lens_sort_asc = !this.store.lens_sort_asc;
            } else {
                this.store.lens_sort = col;
                this.store.lens_sort_asc = col == LensSortCol::Name;
            }
            cx.notify();
        }))
        .child(text)
        .into_any_element()
}
