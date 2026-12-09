use gpui::{div, prelude::*, px, relative, AnyElement, Context, SharedString};
use macaudit::attribution::model::{Axis, Footprint};
use macaudit::model::ScannerId;

use crate::app::MacAuditApp;
use crate::fmt;
use crate::squarify::{self, RectF, TreemapInput};
use crate::store::{LensSortCol, SectionStatus, ViewMode};
use crate::theme::Theme;
use crate::views::{badge, card, empty_state, kv_row};

const TREEMAP_W: f32 = 1000.0;
const TREEMAP_H: f32 = 420.0;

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

    let mut items: Vec<&Footprint> = set.footprints.iter().collect();
    items.sort_by(|a, b| {
        let ord = match store.lens_sort {
            LensSortCol::Exclusive => a.exclusive.cmp(&b.exclusive),
            LensSortCol::Reach => a.reach.cmp(&b.reach),
            LensSortCol::Shared => a.shared.cmp(&b.shared),
            LensSortCol::Name => a
                .owner
                .name
                .to_ascii_lowercase()
                .cmp(&b.owner.name.to_ascii_lowercase()),
        };
        if store.lens_sort_asc {
            ord
        } else {
            ord.reverse()
        }
    });

    let mut root = div()
        .size_full()
        .flex()
        .flex_col()
        .bg(theme.bg)
        .overflow_hidden();

    // Header
    root = root.child(
        div()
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
                                format!("{} owners", items.len()),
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
                    )),
            ),
    );

    if items.is_empty() {
        return root
            .child(empty_state(
                format!("No {title} found"),
                "Nothing matched this attribution lens.",
                theme,
            ))
            .into_any_element();
    }

    if store.lens_view == ViewMode::Treemap {
        let inputs: Vec<TreemapInput> = items
            .iter()
            .take(36)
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
                        if *h {
                            this.store.hovered_tile = Some(key_hover.clone());
                        } else if this.store.hovered_tile.as_deref() == Some(key_hover.as_str()) {
                            this.store.hovered_tile = None;
                        }
                        cx.notify();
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
                                        .child(tile.label.clone()),
                                )
                            })
                            .when(show_size, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(txt)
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

    let mut rows = div()
        .id("lens-rows")
        .flex_1()
        .overflow_y_scroll()
        .flex()
        .flex_col();

    for (idx, fp) in items.into_iter().enumerate() {
        let key = fp.owner.key.clone();
        let subtitle = fp
            .owner
            .path
            .as_ref()
            .map(|p| fmt::abbreviate_home(p, store.home()))
            .unwrap_or_default();
        rows = rows.child(
            div()
                .id(SharedString::from(format!("lens-row-{idx}")))
                .px_4()
                .py_2()
                .border_b_1()
                .border_color(theme.border_subtle)
                .hover(|s| s.bg(theme.surface_hover))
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
                        .w(px(8.0))
                        .h(px(8.0))
                        .rounded(px(2.0))
                        .bg(theme.palette(idx)),
                )
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .child(
                            div()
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
                .when(!fp.processes.is_empty() || !fp.ports.is_empty(), |el| {
                    el.child(badge(
                        format!("{} live", fp.processes.len() + fp.ports.len()),
                        theme.ok,
                        theme.ok_bg,
                    ))
                })
                .child(
                    div()
                        .w(px(100.0))
                        .text_right()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text)
                        .child(fmt::bytes(fp.exclusive)),
                )
                .child(
                    div()
                        .w(px(90.0))
                        .text_right()
                        .text_color(theme.text_muted)
                        .child(fmt::bytes(fp.shared)),
                )
                .child(
                    div()
                        .w(px(100.0))
                        .text_right()
                        .text_color(theme.text_muted)
                        .child(fmt::bytes(fp.reach)),
                ),
        );
    }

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

    let mut scroll = div()
        .id("owner-detail-scroll")
        .size_full()
        .overflow_y_scroll()
        .bg(theme.bg)
        .p_5()
        .flex()
        .flex_col()
        .gap_4();

    // Header bar
    let root_path = fp.owner.path.clone();
    scroll = scroll.child(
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
                                    this.store.navigate_explore(p_explore.clone(), true);
                                    cx.notify();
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
    scroll = scroll.child(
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

    // Groups & Entries
    for (g_idx, group) in fp.groups.iter().enumerate() {
        let mut g_card = card(theme).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text)
                        .child(group.kind.label()),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text_muted)
                        .child(fmt::bytes(group.bytes)),
                ),
        );

        for (e_idx, entry) in group.entries.iter().enumerate() {
            let entry_clone = entry.clone();
            let is_sel = store
                .selected_entry
                .as_ref()
                .is_some_and(|s| s.path == entry.path && s.label == entry.label);
            let path_text = fmt::abbreviate_home(&entry.path, store.home());
            g_card = g_card.child(
                div()
                    .id(SharedString::from(format!("fp-entry-{g_idx}-{e_idx}")))
                    .px_2()
                    .py_1()
                    .rounded(px(5.0))
                    .bg(if is_sel {
                        theme.surface_selected
                    } else {
                        gpui::transparent_black()
                    })
                    .hover(|s| if is_sel { s } else { s.bg(theme.surface_hover) })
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
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .child(
                                div()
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
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(theme.text)
                            .child(fmt::bytes(entry.bytes)),
                    ),
            );
        }
        scroll = scroll.child(g_card);
    }

    scroll.into_any_element()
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
