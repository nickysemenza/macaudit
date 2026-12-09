use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use macaudit::attribution::model::Axis;
use macaudit::model::ScannerId;

use crate::app::MacAuditApp;
use crate::fmt;
use crate::store::NavItem;
use crate::theme::Theme;
use crate::views::{badge, card, kv_row, segmented_bar};

pub fn render_overview(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let total_reclaimable = store.total_reclaimable_bytes();
    let categories = store.storage_categories();
    let breakdown = store.reclaimable_breakdown();
    let recs = store.recommendations();

    let mut content = div()
        .id("overview-scroll")
        .size_full()
        .overflow_y_scroll()
        .bg(theme.bg)
        .p_5()
        .flex()
        .flex_col()
        .gap_4();

    // Header row
    content = content.child(
        div()
            .flex()
            .items_end()
            .justify_between()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text)
                            .child("Audit Overview"),
                    )
                    .child(div().text_xs().text_color(theme.text_muted).child(format!(
                        "Whole-scan totals across {} · Root: {}",
                        if store.is_scanning() {
                            "active scan"
                        } else {
                            "completed scan"
                        },
                        fmt::abbreviate_home(&store.selected_root, store.home())
                    ))),
            )
            .child(badge(
                format!("{} reclaimable", fmt::bytes(total_reclaimable)),
                theme.reclaimable,
                theme.reclaimable_bg,
            )),
    );

    // Top row: Disk summary + Reclaimable breakdown side by side
    let mut disk_card = card(theme).flex_1();
    disk_card = disk_card.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text)
                    .child("Startup Disk"),
            )
            .child(
                div()
                    .id("ov-open-health")
                    .text_xs()
                    .text_color(theme.accent)
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.select_nav(NavItem::Section(ScannerId::System), cx);
                    }))
                    .child("Resource Health →"),
            ),
    );
    if let Some(disk) = store.disk_metric() {
        let mut segs: Vec<(String, u64, gpui::Hsla)> = categories
            .iter()
            .take(6)
            .enumerate()
            .map(|(i, c)| (c.name.clone(), c.bytes, theme.palette(i)))
            .collect();
        let cat_sum: u64 = segs.iter().map(|s| s.1).sum();
        if disk.used > cat_sum {
            segs.push(("System & other".into(), disk.used - cat_sum, theme.text_dim));
        }
        disk_card = disk_card
            .child(segmented_bar(
                &segs,
                disk.capacity,
                Some(format!("{} free", fmt::bytes(disk.apfs_free))),
                theme,
            ))
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_2()
                    .pt_1()
                    .child(kv_row("Capacity", fmt::bytes(disk.capacity), theme))
                    .child(kv_row("Used", fmt::bytes(disk.used), theme))
                    .child(kv_row("APFS Free", fmt::bytes(disk.apfs_free), theme))
                    .child(kv_row(
                        "macOS Available",
                        fmt::opt_bytes(disk.macos_available),
                        theme,
                    ))
                    .when_some(disk.purgeable, |el, p| {
                        el.child(kv_row("Purgeable", fmt::bytes(p), theme))
                    })
                    .when_some(disk.tm_snapshots, |el, n| {
                        el.child(kv_row("Local TM snapshots", n.to_string(), theme))
                    }),
            );
    } else {
        disk_card = disk_card.child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child("Waiting for Resource Health metrics..."),
        );
    }

    let mut reclaim_card = card(theme).w(px(340.0));
    reclaim_card = reclaim_card.child(
        div()
            .text_sm()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(theme.text)
            .child("Reclaimable Space"),
    );
    if breakdown.is_empty() {
        reclaim_card = reclaim_card.child(div().text_xs().text_color(theme.text_muted).child(
            if store.is_scanning() {
                "Scanning for reclaimable space..."
            } else {
                "No reclaimable items found."
            },
        ));
    } else {
        let max_b = breakdown[0].1.max(1);
        for (i, (label, bytes)) in breakdown.iter().take(7).enumerate() {
            let frac = (*bytes as f64 / max_b as f64).clamp(0.02, 1.0) as f32;
            reclaim_card = reclaim_card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(kv_row(label.clone(), fmt::bytes(*bytes), theme))
                    .child(
                        div()
                            .w_full()
                            .h(px(5.0))
                            .rounded(px(2.5))
                            .bg(theme.surface_alt)
                            .overflow_hidden()
                            .child(div().h_full().w(gpui::relative(frac)).bg(theme.palette(i))),
                    ),
            );
        }
    }

    content = content.child(
        div()
            .flex()
            .flex_row()
            .gap_4()
            .child(disk_card)
            .child(reclaim_card),
    );

    // Storage categories click-through cards
    if !categories.is_empty() {
        let mut cat_grid = div().flex().flex_wrap().gap_2();
        for (idx, cat) in categories.iter().take(8).enumerate() {
            let sec = cat.section;
            let path = cat.path.clone();
            let rec = cat.reclaimable;
            let swatch = theme.palette(idx);
            cat_grid = cat_grid.child(
                div()
                    .id(SharedString::from(format!("ov-cat-{idx}")))
                    .w(px(190.0))
                    .p_3()
                    .rounded_lg()
                    .bg(theme.surface)
                    .border_1()
                    .border_color(theme.border_subtle)
                    .hover(|s| s.border_color(theme.accent).bg(theme.surface_hover))
                    .cursor_pointer()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(p) = &path {
                            this.store.show_fs_findings_under(p.clone());
                        } else {
                            this.select_nav(NavItem::Section(sec), cx);
                        }
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().w(px(8.0)).h(px(8.0)).rounded(px(2.0)).bg(swatch))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(cat.name.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_base()
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text)
                            .child(fmt::bytes(cat.bytes)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if rec > 0 {
                                theme.reclaimable
                            } else {
                                theme.text_dim
                            })
                            .child(if rec > 0 {
                                format!("{} reclaimable", fmt::bytes(rec))
                            } else {
                                "Inspect findings →".into()
                            }),
                    ),
            );
        }
        content = content.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text)
                        .child("Storage Breakdown"),
                )
                .child(cat_grid),
        );
    }

    // Recommendations list
    let mut rec_card = card(theme);
    rec_card = rec_card.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text)
                    .child("Recommendations"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme.text_muted)
                    .child("Mark safe categories for cleanup, then review before applying."),
            ),
    );
    if recs.is_empty() {
        rec_card = rec_card.child(div().text_xs().text_color(theme.text_muted).child(
            if store.is_scanning() {
                "Analyzing findings for recommendations..."
            } else {
                "Everything looks clean."
            },
        ));
    } else {
        for (idx, rec) in recs.into_iter().enumerate() {
            let sec = rec.section;
            let count = rec.finding_ids.len();
            let bytes = rec.bytes;
            let markable = rec.markable;
            let rec_for_mark = rec.clone();
            rec_card = rec_card.child(
                div()
                    .py_2()
                    .border_t_1()
                    .border_color(theme.border_subtle)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex_1()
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
                                            .text_xs()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(theme.text)
                                            .child(rec.title),
                                    )
                                    .child(badge(
                                        format!("{count} items"),
                                        theme.text_muted,
                                        theme.surface_alt,
                                    ))
                                    .when(bytes > 0, |el| {
                                        el.child(badge(
                                            fmt::bytes(bytes),
                                            if markable {
                                                theme.reclaimable
                                            } else {
                                                theme.attention
                                            },
                                            if markable {
                                                theme.reclaimable_bg
                                            } else {
                                                theme.attention_bg
                                            },
                                        ))
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.text_muted)
                                    .child(rec.detail),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .when(markable, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("rec-mark-{idx}")))
                                        .px_2()
                                        .py_1()
                                        .rounded(px(5.0))
                                        .bg(theme.reclaimable_bg)
                                        .border_1()
                                        .border_color(theme.reclaimable)
                                        .text_xs()
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(theme.reclaimable)
                                        .cursor_pointer()
                                        .hover(|s| s.bg(theme.surface_hover))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.store.mark_recommendation(&rec_for_mark);
                                            cx.notify();
                                        }))
                                        .child("Mark All"),
                                )
                            })
                            .child(
                                div()
                                    .id(SharedString::from(format!("rec-view-{idx}")))
                                    .px_2()
                                    .py_1()
                                    .rounded(px(5.0))
                                    .bg(theme.surface_alt)
                                    .border_1()
                                    .border_color(theme.border)
                                    .text_xs()
                                    .text_color(theme.text)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(theme.surface_hover))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.select_nav(NavItem::Section(sec), cx);
                                    }))
                                    .child("Review →"),
                            ),
                    ),
            );
        }
    }
    content = content.child(rec_card);

    // Bottom row: Largest Projects + Largest App Storage
    let top_projects = store.largest_owners(Axis::Projects, 5);
    let top_apps = store.largest_owners(Axis::AppStorage, 5);
    if !top_projects.is_empty() || !top_apps.is_empty() {
        let mut row = div().flex().flex_row().gap_4();
        row = row.child(owners_summary_card(
            "Largest Projects",
            Axis::Projects,
            &top_projects,
            theme,
            cx,
        ));
        row = row.child(owners_summary_card(
            "Largest App Storage",
            Axis::AppStorage,
            &top_apps,
            theme,
            cx,
        ));
        content = content.child(row);
    }

    content.into_any_element()
}

fn owners_summary_card(
    title: &'static str,
    axis: Axis,
    owners: &[&macaudit::attribution::model::Footprint],
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let mut c = card(theme).flex_1();
    let nav_target = match axis {
        Axis::Projects => NavItem::Projects,
        Axis::AppStorage => NavItem::AppStorage,
    };
    c = c.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text)
                    .child(title),
            )
            .child(
                div()
                    .id(SharedString::from(format!("ov-all-{title}")))
                    .text_xs()
                    .text_color(theme.accent)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_nav(nav_target.clone(), cx);
                    }))
                    .child("See all →"),
            ),
    );
    if owners.is_empty() {
        c = c.child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child("No items yet."),
        );
    } else {
        for (i, fp) in owners.iter().enumerate() {
            let key = fp.owner.key.clone();
            c = c.child(
                div()
                    .id(SharedString::from(format!("ov-own-{title}-{i}")))
                    .px_2()
                    .py_1()
                    .rounded(px(5.0))
                    .hover(|s| s.bg(theme.surface_hover))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_xs()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.store.open_owner(axis, key.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_color(theme.text)
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .child(fp.owner.name.clone()),
                    )
                    .child(
                        div()
                            .text_color(theme.text_muted)
                            .child(format!("{} excl", fmt::bytes(fp.exclusive))),
                    ),
            );
        }
    }
    c.into_any_element()
}
