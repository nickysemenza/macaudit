use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, SharedString};
use macaudit::brewgraph::Direction as BrewDirection;
use macaudit::model::{Finding, FindingKind, ScannerId, Severity};
use macaudit::registry::{self, ViewKind};

use crate::app::MacAuditApp;
use crate::fmt;
use crate::store::{BrewDepRow, BrewViewMode, SectionListRow, SectionStatus, SortCol};
use crate::theme::Theme;
use crate::views::{badge, card, empty_state, kv_row, metric_bar, severity_badge};

pub fn render_section(
    app: &MacAuditApp,
    section: ScannerId,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    if section == ScannerId::System {
        return render_resource_health(app, theme, cx);
    }
    if section == ScannerId::Brew && app.store.brew_view == BrewViewMode::Deps {
        return render_brew_deps(app, theme, cx);
    }

    let store = &app.store;
    let meta = registry::section(section);
    let status = store.status.get(&section);
    let visible_ids = store.cached_section_ids(section);
    let leftovers = section == ScannerId::AppStorage;
    let total_in_section = if leftovers {
        store.leftover_count()
    } else {
        store.section_count(section)
    };
    let reclaimable = store.section_reclaimable_bytes(section);

    let mut root = div()
        .size_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(theme.bg)
        .overflow_hidden();

    // Section header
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
            .gap_3()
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
                            .child(if leftovers {
                                "App Storage leftovers"
                            } else {
                                meta.title
                            }),
                    )
                    .child(badge(
                        if visible_ids.len() == total_in_section {
                            format!("{total_in_section} items")
                        } else {
                            format!("{} of {total_in_section}", visible_ids.len())
                        },
                        theme.text_muted,
                        theme.surface_alt,
                    ))
                    .when(reclaimable > 0, |el| {
                        el.child(badge(
                            format!("{} reclaimable", fmt::bytes(reclaimable)),
                            theme.reclaimable,
                            theme.reclaimable_bg,
                        ))
                    })
                    .when_some(status_badge_text(status), |el, txt| {
                        el.child(badge(txt, theme.accent, theme.accent_bg))
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .when(leftovers, |el| {
                        el.child(toggle_btn(
                            "leftovers-back",
                            "All App Storage",
                            false,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.store.app_storage_leftovers = false;
                                cx.notify();
                            }),
                        ))
                    })
                    .when(section == ScannerId::Brew, |el| {
                        el.child(toggle_btn(
                            "brew-mode-list",
                            "List",
                            store.brew_view == BrewViewMode::List,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.store.brew_view = BrewViewMode::List;
                                cx.notify();
                            }),
                        ))
                        .child(toggle_btn(
                            "brew-mode-deps",
                            "Dependencies",
                            store.brew_view == BrewViewMode::Deps,
                            theme,
                            cx.listener(|this, _, _, cx| {
                                this.store.brew_view = BrewViewMode::Deps;
                                cx.notify();
                            }),
                        ))
                    })
                    .child(
                        div()
                            .id("rescan-section-btn")
                            .px_2()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(theme.surface_alt)
                            .border_1()
                            .border_color(theme.border)
                            .text_xs()
                            .text_color(if store.can_refresh() {
                                theme.text
                            } else {
                                theme.text_dim
                            })
                            .when(store.can_refresh(), |el| {
                                el.cursor_pointer()
                                    .hover(|s| s.bg(theme.surface_hover))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.rescan_section(section);
                                        cx.notify();
                                    }))
                            })
                            .child("Rescan Section"),
                    ),
            ),
    );

    // Location filter banner (when clicked from Overview Storage Breakdown)
    if section == ScannerId::Fs && !store.location_filter.is_empty() {
        let loc_str = store
            .location_filter
            .iter()
            .map(|loc| fmt::abbreviate_home(loc, store.home()))
            .collect::<Vec<_>>()
            .join(", ");
        root = root.child(
            div()
                .flex_shrink_0()
                .px_4()
                .py_2()
                .bg(theme.accent_bg)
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
                        .whitespace_nowrap()
                        .text_color(theme.text)
                        .child(format!("Filtered to location: {loc_str}")),
                )
                .child(
                    div()
                        .id("clear-loc-filter")
                        .flex_shrink_0()
                        .px_2()
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(theme.surface)
                        .text_color(theme.text)
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.location_filter.clear();
                            cx.notify();
                        }))
                        .child("Clear filter"),
                ),
        );
    }

    if visible_ids.is_empty() {
        let subtitle = match status {
            Some(SectionStatus::Scanning { msg, .. }) => {
                if msg.is_empty() {
                    format!("Scanning {}...", meta.title)
                } else {
                    msg.clone()
                }
            }
            Some(SectionStatus::Failed(err)) => err.clone(),
            _ if !store.section_search.trim().is_empty() => {
                format!("No items match \"{}\".", store.section_search)
            }
            _ => format!("No findings in {}.", meta.title),
        };
        return root
            .child(empty_state(meta.title, subtitle, theme))
            .into_any_element();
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
        .child(div().w(px(22.0)))
        .child(sort_hdr(
            "sec-sort-name",
            "Item",
            SortCol::Name,
            store.section_sort,
            store.section_sort_asc,
            theme,
            cx,
        ))
        .child(div().flex_1())
        .child(div().w(px(90.0)).flex().justify_end().child(sort_hdr(
            "sec-sort-sev",
            "Severity",
            SortCol::Severity,
            store.section_sort,
            store.section_sort_asc,
            theme,
            cx,
        )))
        .child(div().w(px(80.0)).flex().justify_end().child(sort_hdr(
            "sec-sort-age",
            "Last Used",
            SortCol::LastUsed,
            store.section_sort,
            store.section_sort_asc,
            theme,
            cx,
        )))
        .child(div().w(px(90.0)).flex().justify_end().child(sort_hdr(
            "sec-sort-size",
            "Size",
            SortCol::Size,
            store.section_sort,
            store.section_sort_asc,
            theme,
            cx,
        )));

    let grouped = meta.view == ViewKind::Tree
        || matches!(
            section,
            ScannerId::Fs | ScannerId::Docker | ScannerId::Runtimes
        );
    let rows = store.cached_section_rows(section, grouped);
    let row_count = rows.len();
    let theme = *theme;

    let list = uniform_list(
        SharedString::from(format!("section-list-{}", section.slug())),
        row_count,
        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
            let app: &MacAuditApp = this;
            let map = app.store.findings.get(&section);
            let mut items = Vec::with_capacity(range.len());
            for ix in range {
                let Some(row) = rows.get(ix) else {
                    items.push(div().w_full().h(px(40.0)).into_any_element());
                    continue;
                };
                match row {
                    SectionListRow::GroupHeader {
                        name,
                        collapse_key,
                        count,
                        bytes,
                        collapsed,
                    } => {
                        let ck_click = collapse_key.clone();
                        let name = name.clone();
                        let count = *count;
                        let bytes = *bytes;
                        let collapsed = *collapsed;
                        items.push(
                            div()
                                .id(SharedString::from(format!("sec-grp-{ix}")))
                                .w_full()
                                .h(px(40.0))
                                .px_4()
                                .overflow_hidden()
                                .bg(theme.surface_alt)
                                .border_b_1()
                                .border_color(theme.border_subtle)
                                .cursor_pointer()
                                .hover(move |s| s.bg(theme.surface_hover))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .text_xs()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if !this.store.collapsed_groups.remove(&ck_click) {
                                        this.store.collapsed_groups.insert(ck_click.clone());
                                    }
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(theme.text)
                                        .child(div().flex_shrink_0().child(if collapsed {
                                            "▸"
                                        } else {
                                            "▾"
                                        }))
                                        .child(
                                            div().overflow_hidden().whitespace_nowrap().child(name),
                                        )
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .text_color(theme.text_dim)
                                                .font_weight(gpui::FontWeight::NORMAL)
                                                .whitespace_nowrap()
                                                .child(format!("({count})")),
                                        ),
                                )
                                .when(bytes > 0, |el| {
                                    el.child(
                                        div()
                                            .flex_shrink_0()
                                            .text_color(theme.text_muted)
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .whitespace_nowrap()
                                            .child(fmt::bytes(bytes)),
                                    )
                                })
                                .into_any_element(),
                        );
                    }
                    SectionListRow::Finding(fid) => {
                        if let Some(f) = map.and_then(|m| m.get(fid)) {
                            items.push(finding_row(app, f, &theme, cx));
                        } else {
                            items.push(div().w_full().h(px(40.0)).into_any_element());
                        }
                    }
                }
            }
            items
        }),
    )
    .flex_1()
    .w_full();

    root.child(header).child(list).into_any_element()
}

fn finding_row(
    app: &MacAuditApp,
    f: &Finding,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let id = f.id;
    let selected = store.selected_finding == Some(id);
    let marked = store.marked.contains(&id);
    let has_remedy = f.kind != FindingKind::RuntimeVersion && !f.remedies.is_empty();
    let theme = *theme;

    div()
        .id(SharedString::from(format!("f-row-{:x}", id.0)))
        .w_full()
        .h(px(40.0))
        .px_4()
        .overflow_hidden()
        .border_b_1()
        .border_color(theme.border_subtle)
        .bg(if selected {
            theme.surface_selected
        } else {
            gpui::transparent_black()
        })
        .hover(move |s| {
            if selected {
                s
            } else {
                s.bg(theme.surface_hover)
            }
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .gap_3()
        .text_xs()
        .on_click(cx.listener(move |this, _, _, cx| {
            this.store.selected_finding = Some(id);
            cx.notify();
        }))
        // Mark checkbox
        .child(
            div()
                .id(SharedString::from(format!("f-chk-{:x}", id.0)))
                .flex_shrink_0()
                .w(px(16.0))
                .h(px(16.0))
                .rounded(px(4.0))
                .border_1()
                .border_color(if marked {
                    theme.reclaimable
                } else if has_remedy {
                    theme.border
                } else {
                    theme.border_subtle
                })
                .bg(if marked {
                    theme.reclaimable
                } else {
                    gpui::transparent_black()
                })
                .flex()
                .items_center()
                .justify_center()
                .text_color(gpui::rgb(0x111111))
                .font_weight(gpui::FontWeight::BOLD)
                .when(has_remedy, |el| {
                    el.cursor_pointer()
                        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.store.toggle_mark(id);
                            cx.notify();
                        }))
                })
                .child(if marked { "✓" } else { "" }),
        )
        // Title + detail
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
                        .text_color(theme.text)
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(f.title.clone()),
                )
                .when(!f.detail.is_empty(), |el| {
                    el.child(
                        div()
                            .text_color(theme.text_dim)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(f.detail.clone()),
                    )
                }),
        )
        // Severity
        .child(
            div()
                .w(px(90.0))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .child(severity_badge(f.severity, &theme)),
        )
        // Last used
        .child(
            div()
                .w(px(80.0))
                .flex_shrink_0()
                .text_right()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_color(theme.text_dim)
                .child(fmt::age(f.last_used)),
        )
        // Size
        .child(
            div()
                .w(px(90.0))
                .flex_shrink_0()
                .text_right()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(if f.severity == Severity::Reclaimable {
                    theme.reclaimable
                } else {
                    theme.text
                })
                .child(fmt::opt_bytes(f.size_bytes)),
        )
        .into_any_element()
}

fn render_brew_deps(app: &MacAuditApp, theme: &Theme, cx: &mut Context<MacAuditApp>) -> AnyElement {
    let store = &app.store;
    let dir = store.brew_dir;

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
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_base()
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text)
                            .child("Homebrew Dependencies"),
                    )
                    .child(toggle_btn(
                        "brew-dir-needs",
                        "Needs (deps)",
                        dir == BrewDirection::Forward,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.brew_dir = BrewDirection::Forward;
                            cx.notify();
                        }),
                    ))
                    .child(toggle_btn(
                        "brew-dir-needed",
                        "Needed by (reverse)",
                        dir == BrewDirection::Reverse,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.brew_dir = BrewDirection::Reverse;
                            cx.notify();
                        }),
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(toggle_btn(
                        "brew-mode-list-2",
                        "List",
                        false,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.brew_view = BrewViewMode::List;
                            cx.notify();
                        }),
                    ))
                    .child(toggle_btn(
                        "brew-mode-deps-2",
                        "Dependencies",
                        true,
                        theme,
                        cx.listener(|_, _, _, _| {}),
                    )),
            ),
    );

    if store.brew_graph.is_empty() {
        return root
            .child(empty_state(
                "No Homebrew dependency graph",
                "Waiting for Homebrew findings or no formulae installed.",
                theme,
            ))
            .into_any_element();
    }

    let dep_rows = store.cached_brew_dep_rows();
    if dep_rows.is_empty() {
        let subtitle = if !store.section_search.trim().is_empty() {
            format!("No formulae match \"{}\".", store.section_search)
        } else {
            "No Homebrew packages found.".into()
        };
        return root
            .child(empty_state("No matching formulae", subtitle, theme))
            .into_any_element();
    }

    let row_count = dep_rows.len();
    let theme = *theme;

    let list = uniform_list(
        "brew-deps-list",
        row_count,
        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
            let app: &MacAuditApp = this;
            let dir = app.store.brew_dir;
            let selected_finding = app.store.selected_finding;
            let mut items = Vec::with_capacity(range.len());
            for ix in range {
                let Some(row) = dep_rows.get(ix) else {
                    items.push(div().w_full().h(px(34.0)).into_any_element());
                    continue;
                };
                match row {
                    BrewDepRow::Node {
                        node_id,
                        name,
                        explicit,
                        edge_count,
                        orphan_count,
                        size_bytes,
                        expanded,
                        finding_id,
                    } => {
                        let fid = *finding_id;
                        let selected = fid.is_some() && selected_finding == fid;
                        let id_toggle = node_id.clone();
                        let name = name.clone();
                        let explicit = *explicit;
                        let edge_count = *edge_count;
                        let orphan_count = *orphan_count;
                        let size_bytes = *size_bytes;
                        let expanded = *expanded;
                        items.push(
                            div()
                                .id(SharedString::from(format!("brew-dep-row-{ix}")))
                                .w_full()
                                .h(px(34.0))
                                .px_4()
                                .overflow_hidden()
                                .border_b_1()
                                .border_color(theme.border_subtle)
                                .bg(if selected {
                                    theme.surface_selected
                                } else {
                                    gpui::transparent_black()
                                })
                                .hover(move |s| {
                                    if selected {
                                        s
                                    } else {
                                        s.bg(theme.surface_hover)
                                    }
                                })
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .text_xs()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(id) = fid {
                                        this.store.selected_finding = Some(id);
                                    }
                                    if !this.store.brew_expanded.remove(&id_toggle) {
                                        this.store.brew_expanded.insert(id_toggle.clone());
                                    }
                                    cx.notify();
                                }))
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
                                                .w(px(14.0))
                                                .flex_shrink_0()
                                                .text_color(theme.text_dim)
                                                .child(if edge_count == 0 {
                                                    "·"
                                                } else if expanded {
                                                    "▾"
                                                } else {
                                                    "▸"
                                                }),
                                        )
                                        .child(
                                            div()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(theme.text)
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .child(name),
                                        )
                                        .when(explicit, |el| {
                                            el.child(div().flex_shrink_0().child(badge(
                                                "explicit",
                                                theme.accent,
                                                theme.accent_bg,
                                            )))
                                        })
                                        .when(edge_count > 0, |el| {
                                            el.child(div().flex_shrink_0().child(badge(
                                                format!(
                                                    "{} {}",
                                                    edge_count,
                                                    if dir == BrewDirection::Forward {
                                                        "deps"
                                                    } else {
                                                        "rdeps"
                                                    }
                                                ),
                                                theme.text_muted,
                                                theme.surface_alt,
                                            )))
                                        })
                                        .when(orphan_count > 0, |el| {
                                            el.child(div().flex_shrink_0().child(badge(
                                                format!("orphans +{orphan_count}"),
                                                theme.reclaimable,
                                                theme.reclaimable_bg,
                                            )))
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .text_color(theme.text_muted)
                                        .child(fmt::opt_bytes(size_bytes)),
                                )
                                .into_any_element(),
                        );
                    }
                    BrewDepRow::Edge {
                        label,
                        size_bytes,
                        finding_id,
                    } => {
                        let edge_fid = *finding_id;
                        let selected = edge_fid.is_some() && selected_finding == edge_fid;
                        let label = label.clone();
                        let size_bytes = *size_bytes;
                        items.push(
                            div()
                                .id(SharedString::from(format!("brew-dep-row-{ix}")))
                                .w_full()
                                .h(px(34.0))
                                .pl(px(42.0))
                                .pr_4()
                                .overflow_hidden()
                                .bg(if selected {
                                    theme.surface_selected
                                } else {
                                    theme.surface
                                })
                                .border_b_1()
                                .border_color(theme.border_subtle)
                                .hover(move |s| {
                                    if selected {
                                        s
                                    } else {
                                        s.bg(theme.surface_hover)
                                    }
                                })
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .text_xs()
                                .when_some(edge_fid, |el, eid| {
                                    el.cursor_pointer().on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.store.selected_finding = Some(eid);
                                            cx.notify();
                                        },
                                    ))
                                })
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(theme.text_muted)
                                        .child(format!("↳ {label}")),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .text_color(theme.text_dim)
                                        .child(fmt::opt_bytes(size_bytes)),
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

    root.child(list).into_any_element()
}

fn render_resource_health(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let metrics: Vec<&Finding> = store
        .findings
        .get(&ScannerId::System)
        .map(|m| m.values().collect())
        .unwrap_or_default();

    let by_role = |role: &str| -> Option<&Finding> {
        metrics
            .iter()
            .copied()
            .find(|f| f.kind == FindingKind::SystemMetric && f.meta_str("role") == Some(role))
    };

    let mut scroll = div()
        .id("health-scroll")
        .size_full()
        .overflow_y_scroll()
        .bg(theme.bg)
        .p_5()
        .flex()
        .flex_col()
        .gap_4();

    scroll = scroll.child(
        div()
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
                            .text_xl()
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text)
                            .child("Resource Health"),
                    )
                    .child(div().text_xs().text_color(theme.text_muted).child(
                        "Point-in-time snapshot of Memory, CPU, Startup Disk, and Battery.",
                    )),
            )
            .child(
                div()
                    .id("rescan-health")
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
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.rescan_section(ScannerId::System);
                        cx.notify();
                    }))
                    .child("Rescan Health"),
            ),
    );

    if metrics.is_empty() {
        return scroll
            .child(empty_state(
                "Measuring system health",
                "Collecting memory, CPU, disk, and battery telemetry...",
                theme,
            ))
            .into_any_element();
    }

    let mut grid = div().grid().grid_cols(2).gap_4();

    // Memory card
    if let Some(mem) = by_role("memory") {
        let total = mem.meta_u64("total_bytes").unwrap_or(1).max(1);
        let used = mem.meta_u64("used_bytes").unwrap_or(0);
        let compressed = mem.meta_u64("compressed_bytes").unwrap_or(0);
        let swap = mem.meta_u64("swap_used_bytes").unwrap_or(0);
        let pressure = mem.meta_str("pressure").unwrap_or("nominal");
        grid = grid.child(
            card(theme)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text)
                                .child("Memory"),
                        )
                        .child(badge(
                            pressure.to_string(),
                            theme.severity_fg(mem.severity),
                            theme.severity_bg(mem.severity),
                        )),
                )
                .child(metric_bar(
                    used as f32 / total as f32,
                    Some(compressed as f32 / total as f32),
                    theme.accent,
                    theme,
                ))
                .child(kv_row(
                    "Used / Total",
                    format!("{} / {}", fmt::bytes(used), fmt::bytes(total)),
                    theme,
                ))
                .child(kv_row("Compressed", fmt::bytes(compressed), theme))
                .child(kv_row("Swap used", fmt::bytes(swap), theme)),
        );
    }

    // CPU card
    if let Some(cpu) = by_role("cpu") {
        let cores = cpu.meta_u64("cores").unwrap_or(1).max(1);
        let load1 = cpu
            .meta
            .get("load_1m")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let load5 = cpu
            .meta
            .get("load_5m")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let load15 = cpu
            .meta
            .get("load_15m")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let frac = (load1 / cores as f64).clamp(0.0, 1.0) as f32;
        grid = grid.child(
            card(theme)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text)
                                .child("CPU"),
                        )
                        .child(badge(
                            format!("{cores} cores"),
                            theme.text_muted,
                            theme.surface_alt,
                        )),
                )
                .child(metric_bar(frac, None, theme.ok, theme))
                .child(kv_row(
                    "Load (1m / 5m / 15m)",
                    format!("{load1:.2} / {load5:.2} / {load15:.2}"),
                    theme,
                ))
                .child(kv_row("Detail", cpu.detail.clone(), theme)),
        );
    }

    // Disk card
    if let Some(disk) = by_role("disk") {
        let cap = disk.meta_u64("capacity_bytes").unwrap_or(1).max(1);
        let used = disk.meta_u64("used_bytes").unwrap_or(0);
        let free = disk
            .meta_u64("apfs_free_bytes")
            .or_else(|| disk.meta_u64("free_bytes"))
            .unwrap_or(0);
        grid = grid.child(
            card(theme)
                .child(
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
                        .child(severity_badge(disk.severity, theme)),
                )
                .child(metric_bar(
                    used as f32 / cap as f32,
                    None,
                    theme.reclaimable,
                    theme,
                ))
                .child(kv_row(
                    "Used / Capacity",
                    format!("{} / {}", fmt::bytes(used), fmt::bytes(cap)),
                    theme,
                ))
                .child(kv_row("APFS Free", fmt::bytes(free), theme))
                .child(kv_row(
                    "macOS Available",
                    fmt::opt_bytes(disk.meta_u64("macos_available_bytes")),
                    theme,
                )),
        );
    }

    // Battery card
    if let Some(bat) = by_role("battery") {
        let pct = bat.meta_u64("charge_pct").unwrap_or(0) as f32 / 100.0;
        grid = grid.child(
            card(theme)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text)
                                .child("Battery"),
                        )
                        .child(severity_badge(bat.severity, theme)),
                )
                .child(metric_bar(pct, None, theme.ok, theme))
                .child(kv_row("Status", bat.title.clone(), theme))
                .child(kv_row("Detail", bat.detail.clone(), theme)),
        );
    }

    scroll = scroll.child(grid);

    // Top processes (Memory / CPU)
    let procs: Vec<&Finding> = metrics
        .iter()
        .copied()
        .filter(|f| f.kind == FindingKind::ProcessResource)
        .collect();
    if !procs.is_empty() {
        let mut p_card = card(theme).child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text)
                .child("Top Processes"),
        );
        for f in procs {
            p_card = p_card.child(finding_row(app, f, theme, cx));
        }
        scroll = scroll.child(p_card);
    }

    scroll.into_any_element()
}

fn status_badge_text(status: Option<&SectionStatus>) -> Option<String> {
    match status {
        Some(SectionStatus::Scanning { msg, .. }) => {
            if msg.is_empty() {
                Some("Scanning...".into())
            } else {
                Some(msg.clone())
            }
        }
        Some(SectionStatus::Done { duration }) => Some(fmt::duration_short(*duration)),
        Some(SectionStatus::Failed(_)) => Some("Failed".into()),
        _ => None,
    }
}

fn toggle_btn(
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

fn sort_hdr(
    id: &'static str,
    label: &'static str,
    col: SortCol,
    curr: SortCol,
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
            if this.store.section_sort == col {
                this.store.section_sort_asc = !this.store.section_sort_asc;
            } else {
                this.store.section_sort = col;
                this.store.section_sort_asc = col == SortCol::Name;
            }
            cx.notify();
        }))
        .child(text)
        .into_any_element()
}
