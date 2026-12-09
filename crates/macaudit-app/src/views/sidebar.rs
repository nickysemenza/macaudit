use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use macaudit::model::ScannerId;
use macaudit::registry;

use crate::app::MacAuditApp;
use crate::fmt;
use crate::store::{ModalKind, NavItem, SectionStatus};
use crate::theme::Theme;

pub fn render_sidebar(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let total_reclaimable = store.total_reclaimable_bytes();

    let mut list = div()
        .id("sidebar-scroll")
        .flex_1()
        .overflow_y_scroll()
        .px_2()
        .py_2()
        .flex()
        .flex_col()
        .gap(px(2.0));

    // Top-level Explore item
    let explore_subtitle = store
        .dir_tree
        .as_ref()
        .map(|t| fmt::bytes(t.bytes))
        .unwrap_or_else(|| {
            if store.is_scanning() {
                "indexing...".into()
            } else {
                String::new()
            }
        });
    list = list.child(nav_row(
        "nav-explore",
        "Explore",
        explore_subtitle,
        None,
        store.nav == NavItem::Explore,
        theme.accent,
        theme,
        cx.listener(|this, _, _, cx| {
            this.select_nav(NavItem::Explore, cx);
        }),
    ));

    // Audit section header
    list = list.child(
        div()
            .mt_3()
            .mb_1()
            .px_2()
            .text_xs()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(theme.text_dim)
            .child("AUDIT"),
    );

    list = list.child(nav_row(
        "nav-overview",
        "Audit Overview",
        if total_reclaimable > 0 {
            fmt::bytes(total_reclaimable)
        } else {
            String::new()
        },
        None,
        store.nav == NavItem::Overview,
        theme.reclaimable,
        theme,
        cx.listener(|this, _, _, cx| {
            this.select_nav(NavItem::Overview, cx);
        }),
    ));

    let proj_count = store
        .footprints
        .get(&macaudit::attribution::model::Axis::Projects)
        .map(|s| s.footprints.len().to_string())
        .unwrap_or_default();
    list = list.child(nav_row(
        "nav-projects",
        "Projects",
        proj_count,
        section_dot(store.status.get(&ScannerId::Projects), theme),
        store.nav == NavItem::Projects,
        theme.section_color(ScannerId::Projects),
        theme,
        cx.listener(|this, _, _, cx| {
            this.select_nav(NavItem::Projects, cx);
        }),
    ));

    let apps_count = store
        .footprints
        .get(&macaudit::attribution::model::Axis::AppStorage)
        .map(|s| s.footprints.len().to_string())
        .unwrap_or_default();
    list = list.child(nav_row(
        "nav-app-storage",
        "App Storage",
        apps_count,
        section_dot(store.status.get(&ScannerId::AppStorage), theme),
        store.nav == NavItem::AppStorage,
        theme.section_color(ScannerId::AppStorage),
        theme,
        cx.listener(|this, _, _, cx| {
            this.select_nav(NavItem::AppStorage, cx);
        }),
    ));

    list = list.child(
        div()
            .mt_2()
            .mb_1()
            .px_2()
            .text_xs()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(theme.text_dim)
            .child("SECTIONS"),
    );

    for meta in registry::REGISTRY {
        if matches!(meta.id, ScannerId::Projects | ScannerId::AppStorage) {
            continue;
        }
        let sec = meta.id;
        let status = store.status.get(&sec);
        let count = store.section_count(sec);
        let reclaimable = store.section_reclaimable_bytes(sec);
        let trailing = match status {
            Some(SectionStatus::Scanning { .. }) => "...".into(),
            Some(SectionStatus::Failed(_)) => "!".into(),
            Some(SectionStatus::Done { .. }) if reclaimable > 0 => fmt::bytes(reclaimable),
            Some(SectionStatus::Done { .. }) if count > 0 => count.to_string(),
            _ => String::new(),
        };
        let dot = section_dot(status, theme);
        let selected = store.nav == NavItem::Section(sec);
        let id_str = SharedString::from(format!("nav-sec-{}", sec.slug()));
        list = list.child(nav_row(
            id_str,
            meta.title,
            trailing,
            dot,
            selected,
            theme.section_color(sec),
            theme,
            cx.listener(move |this, _, _, cx| {
                this.select_nav(NavItem::Section(sec), cx);
            }),
        ));
    }

    // Footer
    let mut footer = div()
        .border_t_1()
        .border_color(theme.border_subtle)
        .p_3()
        .flex()
        .flex_col()
        .gap_1();

    if store.fake {
        footer = footer.child(
            div()
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.reclaimable)
                .child("Fake data mode"),
        );
    }

    footer = footer.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .text_xs()
            .child(div().text_color(theme.text_muted).child("Reclaimable"))
            .child(
                div()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(if total_reclaimable > 0 {
                        theme.reclaimable
                    } else {
                        theme.text_muted
                    })
                    .child(fmt::bytes(total_reclaimable)),
            ),
    );

    if store.last_report.is_some() {
        footer = footer.child(
            div()
                .id("open-last-report")
                .mt_1()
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
                .on_click(cx.listener(|this, _, _, cx| {
                    this.store.modal = Some(ModalKind::CleanupReport);
                    cx.notify();
                }))
                .child("View Last Cleanup Report"),
        );
    }

    if let Some(last) = store.activity.last() {
        footer = footer.child(
            div()
                .mt_1()
                .text_xs()
                .text_color(theme.text_dim)
                .overflow_hidden()
                .whitespace_nowrap()
                .child(last.clone()),
        );
    }

    div()
        .w(px(236.0))
        .h_full()
        .bg(theme.sidebar_bg)
        .border_r_1()
        .border_color(theme.border)
        .flex()
        .flex_col()
        .child(list)
        .child(footer)
        .into_any_element()
}

fn section_dot(status: Option<&SectionStatus>, theme: &Theme) -> Option<gpui::Hsla> {
    match status {
        Some(SectionStatus::Scanning { .. }) => Some(theme.accent),
        Some(SectionStatus::Failed(_)) => Some(theme.warning),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn nav_row(
    id: impl Into<SharedString>,
    label: &'static str,
    trailing: String,
    status_dot: Option<gpui::Hsla>,
    selected: bool,
    swatch: gpui::Hsla,
    theme: &Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id.into())
        .h(px(28.0))
        .px_2()
        .rounded(px(6.0))
        .bg(if selected {
            theme.surface_selected
        } else {
            gpui::transparent_black()
        })
        .hover(|s| {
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
        .gap_2()
        .on_click(on_click)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .overflow_hidden()
                .child(
                    div()
                        .w(px(7.0))
                        .h(px(7.0))
                        .rounded_full()
                        .bg(status_dot.unwrap_or(swatch)),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(if selected {
                            gpui::FontWeight::SEMIBOLD
                        } else {
                            gpui::FontWeight::NORMAL
                        })
                        .text_color(if selected {
                            theme.text
                        } else {
                            theme.text_muted
                        })
                        .whitespace_nowrap()
                        .child(label),
                ),
        )
        .when(!trailing.is_empty(), |el| {
            el.child(
                div()
                    .text_xs()
                    .text_color(if selected { theme.text } else { theme.text_dim })
                    .whitespace_nowrap()
                    .child(trailing),
            )
        })
        .into_any_element()
}
