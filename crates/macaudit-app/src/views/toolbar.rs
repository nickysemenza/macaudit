use gpui::{div, prelude::*, px, AnyElement, Context, Focusable, PathPromptOptions};

use crate::app::MacAuditApp;
use crate::fmt;
use crate::store::{ModalKind, NavItem};
use crate::theme::Theme;

pub fn render_toolbar(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let marked_count = store.marked.len();
    let marked_bytes = store.marked_reclaimable_bytes();
    let can_refresh = store.can_refresh();
    let can_cancel = store.can_cancel_scan();
    let root_label = fmt::abbreviate_home(&store.selected_root, store.home());

    let show_search = matches!(store.nav, NavItem::Explore | NavItem::Section(_));

    div()
        .h(px(44.0))
        .w_full()
        .bg(theme.sidebar_bg)
        .border_b_1()
        .border_color(theme.border)
        .pl(px(78.0)) // Leave space for macOS traffic light buttons
        .pr_3()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        // Left: Root selector controls
        .child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text)
                        .mr_2()
                        .child("MacAudit"),
                )
                .child(toolbar_btn(
                    "root-home",
                    "Home",
                    store.selected_root == store.home(),
                    can_refresh,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        let home = this.store.home().to_path_buf();
                        this.store.start_run(home);
                        cx.notify();
                    }),
                ))
                .child(toolbar_btn(
                    "root-boot",
                    "Boot Vol",
                    store.selected_root == std::path::Path::new("/"),
                    can_refresh,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.store.start_run(std::path::PathBuf::from("/"));
                        cx.notify();
                    }),
                ))
                .child(toolbar_btn(
                    "root-pick",
                    "Choose Folder...",
                    false,
                    can_refresh,
                    theme,
                    cx.listener(|_this, _, _window, cx| {
                        let rx = cx.prompt_for_paths(PathPromptOptions {
                            files: false,
                            directories: true,
                            multiple: false,
                            prompt: Some("Choose folder to explore".into()),
                        });
                        cx.spawn(async move |entity, cx| {
                            if let Ok(Ok(Some(paths))) = rx.await {
                                if let Some(first) = paths.into_iter().next() {
                                    let _ = entity.update(cx, |this, cx| {
                                        this.store.start_run(first);
                                        cx.notify();
                                    });
                                }
                            }
                        })
                        .detach();
                    }),
                ))
                .child(toolbar_btn(
                    "root-custom",
                    &root_label,
                    false,
                    can_refresh,
                    theme,
                    cx.listener(|this, _, window, cx| {
                        let current = this.store.selected_root.display().to_string();
                        this.root_input.update(cx, |input, cx| {
                            input.set_value(current, cx);
                        });
                        this.store.modal = Some(ModalKind::CustomRoot);
                        this.root_input.read(cx).focus_handle(cx).focus(window, cx);
                        cx.notify();
                    }),
                )),
        )
        // Center: Search input (when on Explore or an Audit section)
        .child(
            div()
                .flex_1()
                .max_w(px(320.0))
                .when(show_search, |el| el.child(app.search_input.clone())),
        )
        // Right: Refresh / Cancel / Clean Up / Inspector toggle
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .when(can_cancel, |el| {
                    el.child(toolbar_btn(
                        "btn-cancel",
                        "Stop",
                        false,
                        true,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.cancel_scan();
                            cx.notify();
                        }),
                    ))
                })
                .child(toolbar_btn(
                    "btn-refresh",
                    if store.is_scanning() {
                        "Scanning..."
                    } else {
                        "Refresh"
                    },
                    false,
                    can_refresh,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.store.refresh_all();
                        cx.notify();
                    }),
                ))
                .child({
                    let enabled = marked_count > 0 && can_refresh;
                    let label = if marked_count > 0 {
                        format!("Clean Up ({marked_count} · {})", fmt::bytes(marked_bytes))
                    } else {
                        "Clean Up".into()
                    };
                    div()
                        .id("btn-cleanup")
                        .h(px(26.0))
                        .px_2()
                        .rounded(px(6.0))
                        .bg(if enabled {
                            theme.reclaimable
                        } else {
                            theme.surface_alt
                        })
                        .text_color(if enabled {
                            gpui::rgb(0x111111).into()
                        } else {
                            theme.text_dim
                        })
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .flex()
                        .items_center()
                        .when(enabled, |el| {
                            el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                this.store.open_confirm_marked();
                                cx.notify();
                            }))
                        })
                        .child(label)
                })
                .child(toolbar_btn(
                    "btn-inspector",
                    if store.show_inspector {
                        "Hide Inspector"
                    } else {
                        "Inspector"
                    },
                    store.show_inspector,
                    true,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.store.show_inspector = !this.store.show_inspector;
                        cx.notify();
                    }),
                )),
        )
        .into_any_element()
}

fn toolbar_btn(
    id: &'static str,
    label: &str,
    active: bool,
    enabled: bool,
    theme: &Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let label = label.to_string();
    div()
        .id(id)
        .h(px(26.0))
        .px_2()
        .rounded(px(6.0))
        .bg(if active {
            theme.accent_bg
        } else {
            theme.surface
        })
        .border_1()
        .border_color(if active { theme.accent } else { theme.border })
        .text_xs()
        .text_color(if !enabled {
            theme.text_dim
        } else if active {
            theme.accent
        } else {
            theme.text
        })
        .flex()
        .items_center()
        .max_w(px(180.0))
        .overflow_hidden()
        .whitespace_nowrap()
        .when(enabled, |el| {
            el.cursor_pointer()
                .hover(|s| s.bg(theme.surface_hover))
                .on_click(on_click)
        })
        .child(label)
        .into_any_element()
}
