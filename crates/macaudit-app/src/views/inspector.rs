use gpui::{div, prelude::*, px, AnyElement, ClipboardItem, Context, SharedString};
use macaudit::model::{Finding, FindingKind};

use crate::app::MacAuditApp;
use crate::fmt;
use crate::store::{AuditScope, ExploreSelection, NavItem};
use crate::theme::Theme;
use crate::views::{badge, kv_row, severity_badge};

pub fn render_inspector(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;

    let mut panel = div()
        .w(px(300.0))
        .h_full()
        .bg(theme.sidebar_bg)
        .border_l_1()
        .border_color(theme.border)
        .flex()
        .flex_col()
        .overflow_hidden();

    let body: AnyElement = match &store.nav {
        NavItem::Explore => {
            if let Some(sel) = &store.selected_explore {
                render_explore_inspector(app, sel, theme, cx)
            } else {
                render_summary_inspector(app, theme, cx)
            }
        }
        NavItem::Projects => {
            if let Some(entry) = &store.selected_entry {
                render_entry_inspector(app, entry, theme, cx)
            } else {
                render_summary_inspector(app, theme, cx)
            }
        }
        NavItem::AppStorage if !store.app_storage_leftovers => {
            if let Some(entry) = &store.selected_entry {
                render_entry_inspector(app, entry, theme, cx)
            } else {
                render_summary_inspector(app, theme, cx)
            }
        }
        _ => {
            if let Some(id) = store.selected_finding {
                if let Some(f) = store.finding(id) {
                    render_finding_inspector(app, f, theme, cx)
                } else {
                    render_summary_inspector(app, theme, cx)
                }
            } else {
                render_summary_inspector(app, theme, cx)
            }
        }
    };

    panel = panel.child(body);
    panel.into_any_element()
}

fn render_finding_inspector(
    app: &MacAuditApp,
    f: &Finding,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let id = f.id;
    let marked = store.marked.contains(&id);
    let scope = store.audit_scope(f);
    let chosen_idx = store.remedy_choice.get(&id).copied();

    let mut scroll = div()
        .id("insp-finding-scroll")
        .flex_1()
        .overflow_y_scroll()
        .p_4()
        .flex()
        .flex_col()
        .gap_3();

    // Title + badges
    scroll = scroll.child(
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui::FontWeight::BOLD)
                    .text_color(theme.text)
                    .child(f.title.clone()),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_1()
                    .child(severity_badge(f.severity, theme))
                    .child(badge(
                        scope.label(),
                        match scope {
                            AuditScope::SelectedRoot => theme.accent,
                            AuditScope::GlobalAudit => theme.text_muted,
                        },
                        match scope {
                            AuditScope::SelectedRoot => theme.accent_bg,
                            AuditScope::GlobalAudit => theme.surface_alt,
                        },
                    )),
            ),
    );

    if !f.detail.is_empty() {
        scroll = scroll.child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child(f.detail.clone()),
        );
    }

    // Metadata
    let mut meta_box = div()
        .p_3()
        .rounded_lg()
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border_subtle)
        .flex()
        .flex_col()
        .gap_2()
        .child(kv_row("Size", fmt::opt_bytes(f.size_bytes), theme))
        .child(kv_row("Last used", fmt::age(f.last_used), theme))
        .child(kv_row(
            "Section",
            f.kind.scanner().slug().to_string(),
            theme,
        ));

    if let Some(prov) = &f.provenance {
        meta_box = meta_box.child(kv_row("Provenance", prov.clone(), theme));
    }
    if let Some(cov) = &f.coverage {
        meta_box = meta_box.child(kv_row("Coverage", cov.clone(), theme));
    }
    scroll = scroll.child(meta_box);

    if let Some(evidence) = brew_evidence_box(f, theme) {
        scroll = scroll.child(evidence);
    }

    // Path + actions
    if let Some(path) = &f.path {
        let path_disp = fmt::abbreviate_home(path, store.home());
        let p_copy = path.display().to_string();
        let p_reveal = path.clone();
        let p_explore = if path.is_dir() {
            Some(path.clone())
        } else {
            path.parent().map(|p| p.to_path_buf())
        };
        scroll = scroll.child(
            div()
                .p_3()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text_muted)
                        .child("Path"),
                )
                .child(div().text_xs().text_color(theme.text).child(path_disp))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_1()
                        .child(action_btn(
                            "insp-reveal",
                            "Reveal",
                            theme,
                            move |_, _, _| fmt::reveal_in_finder(&p_reveal),
                        ))
                        .when_some(p_explore, |el, dir| {
                            el.child(action_btn(
                                "insp-explore",
                                "Explore",
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    this.navigate_explore(dir.clone(), true, cx);
                                }),
                            ))
                        })
                        .child(action_btn(
                            "insp-copy-path",
                            "Copy Path",
                            theme,
                            move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(p_copy.clone()));
                            },
                        )),
                ),
        );
    }

    // Linked worktrees (e.g. GitRepo findings with meta["worktrees"])
    let worktrees = f.meta_strs("worktrees");
    if !worktrees.is_empty() {
        let mut wt_box = div()
            .p_3()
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
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_muted)
                            .child("Linked Worktrees"),
                    )
                    .child(badge(
                        worktrees.len().to_string(),
                        theme.text_muted,
                        theme.surface_alt,
                    )),
            );

        for (idx, wt) in worktrees.into_iter().enumerate() {
            let wt_path = std::path::PathBuf::from(&wt);
            let disp = fmt::abbreviate_home(&wt_path, store.home());
            let p_reveal = wt_path.clone();
            let p_explore = wt_path;
            wt_box = wt_box.child(
                div()
                    .p_2()
                    .rounded(px(5.0))
                    .bg(theme.surface_alt)
                    .border_1()
                    .border_color(theme.border_subtle)
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.text)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(disp),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_1()
                            .child(action_btn(
                                SharedString::from(format!("insp-wt-reveal-{idx}")),
                                "Reveal",
                                theme,
                                move |_, _, _| fmt::reveal_in_finder(&p_reveal),
                            ))
                            .child(action_btn(
                                SharedString::from(format!("insp-wt-open-{idx}")),
                                "Open",
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    this.navigate_explore(p_explore.clone(), true, cx);
                                }),
                            )),
                    ),
            );
        }
        scroll = scroll.child(wt_box);
    }

    // Remedies & Mark button
    if !f.remedies.is_empty() {
        let mut rem_box = div()
            .p_3()
            .rounded_lg()
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border_subtle)
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text_muted)
                    .child("Remedies"),
            );

        for (idx, rem) in f.remedies.iter().enumerate() {
            let is_chosen = chosen_idx == Some(idx) || (chosen_idx.is_none() && idx == 0);
            rem_box = rem_box.child(
                div()
                    .id(SharedString::from(format!("insp-rem-{idx}")))
                    .p_2()
                    .rounded(px(5.0))
                    .bg(if is_chosen && marked {
                        theme.reclaimable_bg
                    } else {
                        theme.surface_alt
                    })
                    .border_1()
                    .border_color(if is_chosen && marked {
                        theme.reclaimable
                    } else {
                        theme.border_subtle
                    })
                    .cursor_pointer()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.store.choose_remedy(id, idx);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_xs()
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text)
                                    .child(rem.label.clone()),
                            )
                            .when_some(rem.reclaims_bytes, |el, b| {
                                el.child(div().text_color(theme.reclaimable).child(fmt::bytes(b)))
                            }),
                    )
                    .when(rem.alternative, |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(theme.text_dim)
                                .child("Alternative (explicit selection)"),
                        )
                    }),
            );
        }

        rem_box = rem_box.child(
            div()
                .id("insp-toggle-mark")
                .mt_1()
                .h(px(30.0))
                .rounded(px(6.0))
                .bg(if marked {
                    theme.surface_alt
                } else {
                    theme.reclaimable
                })
                .border_1()
                .border_color(if marked {
                    theme.border
                } else {
                    theme.reclaimable
                })
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(if marked {
                    theme.text
                } else {
                    gpui::rgb(0x111111).into()
                })
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.store.toggle_mark(id);
                    cx.notify();
                }))
                .child(if marked {
                    "Unmark from Cleanup"
                } else {
                    "Mark for Cleanup"
                }),
        );

        scroll = scroll.child(rem_box);
    }

    scroll.into_any_element()
}

/// Brew rows carry supporting evidence beyond the generic finding fields:
/// exported commands, opt-in shell-history counts, and missing app artifacts.
fn brew_evidence_box(f: &Finding, theme: &Theme) -> Option<AnyElement> {
    if !matches!(f.kind, FindingKind::BrewFormula | FindingKind::BrewCask) {
        return None;
    }
    let commands = f.meta_strs("commands");
    let history = f.meta.get("history");
    let missing = f
        .meta
        .get("artifact_missing")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let missing_paths = f.meta_strs("missing_app_paths");
    let history_enabled = history.is_some_and(|h| h.is_object());
    if !missing && commands.is_empty() && !history_enabled {
        return None;
    }

    let mut rows = Vec::new();
    if missing {
        rows.push(kv_row(
            "App artifact",
            "missing — no installed app at the recorded path",
            theme,
        ));
        if !missing_paths.is_empty() {
            rows.push(kv_row("Missing paths", missing_paths.join(", "), theme));
        }
    }
    if !commands.is_empty() {
        const MAX: usize = 8;
        let text = if commands.len() <= MAX {
            commands.join(", ")
        } else {
            format!(
                "{} +{} more",
                commands[..MAX].join(", "),
                commands.len() - MAX
            )
        };
        rows.push(kv_row("Commands", text, theme));
    }
    if let Some(h) = history {
        let text = if h.is_object() {
            let parts: Vec<String> = h
                .as_object()
                .map(|o| {
                    o.iter()
                        .map(|(k, v)| {
                            format!(
                                "{k}: {}×",
                                v.get("count").and_then(|c| c.as_u64()).unwrap_or(0)
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            if parts.is_empty() {
                "no invocations recorded".to_string()
            } else {
                parts.join(", ")
            }
        } else {
            "disabled ([tools] shell_history_evidence)".to_string()
        };
        rows.push(kv_row("Shell history", text, theme));
    }

    let mut box_el = div()
        .p_3()
        .rounded_lg()
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border_subtle)
        .flex()
        .flex_col()
        .gap_2();
    for row in rows {
        box_el = box_el.child(row);
    }
    Some(box_el.into_any_element())
}

fn render_explore_inspector(
    app: &MacAuditApp,
    sel: &ExploreSelection,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let name = sel
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| sel.path.display().to_string());
    let path_disp = fmt::abbreviate_home(&sel.path, store.home());
    let p_reveal = sel.path.clone();
    let p_open = sel.path.clone();
    let p_copy = sel.path.display().to_string();
    let sel_trash = sel.clone();
    let can_trash = sel.path != std::path::Path::new("/") && sel.path != store.home();

    div()
        .id("insp-explore-scroll")
        .flex_1()
        .overflow_y_scroll()
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(theme.text)
                        .child(name),
                )
                .child(badge(
                    if sel.is_file { "File" } else { "Folder" },
                    theme.accent,
                    theme.accent_bg,
                )),
        )
        .child(
            div()
                .p_3()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap_2()
                .child(kv_row("Allocated", fmt::bytes(sel.alloc), theme))
                .when_some(sel.apparent, |el, a| {
                    el.child(kv_row("Apparent", fmt::bytes(a), theme))
                })
                .when_some(sel.files, |el, n| {
                    el.child(kv_row("Files", fmt::count(n), theme))
                })
                .when_some(sel.dirs, |el, n| {
                    el.child(kv_row("Subfolders", fmt::count(n), theme))
                }),
        )
        .child(
            div()
                .p_3()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text_muted)
                        .child("Path"),
                )
                .child(div().text_xs().text_color(theme.text).child(path_disp))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_1()
                        .when(!sel.is_file, |el| {
                            el.child(action_btn(
                                "insp-ex-open",
                                "Open Folder",
                                theme,
                                cx.listener(move |this, _, _, cx| {
                                    this.navigate_explore(p_open.clone(), true, cx);
                                }),
                            ))
                        })
                        .child(action_btn(
                            "insp-ex-reveal",
                            "Reveal in Finder",
                            theme,
                            move |_, _, _| fmt::reveal_in_finder(&p_reveal),
                        ))
                        .child(action_btn(
                            "insp-ex-copy",
                            "Copy Path",
                            theme,
                            move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(p_copy.clone()));
                            },
                        )),
                ),
        )
        .when(can_trash, |el| {
            el.child(
                div()
                    .id("insp-ex-trash")
                    .h(px(32.0))
                    .rounded(px(6.0))
                    .bg(theme.warning_bg)
                    .border_1()
                    .border_color(theme.warning)
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.warning)
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(|s| s.bg(theme.surface_hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.store.open_confirm_explore_trash(&sel_trash);
                        cx.notify();
                    }))
                    .child("Move to Trash..."),
            )
        })
        .into_any_element()
}

fn render_entry_inspector(
    app: &MacAuditApp,
    entry: &macaudit::attribution::model::FootprintEntry,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let p_reveal = entry.path.clone();
    let p_explore = if entry.path.is_dir() {
        entry.path.clone()
    } else {
        entry.path.parent().unwrap_or(&entry.path).to_path_buf()
    };
    let p_copy = entry.path.display().to_string();

    div()
        .id("insp-entry-scroll")
        .flex_1()
        .overflow_y_scroll()
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(theme.text)
                .child(entry.label.clone()),
        )
        .child(
            div()
                .p_3()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap_2()
                .child(kv_row("Size", fmt::bytes(entry.bytes), theme))
                .child(kv_row("Kind", entry.kind.label(), theme))
                .child(kv_row("Confidence", entry.tier.label(), theme))
                .child(kv_row("Evidence", entry.evidence.clone(), theme)),
        )
        .child(
            div()
                .p_3()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.text)
                        .child(fmt::abbreviate_home(&entry.path, store.home())),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_1()
                        .child(action_btn(
                            "insp-ent-explore",
                            "Explore",
                            theme,
                            cx.listener(move |this, _, _, cx| {
                                this.navigate_explore(p_explore.clone(), true, cx);
                            }),
                        ))
                        .child(action_btn(
                            "insp-ent-reveal",
                            "Reveal",
                            theme,
                            move |_, _, _| fmt::reveal_in_finder(&p_reveal),
                        ))
                        .child(action_btn(
                            "insp-ent-copy",
                            "Copy Path",
                            theme,
                            move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(p_copy.clone()));
                            },
                        )),
                ),
        )
        .into_any_element()
}

fn render_summary_inspector(
    app: &MacAuditApp,
    theme: &Theme,
    _cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let done_count = store.status.values().filter(|s| s.is_terminal()).count();
    let total_sec = store.status.len();

    let mut scroll = div()
        .id("insp-summary-scroll")
        .flex_1()
        .overflow_y_scroll()
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(theme.text)
                .child("Inspector"),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child("Select any finding, folder, file, or footprint entry to inspect its path, scope, and cleanup options."),
        )
        .child(
            div()
                .p_3()
                .rounded_lg()
                .bg(theme.surface)
                .border_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap_2()
                .child(kv_row(
                    "Selected root",
                    fmt::abbreviate_home(&store.selected_root, store.home()),
                    theme,
                ))
                .child(kv_row("Scanners", format!("{done_count} / {total_sec}"), theme))
                .child(kv_row(
                    "Marked",
                    format!(
                        "{} ({})",
                        store.marked.len(),
                        fmt::bytes(store.marked_reclaimable_bytes())
                    ),
                    theme,
                ))
                .child(kv_row(
                    "Delete mode",
                    format!("{:?}", store.delete_mode),
                    theme,
                )),
        );

    if !store.activity.is_empty() {
        let mut log = div()
            .p_3()
            .rounded_lg()
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border_subtle)
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text_muted)
                    .child("Recent Activity"),
            );
        for line in store.activity.iter().rev().take(12) {
            log = log.child(
                div()
                    .text_xs()
                    .text_color(theme.text_dim)
                    .child(line.clone()),
            );
        }
        scroll = scroll.child(log);
    }

    scroll.into_any_element()
}

fn action_btn(
    id: impl Into<SharedString>,
    label: &'static str,
    theme: &Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id.into())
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
        .on_click(on_click)
        .child(label)
        .into_any_element()
}
