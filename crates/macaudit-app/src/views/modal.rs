use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use macaudit::cleanup::{CleanupReport, Verdict, Verification};
use macaudit::config::DeleteMode;

use crate::app::MacAuditApp;
use crate::fmt;
use crate::store::{CleanupPhase, ModalKind};
use crate::theme::Theme;
use crate::views::{badge, kv_row};

pub fn render_modal(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> Option<AnyElement> {
    let kind = app.store.modal.clone()?;
    let dialog = match kind {
        ModalKind::Confirm => render_confirm_dialog(app, theme, cx),
        ModalKind::CleanupProgress => render_progress_dialog(app, theme, cx),
        ModalKind::CleanupReport => render_report_dialog(app, theme, cx),
        ModalKind::CustomRoot => render_custom_root_dialog(app, theme, cx),
    };

    Some(
        div()
            .id("modal-scrim")
            .absolute()
            .inset_0()
            .bg(theme.overlay_scrim)
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(dialog)
            .into_any_element(),
    )
}

fn render_confirm_dialog(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let Some(confirm) = &store.confirm else {
        return div().into_any_element();
    };
    let ok = &confirm.preflight.ok;
    let refused = &confirm.preflight.refused;
    let can_execute = !ok.is_empty();
    let total_bytes: u64 = ok.iter().filter_map(|a| a.reclaims_bytes).sum();

    let mut list = div()
        .id("confirm-list")
        .max_h(px(300.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_1();

    for (i, a) in ok.iter().enumerate() {
        list = list.child(
            div()
                .id(SharedString::from(format!("cfm-ok-{i}")))
                .p_2()
                .rounded(px(5.0))
                .bg(theme.surface_alt)
                .flex()
                .flex_col()
                .gap(px(2.0))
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
                                .child(a.label.clone()),
                        )
                        .when_some(a.reclaims_bytes, |el, b| {
                            el.child(div().text_color(theme.reclaimable).child(fmt::bytes(b)))
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.text_muted)
                        .child(a.rendered.clone()),
                ),
        );
    }

    if !refused.is_empty() {
        list = list.child(
            div()
                .mt_2()
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.warning)
                .child(format!("Refused by safety checks ({})", refused.len())),
        );
        for (i, r) in refused.iter().enumerate() {
            list = list.child(
                div()
                    .id(SharedString::from(format!("cfm-ref-{i}")))
                    .p_2()
                    .rounded(px(5.0))
                    .bg(theme.warning_bg)
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .text_xs()
                    .child(
                        div()
                            .text_color(theme.text)
                            .child(r.action.rendered.clone()),
                    )
                    .child(div().text_color(theme.warning).child(r.reason.clone())),
            );
        }
    }

    modal_shell(theme, 580.0)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_base()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(theme.text)
                        .child("Confirm Cleanup"),
                )
                .child(badge(
                    match store.delete_mode {
                        DeleteMode::Trash => "Trash mode",
                        DeleteMode::Rm => "Permanent rm -rf",
                    },
                    if store.delete_mode == DeleteMode::Rm {
                        theme.warning
                    } else {
                        theme.ok
                    },
                    if store.delete_mode == DeleteMode::Rm {
                        theme.warning_bg
                    } else {
                        theme.ok_bg
                    },
                )),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child(if store.fake {
                    "Fake mode is active: confirming will simulate refusal and make no disk changes.".to_string()
                } else {
                    format!(
                        "{} action(s) queued (estimated {} to reclaim).",
                        ok.len(),
                        fmt::bytes(total_bytes)
                    )
                }),
        )
        .child(list)
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap_2()
                .pt_2()
                .child(modal_btn(
                    "cfm-cancel",
                    "Cancel",
                    false,
                    true,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.store.dismiss_modal();
                        cx.notify();
                    }),
                ))
                .child(modal_btn(
                    "cfm-run",
                    if store.delete_mode == DeleteMode::Rm {
                        "Delete Permanently"
                    } else {
                        "Apply Cleanup"
                    },
                    true,
                    can_execute,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.store.execute_confirmed_plan();
                        cx.notify();
                    }),
                )),
        )
        .into_any_element()
}

fn render_progress_dialog(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let Some(run) = &store.cleanup else {
        return div().into_any_element();
    };
    let done = run.phase == CleanupPhase::Done;
    let phase_label = match run.phase {
        CleanupPhase::Preflight => "Running preflight checks...".into(),
        CleanupPhase::Executing { idx, total } => {
            format!("Executing action {} of {}...", (idx + 1).min(total), total)
        }
        CleanupPhase::Verifying => "Verifying reclaimed space...".into(),
        CleanupPhase::Done => run
            .report
            .as_ref()
            .map(|r| r.summary())
            .unwrap_or_else(|| "Cleanup finished".into()),
    };

    let mut list = div()
        .id("prog-list")
        .max_h(px(320.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_1();

    for (idx, a) in run.actions.iter().enumerate() {
        let status = match run.results.get(&idx) {
            Some(Ok(msg)) => (msg.clone(), theme.ok),
            Some(Err(err)) => (err.clone(), theme.warning),
            None => ("Pending".into(), theme.text_dim),
        };
        list = list.child(
            div()
                .id(SharedString::from(format!("prog-act-{idx}")))
                .p_2()
                .rounded(px(5.0))
                .bg(theme.surface_alt)
                .flex()
                .flex_col()
                .gap(px(2.0))
                .text_xs()
                .child(div().text_color(theme.text).child(a.rendered.clone()))
                .child(div().text_color(status.1).child(status.0)),
        );
    }

    if let Some(report) = run.report.as_ref().filter(|_| done) {
        if !report.refused.is_empty() {
            list = list.child(
                div()
                    .mt_2()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.reclaimable)
                    .child(format!("Refused ({})", report.refused.len())),
            );
            for (i, r) in report.refused.iter().enumerate() {
                list = list.child(
                    div()
                        .id(SharedString::from(format!("prog-ref-{i}")))
                        .p_2()
                        .rounded(px(5.0))
                        .bg(theme.surface_alt)
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .text_xs()
                        .child(
                            div()
                                .text_color(theme.text)
                                .child(r.action.rendered.clone()),
                        )
                        .child(div().text_color(theme.reclaimable).child(r.reason.clone())),
                );
            }
        }
        list = append_verification_rows(list, "prog-ver", report, theme);
    }

    modal_shell(theme, 560.0)
        .child(
            div()
                .text_base()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(theme.text)
                .child(if done {
                    "Cleanup Complete"
                } else {
                    "Cleaning Up..."
                }),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child(phase_label),
        )
        .child(list)
        .child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap_2()
                .pt_2()
                .when(!done, |el| {
                    el.child(modal_btn(
                        "prog-stop",
                        if run.cancel_requested {
                            "Stopping..."
                        } else {
                            "Stop Remaining"
                        },
                        false,
                        !run.cancel_requested,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.cancel_cleanup();
                            cx.notify();
                        }),
                    ))
                })
                .when(done, |el| {
                    el.child(modal_btn(
                        "prog-done",
                        "Done",
                        true,
                        true,
                        theme,
                        cx.listener(|this, _, _, cx| {
                            this.store.dismiss_modal();
                            cx.notify();
                        }),
                    ))
                }),
        )
        .into_any_element()
}

fn render_report_dialog(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let Some(report) = &app.store.last_report else {
        return div().into_any_element();
    };
    let mut details = div()
        .id("report-list")
        .max_h(px(300.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_1();

    let estimated_bytes: u64 = report
        .executed
        .iter()
        .filter_map(|r| r.action.reclaims_bytes)
        .sum();
    for res in &report.executed {
        details = details.child(kv_row(
            res.action.rendered.clone(),
            res.message.clone(),
            theme,
        ));
    }
    for res in &report.failed {
        details = details.child(
            div()
                .text_xs()
                .text_color(theme.warning)
                .child(format!("FAILED {}: {}", res.action.rendered, res.message)),
        );
    }
    for r in &report.refused {
        details = details.child(
            div()
                .text_xs()
                .text_color(theme.reclaimable)
                .child(format!("REFUSED {}: {}", r.action.rendered, r.reason)),
        );
    }
    details = append_verification_rows(details, "rep-ver", report, theme);

    modal_shell(theme, 560.0)
        .child(
            div()
                .text_base()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(theme.text)
                .child("Last Cleanup Report"),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child(report.summary()),
        )
        .child(
            div()
                .p_3()
                .rounded_lg()
                .bg(theme.surface_alt)
                .grid()
                .grid_cols(2)
                .gap_2()
                .child(kv_row("Executed", report.executed.len().to_string(), theme))
                .child(kv_row("Failed", report.failed.len().to_string(), theme))
                .child(kv_row("Refused", report.refused.len().to_string(), theme))
                .child(kv_row(
                    "Cancelled",
                    report.cancelled.len().to_string(),
                    theme,
                ))
                .child(kv_row(
                    "Estimated freed",
                    fmt::bytes(estimated_bytes),
                    theme,
                ))
                .child(kv_row("Delete mode", report.delete_mode.clone(), theme)),
        )
        .when(!report.note.is_empty(), |el| {
            el.child(
                div()
                    .text_xs()
                    .text_color(theme.text_muted)
                    .child(report.note.clone()),
            )
        })
        .child(details)
        .child(div().flex().justify_end().pt_2().child(modal_btn(
            "rep-close",
            "Close",
            true,
            true,
            theme,
            cx.listener(|this, _, _, cx| {
                this.store.dismiss_modal();
                cx.notify();
            }),
        )))
        .into_any_element()
}

fn render_custom_root_dialog(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    modal_shell(theme, 460.0)
        .child(
            div()
                .text_base()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(theme.text)
                .child("Choose Folder Path"),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .child("Enter a path (supports ~ expansion) and press Enter to scan that root."),
        )
        .child(app.root_input.clone())
        .child(
            div()
                .flex()
                .justify_end()
                .gap_2()
                .pt_2()
                .child(modal_btn(
                    "root-cancel",
                    "Cancel",
                    false,
                    true,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        this.store.dismiss_modal();
                        cx.notify();
                    }),
                ))
                .child(modal_btn(
                    "root-go",
                    "Scan Folder",
                    true,
                    true,
                    theme,
                    cx.listener(|this, _, _, cx| {
                        let val = this.root_input.read(cx).value().to_string();
                        this.store.dismiss_modal();
                        this.store.start_run(std::path::PathBuf::from(val));
                        cx.notify();
                    }),
                )),
        )
        .into_any_element()
}

fn modal_shell(theme: &Theme, width: f32) -> gpui::Div {
    div()
        .w(px(width))
        .max_w(px(720.0))
        .p_5()
        .rounded_xl()
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border)
        .shadow_lg()
        .flex()
        .flex_col()
        .gap_3()
}

fn modal_btn(
    id: &'static str,
    label: &'static str,
    primary: bool,
    enabled: bool,
    theme: &Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .h(px(30.0))
        .px_3()
        .rounded(px(6.0))
        .bg(if !enabled {
            theme.surface_alt
        } else if primary {
            theme.accent
        } else {
            theme.surface_alt
        })
        .border_1()
        .border_color(if primary && enabled {
            theme.accent
        } else {
            theme.border
        })
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(if !enabled {
            theme.text_dim
        } else if primary {
            gpui::rgb(0xffffff).into()
        } else {
            theme.text
        })
        .flex()
        .items_center()
        .when(enabled, |el| el.cursor_pointer().on_click(on_click))
        .child(label)
        .into_any_element()
}

fn notable_verifications(report: &CleanupReport) -> Vec<&Verification> {
    let mut rows: Vec<&Verification> = report
        .verification
        .iter()
        .filter(|v| {
            matches!(
                v.verdict,
                Verdict::Regression | Verdict::StillPresent | Verdict::PreExistingFailure
            )
        })
        .collect();
    rows.sort_by_key(|v| match v.verdict {
        Verdict::Regression => 0,
        Verdict::StillPresent => 1,
        Verdict::PreExistingFailure => 2,
        _ => 3,
    });
    rows
}

fn verdict_label(v: Verdict) -> &'static str {
    match v {
        Verdict::Regression => "REGRESSION",
        Verdict::StillPresent => "STILL PRESENT",
        Verdict::PreExistingFailure => "pre-existing failure",
        Verdict::Ok => "ok",
        Verdict::RemovedAsExpected => "removed",
        Verdict::Skipped => "skipped",
    }
}

fn append_verification_rows(
    mut list: gpui::Stateful<gpui::Div>,
    id_prefix: &'static str,
    report: &CleanupReport,
    theme: &Theme,
) -> gpui::Stateful<gpui::Div> {
    let notable = notable_verifications(report);
    if notable.is_empty() {
        return list;
    }
    list = list.child(
        div()
            .mt_2()
            .text_xs()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(theme.text_muted)
            .child(format!("Tool verification findings ({})", notable.len())),
    );
    for (i, v) in notable.into_iter().enumerate() {
        let (fg, bg) = match v.verdict {
            Verdict::Regression | Verdict::StillPresent => (theme.warning, theme.warning_bg),
            _ => (theme.reclaimable, theme.reclaimable_bg),
        };
        let detail = match &v.detail {
            Some(d) if !d.is_empty() => format!("{} ({d})", v.check),
            _ => v.check.clone(),
        };
        list = list.child(
            div()
                .id(SharedString::from(format!("{id_prefix}-{i}")))
                .p_2()
                .rounded(px(5.0))
                .bg(theme.surface_alt)
                .flex()
                .flex_col()
                .gap(px(2.0))
                .text_xs()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text)
                                .child(v.name.clone()),
                        )
                        .child(badge(verdict_label(v.verdict), fg, bg)),
                )
                .child(
                    div()
                        .text_color(theme.text_muted)
                        .child(format!("{} — {detail}", v.key)),
                ),
        );
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ver(key: &str, name: &str, verdict: Verdict) -> Verification {
        Verification {
            key: key.into(),
            name: name.into(),
            check: "launchers + interpreter".into(),
            before: Some(false),
            after: Some(false),
            verdict,
            detail: None,
        }
    }

    #[test]
    fn notable_verifications_filter_ok_and_order_regressions_first() {
        let report = CleanupReport {
            verification: vec![
                ver("npm:/a:ok", "ok-tool", Verdict::Ok),
                ver("npm:/a:old", "broken-before", Verdict::PreExistingFailure),
                ver("npm:/a:rem", "gone", Verdict::RemovedAsExpected),
                ver("npm:/a:reg", "regressed", Verdict::Regression),
                ver("npm:/a:still", "stubborn", Verdict::StillPresent),
            ],
            ..CleanupReport::default()
        };
        let notable = notable_verifications(&report);
        let names: Vec<&str> = notable.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, vec!["regressed", "stubborn", "broken-before"]);
    }
}
