pub mod explore;
pub mod input;
pub mod inspector;
pub mod lens;
pub mod modal;
pub mod overview;
pub mod section;
pub mod sidebar;
pub mod toolbar;

use gpui::{div, prelude::*, px, AnyElement, Div, Hsla, SharedString};
use macaudit::model::Severity;

use crate::fmt;
use crate::theme::Theme;

pub fn card(theme: &Theme) -> Div {
    div()
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border_subtle)
        .rounded_lg()
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
}

pub fn badge(label: impl Into<SharedString>, fg: Hsla, bg: Hsla) -> Div {
    div()
        .px(px(6.0))
        .py(px(1.5))
        .rounded(px(4.0))
        .bg(bg)
        .text_color(fg)
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .child(label.into())
}

pub fn severity_badge(severity: Severity, theme: &Theme) -> Div {
    let label = match severity {
        Severity::Info => "Info",
        Severity::Attention => "Attention",
        Severity::Reclaimable => "Reclaimable",
        Severity::Warning => "Warning",
    };
    badge(
        label,
        theme.severity_fg(severity),
        theme.severity_bg(severity),
    )
}

pub fn kv_row(
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    theme: &Theme,
) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .text_xs()
        .child(div().text_color(theme.text_muted).child(label.into()))
        .child(
            div()
                .text_color(theme.text)
                .font_weight(gpui::FontWeight::MEDIUM)
                .child(value.into()),
        )
}

pub fn segmented_bar(
    segments: &[(String, u64, Hsla)],
    capacity: u64,
    trailing: Option<String>,
    theme: &Theme,
) -> AnyElement {
    let cap = capacity.max(1) as f64;
    let mut bar = div()
        .w_full()
        .h(px(12.0))
        .rounded(px(6.0))
        .bg(theme.surface_alt)
        .overflow_hidden()
        .flex()
        .flex_row()
        .gap(px(1.0));

    for (_, bytes, color) in segments {
        if *bytes == 0 {
            continue;
        }
        let frac = ((*bytes as f64) / cap).clamp(0.0, 1.0) as f32;
        if frac > 0.002 {
            bar = bar.child(
                div()
                    .h_full()
                    .flex_grow_1()
                    .w(gpui::relative(frac))
                    .bg(*color),
            );
        }
    }

    let mut legend = div().flex().flex_wrap().items_center().gap_3().text_xs();
    for (name, bytes, color) in segments.iter().take(7) {
        if *bytes == 0 {
            continue;
        }
        legend = legend.child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .child(div().w(px(8.0)).h(px(8.0)).rounded(px(2.0)).bg(*color))
                .child(div().text_color(theme.text_muted).child(name.clone()))
                .child(div().text_color(theme.text_dim).child(fmt::bytes(*bytes))),
        );
    }
    if let Some(t) = trailing {
        legend = legend.child(div().ml_auto().text_color(theme.text_muted).child(t));
    }

    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(bar)
        .child(legend)
        .into_any_element()
}

pub fn metric_bar(fraction: f32, secondary: Option<f32>, tint: Hsla, theme: &Theme) -> Div {
    let clamped = fraction.clamp(0.0, 1.0);
    let mut track = div()
        .relative()
        .w_full()
        .h(px(10.0))
        .rounded(px(5.0))
        .bg(theme.surface_alt)
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(gpui::relative(clamped))
                .bg(tint)
                .rounded(px(5.0)),
        );
    if let Some(sec) = secondary {
        let s = sec.clamp(0.0, 1.0);
        if s > 0.01 {
            track = track.child(
                div()
                    .absolute()
                    .top(px(3.0))
                    .left(px(2.0))
                    .h(px(4.0))
                    .w(gpui::relative(s))
                    .rounded(px(2.0))
                    .bg(gpui::hsla(0.0, 0.0, 1.0, 0.45)),
            );
        }
    }
    track
}

pub fn empty_state(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    theme: &Theme,
) -> Div {
    div()
        .size_full()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .p_8()
        .child(
            div()
                .text_base()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text)
                .child(title.into()),
        )
        .child(
            div()
                .text_sm()
                .text_color(theme.text_muted)
                .child(subtitle.into()),
        )
}
