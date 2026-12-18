use gpui::{
    div, prelude::*, px, ClipboardItem, Context, EventEmitter, FocusHandle, Focusable,
    KeyDownEvent, SharedString, Window,
};

use crate::theme::Theme;

#[derive(Clone, Debug)]
pub enum TextInputEvent {
    Changed(String),
    Submitted(String),
    Escaped,
}

pub struct TextInput {
    focus: FocusHandle,
    value: String,
    placeholder: SharedString,
}

impl EventEmitter<TextInputEvent> for TextInput {}

impl Focusable for TextInput {
    fn focus_handle(&self, _cx: &gpui::App) -> FocusHandle {
        self.focus.clone()
    }
}

impl TextInput {
    pub fn new(placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle(),
            value: String::new(),
            placeholder: placeholder.into(),
        }
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn set_value(&mut self, value: impl Into<String>, cx: &mut Context<Self>) {
        let next = value.into();
        if self.value != next {
            self.value = next;
            cx.notify();
        }
    }

    pub fn set_placeholder(
        &mut self,
        placeholder: impl Into<SharedString>,
        cx: &mut Context<Self>,
    ) {
        self.placeholder = placeholder.into();
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let ks = &event.keystroke;
        if ks.modifiers.platform {
            match ks.key.as_str() {
                "v" => {
                    if let Some(item) = cx.read_from_clipboard() {
                        if let Some(text) = item.text() {
                            let clean = text.replace(['\r', '\n'], "");
                            self.value.push_str(&clean);
                            cx.emit(TextInputEvent::Changed(self.value.clone()));
                            cx.notify();
                        }
                    }
                    cx.stop_propagation();
                    return;
                }
                "c" => {
                    cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                    cx.stop_propagation();
                    return;
                }
                "a" => {
                    cx.stop_propagation();
                    return;
                }
                "backspace" => {
                    self.value.clear();
                    cx.emit(TextInputEvent::Changed(self.value.clone()));
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
                _ => return,
            }
        }
        if ks.modifiers.control {
            return;
        }
        match ks.key.as_str() {
            "backspace" => {
                self.value.pop();
                cx.emit(TextInputEvent::Changed(self.value.clone()));
                cx.notify();
                cx.stop_propagation();
            }
            "enter" => {
                cx.emit(TextInputEvent::Submitted(self.value.clone()));
                cx.stop_propagation();
            }
            "escape" => {
                if !self.value.is_empty() {
                    self.value.clear();
                    cx.emit(TextInputEvent::Changed(String::new()));
                    cx.notify();
                }
                cx.emit(TextInputEvent::Escaped);
                cx.stop_propagation();
            }
            _ => {
                if let Some(ch) = &ks.key_char {
                    if !ch.chars().any(|c| c.is_control()) {
                        self.value.push_str(ch);
                        cx.emit(TextInputEvent::Changed(self.value.clone()));
                        cx.notify();
                        cx.stop_propagation();
                    }
                }
            }
        }
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::from_appearance(window.appearance());
        let focused = self.focus.is_focused(window);
        let empty = self.value.is_empty();

        div()
            .id("text-input")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.focus.focus(window, cx);
                    cx.notify();
                }),
            )
            .h(px(28.0))
            .px_2()
            .rounded(px(6.0))
            .bg(theme.surface)
            .border_1()
            .border_color(if focused { theme.accent } else { theme.border })
            .flex()
            .items_center()
            .justify_between()
            .gap_1()
            .text_xs()
            .cursor_text()
            .child(
                div()
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(if empty { theme.text_dim } else { theme.text })
                    .child(if empty {
                        self.placeholder.clone()
                    } else {
                        SharedString::from(self.value.clone())
                    })
                    .when(focused, |el| {
                        el.child(div().w(px(1.5)).h(px(13.0)).ml(px(1.0)).bg(theme.accent))
                    }),
            )
            .when(!empty, |el| {
                el.child(
                    div()
                        .id("clear-input")
                        .px_1()
                        .rounded(px(3.0))
                        .text_color(theme.text_dim)
                        .hover(|s| s.text_color(theme.text).bg(theme.surface_hover))
                        .cursor_pointer()
                        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.value.clear();
                            cx.emit(TextInputEvent::Changed(String::new()));
                            cx.notify();
                        }))
                        .child("x"),
                )
            })
    }
}
