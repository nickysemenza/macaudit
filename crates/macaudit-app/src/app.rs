use std::path::PathBuf;
use std::time::{Duration, Instant};

use gpui::{
    div, prelude::*, Context, Entity, FocusHandle, Focusable, KeyDownEvent, Subscription, Window,
};
use macaudit::attribution::model::Axis;

use crate::store::{AuditStore, ModalKind, NavItem};
use crate::theme::Theme;
use crate::views::explore::render_explore;
use crate::views::input::{TextInput, TextInputEvent};
use crate::views::inspector::render_inspector;
use crate::views::lens::render_lens;
use crate::views::modal::render_modal;
use crate::views::overview::render_overview;
use crate::views::section::render_section;
use crate::views::sidebar::render_sidebar;
use crate::views::toolbar::render_toolbar;

pub struct MacAuditApp {
    pub store: AuditStore,
    pub search_input: Entity<TextInput>,
    pub root_input: Entity<TextInput>,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

impl Focusable for MacAuditApp {
    fn focus_handle(&self, _cx: &gpui::App) -> FocusHandle {
        self.focus.clone()
    }
}

impl MacAuditApp {
    pub fn new(store: AuditStore, cx: &mut Context<Self>) -> Self {
        let search_input = cx.new(|cx| TextInput::new("Search folders & files (⌘F)", cx));
        let root_input = cx.new(|cx| TextInput::new("/path/to/folder or ~/dev", cx));
        let focus = cx.focus_handle();

        let s1 = cx.subscribe(&search_input, |this, _, ev: &TextInputEvent, cx| match ev {
            TextInputEvent::Changed(val) | TextInputEvent::Submitted(val) => {
                match this.store.nav {
                    NavItem::Explore => this.store.set_explore_search(val.clone()),
                    _ => this.store.section_search = val.clone(),
                }
                cx.notify();
            }
            TextInputEvent::Escaped => {
                cx.notify();
            }
        });

        let s2 = cx.subscribe(&root_input, |this, _, ev: &TextInputEvent, cx| match ev {
            TextInputEvent::Submitted(val) => {
                if this.store.modal == Some(ModalKind::CustomRoot) {
                    this.store.dismiss_modal();
                    this.store.start_run(PathBuf::from(val));
                    cx.notify();
                }
            }
            TextInputEvent::Escaped => {
                if this.store.modal == Some(ModalKind::CustomRoot) {
                    this.store.dismiss_modal();
                    cx.notify();
                }
            }
            TextInputEvent::Changed(_) => {}
        });

        // Drive scan, live-file, search, correlation, and cleanup event queues.
        // Streaming Progress/Finding bursts coalesce UI repaints to ~100ms while
        // terminal and interactive events notify immediately.
        cx.spawn(async move |entity, cx| {
            let coalesce_interval = Duration::from_millis(100);
            let mut dirty = false;
            let mut last_notify = Instant::now()
                .checked_sub(coalesce_interval)
                .unwrap_or_else(Instant::now);

            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(50))
                    .await;
                let keep_going = entity.update(cx, |this, cx| {
                    let outcome = this.store.drain_events_detailed();
                    if outcome.changed {
                        dirty = true;
                    }
                    let now = Instant::now();
                    if outcome.immediate
                        || (dirty && now.duration_since(last_notify) >= coalesce_interval)
                    {
                        dirty = false;
                        last_notify = now;
                        cx.notify();
                    }
                });
                if keep_going.is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            store,
            search_input,
            root_input,
            focus,
            _subscriptions: vec![s1, s2],
        }
    }

    pub fn sync_search_input(&mut self, cx: &mut Context<Self>) {
        let (placeholder, value) = match &self.store.nav {
            NavItem::Explore => (
                "Search folders & files (⌘F)",
                self.store.explore_search.clone(),
            ),
            _ => ("Filter section (⌘F)", self.store.section_search.clone()),
        };
        self.search_input.update(cx, |inp, cx| {
            inp.set_placeholder(placeholder, cx);
            inp.set_value(value, cx);
        });
    }

    pub fn select_nav(&mut self, nav: NavItem, cx: &mut Context<Self>) {
        self.store.select_nav(nav.clone());
        if nav == NavItem::Explore {
            let current = self.store.explore_search.clone();
            if current.trim().is_empty() {
                self.store.set_explore_search(String::new());
            } else if !self.store.explore_search_pending
                && self.store.explore_search_dirs.is_empty()
                && self.store.explore_search_files.is_empty()
                && self.store.dir_tree.is_some()
            {
                self.store.set_explore_search(current);
            }
        }
        self.sync_search_input(cx);
        cx.notify();
    }

    pub fn navigate_explore(&mut self, path: PathBuf, record_back: bool, cx: &mut Context<Self>) {
        self.store.navigate_explore(path, record_back);
        self.sync_search_input(cx);
        cx.notify();
    }

    pub fn explore_back(&mut self, cx: &mut Context<Self>) {
        self.store.explore_back();
        self.sync_search_input(cx);
        cx.notify();
    }

    pub fn explore_up(&mut self, cx: &mut Context<Self>) {
        self.store.explore_up();
        self.sync_search_input(cx);
        cx.notify();
    }

    pub fn show_fs_findings_under_roots(&mut self, roots: Vec<PathBuf>, cx: &mut Context<Self>) {
        self.store.show_fs_findings_under_roots(roots);
        self.sync_search_input(cx);
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let ks = &event.keystroke;
        if ks.modifiers.platform {
            match ks.key.as_str() {
                "r" => {
                    if self.store.can_refresh() {
                        self.store.refresh_all();
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                "f" => {
                    if matches!(self.store.nav, NavItem::Explore | NavItem::Section(_)) {
                        self.search_input
                            .read(cx)
                            .focus_handle(cx)
                            .focus(window, cx);
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                "i" => {
                    self.store.show_inspector = !self.store.show_inspector;
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
                "[" => {
                    if self.store.nav == NavItem::Explore {
                        self.explore_back(cx);
                    }
                    cx.stop_propagation();
                    return;
                }
                "q" => {
                    cx.quit();
                    return;
                }
                _ => {}
            }
        }
        if ks.key == "escape" && self.store.modal.is_some() {
            self.store.dismiss_modal();
            cx.notify();
            cx.stop_propagation();
        }
    }
}

impl Render for MacAuditApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::from_appearance(window.appearance());

        let main_view = match &self.store.nav {
            NavItem::Explore => render_explore(self, &theme, cx),
            NavItem::Overview => render_overview(self, &theme, cx),
            NavItem::Projects => render_lens(self, Axis::Projects, &theme, cx),
            NavItem::AppStorage => render_lens(self, Axis::AppStorage, &theme, cx),
            NavItem::Section(sec) => render_section(self, *sec, &theme, cx),
        };

        let modal = render_modal(self, &theme, cx);

        div()
            .id("macaudit-root")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .relative()
            .size_full()
            .bg(theme.bg)
            .text_color(theme.text)
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(render_toolbar(self, &theme, cx))
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .overflow_hidden()
                    .child(render_sidebar(self, &theme, cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_hidden()
                            .child(main_view),
                    )
                    .when(self.store.show_inspector, |el| {
                        el.child(render_inspector(self, &theme, cx))
                    }),
            )
            .when_some(modal, |el, m| el.child(m))
    }
}
