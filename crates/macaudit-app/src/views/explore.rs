use std::path::PathBuf;

use gpui::{div, prelude::*, px, relative, uniform_list, AnyElement, Context, SharedString};

use crate::app::MacAuditApp;
use crate::fmt;
use crate::store::{
    ExploreSelection, ExploreSortCol, SectionStatus, EXPLORE_TREEMAP_H, EXPLORE_TREEMAP_W,
};
use crate::theme::Theme;
use crate::views::empty_state;

pub fn render_explore(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let view = store.cached_explore_view();

    let mut root = div()
        .size_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(theme.bg)
        .overflow_hidden();

    // Error banner if root selection failed
    if let Some(err) = &store.root_error {
        root = root.child(
            div()
                .flex_shrink_0()
                .px_4()
                .py_2()
                .bg(theme.warning_bg)
                .border_b_1()
                .border_color(theme.warning)
                .flex()
                .items_center()
                .justify_between()
                .text_xs()
                .text_color(theme.warning)
                .child(format!("Could not scan root: {err}"))
                .child(
                    div()
                        .id("dismiss-root-err")
                        .px_2()
                        .py_1()
                        .rounded(px(4.0))
                        .cursor_pointer()
                        .hover(|s| s.bg(theme.surface_hover))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.root_error = None;
                            cx.notify();
                        }))
                        .child("Dismiss"),
                ),
        );
    }

    // Full Disk Access banner when missing and errors occurred
    let walk_errors = store.dir_tree.as_ref().map_or(0, |t| t.errors);
    if !store.has_full_disk_access && !store.fake {
        root = root.child(
            div()
                .flex_shrink_0()
                .px_4()
                .py_2()
                .bg(theme.reclaimable_bg)
                .border_b_1()
                .border_color(theme.reclaimable)
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .text_xs()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_color(theme.text)
                        .child(if walk_errors > 0 {
                            format!(
                                "Full Disk Access is off ({} protected directories skipped). Grant access in System Settings to measure protected Library folders.",
                                fmt::count(walk_errors)
                            )
                        } else {
                            "Full Disk Access is off. Protected folders (Mail, Messages, Safari, Time Machine) may be skipped.".to_string()
                        }),
                )
                .child(
                    div()
                        .id("open-fda")
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .px_2()
                        .py_1()
                        .rounded(px(5.0))
                        .bg(theme.surface)
                        .border_1()
                        .border_color(theme.border)
                        .text_color(theme.text)
                        .cursor_pointer()
                        .hover(|s| s.bg(theme.surface_hover))
                        .on_click(|_, _, _| fmt::open_full_disk_access_settings())
                        .child("Open System Settings"),
                ),
        );
    }

    // Navigation & breadcrumb bar
    let current_dir = store
        .current_dir
        .clone()
        .unwrap_or_else(|| store.selected_root.clone());
    let crumbs = fmt::breadcrumbs(&current_dir, &store.selected_root, store.home());

    let mut crumb_bar = div()
        .flex_shrink_0()
        .h(px(38.0))
        .px_4()
        .bg(theme.surface)
        .border_b_1()
        .border_color(theme.border_subtle)
        .flex()
        .items_center()
        .gap_2()
        .overflow_hidden();

    crumb_bar = crumb_bar
        .child(nav_chip(
            "explore-back",
            "← Back",
            store.can_explore_back(),
            theme,
            cx.listener(|this, _, _, cx| {
                this.explore_back(cx);
            }),
        ))
        .child(nav_chip(
            "explore-up",
            "↑ Up",
            store.can_explore_up(),
            theme,
            cx.listener(|this, _, _, cx| {
                this.explore_up(cx);
            }),
        ));

    let mut crumb_trail = div()
        .flex()
        .items_center()
        .gap_1()
        .overflow_hidden()
        .text_xs();
    for (idx, (label, path)) in crumbs.into_iter().enumerate() {
        if idx > 0 {
            crumb_trail = crumb_trail.child(div().text_color(theme.text_dim).child("/"));
        }
        let is_last = path == current_dir;
        let nav_path = path.clone();
        crumb_trail = crumb_trail.child(
            div()
                .id(SharedString::from(format!("crumb-{idx}")))
                .px(px(5.0))
                .py(px(2.0))
                .rounded(px(4.0))
                .text_color(if is_last {
                    theme.text
                } else {
                    theme.text_muted
                })
                .font_weight(if is_last {
                    gpui::FontWeight::SEMIBOLD
                } else {
                    gpui::FontWeight::NORMAL
                })
                .when(!is_last, |el| {
                    el.cursor_pointer()
                        .hover(|s| s.bg(theme.surface_hover).text_color(theme.text))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.navigate_explore(nav_path.clone(), true, cx);
                        }))
                })
                .child(label),
        );
    }
    crumb_bar = crumb_bar.child(crumb_trail);

    // Right side of breadcrumb bar: current folder summary stats
    if let Some(view) = &view {
        let summary = &view.summary;
        crumb_bar = crumb_bar.child(
            div()
                .ml_auto()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap_3()
                .text_xs()
                .text_color(theme.text_muted)
                .child(format!(
                    "{} · {} files · {} folders",
                    fmt::bytes(summary.alloc),
                    fmt::count(summary.files),
                    fmt::count(summary.dirs)
                ))
                .child(
                    div()
                        .id("explore-reveal-curr")
                        .px_2()
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(theme.surface_alt)
                        .border_1()
                        .border_color(theme.border)
                        .text_color(theme.text)
                        .cursor_pointer()
                        .hover(|s| s.bg(theme.surface_hover))
                        .on_click({
                            let p = current_dir.clone();
                            move |_, _, _| fmt::reveal_in_finder(&p)
                        })
                        .child("Reveal"),
                ),
        );
    }
    root = root.child(crumb_bar);

    // Body: search results vs normal treemap + directory list
    let search_q = store.explore_search.trim();
    if !search_q.is_empty() {
        root = root.child(render_explore_search(app, theme, cx));
        return root.into_any_element();
    }

    let Some(view) = view else {
        let subtitle = match store.status.get(&macaudit::model::ScannerId::Fs) {
            Some(SectionStatus::Scanning { msg, done, .. }) => {
                if msg.is_empty() {
                    format!("Walking filesystem ({} entries)...", fmt::count(*done))
                } else {
                    msg.clone()
                }
            }
            Some(SectionStatus::Failed(err)) => err.clone(),
            _ => "Indexing selected folder...".into(),
        };
        root = root.child(empty_state("Building directory tree", subtitle, theme));
        return root.into_any_element();
    };

    let total_alloc = view.summary.alloc;

    // Treemap section (precomputed in cached ExploreViewSnapshot)
    let mut treemap_canvas = div()
        .relative()
        .w_full()
        .h(px(230.0))
        .rounded_lg()
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border_subtle)
        .overflow_hidden();

    for (idx, tile) in view.tiles.iter().enumerate() {
        let is_hovered = store.hovered_tile.as_deref() == Some(tile.id.as_str());
        let is_selected = store
            .selected_explore
            .as_ref()
            .is_some_and(|s| s.path.to_string_lossy() == tile.id.as_str());
        let fill = theme.treemap_fill(tile.color_index, tile.is_residual, is_hovered);
        let show_title = tile.rect.w >= 76.0 && tile.rect.h >= 28.0;
        let show_size = tile.rect.w >= 76.0 && tile.rect.h >= 46.0;
        let tile_id_hover = tile.id.clone();
        let tile_path = PathBuf::from(&tile.id);
        let tile_is_residual = tile.is_residual;
        let tile_value = tile.value;
        let tile_text_color = if tile.is_residual {
            theme.text_muted
        } else if theme.is_dark {
            gpui::rgb(0xf8fafc).into()
        } else {
            gpui::rgb(0x0f172a).into()
        };

        let mut tile_el = div()
            .id(SharedString::from(format!("tm-tile-{idx}")))
            .absolute()
            .left(relative(tile.rect.x / EXPLORE_TREEMAP_W))
            .top(relative(tile.rect.y / EXPLORE_TREEMAP_H))
            .w(relative(tile.rect.w / EXPLORE_TREEMAP_W))
            .h(relative(tile.rect.h / EXPLORE_TREEMAP_H))
            .p(px(1.5))
            .child(
                div()
                    .size_full()
                    .rounded(px(4.0))
                    .bg(fill)
                    .border_1()
                    .border_color(if is_selected {
                        theme.text
                    } else if is_hovered {
                        theme.accent
                    } else {
                        theme.bg
                    })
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
                                .text_color(tile_text_color)
                                .whitespace_nowrap()
                                .overflow_hidden()
                                .child(tile.label.clone()),
                        )
                    })
                    .when(show_size, |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(tile_text_color)
                                .whitespace_nowrap()
                                .child(fmt::bytes(tile_value)),
                        )
                    }),
            )
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                let changed = if *hovered {
                    if this.store.hovered_tile.as_deref() != Some(tile_id_hover.as_str()) {
                        this.store.hovered_tile = Some(tile_id_hover.clone());
                        true
                    } else {
                        false
                    }
                } else if this.store.hovered_tile.as_deref() == Some(tile_id_hover.as_str()) {
                    this.store.hovered_tile = None;
                    true
                } else {
                    false
                };
                if changed {
                    cx.notify();
                }
            }));

        if !tile_is_residual {
            tile_el = tile_el
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.navigate_explore(tile_path.clone(), true, cx);
                }));
        }

        treemap_canvas = treemap_canvas.child(tile_el);
    }

    // Hover status strip under treemap
    let hover_caption = store
        .hovered_tile
        .as_deref()
        .and_then(|hid| {
            view.children
                .iter()
                .find(|c| c.path.to_string_lossy() == hid)
                .map(|c| {
                    let pct = if total_alloc > 0 {
                        (c.alloc as f64 / total_alloc as f64) * 100.0
                    } else {
                        0.0
                    };
                    format!(
                        "{} — {} ({pct:.1}%) · {} files · Click to open",
                        c.name,
                        fmt::bytes(c.alloc),
                        fmt::count(c.files)
                    )
                })
        })
        .unwrap_or_else(|| {
            "Click any tile or folder row to drill down. Select a row to inspect or Move to Trash."
                .into()
        });

    let treemap_block = div()
        .flex_shrink_0()
        .px_4()
        .pt_3()
        .pb_2()
        .flex()
        .flex_col()
        .gap_1()
        .child(treemap_canvas)
        .child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .overflow_hidden()
                .whitespace_nowrap()
                .child(hover_caption),
        );

    // Table header with sort toggles (matches row gap_2 + widths)
    let header = div()
        .flex_shrink_0()
        .px_4()
        .py_2()
        .bg(theme.surface)
        .border_t_1()
        .border_b_1()
        .border_color(theme.border_subtle)
        .flex()
        .items_center()
        .gap_2()
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(theme.text_muted)
        .child(div().w(px(8.0)))
        .child(div().flex_1().child(sort_header(
            "ex-sort-name",
            "Name",
            ExploreSortCol::Name,
            store.explore_sort,
            store.explore_sort_asc,
            theme,
            cx,
        )))
        .child(div().w(px(44.0)))
        .child(div().w(px(90.0)).flex().justify_end().child(sort_header(
            "ex-sort-files",
            "Files",
            ExploreSortCol::Files,
            store.explore_sort,
            store.explore_sort_asc,
            theme,
            cx,
        )))
        .child(div().w(px(100.0)).flex().justify_end().child(sort_header(
            "ex-sort-alloc",
            "Size",
            ExploreSortCol::Alloc,
            store.explore_sort,
            store.explore_sort_asc,
            theme,
            cx,
        )))
        .child(div().w(px(86.0)).text_right().child("Share"));

    // Virtualized rows: subdirectories + optional live files header + live top files
    let child_count = view.children.len();
    let live_count = store.live_files.len();
    let total_rows = child_count + if live_count > 0 { 1 + live_count } else { 0 };
    let theme = *theme;

    let rows = uniform_list(
        SharedString::from(format!("explore-rows:{}", current_dir.display())),
        total_rows,
        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
            let app: &MacAuditApp = this;
            let selected_path = app.store.selected_explore.as_ref().map(|s| &s.path);
            let mut items = Vec::with_capacity(range.len());

            for ix in range {
                if ix < child_count {
                    let Some(child) = view.children.get(ix) else {
                        items.push(div().w_full().h(px(34.0)).into_any_element());
                        continue;
                    };
                    let frac = if total_alloc > 0 {
                        (child.alloc as f64 / total_alloc as f64).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let selected = selected_path.is_some_and(|p| p == &child.path);
                    let swatch = view
                        .tile_color_by_path
                        .get(&child.path)
                        .copied()
                        .map(|ci| theme.palette(ci))
                        .unwrap_or(theme.surface_alt);
                    let child_sel = ExploreSelection {
                        path: child.path.clone(),
                        is_file: false,
                        alloc: child.alloc,
                        apparent: Some(child.apparent),
                        files: Some(child.files),
                        dirs: Some(child.dirs),
                    };
                    let open_path = child.path.clone();
                    let open_btn_path = child.path.clone();

                    items.push(
                        div()
                            .id(SharedString::from(format!("ex-dir-{ix}")))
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
                            .gap_2()
                            .text_xs()
                            .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, _, cx| {
                                if ev.click_count() >= 2 {
                                    this.navigate_explore(open_path.clone(), true, cx);
                                } else {
                                    this.store.selected_explore = Some(child_sel.clone());
                                    cx.notify();
                                }
                            }))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded(px(2.0))
                                    .bg(swatch),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.text)
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .child(format!("{}/", child.name)),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("ex-open-{ix}")))
                                    .flex_shrink_0()
                                    .w(px(44.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(theme.surface_alt)
                                    .text_color(theme.text_muted)
                                    .text_center()
                                    .hover(move |s| s.text_color(theme.text).bg(theme.border))
                                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.navigate_explore(open_btn_path.clone(), true, cx);
                                    }))
                                    .child("Open"),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(90.0))
                                    .text_right()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.text_muted)
                                    .child(fmt::count(child.files)),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(100.0))
                                    .text_right()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(theme.text)
                                    .child(fmt::bytes(child.alloc)),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(86.0))
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap_1()
                                    .child(
                                        div()
                                            .w(px(42.0))
                                            .h(px(5.0))
                                            .rounded(px(2.5))
                                            .bg(theme.surface_alt)
                                            .overflow_hidden()
                                            .child(
                                                div().h_full().w(relative(frac as f32)).bg(swatch),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w(px(36.0))
                                            .text_right()
                                            .whitespace_nowrap()
                                            .text_color(theme.text_dim)
                                            .child(format!("{:.0}%", frac * 100.0)),
                                    ),
                            )
                            .into_any_element(),
                    );
                } else if live_count > 0 && ix == child_count {
                    items.push(
                        div()
                            .id("ex-live-files-hdr")
                            .w_full()
                            .h(px(34.0))
                            .px_4()
                            .overflow_hidden()
                            .bg(theme.surface_alt)
                            .border_b_1()
                            .border_color(theme.border_subtle)
                            .flex()
                            .items_center()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_muted)
                            .whitespace_nowrap()
                            .child(format!("Largest files in this folder ({live_count})"))
                            .into_any_element(),
                    );
                } else {
                    let file_ix = ix - child_count - 1;
                    let Some(file) = app.store.live_files.get(file_ix) else {
                        items.push(div().w_full().h(px(34.0)).into_any_element());
                        continue;
                    };
                    let selected = selected_path.is_some_and(|p| p == &file.path);
                    let name = file
                        .path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| file.path.display().to_string());
                    let file_sel = ExploreSelection {
                        path: file.path.clone(),
                        is_file: true,
                        alloc: file.alloc,
                        apparent: None,
                        files: None,
                        dirs: None,
                    };
                    items.push(
                        div()
                            .id(SharedString::from(format!("ex-file-{file_ix}")))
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
                            .gap_2()
                            .text_xs()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store.selected_explore = Some(file_sel.clone());
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded_full()
                                    .bg(theme.text_dim),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.text)
                                    .child(name),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(100.0))
                                    .text_right()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.text)
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .child(fmt::bytes(file.alloc)),
                            )
                            .child(div().flex_shrink_0().w(px(86.0)))
                            .into_any_element(),
                    );
                }
            }

            items
        }),
    )
    .flex_1()
    .w_full();

    root = root.child(treemap_block).child(header).child(rows);
    root.into_any_element()
}

fn render_explore_search(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let dirs = &store.explore_search_dirs;
    let files = &store.explore_search_files;
    let pending = store.explore_search_pending;

    let mut container = div()
        .flex_1()
        .min_h_0()
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden();

    // Subtle search status + clear strip
    let status_text = if pending {
        if dirs.is_empty() && files.is_empty() {
            format!("Searching for \"{}\"...", store.explore_search.trim())
        } else {
            format!(
                "Searching... ({} folders, {} files so far)",
                dirs.len(),
                files.len()
            )
        }
    } else {
        format!(
            "{} folders · {} files matching \"{}\"",
            dirs.len(),
            files.len(),
            store.explore_search.trim()
        )
    };
    container = container.child(
        div()
            .flex_shrink_0()
            .px_4()
            .py_2()
            .bg(theme.surface)
            .border_b_1()
            .border_color(theme.border_subtle)
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .text_xs()
            .child(
                div()
                    .text_color(theme.text_muted)
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(status_text),
            )
            .child(
                div()
                    .id("explore-clear-search")
                    .flex_shrink_0()
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(theme.surface_alt)
                    .border_1()
                    .border_color(theme.border)
                    .text_color(theme.text)
                    .cursor_pointer()
                    .hover(|s| s.bg(theme.surface_hover))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.set_explore_search(String::new());
                        this.search_input
                            .update(cx, |inp, cx| inp.set_value("", cx));
                        cx.notify();
                    }))
                    .child("Clear search"),
            ),
    );

    if (pending || (store.dir_tree.is_none() && store.is_scanning()))
        && dirs.is_empty()
        && files.is_empty()
    {
        let (title, subtitle) = if store.dir_tree.is_none() {
            (
                "Building directory tree...",
                format!(
                    "Indexing {} before searching for \"{}\".",
                    fmt::abbreviate_home(&store.selected_root, store.home()),
                    store.explore_search
                ),
            )
        } else {
            (
                "Searching...",
                format!(
                    "Looking under {} for \"{}\".",
                    fmt::abbreviate_home(&store.selected_root, store.home()),
                    store.explore_search
                ),
            )
        };
        return container
            .child(empty_state(title, subtitle, theme))
            .into_any_element();
    }

    if dirs.is_empty() && files.is_empty() {
        return container
            .child(empty_state(
                "No matching folders or files",
                format!(
                    "Nothing under {} matched \"{}\".",
                    store.selected_root.display(),
                    store.explore_search
                ),
                theme,
            ))
            .into_any_element();
    }

    let dir_count = dirs.len();
    let file_count = files.len();
    let dir_section_len = if dir_count > 0 { 1 + dir_count } else { 0 };
    let file_section_len = if file_count > 0 { 1 + file_count } else { 0 };
    let total_rows = dir_section_len + file_section_len;
    let theme = *theme;

    let list = uniform_list(
        SharedString::from(format!("explore-search-rows:{}", store.explore_search)),
        total_rows,
        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
            let app: &MacAuditApp = this;
            let home = app.store.home();
            let selected_path = app.store.selected_explore.as_ref().map(|s| &s.path);
            let mut items = Vec::with_capacity(range.len());

            for ix in range {
                if dir_count > 0 && ix == 0 {
                    items.push(
                        div()
                            .id("es-dirs-hdr")
                            .w_full()
                            .h(px(34.0))
                            .px_4()
                            .overflow_hidden()
                            .bg(theme.surface_alt)
                            .border_b_1()
                            .border_color(theme.border_subtle)
                            .flex()
                            .items_center()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_muted)
                            .whitespace_nowrap()
                            .child(format!("Matching folders ({dir_count})"))
                            .into_any_element(),
                    );
                } else if dir_count > 0 && ix < dir_section_len {
                    let dir_ix = ix - 1;
                    let Some(d) = app.store.explore_search_dirs.get(dir_ix) else {
                        items.push(div().w_full().h(px(34.0)).into_any_element());
                        continue;
                    };
                    let rel = fmt::abbreviate_home(&d.path, home);
                    let open_path = d.path.clone();
                    items.push(
                        div()
                            .id(SharedString::from(format!("es-dir-{dir_ix}")))
                            .w_full()
                            .h(px(34.0))
                            .px_4()
                            .overflow_hidden()
                            .border_b_1()
                            .border_color(theme.border_subtle)
                            .hover(move |s| s.bg(theme.surface_hover))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .text_xs()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.navigate_explore(open_path.clone(), true, cx);
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.text)
                                    .child(rel),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(theme.text)
                                    .child(fmt::bytes(d.alloc)),
                            )
                            .into_any_element(),
                    );
                } else if file_count > 0 && ix == dir_section_len {
                    items.push(
                        div()
                            .id("es-files-hdr")
                            .w_full()
                            .h(px(34.0))
                            .px_4()
                            .overflow_hidden()
                            .bg(theme.surface_alt)
                            .border_b_1()
                            .border_color(theme.border_subtle)
                            .flex()
                            .items_center()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_muted)
                            .whitespace_nowrap()
                            .child(format!("Matching largest files ({file_count})"))
                            .into_any_element(),
                    );
                } else {
                    let file_ix = ix - dir_section_len - 1;
                    let Some(f) = app.store.explore_search_files.get(file_ix) else {
                        items.push(div().w_full().h(px(34.0)).into_any_element());
                        continue;
                    };
                    let selected = selected_path.is_some_and(|p| p == &f.path);
                    let rel = fmt::abbreviate_home(&f.path, home);
                    let file_sel = ExploreSelection {
                        path: f.path.clone(),
                        is_file: true,
                        alloc: f.alloc,
                        apparent: None,
                        files: None,
                        dirs: None,
                    };
                    items.push(
                        div()
                            .id(SharedString::from(format!("es-file-{file_ix}")))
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
                                this.store.selected_explore = Some(file_sel.clone());
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.text)
                                    .child(rel),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(theme.text)
                                    .child(fmt::bytes(f.alloc)),
                            )
                            .into_any_element(),
                    );
                }
            }

            items
        }),
    )
    .flex_1()
    .w_full();

    container.child(list).into_any_element()
}

fn nav_chip(
    id: &'static str,
    label: &'static str,
    enabled: bool,
    theme: &Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .px_2()
        .py(px(3.0))
        .rounded(px(5.0))
        .bg(theme.surface_alt)
        .border_1()
        .border_color(theme.border_subtle)
        .text_xs()
        .text_color(if enabled { theme.text } else { theme.text_dim })
        .when(enabled, |el| {
            el.cursor_pointer()
                .hover(|s| s.bg(theme.surface_hover))
                .on_click(on_click)
        })
        .child(label)
        .into_any_element()
}

fn sort_header(
    id: &'static str,
    label: &'static str,
    col: ExploreSortCol,
    current: ExploreSortCol,
    asc: bool,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let text = if current == col {
        format!("{label} {}", if asc { "↑" } else { "↓" })
    } else {
        label.to_string()
    };
    div()
        .id(id)
        .cursor_pointer()
        .text_color(if current == col {
            theme.text
        } else {
            theme.text_muted
        })
        .hover(|s| s.text_color(theme.text))
        .on_click(cx.listener(move |this, _, _, cx| {
            if this.store.explore_sort == col {
                this.store.explore_sort_asc = !this.store.explore_sort_asc;
            } else {
                this.store.explore_sort = col;
                this.store.explore_sort_asc = col == ExploreSortCol::Name;
            }
            cx.notify();
        }))
        .child(text)
        .into_any_element()
}
