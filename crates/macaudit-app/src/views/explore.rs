use std::path::PathBuf;

use gpui::{div, prelude::*, px, relative, AnyElement, Context, SharedString};

use crate::app::MacAuditApp;
use crate::fmt;
use crate::squarify::{self, RectF, TreemapInput};
use crate::store::{ExploreSelection, ExploreSortCol, SectionStatus};
use crate::theme::Theme;
use crate::views::empty_state;

const TREEMAP_W: f32 = 1000.0;
const TREEMAP_H: f32 = 340.0;

pub fn render_explore(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;

    let mut root = div()
        .size_full()
        .flex()
        .flex_col()
        .bg(theme.bg)
        .overflow_hidden();

    // Error banner if root selection failed
    if let Some(err) = &store.root_error {
        root = root.child(
            div()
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
                this.store.explore_back();
                cx.notify();
            }),
        ))
        .child(nav_chip(
            "explore-up",
            "↑ Up",
            store.can_explore_up(),
            theme,
            cx.listener(|this, _, _, cx| {
                this.store.explore_up();
                cx.notify();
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
                            this.store.navigate_explore(nav_path.clone(), true);
                            cx.notify();
                        }))
                })
                .child(label),
        );
    }
    crumb_bar = crumb_bar.child(crumb_trail);

    // Right side of breadcrumb bar: current folder summary stats
    if let Some(summary) = store.current_dir_summary() {
        crumb_bar = crumb_bar.child(
            div()
                .ml_auto()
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

    let Some(summary) = store.current_dir_summary() else {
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

    let children = store.explore_children_sorted();
    let total_alloc = summary.alloc;

    // Build treemap inputs from the largest 24 folders by allocated size,
    // independent of the table's sort column/direction.
    let mut largest_children = children.clone();
    largest_children.sort_by(|a, b| b.alloc.cmp(&a.alloc).then_with(|| a.name.cmp(&b.name)));
    let mut tile_color_by_path: std::collections::HashMap<std::path::PathBuf, usize> =
        std::collections::HashMap::new();
    let mut inputs: Vec<TreemapInput> = largest_children
        .iter()
        .take(24)
        .enumerate()
        .map(|(i, child)| {
            tile_color_by_path.insert(child.path.clone(), i);
            TreemapInput {
                id: child.path.to_string_lossy().into_owned(),
                label: child.name.clone(),
                value: child.alloc,
                color_index: i,
                is_residual: false,
            }
        })
        .collect();
    let shown_children_sum: u64 = inputs.iter().map(|i| i.value).sum();
    let residual = total_alloc.saturating_sub(shown_children_sum);
    if residual > 0 {
        inputs.push(TreemapInput {
            id: "__residual__".into(),
            label: "Files & smaller folders".into(),
            value: residual,
            color_index: 0,
            is_residual: true,
        });
    }
    let tiles = squarify::layout(&inputs, RectF::new(0.0, 0.0, TREEMAP_W, TREEMAP_H));

    // Treemap section
    let mut treemap_canvas = div()
        .relative()
        .w_full()
        .h(px(230.0))
        .rounded_lg()
        .bg(theme.surface)
        .border_1()
        .border_color(theme.border_subtle)
        .overflow_hidden();

    for (idx, tile) in tiles.into_iter().enumerate() {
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
            .left(relative(tile.rect.x / TREEMAP_W))
            .top(relative(tile.rect.y / TREEMAP_H))
            .w(relative(tile.rect.w / TREEMAP_W))
            .h(relative(tile.rect.h / TREEMAP_H))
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
                if *hovered {
                    this.store.hovered_tile = Some(tile_id_hover.clone());
                } else if this.store.hovered_tile.as_deref() == Some(tile_id_hover.as_str()) {
                    this.store.hovered_tile = None;
                }
                cx.notify();
            }));

        if !tile_is_residual {
            tile_el = tile_el
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.store.navigate_explore(tile_path.clone(), true);
                    cx.notify();
                }));
        }

        treemap_canvas = treemap_canvas.child(tile_el);
    }

    // Hover status strip under treemap
    let hover_caption = store
        .hovered_tile
        .as_deref()
        .and_then(|hid| {
            children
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
                .child(hover_caption),
        );

    // Table header with sort toggles (matches row gap_2 + widths)
    let header = div()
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

    // Scrollable rows: subdirectories + live top files in this directory
    let mut rows = div()
        .id("explore-rows")
        .flex_1()
        .overflow_y_scroll()
        .flex()
        .flex_col();

    for (idx, child) in children.iter().enumerate() {
        let frac = if total_alloc > 0 {
            (child.alloc as f64 / total_alloc as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let selected = store
            .selected_explore
            .as_ref()
            .is_some_and(|s| s.path == child.path);
        let swatch = tile_color_by_path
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

        rows = rows.child(
            div()
                .id(SharedString::from(format!("ex-dir-{idx}")))
                .px_4()
                .h(px(34.0))
                .border_b_1()
                .border_color(theme.border_subtle)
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
                .gap_2()
                .text_xs()
                .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, _, cx| {
                    if ev.click_count() >= 2 {
                        this.store.navigate_explore(open_path.clone(), true);
                    } else {
                        this.store.selected_explore = Some(child_sel.clone());
                    }
                    cx.notify();
                }))
                .child(div().w(px(8.0)).h(px(8.0)).rounded(px(2.0)).bg(swatch))
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_color(theme.text)
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .child(format!("{}/", child.name)),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("ex-open-{idx}")))
                        .w(px(44.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(theme.surface_alt)
                        .text_color(theme.text_muted)
                        .text_center()
                        .hover(|s| s.text_color(theme.text).bg(theme.border))
                        .on_click(cx.listener({
                            let p = child.path.clone();
                            move |this, _, _, cx| {
                                this.store.navigate_explore(p.clone(), true);
                                cx.notify();
                            }
                        }))
                        .child("Open"),
                )
                .child(
                    div()
                        .w(px(90.0))
                        .text_right()
                        .text_color(theme.text_muted)
                        .child(fmt::count(child.files)),
                )
                .child(
                    div()
                        .w(px(100.0))
                        .text_right()
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(theme.text)
                        .child(fmt::bytes(child.alloc)),
                )
                .child(
                    div()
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
                                .child(div().h_full().w(relative(frac as f32)).bg(swatch)),
                        )
                        .child(
                            div()
                                .w(px(36.0))
                                .text_right()
                                .text_color(theme.text_dim)
                                .child(format!("{:.0}%", frac * 100.0)),
                        ),
                ),
        );
    }

    // Live files in this directory
    if !store.live_files.is_empty() {
        rows = rows.child(
            div()
                .px_4()
                .py_2()
                .bg(theme.surface_alt)
                .border_b_1()
                .border_color(theme.border_subtle)
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text_muted)
                .child(format!(
                    "Largest files in this folder ({})",
                    store.live_files.len()
                )),
        );
        for (idx, file) in store.live_files.iter().enumerate() {
            let selected = store
                .selected_explore
                .as_ref()
                .is_some_and(|s| s.path == file.path);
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
            rows = rows.child(
                div()
                    .id(SharedString::from(format!("ex-file-{idx}")))
                    .px_4()
                    .h(px(32.0))
                    .border_b_1()
                    .border_color(theme.border_subtle)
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
                    .gap_2()
                    .text_xs()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.store.selected_explore = Some(file_sel.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(8.0))
                            .h(px(8.0))
                            .rounded_full()
                            .bg(theme.text_dim),
                    )
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(theme.text)
                            .child(name),
                    )
                    .child(
                        div()
                            .w(px(100.0))
                            .text_right()
                            .text_color(theme.text)
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .child(fmt::bytes(file.alloc)),
                    )
                    .child(div().w(px(86.0))),
            );
        }
    }

    root = root.child(treemap_block).child(header).child(rows);
    root.into_any_element()
}

fn render_explore_search(
    app: &MacAuditApp,
    theme: &Theme,
    cx: &mut Context<MacAuditApp>,
) -> AnyElement {
    let store = &app.store;
    let (dirs, files) = store.explore_search_matches();
    if dirs.is_empty() && files.is_empty() {
        return empty_state(
            "No matching folders or files",
            format!(
                "Nothing under {} matched \"{}\".",
                store.selected_root.display(),
                store.explore_search
            ),
            theme,
        )
        .into_any_element();
    }

    let mut scroll = div()
        .id("explore-search-scroll")
        .flex_1()
        .overflow_y_scroll()
        .flex()
        .flex_col();

    if !dirs.is_empty() {
        scroll = scroll.child(
            div()
                .px_4()
                .py_2()
                .bg(theme.surface_alt)
                .border_b_1()
                .border_color(theme.border_subtle)
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text_muted)
                .child(format!("Matching folders ({})", dirs.len())),
        );
        for (i, d) in dirs.into_iter().enumerate() {
            let rel = fmt::abbreviate_home(&d.path, store.home());
            let open_path = d.path.clone();
            scroll = scroll.child(
                div()
                    .id(SharedString::from(format!("es-dir-{i}")))
                    .px_4()
                    .h(px(34.0))
                    .border_b_1()
                    .border_color(theme.border_subtle)
                    .hover(|s| s.bg(theme.surface_hover))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .text_xs()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.store.navigate_explore(open_path.clone(), true);
                        this.search_input
                            .update(cx, |inp, cx| inp.set_value("", cx));
                        cx.notify();
                    }))
                    .child(
                        div()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(theme.text)
                            .child(rel),
                    )
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(theme.text)
                            .child(fmt::bytes(d.alloc)),
                    ),
            );
        }
    }

    if !files.is_empty() {
        scroll = scroll.child(
            div()
                .px_4()
                .py_2()
                .bg(theme.surface_alt)
                .border_b_1()
                .border_color(theme.border_subtle)
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text_muted)
                .child(format!("Matching largest files ({})", files.len())),
        );
        for (i, f) in files.into_iter().enumerate() {
            let rel = fmt::abbreviate_home(&f.path, store.home());
            let file_sel = ExploreSelection {
                path: f.path.clone(),
                is_file: true,
                alloc: f.alloc,
                apparent: None,
                files: None,
                dirs: None,
            };
            scroll = scroll.child(
                div()
                    .id(SharedString::from(format!("es-file-{i}")))
                    .px_4()
                    .h(px(32.0))
                    .border_b_1()
                    .border_color(theme.border_subtle)
                    .hover(|s| s.bg(theme.surface_hover))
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
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(theme.text)
                            .child(rel),
                    )
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(theme.text)
                            .child(fmt::bytes(f.alloc)),
                    ),
            );
        }
    }

    scroll.into_any_element()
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
