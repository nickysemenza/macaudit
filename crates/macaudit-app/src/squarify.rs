//! Squarified treemap layout (Bruls, Huizing, van Wijk 2000).

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RectF {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl RectF {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    pub fn area(self) -> f32 {
        (self.w.max(0.0)) * (self.h.max(0.0))
    }
}

#[derive(Clone, Debug)]
pub struct TreemapInput {
    pub id: String,
    pub label: String,
    pub value: u64,
    pub color_index: usize,
    pub is_residual: bool,
}

#[derive(Clone, Debug)]
pub struct TreemapTile {
    pub id: String,
    pub label: String,
    pub value: u64,
    pub color_index: usize,
    pub is_residual: bool,
    pub rect: RectF,
}

/// Lay out `items` into `bounds` using squarified strips.
/// Items are sorted descending by value; zero-value items are skipped.
pub fn layout(items: &[TreemapInput], bounds: RectF) -> Vec<TreemapTile> {
    if bounds.w <= 1.0 || bounds.h <= 1.0 {
        return Vec::new();
    }
    let mut sorted: Vec<&TreemapInput> = items.iter().filter(|i| i.value > 0).collect();
    if sorted.is_empty() {
        return Vec::new();
    }
    sorted.sort_by(|a, b| b.value.cmp(&a.value).then_with(|| a.id.cmp(&b.id)));

    let total: f64 = sorted.iter().map(|i| i.value as f64).sum();
    if total <= 0.0 {
        return Vec::new();
    }
    let scale = (bounds.area() as f64) / total;
    let areas: Vec<f64> = sorted.iter().map(|i| (i.value as f64) * scale).collect();

    let mut out = Vec::with_capacity(sorted.len());
    let mut remaining = bounds;
    let mut start = 0usize;

    while start < sorted.len() {
        let short_side = remaining.w.min(remaining.h).max(1.0) as f64;
        let mut end = start + 1;
        let mut best_worst = worst_ratio(&areas[start..end], short_side);

        while end < sorted.len() {
            let candidate = worst_ratio(&areas[start..=end], short_side);
            if candidate <= best_worst {
                best_worst = candidate;
                end += 1;
            } else {
                break;
            }
        }

        let row_area: f64 = areas[start..end].iter().sum();
        let horizontal = remaining.w >= remaining.h;

        if horizontal {
            let strip_w = if remaining.h > 0.0 {
                ((row_area / remaining.h as f64) as f32).min(remaining.w)
            } else {
                0.0
            };
            let mut y = remaining.y;
            for idx in start..end {
                let tile_h = if strip_w > 0.0 {
                    ((areas[idx] / strip_w as f64) as f32).min(remaining.y + remaining.h - y)
                } else {
                    0.0
                };
                out.push(TreemapTile {
                    id: sorted[idx].id.clone(),
                    label: sorted[idx].label.clone(),
                    value: sorted[idx].value,
                    color_index: sorted[idx].color_index,
                    is_residual: sorted[idx].is_residual,
                    rect: RectF::new(remaining.x, y, strip_w.max(0.0), tile_h.max(0.0)),
                });
                y += tile_h;
            }
            remaining.x += strip_w;
            remaining.w = (remaining.w - strip_w).max(0.0);
        } else {
            let strip_h = if remaining.w > 0.0 {
                ((row_area / remaining.w as f64) as f32).min(remaining.h)
            } else {
                0.0
            };
            let mut x = remaining.x;
            for idx in start..end {
                let tile_w = if strip_h > 0.0 {
                    ((areas[idx] / strip_h as f64) as f32).min(remaining.x + remaining.w - x)
                } else {
                    0.0
                };
                out.push(TreemapTile {
                    id: sorted[idx].id.clone(),
                    label: sorted[idx].label.clone(),
                    value: sorted[idx].value,
                    color_index: sorted[idx].color_index,
                    is_residual: sorted[idx].is_residual,
                    rect: RectF::new(x, remaining.y, tile_w.max(0.0), strip_h.max(0.0)),
                });
                x += tile_w;
            }
            remaining.y += strip_h;
            remaining.h = (remaining.h - strip_h).max(0.0);
        }

        start = end;
    }

    out
}

fn worst_ratio(row: &[f64], side: f64) -> f64 {
    if row.is_empty() || side <= 0.0 {
        return f64::INFINITY;
    }
    let sum: f64 = row.iter().sum();
    if sum <= 0.0 {
        return f64::INFINITY;
    }
    let side_sq = side * side;
    let sum_sq = sum * sum;
    let mut worst = 0.0_f64;
    for &a in row {
        if a <= 0.0 {
            continue;
        }
        let r = (side_sq * a / sum_sq).max(sum_sq / (side_sq * a));
        if r > worst {
            worst = r;
        }
    }
    worst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_total_area_and_stays_inside_bounds() {
        let items = vec![
            TreemapInput {
                id: "a".into(),
                label: "a".into(),
                value: 600,
                color_index: 0,
                is_residual: false,
            },
            TreemapInput {
                id: "b".into(),
                label: "b".into(),
                value: 300,
                color_index: 1,
                is_residual: false,
            },
            TreemapInput {
                id: "c".into(),
                label: "c".into(),
                value: 100,
                color_index: 2,
                is_residual: true,
            },
        ];
        let bounds = RectF::new(0.0, 0.0, 800.0, 400.0);
        let tiles = layout(&items, bounds);
        assert_eq!(tiles.len(), 3);
        let sum_area: f32 = tiles.iter().map(|t| t.rect.area()).sum();
        assert!((sum_area - bounds.area()).abs() < 2.0, "sum={sum_area}");
        for tile in &tiles {
            assert!(tile.rect.x >= -0.5);
            assert!(tile.rect.y >= -0.5);
            assert!(tile.rect.x + tile.rect.w <= bounds.w + 0.5);
            assert!(tile.rect.y + tile.rect.h <= bounds.h + 0.5);
        }
    }

    #[test]
    fn skips_zero_value_items() {
        let items = vec![TreemapInput {
            id: "zero".into(),
            label: "zero".into(),
            value: 0,
            color_index: 0,
            is_residual: false,
        }];
        assert!(layout(&items, RectF::new(0.0, 0.0, 400.0, 200.0)).is_empty());
    }
}
