// SPDX-License-Identifier: GPL-3.0-or-later
//! Bruls-Huizing-van Wijk Squarified Treemap rectangle subdivision engine.

use serde::{Deserialize, Serialize};

/// Plain 2D floating-point rectangle (`egui`-independent geometry).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TreemapRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl TreemapRect {
    pub fn area(self) -> f32 {
        self.w.max(0.0) * self.h.max(0.0)
    }
}

/// Input weight item for Squarified Treemap calculation.
#[derive(Debug, Clone)]
pub struct TreemapItem<T> {
    pub id: T,
    pub label: String,
    pub weight: f64,
}

/// Positioned output cell inside the target container.
#[derive(Debug, Clone)]
pub struct TreemapCell<T> {
    pub id: T,
    pub label: String,
    pub weight: f64,
    pub share_pct: f32,
    pub rect: TreemapRect,
}

/// Lays out `items` inside `bounds` minimizing cell aspect ratios while preserving
/// exact area proportions (`sum(cell.rect.area()) == bounds.area()`).
pub fn layout_squarified<T: Clone>(
    bounds: TreemapRect,
    items: &[TreemapItem<T>],
) -> Vec<TreemapCell<T>> {
    if !bounds.x.is_finite()
        || !bounds.y.is_finite()
        || !bounds.w.is_finite()
        || !bounds.h.is_finite()
        || bounds.w <= 0.0
        || bounds.h <= 0.0
    {
        return Vec::new();
    }

    let mut positive: Vec<(usize, f64)> = items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.weight > 0.0 && item.weight.is_finite())
        .map(|(idx, item)| (idx, item.weight))
        .collect();

    if positive.is_empty() {
        return Vec::new();
    }

    // Sort descending by weight as required by the Squarified algorithm.
    positive.sort_by(|a, b| b.1.total_cmp(&a.1));

    let total_weight: f64 = positive.iter().map(|(_, w)| *w).sum();
    if !total_weight.is_finite() || total_weight <= 0.0 {
        return Vec::new();
    }

    let total_area = f64::from(bounds.w) * f64::from(bounds.h);
    let scaled: Vec<(usize, f64, f64)> = positive
        .into_iter()
        .map(|(idx, w)| (idx, w, (w / total_weight) * total_area))
        .collect();

    let mut out = Vec::with_capacity(scaled.len());
    let mut rem = bounds;
    let mut i = 0usize;

    while i < scaled.len() {
        let short_side = f64::from(rem.w.min(rem.h)).max(1e-6);
        let mut row: Vec<(usize, f64, f64)> = vec![scaled[i]];
        let mut best_worst = worst_aspect_ratio(&row, short_side);
        i += 1;

        while i < scaled.len() {
            let mut candidate = row.clone();
            candidate.push(scaled[i]);
            let cand_worst = worst_aspect_ratio(&candidate, short_side);
            if cand_worst <= best_worst {
                row = candidate;
                best_worst = cand_worst;
                i += 1;
            } else {
                break;
            }
        }

        let is_final = i == scaled.len();
        rem = layout_row(rem, &row, total_weight, is_final, items, &mut out);
    }

    out
}

fn worst_aspect_ratio(row: &[(usize, f64, f64)], short_side: f64) -> f64 {
    let sum: f64 = row.iter().map(|(_, _, area)| *area).sum();
    if sum <= 0.0 || short_side <= 0.0 {
        return f64::INFINITY;
    }
    let s2 = sum * sum;
    let w2 = short_side * short_side;
    let mut max_ratio = 0.0f64;
    for &(_, _, area) in row {
        let r = (w2 * area / s2).max(s2 / (w2 * area.max(1e-9)));
        if r > max_ratio {
            max_ratio = r;
        }
    }
    max_ratio
}

fn layout_row<T: Clone>(
    rem: TreemapRect,
    row: &[(usize, f64, f64)],
    total_weight: f64,
    is_final_row: bool,
    src_items: &[TreemapItem<T>],
    out: &mut Vec<TreemapCell<T>>,
) -> TreemapRect {
    let row_area: f64 = row.iter().map(|(_, _, a)| *a).sum();
    let horizontal_split = rem.w >= rem.h; // place vertical strip on the left when wide

    if horizontal_split {
        let strip_w = if is_final_row {
            rem.w
        } else {
            ((row_area / f64::from(rem.h.max(1e-6))) as f32).clamp(0.0, rem.w)
        };
        let mut y_cursor = rem.y;
        let rem_bottom = rem.y + rem.h;
        for (idx_in_row, &(orig_idx, weight, area)) in row.iter().enumerate() {
            let cell_h = if idx_in_row + 1 == row.len() {
                (rem_bottom - y_cursor).max(0.0)
            } else {
                let frac = area / row_area.max(1e-9);
                ((frac * f64::from(rem.h)) as f32).clamp(0.0, (rem_bottom - y_cursor).max(0.0))
            };
            let item = &src_items[orig_idx];
            out.push(TreemapCell {
                id: item.id.clone(),
                label: item.label.clone(),
                weight,
                share_pct: ((weight / total_weight) * 100.0) as f32,
                rect: TreemapRect {
                    x: rem.x,
                    y: y_cursor,
                    w: strip_w,
                    h: cell_h,
                },
            });
            y_cursor += cell_h;
        }
        TreemapRect {
            x: rem.x + strip_w,
            y: rem.y,
            w: (rem.w - strip_w).max(0.0),
            h: rem.h,
        }
    } else {
        let strip_h = if is_final_row {
            rem.h
        } else {
            ((row_area / f64::from(rem.w.max(1e-6))) as f32).clamp(0.0, rem.h)
        };
        let mut x_cursor = rem.x;
        let rem_right = rem.x + rem.w;
        for (idx_in_row, &(orig_idx, weight, area)) in row.iter().enumerate() {
            let cell_w = if idx_in_row + 1 == row.len() {
                (rem_right - x_cursor).max(0.0)
            } else {
                let frac = area / row_area.max(1e-9);
                ((frac * f64::from(rem.w)) as f32).clamp(0.0, (rem_right - x_cursor).max(0.0))
            };
            let item = &src_items[orig_idx];
            out.push(TreemapCell {
                id: item.id.clone(),
                label: item.label.clone(),
                weight,
                share_pct: ((weight / total_weight) * 100.0) as f32,
                rect: TreemapRect {
                    x: x_cursor,
                    y: rem.y,
                    w: cell_w,
                    h: strip_h,
                },
            });
            x_cursor += cell_w;
        }
        TreemapRect {
            x: rem.x,
            y: rem.y + strip_h,
            w: rem.w,
            h: (rem.h - strip_h).max(0.0),
        }
    }
}
