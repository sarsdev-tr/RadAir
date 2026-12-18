// SPDX-License-Identifier: GPL-3.0-or-later
//! 60px Time-Bucket Scrubber displaying stacked Data / Mgmt / Ctrl / Retry airtime buckets.

use std::collections::BTreeMap;

use egui::{Align2, Button, CornerRadius, FontId, Pos2, Rect, RichText, Sense, Stroke, Ui};
use wifi_core::ObservationSeverity;

use crate::state::RadAirState;
use crate::theme::ThemeTokens;
use crate::ui::widgets::{show_delayed_pointer_tooltip, status_dot_label};

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    let bucket_count = state.analyzer.store.bucket_count();
    if bucket_count == 0 {
        return;
    }

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_width(188.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.spacing_mut().interact_size.y = 16.0;
            let has_range =
                state.time_range_start_us.is_some() && state.time_range_end_us.is_some();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Time buckets (1s)")
                        .size(11.0)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                if has_range {
                    let reset_btn = Button::new(
                        RichText::new("Reset")
                            .size(10.0)
                            .color(ThemeTokens::TEXT_PRIMARY),
                    )
                    .fill(ThemeTokens::BG_ELEVATED)
                    .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
                    .corner_radius(CornerRadius::same(2))
                    .min_size(egui::vec2(0.0, 18.0));
                    if ui
                        .add(reset_btn)
                        .on_hover_text("Clear selected time range (show full trace)")
                        .clicked()
                    {
                        state.clear_time_range();
                    }
                }
            });
            ui.horizontal(|ui| {
                let range_text = if let (Some(s), Some(e)) =
                    (state.time_range_start_us, state.time_range_end_us)
                {
                    RichText::new(format!(
                        "{:.1}s - {:.1}s",
                        s as f64 / 1e6,
                        (e + 1) as f64 / 1e6
                    ))
                    .monospace()
                    .size(11.0)
                    .color(ThemeTokens::ACCENT_PRIMARY)
                } else {
                    RichText::new(format!("Full ({bucket_count}s)"))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY)
                };
                ui.add(egui::Label::new(range_text).truncate());
                let alert_buckets = state.cached_alert_buckets();
                if !alert_buckets.is_empty() {
                    let has_crit = alert_buckets
                        .values()
                        .any(|s| *s == ObservationSeverity::Critical);
                    let col = if has_crit {
                        ThemeTokens::STATUS_CRITICAL
                    } else {
                        ThemeTokens::STATUS_WARNING
                    };
                    let n = alert_buckets.len();
                    let alert_text = if n == 1 {
                        "1 alert".to_owned()
                    } else {
                        format!("{n} alerts")
                    };
                    status_dot_label(ui, &alert_text, col).on_hover_text(
                        "Time intervals with RF health or WIDS anomalies (highlighted on bar top)",
                    );
                }
            });
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (lbl, col) in [
                    ("Data", ThemeTokens::TREEMAP_DATA),
                    ("Mgmt", ThemeTokens::TREEMAP_MGMT),
                    ("Retry", ThemeTokens::TREEMAP_RETRY),
                ] {
                    ui.label(RichText::new(format!("■ {lbl}")).size(9.5).color(col));
                }
            });
        });

        let avail = ui.available_rect_before_wrap();
        let bar_rect = Rect::from_min_size(avail.min, egui::vec2(avail.width().max(60.0), 54.0));
        let response = ui.allocate_rect(bar_rect, Sense::click_and_drag());

        let painter = ui.painter_at(bar_rect);
        painter.rect_filled(bar_rect, CornerRadius::ZERO, ThemeTokens::BG_INPUT);
        let axis_y = bar_rect.max.y - 13.0;
        painter.hline(
            bar_rect.x_range(),
            axis_y,
            Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
        );

        let _ = state.cached_alert_buckets();
        let buckets = state.analyzer.store.buckets();
        let max_airtime = buckets
            .values()
            .map(|b| b.totals.total_airtime_us)
            .max()
            .unwrap_or(1)
            .max(1) as f32;
        let scale_max = max_airtime.max(wifi_core::BUCKET_DURATION_US as f32);

        let mid_y = bar_rect.min.y + 4.0 + (axis_y - bar_rect.min.y - 4.0) * 0.5;
        painter.hline(
            bar_rect.x_range(),
            mid_y,
            Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE.gamma_multiply(0.5)),
        );

        let min_idx = buckets.first_key_value().map(|(i, _)| *i).unwrap_or(0);
        let max_idx = buckets.last_key_value().map(|(i, _)| *i).unwrap_or(0);
        // Guard against mixed epoch-zero vs Unix-epoch traces collapsing the scrubber
        let raw_span = max_idx.saturating_sub(min_idx).saturating_add(1);
        let use_compressed = raw_span > 86_400;
        let span = if use_compressed {
            buckets.len().max(1)
        } else {
            raw_span.max(1) as usize
        };
        let slot_w = (bar_rect.width() - 4.0) / span as f32;

        static EMPTY_ALERTS: BTreeMap<u64, ObservationSeverity> = BTreeMap::new();
        let alerts = state
            .cached_alert_buckets
            .as_ref()
            .map_or(&EMPTY_ALERTS, |c| &c.buckets);
        let mut iter = buckets.iter().enumerate().peekable();
        while let Some((slot_pos, (&idx, mut b))) = iter.next() {
            let rel = if use_compressed {
                slot_pos
            } else {
                (idx - min_idx) as usize
            };
            let pixel = (rel as f32 * slot_w).floor();
            let mut severity = alerts.get(&idx).copied();
            let mut end_idx = idx;
            while let Some(&(pos, (&next_idx, next))) = iter.peek() {
                let next_rel = if use_compressed {
                    pos
                } else {
                    (next_idx - min_idx) as usize
                };
                if (next_rel as f32 * slot_w).floor() != pixel {
                    break;
                }
                if next.totals.total_airtime_us > b.totals.total_airtime_us {
                    b = next;
                }
                severity = severity
                    .into_iter()
                    .chain(alerts.get(&next_idx).copied())
                    .min();
                end_idx = next_idx;
                iter.next();
            }
            let x0 = bar_rect.min.x + 2.0 + pixel;
            let gap = if slot_w >= 16.0 { 4.0 } else { 1.5 };
            let bar_w = (slot_w - gap).max(1.5);
            let h_avail = (axis_y - bar_rect.min.y - 4.0).max(8.0);

            let raw_h = (b.totals.total_airtime_us as f32 / scale_max) * h_avail;
            let total_h = if b.totals.total_airtime_us > 0 {
                raw_h.max(2.0).min(h_avail)
            } else {
                0.0
            };
            let data_frac =
                b.totals.data_airtime_us as f32 / b.totals.total_airtime_us.max(1) as f32;
            let mgmt_frac =
                b.totals.mgmt_airtime_us as f32 / b.totals.total_airtime_us.max(1) as f32;
            let retry_frac =
                b.totals.retry_airtime_us as f32 / b.totals.total_airtime_us.max(1) as f32;

            let data_h = total_h * data_frac;
            let mgmt_h = total_h * mgmt_frac;
            let ctrl_h = (total_h - data_h - mgmt_h).max(0.0);
            let retry_h = (total_h * retry_frac).min(total_h);

            let bottom = axis_y;
            if data_h > 0.5 {
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(x0, bottom - data_h),
                        Pos2::new(x0 + bar_w, bottom),
                    ),
                    CornerRadius::ZERO,
                    ThemeTokens::TREEMAP_DATA.gamma_multiply(0.45),
                );
                painter.hline(
                    x0..=(x0 + bar_w),
                    bottom - data_h,
                    Stroke::new(1.5_f32, ThemeTokens::TREEMAP_DATA),
                );
            }
            if mgmt_h > 0.5 {
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(x0, bottom - data_h - mgmt_h),
                        Pos2::new(x0 + bar_w, bottom - data_h),
                    ),
                    CornerRadius::ZERO,
                    ThemeTokens::TREEMAP_MGMT,
                );
            }
            if ctrl_h > 0.5 {
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(x0, bottom - data_h - mgmt_h - ctrl_h),
                        Pos2::new(x0 + bar_w, bottom - data_h - mgmt_h),
                    ),
                    CornerRadius::ZERO,
                    ThemeTokens::TREEMAP_CTRL,
                );
            }
            if retry_h > 0.5 {
                let cap_w = (bar_w * 0.45).max(1.5);
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(x0 + (bar_w - cap_w) * 0.5, bottom - retry_h),
                        Pos2::new(x0 + (bar_w + cap_w) * 0.5, bottom),
                    ),
                    CornerRadius::ZERO,
                    ThemeTokens::TREEMAP_RETRY,
                );
            }

            // WIDS / High-Retry Alert Marker strip at top of bucket slot
            if let Some(sev) = severity {
                let alert_col = ThemeTokens::severity_color(sev);
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(x0, bar_rect.min.y + 1.0),
                        Pos2::new(x0 + bar_w, bar_rect.max.y - 1.0),
                    ),
                    CornerRadius::ZERO,
                    alert_col.gamma_multiply(0.10),
                );
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(x0, bar_rect.min.y + 1.0),
                        Pos2::new(x0 + bar_w, bar_rect.min.y + 4.0),
                    ),
                    CornerRadius::ZERO,
                    alert_col,
                );
            }

            // Highlight selected bucket range
            if let (Some(s), Some(e)) = (state.time_range_start_us, state.time_range_end_us) {
                let s_b = s / wifi_core::BUCKET_DURATION_US;
                let e_b = e / wifi_core::BUCKET_DURATION_US;
                if end_idx >= s_b && idx <= e_b {
                    painter.rect_filled(
                        Rect::from_min_max(
                            Pos2::new(x0, bar_rect.min.y + 1.0),
                            Pos2::new(x0 + bar_w, axis_y),
                        ),
                        CornerRadius::ZERO,
                        ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.18),
                    );
                }
            }
        }

        // Subtle time axis labels (start / mid / end)
        let total_s = max_idx.saturating_sub(min_idx).saturating_add(1);
        let axis_label_y = bar_rect.max.y - 1.0;
        let axis_font = FontId::monospace(9.5);
        painter.text(
            Pos2::new(bar_rect.min.x + 3.0, axis_label_y),
            Align2::LEFT_BOTTOM,
            "0s",
            axis_font.clone(),
            ThemeTokens::TEXT_MUTED,
        );
        if total_s >= 4 {
            painter.text(
                Pos2::new(bar_rect.center().x, axis_label_y),
                Align2::CENTER_BOTTOM,
                format!("+{}s", total_s / 2),
                axis_font.clone(),
                ThemeTokens::TEXT_MUTED,
            );
        }
        painter.text(
            Pos2::new(bar_rect.max.x - 3.0, axis_label_y),
            Align2::RIGHT_BOTTOM,
            format!("+{total_s}s"),
            axis_font,
            ThemeTokens::TEXT_MUTED,
        );

        let pos_to_slot = |x: f32| -> usize {
            let inner_w = (bar_rect.width() - 4.0).max(1.0);
            let norm = ((x - (bar_rect.min.x + 2.0)) / inner_w).clamp(0.0, 1.0 - f32::EPSILON);
            ((f64::from(norm) * span as f64).floor() as usize).min(span.saturating_sub(1))
        };
        let slot_to_bucket = |slot_idx: usize| -> u64 {
            if use_compressed {
                buckets.keys().nth(slot_idx).copied().unwrap_or(min_idx)
            } else {
                min_idx + slot_idx as u64
            }
        };

        // Hover tooltip on timeline bucket slot (delayed & anchored at cursor tip)
        let pointer_pos = ui.input(|i| i.pointer.hover_pos());
        let hover_data = pointer_pos
            .filter(|p| bar_rect.contains(*p))
            .and_then(|pos| {
                let slot_idx = pos_to_slot(pos.x);
                let b_opt = if use_compressed {
                    buckets.iter().nth(slot_idx).map(|(i, b)| (*i, b))
                } else {
                    let idx = min_idx + slot_idx as u64;
                    buckets.get(&idx).map(|b| (idx, b))
                };
                b_opt.map(|(idx, b)| {
                    (
                        idx,
                        b.totals.total_airtime_us as f64 / 1000.0,
                        b.totals.packet_count,
                        b.totals.retry_pct(),
                        b.deauth_disassoc_count,
                        b.auth_frame_count,
                        b.probe_req_count,
                        alerts.get(&idx).copied(),
                    )
                })
            });
        show_delayed_pointer_tooltip(
            ui.ctx(),
            ui.make_persistent_id("timeline_bucket_tip"),
            hover_data.as_ref().map(|d| d.0),
            0.38,
            |ui| {
                if let Some((idx, ms, pkts, retry, deauth, auth, probes, sev_opt)) = hover_data {
                    ui.label(
                        RichText::new(format!("Bucket {idx}s"))
                            .monospace()
                            .strong()
                            .size(12.0)
                            .color(ThemeTokens::TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Airtime: {ms:.2} ms · {pkts} pkt (Retry {retry:.1}%)"
                        ))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Deauth: {deauth} · Auth: {auth} · ProbeReq: {probes}"
                        ))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                    );
                    if let Some(sev) = sev_opt {
                        ui.label(
                            RichText::new(format!("ALERT [{}]: Inspect this second", sev.label()))
                                .monospace()
                                .size(11.0)
                                .color(ThemeTokens::severity_color(sev)),
                        );
                    }
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("Click or drag to isolate")
                            .size(10.5)
                            .color(ThemeTokens::TEXT_MUTED),
                    );
                }
            },
        );

        let drag_origin_key = egui::Id::new("timeline_drag_origin");
        if response.drag_started()
            && let Some(pos) = response
                .interact_pointer_pos()
                .or_else(|| ui.input(|i| i.pointer.press_origin()))
        {
            let b = slot_to_bucket(pos_to_slot(pos.x));
            ui.ctx().data_mut(|d| d.insert_temp(drag_origin_key, b));
        }

        // Click or drag to select time slice (persists origin across release so drag_stopped always commits)
        if response.clicked()
            && let Some(pos) = response.interact_pointer_pos()
        {
            let picked = slot_to_bucket(pos_to_slot(pos.x));
            state.set_bucket_range(picked, picked);
        } else if response.dragged() || response.drag_stopped() {
            let cur_pos = response
                .interact_pointer_pos()
                .or_else(|| ui.input(|i| i.pointer.latest_pos()))
                .or(pointer_pos);
            let drag_tick = response.drag_stopped()
                || ui.ctx().data_mut(|d| {
                    let key = egui::Id::new("timeline_drag_ts");
                    let prev = d.get_temp::<std::time::Instant>(key);
                    let elapsed = prev.is_none_or(|t| t.elapsed().as_millis() >= 90);
                    if elapsed {
                        d.insert_temp(key, std::time::Instant::now());
                        true
                    } else {
                        false
                    }
                });
            if drag_tick && let Some(cur) = cur_pos {
                let b_b = slot_to_bucket(pos_to_slot(cur.x));
                let b_a = ui
                    .ctx()
                    .data(|d| d.get_temp::<u64>(drag_origin_key))
                    .or_else(|| {
                        ui.input(|i| i.pointer.press_origin())
                            .map(|o| slot_to_bucket(pos_to_slot(o.x)))
                    })
                    .unwrap_or(b_b);
                state.set_bucket_range(b_a, b_b);
            }
            if response.drag_stopped() {
                ui.ctx().data_mut(|d| d.remove::<u64>(drag_origin_key));
            }
        }
    });
}
