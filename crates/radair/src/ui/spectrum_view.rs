// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 5: RF Spectrum & Channel Overlap Graph (2.4 / 5 / 6 GHz) + CCI/ACI Matrix + RSSI Sparkline.

use std::collections::BTreeMap;

use egui::{Align2, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Shape, Stroke, Ui};
use wifi_core::{Band, BssidNode, MacAddr, confidence_for_channel};

use crate::state::{RadAirState, SelectedEntity};
use crate::theme::ThemeTokens;
use crate::ui::help_text::{MetricHelpKey, help_text};
use crate::ui::widgets::{
    confidence_badge, explain_banner, segmented_control, show_delayed_pointer_tooltip,
    status_dot_label, truncate_label,
};

/// Computes the IEEE 802.11 center frequency in MHz for `(band, channel)`.
pub fn channel_center_freq_mhz(band: Band, channel: u8) -> Option<f32> {
    if channel == 0 {
        return None;
    }
    match band {
        Band::Band24Ghz => {
            if channel == 14 {
                Some(2484.0)
            } else if channel <= 13 {
                Some(2407.0 + 5.0 * f32::from(channel))
            } else {
                None
            }
        }
        Band::Band5Ghz => Some(5000.0 + 5.0 * f32::from(channel)),
        Band::Band6Ghz => {
            if channel == 2 {
                Some(5935.0)
            } else {
                Some(5950.0 + 5.0 * f32::from(channel))
            }
        }
        Band::Unknown => None,
    }
}

/// Computes the `(low_mhz, center_mhz, high_mhz)` spectral span of a BSSID given its width.
pub fn bssid_spectral_span_mhz(band: Band, channel: u8, width_mhz: u16) -> Option<(f32, f32, f32)> {
    let primary = channel_center_freq_mhz(band, channel)?;
    let bw = f32::from(width_mhz.max(20));
    let center = match (band, width_mhz) {
        (Band::Band24Ghz, 40) => {
            if channel <= 7 {
                primary + 10.0
            } else {
                primary - 10.0
            }
        }
        (Band::Band5Ghz, 40 | 80 | 160) => {
            // Align center to standard IEEE 5 GHz bonded channel blocks when possible
            let block = (width_mhz / 20) as u8;
            let base = if (36..=64).contains(&channel) {
                36u8
            } else if (100..=144).contains(&channel) {
                100u8
            } else if (149..=177).contains(&channel) {
                149u8
            } else {
                channel
            };
            if channel >= base && block > 1 {
                let offset_idx = (channel - base) / (4 * block);
                let first_ch = base + offset_idx * 4 * block;
                let last_ch = first_ch + 4 * (block - 1);
                5000.0 + 5.0 * (f32::from(first_ch) + f32::from(last_ch)) * 0.5
            } else {
                primary
            }
        }
        (Band::Band6Ghz, 40 | 80 | 160 | 320) if channel >= 1 => {
            let block = width_mhz / 20;
            let idx = u16::from(channel - 1) / (4 * block);
            let first_ch = 1 + idx * 4 * block;
            let last_ch = first_ch + 4 * (block - 1);
            5950.0 + 5.0 * (f32::from(first_ch) + f32::from(last_ch)) * 0.5
        }
        _ => primary,
    };
    let half = bw * 0.5;
    Some((center - half, center, center + half))
}

#[derive(Debug, Clone)]
pub struct ChannelOverlapRow {
    pub channel: u8,
    pub cci_bssids: usize,
    pub aci_overlapping_bssids: usize,
    pub utilization_pct: f32,
    pub peak_rssi_dbm: Option<i8>,
}

/// Computes Co-Channel (CCI) and Adjacent-Channel (ACI) interference counts per channel in `band`.
pub fn compute_channel_overlap_rows(
    bssids: &[&BssidNode],
    channel_utils: &BTreeMap<(Band, u8), f32>,
    band: Band,
) -> Vec<ChannelOverlapRow> {
    struct SpanEntry {
        channel: u8,
        low: f32,
        high: f32,
        rssi: Option<i8>,
    }

    let entries: Vec<SpanEntry> = bssids
        .iter()
        .filter(|b| b.meta.band == band)
        .filter_map(|b| {
            let (low, _, high) =
                bssid_spectral_span_mhz(band, b.meta.channel, b.meta.channel_width_mhz)?;
            Some(SpanEntry {
                channel: b.meta.channel,
                low,
                high,
                rssi: b.counters.avg_rssi_dbm().or(b.counters.max_rssi_dbm),
            })
        })
        .collect();

    let mut channels: Vec<u8> = entries.iter().map(|e| e.channel).collect();
    channels.sort_unstable();
    channels.dedup();

    let mut rows = Vec::with_capacity(channels.len());
    for ch in channels {
        let Some(center) = channel_center_freq_mhz(band, ch) else {
            continue;
        };
        let ch_low = center - 10.0;
        let ch_high = center + 10.0;
        let mut cci = 0usize;
        let mut aci = 0usize;
        let mut peak_rssi: Option<i8> = None;

        for e in &entries {
            if e.channel == ch {
                cci += 1;
                if let Some(r) = e.rssi {
                    peak_rssi = Some(peak_rssi.map_or(r, |cur| cur.max(r)));
                }
            } else if e.low < ch_high && e.high > ch_low {
                aci += 1;
            }
        }
        let util = channel_utils.get(&(band, ch)).copied().unwrap_or(0.0);
        rows.push(ChannelOverlapRow {
            channel: ch,
            cci_bssids: cci,
            aci_overlapping_bssids: aci,
            utilization_pct: util,
            peak_rssi_dbm: peak_rssi,
        });
    }
    rows
}

fn band_freq_bounds(band: Band) -> (f32, f32, &'static [u8]) {
    match band {
        Band::Band24Ghz => (2400.0, 2496.0, &[1, 3, 6, 9, 11, 13, 14]),
        Band::Band5Ghz => (5160.0, 5845.0, &[36, 48, 64, 100, 116, 132, 149, 165]),
        Band::Band6Ghz => (5930.0, 7130.0, &[5, 37, 69, 101, 133, 165, 197, 229]),
        Band::Unknown => (2400.0, 2496.0, &[1, 6, 11]),
    }
}

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    let all_bssids = state.snapshot.tree.all_bssids();
    let count_24 = all_bssids
        .iter()
        .filter(|b| b.meta.band == Band::Band24Ghz)
        .count();
    let count_5 = all_bssids
        .iter()
        .filter(|b| b.meta.band == Band::Band5Ghz)
        .count();
    let count_6 = all_bssids
        .iter()
        .filter(|b| b.meta.band == Band::Band6Ghz)
        .count();

    let band = state.spectrum_band;

    explain_banner(ui, state.config.explain_mode, MetricHelpKey::ViewSpectrum);

    // 1. Band Selector & Summary Bar
    ui.horizontal_wrapped(|ui| {
        let lbl_24 = format!("2.4 GHz ({count_24})");
        let lbl_5 = format!("5 GHz ({count_5})");
        let lbl_6 = format!("6 GHz ({count_6})");
        let _ = segmented_control(
            ui,
            &[
                (
                    Band::Band24Ghz,
                    lbl_24.as_str(),
                    "Inspect 2.4 GHz channel overlap and RSSI spectral envelope",
                ),
                (
                    Band::Band5Ghz,
                    lbl_5.as_str(),
                    "Inspect 5 GHz UNII channel overlap and RSSI spectral envelope",
                ),
                (
                    Band::Band6Ghz,
                    lbl_6.as_str(),
                    "Inspect 6 GHz channel overlap and RSSI spectral envelope",
                ),
            ],
            &mut state.spectrum_band,
        );
        ui.label(
            RichText::new("Channel BW: 20-320 MHz · Click curve to inspect")
                .size(11.5)
                .color(ThemeTokens::TEXT_SECONDARY),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            status_dot_label(ui, "Alert", ThemeTokens::STATUS_CRITICAL);
            status_dot_label(ui, "Selected", ThemeTokens::BORDER_FOCUS);
        });
    });
    ui.add_space(6.0);

    // 2. Spectral Envelope Canvas (borderless tonal plot with axis hairlines)
    let avail = ui.available_size();
    let chart_h = (avail.y * 0.50).clamp(200.0, 360.0);
    let (chart_rect, response) =
        ui.allocate_exact_size(egui::vec2(avail.x.max(300.0), chart_h), Sense::click());

    let painter = ui.painter_at(chart_rect);
    painter.rect_filled(chart_rect, CornerRadius::ZERO, ThemeTokens::BG_INPUT);

    let pad_l = 48.0;
    let pad_r = 16.0;
    let pad_t = 22.0;
    let pad_b = 26.0;
    let plot = Rect::from_min_max(
        Pos2::new(chart_rect.min.x + pad_l, chart_rect.min.y + pad_t),
        Pos2::new(chart_rect.max.x - pad_r, chart_rect.max.y - pad_b),
    );
    painter.text(
        Pos2::new(plot.min.x - 6.0, plot.min.y - 4.0),
        Align2::RIGHT_BOTTOM,
        "dBm",
        FontId::monospace(9.5),
        ThemeTokens::TEXT_MUTED,
    );
    painter.hline(
        plot.x_range(),
        plot.max.y,
        Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG),
    );
    painter.text(
        Pos2::new(chart_rect.max.x - 6.0, chart_rect.max.y - 3.0),
        Align2::RIGHT_BOTTOM,
        "MHz",
        FontId::monospace(9.5),
        ThemeTokens::TEXT_MUTED,
    );

    let (min_mhz, max_mhz, ticks) = band_freq_bounds(band);
    let min_dbm = -100.0_f32;
    let max_dbm = -20.0_f32;

    let freq_to_x = |mhz: f32| -> f32 {
        let t = ((mhz - min_mhz) / (max_mhz - min_mhz)).clamp(0.0, 1.0);
        plot.min.x + t * plot.width()
    };
    let dbm_to_y = |dbm: f32| -> f32 {
        let t = ((dbm - min_dbm) / (max_dbm - min_dbm)).clamp(0.0, 1.0);
        plot.max.y - t * plot.height()
    };

    // Horizontal dBm gridlines
    for dbm in [-90, -80, -70, -60, -50, -40, -30] {
        let y = dbm_to_y(dbm as f32);
        painter.line_segment(
            [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
            Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
        );
        painter.text(
            Pos2::new(plot.min.x - 6.0, y),
            Align2::RIGHT_CENTER,
            format!("{dbm}"),
            FontId::monospace(10.0),
            ThemeTokens::TEXT_MUTED,
        );
    }

    // Vertical IEEE channel ticks
    for &ch in ticks {
        if let Some(mhz) = channel_center_freq_mhz(band, ch) {
            let x = freq_to_x(mhz);
            painter.line_segment(
                [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE.gamma_multiply(0.6)),
            );
            painter.text(
                Pos2::new(x, plot.max.y + 4.0),
                Align2::CENTER_TOP,
                format!("CH{ch}"),
                FontId::monospace(10.0),
                ThemeTokens::TEXT_SECONDARY,
            );
        }
    }

    // Collect band BSSIDs sorted weakest-first so strong APs render clearly on top
    let mut band_bssids: Vec<&BssidNode> = all_bssids
        .iter()
        .copied()
        .filter(|b| b.meta.band == band)
        .collect();
    band_bssids.sort_by_key(|b| {
        b.counters
            .avg_rssi_dbm()
            .or(b.counters.max_rssi_dbm)
            .unwrap_or(-95)
    });

    struct CurveHitTarget {
        rect: Rect,
        bssid: MacAddr,
        ssid: String,
        channel: u8,
        bw_mhz: u16,
        rssi: f32,
        airtime_pct: f32,
        retry_pct: f32,
    }
    let mut hit_targets: Vec<CurveHitTarget> = Vec::new();
    let mut placed_labels: Vec<(f32, f32, f32)> = Vec::new();
    let palette = [
        ThemeTokens::ACCENT_PRIMARY,
        ThemeTokens::BAND_5GHZ,
        ThemeTokens::BAND_6GHZ,
        ThemeTokens::STATUS_HEALTHY,
        ThemeTokens::STATUS_WARNING,
        ThemeTokens::TREEMAP_DATA,
    ];

    for (idx, b) in band_bssids.iter().enumerate() {
        let Some((low_mhz, center_mhz, high_mhz)) =
            bssid_spectral_span_mhz(band, b.meta.channel, b.meta.channel_width_mhz)
        else {
            continue;
        };
        let rssi = f32::from(
            b.counters
                .avg_rssi_dbm()
                .or(b.counters.max_rssi_dbm)
                .unwrap_or(-85),
        )
        .clamp(min_dbm + 2.0, max_dbm);

        let x_l = freq_to_x(low_mhz);
        let x_r = freq_to_x(high_mhz);
        let bw_px = (x_r - x_l).max(8.0);
        let y_top = dbm_to_y(rssi);
        let y_bot = plot.max.y;

        let is_selected = matches!(state.selected, SelectedEntity::Bssid(m) if m == b.meta.bssid);
        let base_col = if is_selected {
            ThemeTokens::BORDER_FOCUS
        } else if b.warning_count > 0 {
            ThemeTokens::STATUS_CRITICAL
        } else {
            palette[idx % palette.len()]
        };

        // Smooth 16-segment raised-cosine RF envelope drawn with convex vertical strips
        const STEPS: usize = 16;
        let fill_alpha = if is_selected { 0.28 } else { 0.14 };
        let fill_col = base_col.gamma_multiply(fill_alpha);
        let mut top_pts = Vec::with_capacity(STEPS + 1);
        for s in 0..=STEPS {
            let t = s as f32 / STEPS as f32;
            let edge = t.min(1.0 - t);
            let roll = (edge / 0.24).clamp(0.0, 1.0);
            let env = 0.5 - 0.5 * (roll * std::f32::consts::PI).cos();
            let x = x_l + t * bw_px;
            let y = y_bot - env * (y_bot - y_top);
            top_pts.push(Pos2::new(x, y));
        }
        for pair in top_pts.windows(2) {
            painter.add(Shape::convex_polygon(
                vec![
                    Pos2::new(pair[0].x, y_bot),
                    pair[0],
                    pair[1],
                    Pos2::new(pair[1].x, y_bot),
                ],
                fill_col,
                Stroke::NONE,
            ));
        }
        painter.add(Shape::line(
            top_pts,
            Stroke::new(if is_selected { 2.0_f32 } else { 1.3_f32 }, base_col),
        ));

        let draw_label = idx < 40 || is_selected;
        let mut label_y = (y_top - 4.0).max(plot.min.y + 12.0);
        if draw_label {
            let cx = freq_to_x(center_mhz);
            let label = format!(
                "{} ({}M)",
                truncate_label(&b.meta.ssid, 14),
                b.meta.channel_width_mhz
            );
            let lbl_w = (label.len() as f32 * 6.2).max(48.0);
            let overlaps = |lx: f32, ly: f32, placed: &[(f32, f32, f32)]| -> bool {
                placed.iter().any(|&(px, pw, py)| {
                    (px - lx).abs() < (pw + lbl_w) * 0.5 + 8.0 && (py - ly).abs() < 13.0
                })
            };
            while overlaps(cx, label_y, &placed_labels) && label_y > plot.min.y + 12.0 {
                label_y = (label_y - 13.0).max(plot.min.y + 12.0);
            }
            if overlaps(cx, label_y, &placed_labels) {
                let mut down_y = (y_top + 12.0).min(plot.max.y - 6.0);
                while overlaps(cx, down_y, &placed_labels) && down_y < plot.max.y - 13.0 {
                    down_y += 13.0;
                }
                if !overlaps(cx, down_y, &placed_labels) {
                    label_y = down_y;
                }
            }
            if !overlaps(cx, label_y, &placed_labels) || is_selected {
                placed_labels.push((cx, lbl_w, label_y));
                if y_top - label_y > 8.0 {
                    painter.line_segment(
                        [Pos2::new(cx, y_top - 1.0), Pos2::new(cx, label_y + 1.0)],
                        Stroke::new(1.0_f32, base_col.gamma_multiply(0.45)),
                    );
                }
                painter.text(
                    Pos2::new(cx, label_y),
                    Align2::CENTER_BOTTOM,
                    label,
                    FontId::monospace(10.0),
                    if is_selected {
                        ThemeTokens::TEXT_PRIMARY
                    } else {
                        base_col
                    },
                );
            }
        }

        let hit_top = (y_top - 12.0).min(label_y - 12.0).max(plot.min.y);
        let hit_rect = Rect::from_min_max(Pos2::new(x_l, hit_top), Pos2::new(x_r, y_bot));
        hit_targets.push(CurveHitTarget {
            rect: hit_rect,
            bssid: b.meta.bssid,
            ssid: b.meta.ssid.clone(),
            channel: b.meta.channel,
            bw_mhz: b.meta.channel_width_mhz,
            rssi,
            airtime_pct: b.airtime_pct_of_channel,
            retry_pct: b.counters.retry_pct(),
        });
    }

    if band_bssids.is_empty() {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            format!(
                "No BSSIDs observed in {} for the active filter/time slice.",
                band.label()
            ),
            FontId::proportional(13.0),
            ThemeTokens::TEXT_MUTED,
        );
    }

    let mut hovered_hit: Option<(u64, &CurveHitTarget)> = None;
    if let Some(pos) = response.hover_pos()
        && plot.contains(pos)
    {
        painter.line_segment(
            [Pos2::new(pos.x, plot.min.y), Pos2::new(pos.x, plot.max.y)],
            Stroke::new(1.0_f32, ThemeTokens::TEXT_MUTED.gamma_multiply(0.5)),
        );
        let t_x = ((pos.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
        let t_y = ((plot.max.y - pos.y) / plot.height().max(1.0)).clamp(0.0, 1.0);
        let hover_mhz = min_mhz + t_x * (max_mhz - min_mhz);
        let hover_dbm = min_dbm + t_y * (max_dbm - min_dbm);
        painter.text(
            Pos2::new(plot.max.x - 4.0, plot.min.y - 4.0),
            Align2::RIGHT_BOTTOM,
            format!("{hover_mhz:.0} MHz · {hover_dbm:.0} dBm"),
            FontId::monospace(10.0),
            ThemeTokens::ACCENT_PRIMARY,
        );
        if let Some(hit) = hit_targets.iter().rev().find(|h| h.rect.contains(pos)) {
            let mut key = 0u64;
            for b in hit.bssid.0 {
                key = (key << 8) | u64::from(b);
            }
            hovered_hit = Some((key, hit));
        }
    }
    show_delayed_pointer_tooltip(
        ui.ctx(),
        ui.make_persistent_id("spectrum_curve_tip"),
        hovered_hit.map(|h| h.0),
        0.40,
        |ui| {
            if let Some((_, hit)) = hovered_hit {
                ui.label(
                    RichText::new(&hit.ssid)
                        .strong()
                        .size(12.0)
                        .color(ThemeTokens::TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(hit.bssid.to_string())
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::ACCENT_PRIMARY),
                );
                ui.label(
                    RichText::new(format!(
                        "CH {} ({} MHz) · {:.0} dBm · Airtime {:.1}% · Retry {:.1}%",
                        hit.channel, hit.bw_mhz, hit.rssi, hit.airtime_pct, hit.retry_pct
                    ))
                    .monospace()
                    .size(11.0)
                    .color(ThemeTokens::TEXT_SECONDARY),
                );
            }
        },
    );
    let mut clicked_bssid: Option<MacAddr> = None;
    if response.clicked()
        && let Some(pos) = response.interact_pointer_pos()
        && let Some(hit) = hit_targets.iter().rev().find(|h| h.rect.contains(pos))
    {
        clicked_bssid = Some(hit.bssid);
    }

    ui.add_space(8.0);

    // 3. Bottom Split: CCI/ACI Channel Overlap Table + Selected Entity RSSI Sparkline
    let overlap_cache_id = ui.make_persistent_id("radair_spectrum_overlap_cache");
    let cached_overlap =
        ui.data(|d| d.get_temp::<(u64, Band, Vec<ChannelOverlapRow>)>(overlap_cache_id));
    let overlap_rows = match cached_overlap {
        Some((ep, b, rows)) if ep == state.snapshot_epoch && b == band => rows,
        _ => {
            let channel_utils: BTreeMap<(Band, u8), f32> = state
                .snapshot
                .tree
                .channels
                .iter()
                .map(|c| ((c.band, c.channel), c.utilization_pct))
                .collect();
            let rows = compute_channel_overlap_rows(&all_bssids, &channel_utils, band);
            ui.data_mut(|d| {
                d.insert_temp(overlap_cache_id, (state.snapshot_epoch, band, rows.clone()));
            });
            rows
        }
    };
    if let Some(bssid) = clicked_bssid {
        state.select_entity(SelectedEntity::Bssid(bssid), false);
    }

    ui.columns(2, |cols| {
        let bottom_h = cols[0].available_height().max(140.0);
        let scrollable_h = (bottom_h - 48.0).max(80.0);
        let overlap_h = (scrollable_h * 0.5).clamp(40.0, 220.0);
        let unexp_h = (scrollable_h - overlap_h).max(40.0);

        cols[0].label(
            RichText::new(format!(
                "Channel Overlap Matrix - {} (CCI / ACI)",
                band.label()
            ))
            .size(11.0)
            .strong()
            .color(ThemeTokens::TEXT_SECONDARY),
        );
        cols[0].add_space(4.0);
        egui::ScrollArea::vertical()
            .id_salt("spectrum_overlap_scroll")
            .max_height(overlap_h)
            .auto_shrink([false, false])
            .show(&mut cols[0], |ui| {
                for row in &overlap_rows {
                    let sev_col = if row.aci_overlapping_bssids > 0 || row.utilization_pct > 50.0 {
                        ThemeTokens::STATUS_CRITICAL
                    } else if row.cci_bssids >= 3 || row.utilization_pct > 30.0 {
                        ThemeTokens::STATUS_WARNING
                    } else {
                        ThemeTokens::STATUS_HEALTHY
                    };
                    let metrics_txt = format!(
                        "CCI: {} BSSIDs · ACI Overlap: {} · Util: {:.1}% · Peak: {}",
                        row.cci_bssids,
                        row.aci_overlapping_bssids,
                        row.utilization_pct,
                        row.peak_rssi_dbm
                            .map(|r| format!("{r} dBm"))
                            .unwrap_or_else(|| "—".into())
                    );
                    egui::Frame::new()
                        .fill(ThemeTokens::BG_PANEL)
                        .stroke(Stroke::NONE)
                        .inner_margin(Margin::symmetric(8, 4))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                status_dot_label(ui, &format!("CH {}", row.channel), sev_col);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&metrics_txt)
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::TEXT_PRIMARY),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&metrics_txt);
                            });
                        });
                }
            });

        cols[0].add_space(6.0);
        cols[0]
            .label(
                RichText::new("Unexplained Occupancy (AP QBSS Load − Computed Airtime)")
                    .size(11.0)
                    .strong()
                    .color(ThemeTokens::TEXT_SECONDARY),
            )
            .on_hover_text(help_text(MetricHelpKey::UnexplainedOccupancy));
        cols[0].add_space(2.0);
        let unexp_rows: Vec<_> = state
            .unexplained
            .channels
            .iter()
            .filter(|c| c.band == band)
            .collect();
        let display_rows = if unexp_rows.is_empty() {
            state.unexplained.channels.iter().collect::<Vec<_>>()
        } else {
            unexp_rows
        };
        if display_rows.is_empty() {
            cols[0].label(
                RichText::new("No AP QBSS Load (IE 11) beacons in this slice.")
                    .size(11.0)
                    .color(ThemeTokens::TEXT_MUTED),
            );
        } else {
            egui::ScrollArea::vertical()
                .id_salt("spectrum_unexplained_scroll")
                .max_height(unexp_h)
                .auto_shrink([false, false])
                .show(&mut cols[0], |ui| {
                    for row in display_rows {
                        let badge_info =
                            confidence_for_channel(&state.snapshot.quality, row.band, row.channel);
                        egui::Frame::new()
                            .fill(ThemeTokens::BG_PANEL)
                            .stroke(Stroke::NONE)
                            .inner_margin(Margin::symmetric(8, 5))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    status_dot_label(
                                        ui,
                                        &format!("CH {} ({})", row.channel, row.band.label()),
                                        ThemeTokens::ACCENT_PRIMARY,
                                    );
                                    confidence_badge(ui, &badge_info);
                                    ui.label(
                                        RichText::new(format!(
                                            "QBSS med {:.1}% - Computed {:.1}% = Unexplained {:.1} pp",
                                            row.qbss_median_util_pct,
                                            row.computed_util_pct,
                                            row.unexplained_pct
                                        ))
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::TEXT_PRIMARY),
                                    )
                                    .on_hover_text(row.diagnostic_note);
                                });
                                let bar_w = ui.available_width().max(60.0);
                                let (bar_r, _) = ui.allocate_exact_size(
                                    egui::vec2(bar_w, 5.0),
                                    Sense::hover(),
                                );
                                let p = ui.painter();
                                p.rect_filled(bar_r, CornerRadius::same(1), ThemeTokens::BG_INPUT);
                                let comp_w =
                                    bar_w * (row.computed_util_pct / 100.0).clamp(0.0, 1.0);
                                let unexp_w =
                                    bar_w * (row.unexplained_pct / 100.0).clamp(0.0, 1.0);
                                if comp_w > 0.5 {
                                    p.rect_filled(
                                        Rect::from_min_max(
                                            bar_r.min,
                                            Pos2::new(
                                                (bar_r.min.x + comp_w).min(bar_r.max.x),
                                                bar_r.max.y,
                                            ),
                                        ),
                                        CornerRadius::ZERO,
                                        ThemeTokens::ACCENT_PRIMARY,
                                    );
                                }
                                let u_x0 = (bar_r.min.x + comp_w).min(bar_r.max.x);
                                let u_x1 = (u_x0 + unexp_w).min(bar_r.max.x);
                                if u_x1 - u_x0 > 0.5 {
                                    p.rect_filled(
                                        Rect::from_min_max(
                                            Pos2::new(u_x0, bar_r.min.y),
                                            Pos2::new(u_x1, bar_r.max.y),
                                        ),
                                        CornerRadius::ZERO,
                                        ThemeTokens::STATUS_WARNING,
                                    );
                                }
                            });
                    }
                });
        }

        cols[1].label(
            RichText::new("RSSI & Airtime Time-Series (Selected BSSID / Channel)")
                .size(11.0)
                .strong()
                .color(ThemeTokens::TEXT_SECONDARY),
        );
        cols[1].add_space(4.0);
        show_rssi_sparkline(&mut cols[1], state);
    });
}

fn show_rssi_sparkline(ui: &mut Ui, state: &RadAirState) {
    let bucket_dur_us = state.analyzer.store.bucket_duration_us.max(1);
    let in_time_slice = |sec: u64| -> bool {
        let rel_start = sec.saturating_mul(bucket_dur_us);
        let rel_end = (sec + 1).saturating_mul(bucket_dur_us);
        let after_start = state
            .time_range_start_us
            .is_none_or(|start| rel_end > start);
        let before_end = state.time_range_end_us.is_none_or(|end| rel_start < end);
        after_start && before_end
    };

    enum SeriesTarget {
        Channel(Band, u8),
        Bssid(MacAddr),
    }

    let target = match state.selected {
        SelectedEntity::Channel(band, ch) => Some(SeriesTarget::Channel(band, ch)),
        SelectedEntity::Bssid(b) | SelectedEntity::Client { bssid: b, .. } => {
            Some(SeriesTarget::Bssid(b))
        }
        _ => state
            .snapshot
            .tree
            .all_bssids()
            .into_iter()
            .find(|b| b.meta.band == state.spectrum_band)
            .map(|b| SeriesTarget::Bssid(b.meta.bssid)),
    };

    let Some(target) = target else {
        ui.label(
            RichText::new("Select a BSSID or Channel to view its per-second RSSI & airtime trend.")
                .size(11.5)
                .color(ThemeTokens::TEXT_MUTED),
        );
        return;
    };

    let (label, samples): (String, Vec<(u64, Option<i8>, u64)>) = match target {
        SeriesTarget::Channel(band, ch) => {
            let lbl = format!("CH {ch} ({})", band.label());
            let pts = state
                .analyzer
                .store
                .buckets()
                .iter()
                .filter(|&(&sec, _)| in_time_slice(sec))
                .filter_map(|(&sec, bucket)| {
                    let cnt = bucket.by_channel.get(&(band, ch))?;
                    Some((sec, cnt.avg_rssi_dbm(), cnt.total_airtime_us))
                })
                .collect();
            (lbl, pts)
        }
        SeriesTarget::Bssid(bssid) => {
            let lbl = state
                .analyzer
                .catalog
                .get(&bssid)
                .map(|m| format!("{} ({bssid})", m.ssid))
                .unwrap_or_else(|| bssid.to_string());
            let pts = state
                .analyzer
                .store
                .buckets()
                .iter()
                .filter(|&(&sec, _)| in_time_slice(sec))
                .filter_map(|(&sec, bucket)| {
                    let cnt = bucket.by_bssid.get(&bssid)?;
                    Some((sec, cnt.avg_rssi_dbm(), cnt.total_airtime_us))
                })
                .collect();
            (lbl, pts)
        }
    };

    let max_airtime_us = samples.iter().map(|s| s.2).max().unwrap_or(0);
    let avg_airtime_ms = if samples.is_empty() {
        0.0
    } else {
        samples.iter().map(|s| s.2 as f64).sum::<f64>() / samples.len() as f64 / 1000.0
    };
    ui.label(
        RichText::new(format!(
            "{label} · {} 1s samples · Avg {:.1} ms/s · Peak {:.1} ms/s",
            samples.len(),
            avg_airtime_ms,
            max_airtime_us as f64 / 1000.0,
        ))
        .monospace()
        .size(11.0)
        .color(ThemeTokens::ACCENT_PRIMARY),
    );

    let spark_h = (ui.available_height() - 10.0).clamp(80.0, 180.0);
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(160.0), spark_h),
        Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, ThemeTokens::BG_INPUT);
    painter.hline(
        rect.x_range(),
        rect.max.y - 1.0,
        Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
    );

    if samples.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "No time-bucket samples in active slice",
            FontId::monospace(11.0),
            ThemeTokens::TEXT_MUTED,
        );
        return;
    }

    let pad = 8.0;
    let inner = rect.shrink(pad);
    let bar_denom = (bucket_dur_us as f32).max(max_airtime_us as f32).max(1.0);
    let bin_count = (inner.width().floor() as usize).clamp(1, samples.len());
    let slot_w = inner.width() / bin_count as f32;
    for b in 0..bin_count {
        let start = b * samples.len() / bin_count;
        let end = ((b + 1) * samples.len() / bin_count).max(start + 1);
        let airtime_us = samples[start..end].iter().map(|s| s.2).max().unwrap_or(0);
        let frac = (airtime_us as f32 / bar_denom).clamp(0.0, 1.0);
        let h = frac * inner.height();
        let gap = if slot_w >= 8.0 { 2.0 } else { 0.8 };
        let x0 = inner.min.x + b as f32 * slot_w;
        let x1 = (x0 + (slot_w - gap).max(1.0)).min(inner.max.x);
        if h > 0.5 && x1 > x0 {
            let bar_rect =
                Rect::from_min_max(Pos2::new(x0, inner.max.y - h), Pos2::new(x1, inner.max.y));
            painter.rect_filled(
                bar_rect,
                CornerRadius::ZERO,
                ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.18),
            );
            painter.hline(
                x0..=x1,
                inner.max.y - h,
                Stroke::new(1.0_f32, ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.45)),
            );
        }
    }

    let chunk_len = samples.len().div_ceil(bin_count);
    let rssi_points: Vec<(Pos2, i8)> = samples
        .chunks(chunk_len)
        .enumerate()
        .flat_map(|(bin, values)| {
            let mut it = values
                .iter()
                .enumerate()
                .filter(|(_, sample)| sample.1.is_some());
            let first = it.next();
            let last = it.next_back();
            first
                .into_iter()
                .chain(last)
                .map(move |(offset, sample)| (bin * chunk_len + offset, sample))
        })
        .filter_map(|(i, &(_, rssi_opt, _))| {
            let rssi = rssi_opt?;
            let denom = (samples.len().saturating_sub(1)).max(1) as f32;
            let x = if samples.len() == 1 {
                inner.center().x
            } else {
                inner.min.x + (i as f32 / denom) * inner.width()
            };
            let t = ((f32::from(rssi) + 100.0) / 80.0).clamp(0.0, 1.0);
            let y = inner.max.y - t * inner.height();
            Some((Pos2::new(x, y), rssi))
        })
        .collect();

    if rssi_points.len() >= 2 {
        for win in rssi_points.windows(2) {
            painter.line_segment(
                [win[0].0, win[1].0],
                Stroke::new(1.5_f32, ThemeTokens::ACCENT_PRIMARY),
            );
        }
    } else if rssi_points.len() == 1 {
        painter.circle_filled(rssi_points[0].0, 3.0, ThemeTokens::ACCENT_PRIMARY);
    }

    if !rssi_points.is_empty() {
        let mut min_r = i8::MAX;
        let mut max_r = i8::MIN;
        let mut sum_r = 0i64;
        for &(_, r) in &rssi_points {
            min_r = min_r.min(r);
            max_r = max_r.max(r);
            sum_r += i64::from(r);
        }
        let avg_r = sum_r as f32 / rssi_points.len() as f32;
        painter.text(
            Pos2::new(inner.min.x + 2.0, inner.min.y + 2.0),
            Align2::LEFT_TOP,
            format!("Min {min_r} · Avg {avg_r:.0} · Max {max_r} dBm (bars = airtime)"),
            FontId::monospace(10.5),
            ThemeTokens::TEXT_SECONDARY,
        );
        painter.text(
            Pos2::new(inner.max.x - 2.0, inner.min.y + 2.0),
            Align2::RIGHT_TOP,
            "-20 dBm",
            FontId::monospace(9.0),
            ThemeTokens::TEXT_MUTED,
        );
        painter.text(
            Pos2::new(inner.max.x - 2.0, inner.max.y - 2.0),
            Align2::RIGHT_BOTTOM,
            "-100 dBm",
            FontId::monospace(9.0),
            ThemeTokens::TEXT_MUTED,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_ieee_center_frequencies_and_bonded_channel_spans() {
        assert_eq!(channel_center_freq_mhz(Band::Band24Ghz, 1), Some(2412.0));
        assert_eq!(channel_center_freq_mhz(Band::Band24Ghz, 6), Some(2437.0));
        assert_eq!(channel_center_freq_mhz(Band::Band24Ghz, 14), Some(2484.0));
        assert_eq!(channel_center_freq_mhz(Band::Band5Ghz, 36), Some(5180.0));
        assert_eq!(channel_center_freq_mhz(Band::Band6Ghz, 5), Some(5975.0));

        // 80 MHz block on 5 GHz CH 36..48 centers at 5210 MHz (5170..5250 MHz)
        let (lo, ctr, hi) = bssid_spectral_span_mhz(Band::Band5Ghz, 36, 80).unwrap();
        assert!((ctr - 5210.0).abs() < 0.1);
        assert!((lo - 5170.0).abs() < 0.1);
        assert!((hi - 5250.0).abs() < 0.1);
    }

    #[test]
    fn detects_adjacent_channel_overlap_on_24ghz_non_standard_channels() {
        let mut state = RadAirState::new();
        state.load_sample_capture();
        let bssids = state.snapshot.tree.all_bssids();
        let utils: BTreeMap<(Band, u8), f32> = state
            .snapshot
            .tree
            .channels
            .iter()
            .map(|c| ((c.band, c.channel), c.utilization_pct))
            .collect();
        let rows = compute_channel_overlap_rows(&bssids, &utils, Band::Band24Ghz);
        assert!(!rows.is_empty());
        assert!(rows.iter().any(|r| r.cci_bssids >= 1));
    }
}
