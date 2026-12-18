// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 1: 5-KPI Summary Strip + Interactive Squarified Airtime Treemap + Observation Chips.

use egui::{
    Align2, Color32, CornerRadius, FontId, Margin, Rect, RichText, Sense, Stroke, StrokeKind, Ui,
};
use wifi_core::{
    Band, FrameKind, MacAddr, MeasurementQualitySummary, NodeTree, Observation, ObservationKind,
    ObservationSeverity, PhysicalApKey, TreemapItem, TreemapRect, confidence_for_channel,
    confidence_for_trace, layout_squarified,
};

use crate::state::{RadAirState, SelectedEntity, TreemapColorMode, TreemapDrillLevel};
use crate::theme::{ThemeTokens, semibold_family};
use crate::ui::help_text::{MetricHelpKey, help_text};
use crate::ui::widgets::{
    confidence_color, explain_banner, friendly_observation_name, industrial_button,
    paint_chevron_down, segmented_control, show_delayed_pointer_tooltip, status_dot_label,
    truncate_label,
};

#[derive(Clone)]
enum CellTarget {
    Channel(Band, u8),
    PhysicalAp(Band, u8, PhysicalApKey),
    Bssid(MacAddr),
    Client { bssid: MacAddr, client: MacAddr },
    ApOverhead(MacAddr),
}

#[derive(Clone)]
struct CellMeta {
    target: CellTarget,
    title: String,
    subtitle: String,
    airtime_us: u64,
    pct: f32,
    fill: Color32,
    is_selected: bool,
    data_us: u64,
    mgmt_us: u64,
    retry_us: u64,
    sub_blocks: Vec<TreemapItem<(String, Color32)>>,
}

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    let _ = state.ensure_what_if_cache();
    let active_tree = state.active_tree();
    let active_observations = state.active_observations();

    // Compact 5-card KPI summary strip
    explain_banner(ui, state.config.explain_mode, MetricHelpKey::ViewTreemap);
    show_kpi_strip(
        ui,
        active_tree,
        active_observations,
        &state.snapshot.quality,
        state.config.explain_mode,
    );
    ui.add_space(6.0);

    let items = build_treemap_items(
        active_tree,
        &state.drill_level,
        state.treemap_color,
        &state.selected,
    );
    let has_obs_chips = !active_observations.is_empty();
    let obs_chips_reserve = if has_obs_chips { 38.0 } else { 0.0 };
    let sim_summary_readout = state
        .what_if_enabled
        .then_some(state.what_if_cache.as_ref())
        .flatten()
        .map(|entry| {
            let sim = &entry.result;
            let top_delta = sim
                .channels
                .iter()
                .find(|c| c.saved_airtime_us > 0)
                .map(|c| {
                    format!(
                        " · Top: CH {} {:.1}% -> {:.1}%",
                        c.channel, c.baseline_util_pct, c.simulated_util_pct
                    )
                })
                .unwrap_or_default();
            (
                sim.total_saved_us,
                sim.overall_reduction_pct,
                sim.ci_low_pct,
                sim.ci_high_pct,
                top_delta,
            )
        });

    // 2. Breadcrumb (left horizontal scroll) + Color/What-If buttons (pinned right)
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if industrial_button(ui, "What-If", state.what_if_enabled)
                .on_hover_text(
                    "Simulate disabling 802.11b rates, capping retries, and tuning beacon intervals",
                )
                .clicked()
            {
                state.what_if_enabled = !state.what_if_enabled;
            }
            let _ = segmented_control(
                ui,
                &[
                    (
                        TreemapColorMode::HealthStatus,
                        "Health",
                        "Color cells by RF health severity (utilization, retries, alerts)",
                    ),
                    (
                        TreemapColorMode::Band,
                        "Band",
                        "Color cells by 2.4 / 5 / 6 GHz frequency band",
                    ),
                    (
                        TreemapColorMode::FrameType,
                        "Frame",
                        "Color cells by dominant frame category (Data, Mgmt, Ctrl, Retry)",
                    ),
                ],
                &mut state.treemap_color,
            );

            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                egui::ScrollArea::horizontal()
                    .id_salt("treemap_breadcrumb_scroll")
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(
                        egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded,
                    )
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if state.drill_level != TreemapDrillLevel::AllChannels
                                && industrial_button(ui, "↑ Up", false)
                                    .on_hover_text("Step up one treemap level (Backspace)")
                                    .clicked()
                            {
                                state.drill_up_treemap();
                            }
                            if industrial_button(
                                ui,
                                "All Channels",
                                state.drill_level == TreemapDrillLevel::AllChannels,
                            )
                            .on_hover_text("Show top-level airtime distribution across all channels")
                            .clicked()
                            {
                                state.drill_level = TreemapDrillLevel::AllChannels;
                            }

                            match state.drill_level.clone() {
                                TreemapDrillLevel::AllChannels => {}
                                TreemapDrillLevel::Channel(band, ch) => {
                                    ui.label(RichText::new("›").color(ThemeTokens::TEXT_MUTED));
                                    let _ = industrial_button(
                                        ui,
                                        &format!("CH {ch} ({})", band.label()),
                                        true,
                                    );
                                }
                                TreemapDrillLevel::PhysicalAp(band, ch, key) => {
                                    ui.label(RichText::new("›").color(ThemeTokens::TEXT_MUTED));
                                    if industrial_button(
                                        ui,
                                        &format!("CH {ch} ({})", band.label()),
                                        false,
                                    )
                                    .clicked()
                                    {
                                        state.drill_level = TreemapDrillLevel::Channel(band, ch);
                                    }
                                    ui.label(RichText::new("›").color(ThemeTokens::TEXT_MUTED));
                                    let _ = industrial_button(ui, &format!("Radio {key}"), true);
                                }
                                TreemapDrillLevel::Bssid(bssid) => {
                                    if let Some(meta) =
                                        state.analyzer.catalog.get(&bssid).cloned().or_else(|| {
                                            state
                                                .snapshot
                                                .tree
                                                .all_bssids()
                                                .into_iter()
                                                .find(|b| b.meta.bssid == bssid)
                                                .map(|b| b.meta.clone())
                                        })
                                    {
                                        ui.label(RichText::new("›").color(ThemeTokens::TEXT_MUTED));
                                        if industrial_button(
                                            ui,
                                            &format!("CH {} ({})", meta.channel, meta.band.label()),
                                            false,
                                        )
                                        .clicked()
                                        {
                                            state.drill_level = TreemapDrillLevel::Channel(
                                                meta.band,
                                                meta.channel,
                                            );
                                        }
                                        ui.label(RichText::new("›").color(ThemeTokens::TEXT_MUTED));
                                        if industrial_button(
                                            ui,
                                            &format!("Radio {}", meta.physical_ap),
                                            false,
                                        )
                                        .clicked()
                                        {
                                            state.drill_level = TreemapDrillLevel::PhysicalAp(
                                                meta.band,
                                                meta.channel,
                                                meta.physical_ap,
                                            );
                                        }
                                        ui.label(RichText::new("›").color(ThemeTokens::TEXT_MUTED));
                                        let _ = industrial_button(
                                            ui,
                                            &format!("{} ({bssid})", meta.ssid),
                                            true,
                                        );
                                    } else {
                                        ui.label(RichText::new("›").color(ThemeTokens::TEXT_MUTED));
                                        let _ = industrial_button(ui, &bssid.to_string(), true);
                                    }
                                }
                            }
                        });
                    });
            });
        });
    });

    if state.what_if_enabled {
        ui.add_space(4.0);
        egui::Frame::new()
            .fill(ThemeTokens::BG_ELEVATED)
            .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
            .corner_radius(CornerRadius::ZERO)
            .inner_margin(Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().interact_size.y = 22.0;
                    ui.label(
                        RichText::new("What-If Sim")
                            .size(11.0)
                            .strong()
                            .color(ThemeTokens::ACCENT_PRIMARY),
                    );
                    ui.checkbox(
                        &mut state.what_if_config.disable_11b_rates,
                        "Disable 802.11b (1-11M)",
                    )
                    .on_hover_text("Recalculate airtime assuming legacy 1-11 Mbps DSSS/CCK frames use OFDM 24 Mbps");
                    let mut cap_retries = state.what_if_config.retry_cap_pct.is_some();
                    if ui
                        .checkbox(&mut cap_retries, "Cap Retries <= 10%")
                        .on_hover_text("Cap each station/BSSID retry share at 10% to isolate interference impact")
                        .changed()
                    {
                        state.what_if_config.retry_cap_pct =
                            if cap_retries { Some(10.0) } else { None };
                    }
                    ui.separator();
                    ui.label(
                        RichText::new("Beacon:")
                            .size(11.0)
                            .color(ThemeTokens::TEXT_SECONDARY),
                    );
                    for (mult, lbl) in [(1u8, "1x"), (2u8, "2x (200TU)"), (3u8, "3x (300TU)")] {
                        if industrial_button(
                            ui,
                            lbl,
                            state.what_if_config.beacon_interval_multiplier == mult,
                        )
                        .on_hover_text("Simulate scaling AP beacon interval multiplier")
                        .clicked()
                        {
                            state.what_if_config.beacon_interval_multiplier = mult;
                        }
                    }

                    if let Some((saved_us, pct, ci_lo, ci_hi, ref top_delta)) = sim_summary_readout {
                        ui.separator();
                        if state.what_if_config.is_active() {
                            let conf = confidence_for_trace(&state.snapshot.quality);
                            status_dot_label(
                                ui,
                                &format!("Conf: {}", conf.label),
                                confidence_color(conf.level),
                            )
                            .on_hover_text(&conf.detail_tooltip);
                            let savings_text = format!(
                                "-{pct:.1}% [{ci_lo:.1}..{ci_hi:.1}%] (-{:.1} ms){top_delta}",
                                saved_us as f64 / 1000.0
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&savings_text)
                                        .monospace()
                                        .strong()
                                        .size(11.5)
                                        .color(ThemeTokens::STATUS_HEALTHY),
                                )
                                .wrap(),
                            )
                            .on_hover_text(&savings_text);
                            if state.config.explain_mode {
                                ui.label(
                                    RichText::new("What-If?")
                                        .size(11.0)
                                        .color(ThemeTokens::ACCENT_PRIMARY),
                                )
                                .on_hover_text(help_text(MetricHelpKey::WhatIfSavings));
                            }
                            if industrial_button(ui, "Export Scenario", false)
                                .on_hover_text(
                                    "Save What-If scenario prediction JSON for Before/After field validation (radair validate)",
                                )
                                .clicked()
                            {
                                state.export_what_if_scenario();
                            }
                        } else {
                            ui.label(
                                RichText::new("Toggle any parameter to simulate savings")
                                    .size(11.0)
                                    .color(ThemeTokens::TEXT_MUTED),
                            );
                        }
                    }
                });
            });
    }

    ui.add_space(6.0);

    // 3. Interactive Squarified Treemap Canvas
    let avail = ui.available_rect_before_wrap();
    let map_h = (avail.height() - obs_chips_reserve - 6.0).max(120.0);
    let map_rect = Rect::from_min_size(avail.min, egui::vec2(avail.width().max(100.0), map_h));

    if items.is_empty() {
        ui.allocate_rect(map_rect, Sense::hover());
        ui.painter()
            .rect_filled(map_rect, CornerRadius::ZERO, ThemeTokens::BG_INPUT);
        ui.painter().text(
            map_rect.center(),
            Align2::CENTER_CENTER,
            "No RF airtime data matches the current filter or time slice.",
            FontId::proportional(13.5),
            ThemeTokens::TEXT_MUTED,
        );
    } else {
        let cells = layout_squarified(
            TreemapRect {
                x: map_rect.min.x,
                y: map_rect.min.y,
                w: map_rect.width(),
                h: map_rect.height(),
            },
            &items,
        );
        let resp = ui.allocate_rect(map_rect, Sense::click());
        let pointer_pos = ui.input(|i| i.pointer.hover_pos());
        let clicked = resp.clicked();
        let double_clicked = resp.double_clicked();

        let painter = ui.painter_at(map_rect);
        painter.rect_filled(map_rect, CornerRadius::ZERO, ThemeTokens::BG_CANVAS);

        let mut hovered_cell: Option<(u64, String, String, u64, f32, String)> = None;
        let mut clicked_target: Option<CellTarget> = None;
        let mut dbl_target: Option<CellTarget> = None;

        for (cell_idx, cell) in cells.into_iter().enumerate() {
            let r = Rect::from_min_size(
                egui::pos2(cell.rect.x + 1.0, cell.rect.y + 1.0),
                egui::vec2((cell.rect.w - 2.0).max(1.0), (cell.rect.h - 2.0).max(1.0)),
            );
            let meta = &cell.id;
            let is_hovered = pointer_pos.is_some_and(|p| r.contains(p));
            let fill = if is_hovered {
                meta.fill.gamma_multiply(1.18)
            } else {
                meta.fill
            };
            painter.rect_filled(r, CornerRadius::ZERO, fill);

            let stroke = if meta.is_selected {
                Stroke::new(1.0_f32, ThemeTokens::BORDER_FOCUS)
            } else if is_hovered {
                Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY)
            } else {
                Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE)
            };
            painter.rect_stroke(r, CornerRadius::ZERO, stroke, StrokeKind::Inside);

            if r.width() >= 76.0 && r.height() >= 34.0 {
                let text_col = ThemeTokens::TEXT_PRIMARY;
                let pct_txt = format!("{:.1}%", meta.pct);
                let pct_reserve = if r.width() >= 118.0 {
                    painter.text(
                        egui::pos2(r.max.x - 6.0, r.min.y + 5.0),
                        Align2::RIGHT_TOP,
                        &pct_txt,
                        FontId::new(12.0, semibold_family()),
                        text_col,
                    );
                    46.0
                } else {
                    0.0
                };
                let title_avail = (r.width() - 12.0 - pct_reserve).max(24.0);
                painter.text(
                    egui::pos2(r.min.x + 6.0, r.min.y + 5.0),
                    Align2::LEFT_TOP,
                    truncate_label(&meta.title, (title_avail / 7.2) as usize),
                    FontId::new(12.0, semibold_family()),
                    text_col,
                );
                if r.height() >= 48.0 {
                    painter.text(
                        egui::pos2(r.min.x + 6.0, r.min.y + 22.0),
                        Align2::LEFT_TOP,
                        truncate_label(&meta.subtitle, ((r.width() - 12.0) / 6.8) as usize),
                        FontId::monospace(10.5),
                        ThemeTokens::TEXT_SECONDARY,
                    );
                }
            }

            // Render nested sub-tiles ONLY when >= 2 meaningful nodes split the area (<85% single dominance);
            // otherwise paint a crisp borderless inline breakdown directly on the surface (zero box-in-box).
            if r.width() >= 96.0 && r.height() >= 68.0 && !meta.sub_blocks.is_empty() {
                let sum_w: f64 = meta
                    .sub_blocks
                    .iter()
                    .map(|s| s.weight)
                    .sum::<f64>()
                    .max(1.0);
                let top_w = meta
                    .sub_blocks
                    .iter()
                    .map(|s| s.weight)
                    .fold(0.0_f64, f64::max);
                let multi_split = meta.sub_blocks.len() >= 2 && (top_w / sum_w) < 0.85;

                if multi_split {
                    let inner_rect = Rect::from_min_max(
                        egui::pos2(r.min.x + 6.0, r.min.y + 42.0),
                        egui::pos2(r.max.x - 6.0, r.max.y - 8.0),
                    );
                    if inner_rect.width() >= 48.0 && inner_rect.height() >= 22.0 {
                        let sub_cells = layout_squarified(
                            TreemapRect {
                                x: inner_rect.min.x,
                                y: inner_rect.min.y,
                                w: inner_rect.width(),
                                h: inner_rect.height(),
                            },
                            &meta.sub_blocks,
                        );
                        for sub in sub_cells {
                            let sr = Rect::from_min_size(
                                egui::pos2(sub.rect.x + 1.0, sub.rect.y + 1.0),
                                egui::vec2(
                                    (sub.rect.w - 2.0).max(1.0),
                                    (sub.rect.h - 2.0).max(1.0),
                                ),
                            );
                            if sr.width() >= 3.0 && sr.height() >= 3.0 {
                                let (ref sub_lbl, sub_col) = sub.id;
                                painter.rect_filled(
                                    sr,
                                    CornerRadius::ZERO,
                                    sub_col.gamma_multiply(0.16),
                                );
                                painter.rect_stroke(
                                    sr,
                                    CornerRadius::ZERO,
                                    Stroke::new(
                                        1.0_f32,
                                        ThemeTokens::BG_CANVAS.gamma_multiply(0.6),
                                    ),
                                    StrokeKind::Inside,
                                );
                                if sr.width() >= 52.0 && sr.height() >= 18.0 {
                                    painter.text(
                                        egui::pos2(sr.min.x + 4.0, sr.min.y + 3.0),
                                        Align2::LEFT_TOP,
                                        truncate_label(
                                            sub_lbl,
                                            ((sr.width() - 8.0) / 6.2) as usize,
                                        ),
                                        FontId::monospace(9.5),
                                        ThemeTokens::TEXT_PRIMARY.gamma_multiply(0.90),
                                    );
                                }
                            }
                        }
                    }
                } else if r.width() >= 168.0 && r.height() >= 96.0 {
                    let mut sorted_subs: Vec<(&str, f64, Color32)> = meta
                        .sub_blocks
                        .iter()
                        .map(|s| (s.id.0.as_str(), s.weight, s.id.1))
                        .collect();
                    sorted_subs.sort_by(|a, b| b.1.total_cmp(&a.1));

                    let content_x0 = r.min.x + 8.0;
                    let content_w = (r.width() - 16.0).max(40.0);
                    let mut row_y = r.min.y + 48.0;
                    for (name, w, col) in sorted_subs.into_iter().take(3) {
                        if row_y + 18.0 > r.max.y - 26.0 {
                            break;
                        }
                        let share = ((w / sum_w) * 100.0) as f32;
                        painter.text(
                            egui::pos2(content_x0, row_y),
                            Align2::LEFT_TOP,
                            truncate_label(name, ((content_w - 44.0) / 6.6) as usize),
                            FontId::monospace(10.5),
                            ThemeTokens::TEXT_PRIMARY.gamma_multiply(0.90),
                        );
                        painter.text(
                            egui::pos2(r.max.x - 8.0, row_y),
                            Align2::RIGHT_TOP,
                            format!("{share:.1}%"),
                            FontId::monospace(10.5),
                            ThemeTokens::TEXT_SECONDARY,
                        );
                        let bar_y = row_y + 14.0;
                        painter.rect_filled(
                            Rect::from_min_size(
                                egui::pos2(content_x0, bar_y),
                                egui::vec2(content_w, 2.0),
                            ),
                            CornerRadius::ZERO,
                            ThemeTokens::BG_CANVAS.gamma_multiply(0.45),
                        );
                        painter.rect_filled(
                            Rect::from_min_size(
                                egui::pos2(content_x0, bar_y),
                                egui::vec2((content_w * (share / 100.0)).max(2.0), 2.0),
                            ),
                            CornerRadius::ZERO,
                            col.gamma_multiply(0.75),
                        );
                        row_y += 22.0;
                    }
                    if r.height() >= 112.0 && meta.airtime_us > 0 {
                        let tu = meta.airtime_us as f32;
                        let dp = (meta.data_us as f32 / tu) * 100.0;
                        let mp = (meta.mgmt_us as f32 / tu) * 100.0;
                        let rp = (meta.retry_us as f32 / tu) * 100.0;
                        painter.text(
                            egui::pos2(content_x0, r.max.y - 10.0),
                            Align2::LEFT_BOTTOM,
                            format!("Data {dp:.0}% · Mgmt {mp:.0}% · Retry {rp:.0}%"),
                            FontId::monospace(10.0),
                            ThemeTokens::TEXT_MUTED,
                        );
                    }
                }
            }

            // 3px frame-type & retry proportional telemetry strip along bottom inner edge
            if r.width() >= 28.0 && r.height() >= 18.0 && meta.airtime_us > 0 {
                let total_u = meta.airtime_us as f32;
                let data_w = r.width() * (meta.data_us as f32 / total_u).clamp(0.0, 1.0);
                let mgmt_w = r.width() * (meta.mgmt_us as f32 / total_u).clamp(0.0, 1.0);
                let y0 = r.max.y - 3.5;
                let y1 = r.max.y - 0.5;
                if data_w >= 1.0 {
                    painter.rect_filled(
                        Rect::from_min_max(
                            egui::pos2(r.min.x, y0),
                            egui::pos2((r.min.x + data_w).min(r.max.x), y1),
                        ),
                        CornerRadius::ZERO,
                        ThemeTokens::TREEMAP_DATA,
                    );
                }
                let mgmt_x0 = (r.min.x + data_w).min(r.max.x);
                let mgmt_x1 = (mgmt_x0 + mgmt_w).min(r.max.x);
                if mgmt_x1 - mgmt_x0 >= 1.0 {
                    painter.rect_filled(
                        Rect::from_min_max(egui::pos2(mgmt_x0, y0), egui::pos2(mgmt_x1, y1)),
                        CornerRadius::ZERO,
                        ThemeTokens::TREEMAP_MGMT,
                    );
                }
                if r.max.x - mgmt_x1 >= 1.0 {
                    painter.rect_filled(
                        Rect::from_min_max(egui::pos2(mgmt_x1, y0), egui::pos2(r.max.x, y1)),
                        CornerRadius::ZERO,
                        ThemeTokens::TREEMAP_CTRL,
                    );
                }
                if meta.retry_us > 0 {
                    let retry_w =
                        (r.width() * (meta.retry_us as f32 / total_u)).clamp(2.0, r.width());
                    painter.rect_filled(
                        Rect::from_min_max(
                            egui::pos2(r.max.x - retry_w, r.max.y - 2.0),
                            egui::pos2(r.max.x, r.max.y),
                        ),
                        CornerRadius::ZERO,
                        ThemeTokens::TREEMAP_RETRY,
                    );
                }
            }

            if is_hovered {
                let conf = match &meta.target {
                    CellTarget::Channel(band, ch) | CellTarget::PhysicalAp(band, ch, _) => {
                        confidence_for_channel(&state.snapshot.quality, *band, *ch)
                    }
                    _ => confidence_for_trace(&state.snapshot.quality),
                };
                hovered_cell = Some((
                    cell_idx as u64,
                    meta.title.clone(),
                    meta.subtitle.clone(),
                    meta.airtime_us,
                    meta.pct,
                    conf.detail_tooltip,
                ));
                if double_clicked {
                    dbl_target = Some(meta.target.clone());
                } else if clicked {
                    clicked_target = Some(meta.target.clone());
                }
            }
        }

        let obs_popover_open = ui
            .ctx()
            .data(|d| d.get_temp::<bool>(egui::Id::new("obs_overflow_open")))
            .unwrap_or(false);
        let modal_open = state.show_about_modal
            || state.show_filter_help
            || state.show_wpa_modal
            || state.show_remote_modal
            || state.show_diff_modal;
        let cell_tip_key = if obs_popover_open || modal_open {
            None
        } else {
            hovered_cell.as_ref().map(|c| c.0)
        };
        show_delayed_pointer_tooltip(
            ui.ctx(),
            ui.make_persistent_id("treemap_cell_tip"),
            cell_tip_key,
            0.42,
            |ui| {
                if let Some((_, title, subtitle, airtime_us, pct, conf_tip)) = &hovered_cell {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(title)
                                .font(FontId::new(12.5, semibold_family()))
                                .color(ThemeTokens::TEXT_PRIMARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{pct:.1}%"))
                                    .monospace()
                                    .font(FontId::new(12.0, semibold_family()))
                                    .color(ThemeTokens::ACCENT_PRIMARY),
                            );
                        });
                    });
                    ui.label(
                        RichText::new(format!(
                            "{subtitle} · Airtime {:.2} ms",
                            *airtime_us as f64 / 1000.0
                        ))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(conf_tip)
                                .size(11.0)
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .wrap(),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("Click: Inspect  ·  Double-click: Drill Down")
                            .size(10.5)
                            .color(ThemeTokens::TEXT_MUTED),
                    );
                }
            },
        );

        // Defer opening the 360px Inspector Drawer by 310ms (> egui's 300ms double-click delay)
        // when closed so click-2 of a double-click never misses a resized treemap cell.
        let pending_id = egui::Id::new("treemap_pending_click");
        if let Some(target) = dbl_target {
            ui.ctx()
                .data_mut(|d| d.remove::<(std::time::Instant, u64, SelectedEntity)>(pending_id));
            match target {
                CellTarget::Channel(band, ch) => {
                    state.drill_level = TreemapDrillLevel::Channel(band, ch);
                    state.select_entity(SelectedEntity::Channel(band, ch), false);
                }
                CellTarget::PhysicalAp(band, ch, key) => {
                    state.drill_level = TreemapDrillLevel::PhysicalAp(band, ch, key);
                    if let Some(first_b) = first_physical_ap_bssid(state, band, ch, key) {
                        state.select_entity(SelectedEntity::Bssid(first_b), false);
                    }
                }
                CellTarget::Bssid(bssid) => {
                    state.drill_level = TreemapDrillLevel::Bssid(bssid);
                    state.select_entity(SelectedEntity::Bssid(bssid), false);
                }
                CellTarget::Client { bssid, client } => {
                    state.select_entity(SelectedEntity::Client { bssid, client }, false);
                }
                CellTarget::ApOverhead(bssid) => {
                    state.select_entity(SelectedEntity::Bssid(bssid), false);
                }
            }
        } else if let Some(target) = clicked_target {
            let entity = match target {
                CellTarget::Channel(band, ch) => Some(SelectedEntity::Channel(band, ch)),
                CellTarget::PhysicalAp(band, ch, key) => {
                    first_physical_ap_bssid(state, band, ch, key).map(SelectedEntity::Bssid)
                }
                CellTarget::Bssid(bssid) | CellTarget::ApOverhead(bssid) => {
                    Some(SelectedEntity::Bssid(bssid))
                }
                CellTarget::Client { bssid, client } => {
                    Some(SelectedEntity::Client { bssid, client })
                }
            };
            if let Some(sel) = entity {
                if state.selected == SelectedEntity::None {
                    let epoch = state.trace_epoch;
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(pending_id, (std::time::Instant::now(), epoch, sel))
                    });
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(320));
                } else {
                    state.select_entity(sel, false);
                }
            }
        } else if let Some((ts, epoch, sel)) = ui
            .ctx()
            .data_mut(|d| d.get_temp::<(std::time::Instant, u64, SelectedEntity)>(pending_id))
        {
            if epoch != state.trace_epoch || state.selected != SelectedEntity::None {
                ui.ctx().data_mut(|d| {
                    d.remove::<(std::time::Instant, u64, SelectedEntity)>(pending_id)
                });
            } else if ts.elapsed() >= std::time::Duration::from_millis(310) {
                ui.ctx().data_mut(|d| {
                    d.remove::<(std::time::Instant, u64, SelectedEntity)>(pending_id)
                });
                state.select_entity(sel, false);
            } else {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(50));
            }
        }
    }

    // 4. Compact Grouped Observation Alert Strip (below Treemap, never overflows right edge)
    if has_obs_chips {
        ui.add_space(4.0);
        let mut clicked_chip: Option<SelectedEntity> = None;
        {
            let active_obs = state.active_observations();

            let mut crit_count = 0usize;
            let mut warn_count = 0usize;
            for obs in active_obs {
                match obs.severity {
                    ObservationSeverity::Critical => crit_count += 1,
                    ObservationSeverity::Warning => warn_count += 1,
                    ObservationSeverity::Info => {}
                }
            }

            struct ObsGroup<'a> {
                kind: ObservationKind,
                band: wifi_core::Band,
                channel: u8,
                severity: ObservationSeverity,
                target: SelectedEntity,
                items: Vec<&'a Observation>,
            }
            let mut groups: Vec<ObsGroup<'_>> = Vec::new();
            let mut obs_sorted: Vec<&Observation> = active_obs.iter().collect();
            obs_sorted.sort_by_key(|o| (o.severity, o.band, o.channel, o.kind));
            for obs in obs_sorted {
                if let Some(existing) = groups
                    .iter_mut()
                    .find(|g| g.kind == obs.kind && g.band == obs.band && g.channel == obs.channel)
                {
                    if obs.severity < existing.severity {
                        existing.severity = obs.severity;
                        existing.target = observation_target(obs);
                    }
                    existing.items.push(obs);
                } else {
                    groups.push(ObsGroup {
                        kind: obs.kind,
                        band: obs.band,
                        channel: obs.channel,
                        severity: obs.severity,
                        target: observation_target(obs),
                        items: vec![obs],
                    });
                }
            }

            let summary_lbl = if crit_count > 0 {
                format!("Alerts ({})", active_obs.len())
            } else {
                format!("Notices ({})", active_obs.len())
            };
            let obs_bar_resp = egui::Frame::new()
                .fill(ThemeTokens::BG_PANEL)
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::ZERO)
                .inner_margin(Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.spacing_mut().interact_size.y = 22.0;

                        let summary_col = if crit_count > 0 {
                            ThemeTokens::STATUS_CRITICAL
                        } else if warn_count > 0 {
                            ThemeTokens::STATUS_WARNING
                        } else {
                            ThemeTokens::TEXT_SECONDARY
                        };
                        ui.label(
                            RichText::new(&summary_lbl)
                                .size(11.0)
                                .family(semibold_family())
                                .color(summary_col),
                        )
                        .on_hover_text(
                            "Grouped RF & WIDS alerts sorted by severity. Click any entry to inspect its AP or channel.",
                        );

                        let chip_font = FontId::monospace(11.0);
                        let chip_specs: Vec<(String, f32)> = groups
                            .iter()
                            .map(|grp| {
                                let label = if grp.items.len() > 1 {
                                    format!(
                                        "{} (x{}) · CH {}",
                                        friendly_observation_name(grp.kind),
                                        grp.items.len(),
                                        grp.channel,
                                    )
                                } else {
                                    format!(
                                        "{} · CH {}",
                                        friendly_observation_name(grp.kind),
                                        grp.channel,
                                    )
                                };
                                let text_w = ui.fonts(|f| {
                                    f.layout_no_wrap(
                                        label.clone(),
                                        chip_font.clone(),
                                        ThemeTokens::TEXT_PRIMARY,
                                    )
                                    .rect
                                    .width()
                                });
                                (label, text_w + 20.0)
                            })
                            .collect();

                        let avail_for_chips = ui.available_width();
                        let total_chips_w: f32 =
                            chip_specs.iter().map(|(_, w)| *w + 4.0).sum();
                        let has_overflow = total_chips_w > avail_for_chips;
                        let overflow_reserve = if has_overflow { 96.0_f32 } else { 0.0 };
                        let chip_budget = (avail_for_chips - overflow_reserve).max(0.0);
                        let mut used_w = 0.0_f32;
                        let mut rendered_groups = 0usize;

                        for (idx, grp) in groups.iter().enumerate() {
                            let (ref label, chip_w) = chip_specs[idx];
                            if rendered_groups > 0 && used_w + chip_w > chip_budget {
                                break;
                            }
                            if rendered_groups == 0 && chip_w > chip_budget && has_overflow {
                                break;
                            }

                            let col = ThemeTokens::severity_color(grp.severity);
                            let mut tip = String::new();
                            for (i, o) in grp.items.iter().take(2).enumerate() {
                                if i > 0 {
                                    tip.push_str("\n---\n");
                                }
                                tip.push_str(&format!("{}\n{}", o.title, o.recommendation));
                            }
                            if grp.items.len() > 2 {
                                tip.push_str(&format!(
                                    "\n(+{} more in CH {} {} — click to inspect)",
                                    grp.items.len() - 2,
                                    grp.channel,
                                    grp.band.label()
                                ));
                            }

                            let (pill_rect, pill_resp) = ui.allocate_exact_size(
                                egui::vec2(chip_w, 22.0),
                                Sense::click(),
                            );
                            if pill_resp.hovered() {
                                ui.painter().rect_filled(
                                    pill_rect,
                                    CornerRadius::same(3),
                                    ThemeTokens::BG_HOVER,
                                );
                            }
                            ui.painter().circle_filled(
                                egui::pos2(pill_rect.min.x + 7.0, pill_rect.center().y),
                                2.5,
                                col,
                            );
                            ui.painter().text(
                                egui::pos2(pill_rect.min.x + 14.0, pill_rect.center().y),
                                Align2::LEFT_CENTER,
                                label,
                                chip_font.clone(),
                                if pill_resp.hovered() {
                                    ThemeTokens::TEXT_PRIMARY
                                } else {
                                    ThemeTokens::TEXT_SECONDARY
                                },
                            );
                            if pill_resp.on_hover_text(tip).clicked() {
                                clicked_chip = Some(grp.target.clone());
                            }
                            used_w += chip_w + 4.0;
                            rendered_groups += 1;
                        }

                        if rendered_groups < groups.len() {
                            let hidden_obs: usize = groups[rendered_groups..]
                                .iter()
                                .map(|g| g.items.len())
                                .sum();
                            let pop_open_id = egui::Id::new("obs_overflow_open");
                            let mut is_open = ui
                                .ctx()
                                .data(|d| d.get_temp::<bool>(pop_open_id))
                                .unwrap_or(false);
                            let more_text = format!("+{hidden_obs} more");
                            let font = FontId::proportional(11.0);
                            let text_w = ui.fonts(|f| {
                                f.layout_no_wrap(
                                    more_text.clone(),
                                    font.clone(),
                                    ThemeTokens::TEXT_PRIMARY,
                                )
                                .rect
                                .width()
                            });
                            let btn_w = (text_w + 26.0).max(76.0);
                            let more_resp = ui
                                .with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let (btn_rect, resp) = ui.allocate_exact_size(
                                            egui::vec2(btn_w, 22.0),
                                            Sense::click(),
                                        );
                                        let btn_fill = if is_open || resp.hovered() {
                                            ThemeTokens::BG_HOVER
                                        } else {
                                            ThemeTokens::BG_ELEVATED
                                        };
                                        ui.painter().rect_filled(
                                            btn_rect,
                                            CornerRadius::same(4),
                                            btn_fill,
                                        );
                                        ui.painter().rect_stroke(
                                            btn_rect,
                                            CornerRadius::same(4),
                                            Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG),
                                            StrokeKind::Inside,
                                        );
                                        ui.painter().text(
                                            egui::pos2(btn_rect.min.x + 8.0, btn_rect.center().y),
                                            Align2::LEFT_CENTER,
                                            &more_text,
                                            font,
                                            ThemeTokens::TEXT_PRIMARY,
                                        );
                                        paint_chevron_down(
                                            ui.painter(),
                                            egui::pos2(btn_rect.max.x - 10.0, btn_rect.center().y),
                                            7.0,
                                            ThemeTokens::TEXT_SECONDARY,
                                        );
                                        resp.on_hover_text("Browse all RF & WIDS observations")
                                    },
                                )
                                .inner;

                            if more_resp.clicked() {
                                is_open = !is_open;
                                ui.ctx().data_mut(|d| d.insert_temp(pop_open_id, is_open));
                            }

                            if is_open {
                                let screen = ui.ctx().screen_rect();
                                let pop_w = 420.0_f32.min((screen.width() - 24.0).max(260.0));
                                let sev_filter_id = egui::Id::new("obs_overflow_sev_filter");
                                let mut sev_filter = ui
                                    .ctx()
                                    .data(|d| d.get_temp::<u8>(sev_filter_id))
                                    .unwrap_or(0);
                                let prefer_above = more_resp.rect.top() > 320.0;
                                let (pivot, anchor) = if prefer_above {
                                    (
                                        Align2::RIGHT_BOTTOM,
                                        egui::pos2(more_resp.rect.right(), more_resp.rect.top() - 6.0),
                                    )
                                } else {
                                    (
                                        Align2::RIGHT_TOP,
                                        egui::pos2(
                                            more_resp.rect.right(),
                                            more_resp.rect.bottom() + 6.0,
                                        ),
                                    )
                                };
                                let area_resp = egui::Area::new(egui::Id::new("obs_overflow_popover"))
                                    .order(egui::Order::Foreground)
                                    .pivot(pivot)
                                    .fixed_pos(anchor)
                                    .constrain_to(screen.shrink(8.0))
                                    .show(ui.ctx(), |ui| {
                                        egui::Frame::popup(ui.style())
                                            .fill(ThemeTokens::BG_ELEVATED)
                                            .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
                                            .corner_radius(CornerRadius::same(4))
                                            .inner_margin(Margin::same(10))
                                            .show(ui, |ui| {
                                                ui.set_width(pop_w);
                                                let hdr_resp = ui
                                                    .horizontal(|ui| {
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "All {} Alerts",
                                                                active_obs.len()
                                                            ))
                                                            .size(12.0)
                                                            .family(semibold_family())
                                                            .color(ThemeTokens::TEXT_PRIMARY),
                                                        );
                                                        ui.with_layout(
                                                            egui::Layout::right_to_left(
                                                                egui::Align::Center,
                                                            ),
                                                            |ui| {
                                                                ui.spacing_mut().item_spacing.x =
                                                                    4.0;
                                                                for (id_val, lbl, col) in [
                                                                    (
                                                                        2u8,
                                                                        format!("{warn_count} Warn"),
                                                                        ThemeTokens::STATUS_WARNING,
                                                                    ),
                                                                    (
                                                                        1u8,
                                                                        format!("{crit_count} Crit"),
                                                                        ThemeTokens::STATUS_CRITICAL,
                                                                    ),
                                                                    (
                                                                        0u8,
                                                                        "All".to_owned(),
                                                                        ThemeTokens::ACCENT_PRIMARY,
                                                                    ),
                                                                ] {
                                                                    let active = sev_filter == id_val;
                                                                    let btn = egui::Button::new(
                                                                        RichText::new(lbl)
                                                                            .monospace()
                                                                            .size(10.5)
                                                                            .color(if active {
                                                                                col
                                                                            } else {
                                                                                ThemeTokens::TEXT_SECONDARY
                                                                            }),
                                                                    )
                                                                    .fill(if active {
                                                                        col.gamma_multiply(0.14)
                                                                    } else {
                                                                        ThemeTokens::BG_INPUT
                                                                    })
                                                                    .stroke(Stroke::new(
                                                                        1.0_f32,
                                                                        if active {
                                                                            col.gamma_multiply(0.6)
                                                                        } else {
                                                                            ThemeTokens::BORDER_HAIRLINE
                                                                        },
                                                                    ))
                                                                    .corner_radius(CornerRadius::same(3))
                                                                    .min_size(egui::vec2(0.0, 20.0));
                                                                    if ui.add(btn).clicked() {
                                                                        sev_filter = id_val;
                                                                    }
                                                                }
                                                            },
                                                        );
                                                    })
                                                    .response;
                                                ui.ctx().data_mut(|d| {
                                                    d.insert_temp(sev_filter_id, sev_filter)
                                                });
                                                ui.add_space(4.0);
                                                ui.painter().hline(
                                                    ui.available_rect_before_wrap().x_range(),
                                                    hdr_resp.rect.bottom() + 2.0,
                                                    Stroke::new(
                                                        1.0_f32,
                                                        ThemeTokens::BORDER_HAIRLINE,
                                                    ),
                                                );
                                                ui.add_space(4.0);
                                                egui::ScrollArea::vertical()
                                                    .id_salt("obs_overflow_menu_scroll")
                                                    .max_height(300.0)
                                                    .show(ui, |ui| {
                                                        for grp in &groups {
                                                            for obs in &grp.items {
                                                                let keep = match sev_filter {
                                                                    1 => {
                                                                        obs.severity
                                                                            == ObservationSeverity::Critical
                                                                    }
                                                                    2 => {
                                                                        obs.severity
                                                                            == ObservationSeverity::Warning
                                                                    }
                                                                    _ => true,
                                                                };
                                                                if !keep {
                                                                    continue;
                                                                }
                                                                let col = ThemeTokens::severity_color(
                                                                    obs.severity,
                                                                );
                                                                let sev_tag = match obs.severity {
                                                                    ObservationSeverity::Critical => {
                                                                        "CRIT"
                                                                    }
                                                                    ObservationSeverity::Warning => {
                                                                        "WARN"
                                                                    }
                                                                    ObservationSeverity::Info => {
                                                                        "INFO"
                                                                    }
                                                                };
                                                                let row_id = ui.make_persistent_id((
                                                                    "obs_pop_row",
                                                                    &obs.title,
                                                                    obs.channel,
                                                                ));
                                                                let was_hov = ui
                                                                    .ctx()
                                                                    .data(|d| {
                                                                        d.get_temp::<bool>(row_id)
                                                                            .unwrap_or(false)
                                                                    });
                                                                let row_r = egui::Frame::new()
                                                                    .fill(if was_hov {
                                                                        ThemeTokens::BG_HOVER
                                                                    } else {
                                                                        Color32::TRANSPARENT
                                                                    })
                                                                    .corner_radius(CornerRadius::same(4))
                                                                    .inner_margin(Margin::symmetric(
                                                                        8, 5,
                                                                    ))
                                                                    .show(ui, |ui| {
                                                                        ui.set_width(ui.available_width());
                                                                        ui.horizontal(|ui| {
                                                                            ui.label(
                                                                                RichText::new(sev_tag)
                                                                                    .monospace()
                                                                                    .size(10.0)
                                                                                    .family(semibold_family())
                                                                                    .color(col),
                                                                            );
                                                                            ui.label(
                                                                                RichText::new(format!(
                                                                                    "CH {} ({}) · {}",
                                                                                    obs.channel,
                                                                                    obs.band.label(),
                                                                                    friendly_observation_name(
                                                                                        obs.kind
                                                                                    )
                                                                                ))
                                                                                .size(11.5)
                                                                                .family(semibold_family())
                                                                                .color(ThemeTokens::TEXT_PRIMARY),
                                                                            );
                                                                        });
                                                                        ui.add(
                                                                            egui::Label::new(
                                                                                RichText::new(
                                                                                    &obs.title,
                                                                                )
                                                                                .monospace()
                                                                                .size(10.5)
                                                                                .color(
                                                                                    ThemeTokens::TEXT_SECONDARY,
                                                                                ),
                                                                            )
                                                                            .wrap(),
                                                                        );
                                                                    })
                                                                    .response
                                                                    .interact(Sense::click());
                                                                ui.ctx().data_mut(|d| {
                                                                    d.insert_temp(
                                                                        row_id,
                                                                        row_r.hovered(),
                                                                    )
                                                                });
                                                                if row_r
                                                                    .on_hover_text(
                                                                        &obs.recommendation,
                                                                    )
                                                                    .clicked()
                                                                {
                                                                    clicked_chip =
                                                                        Some(observation_target(obs));
                                                                    ui.ctx().data_mut(|d| {
                                                                        d.insert_temp(
                                                                            pop_open_id,
                                                                            false,
                                                                        )
                                                                    });
                                                                }
                                                            }
                                                        }
                                                    });
                                            });
                                    });
                                let esc = ui.input(|i| i.key_pressed(egui::Key::Escape));
                                if esc
                                    || (area_resp.response.clicked_elsewhere()
                                        && !more_resp.clicked()
                                        && !more_resp.hovered())
                                {
                                    ui.ctx().data_mut(|d| d.insert_temp(pop_open_id, false));
                                }
                            }
                        }
                    });
                })
                .response;
            let _ = obs_bar_resp;
        }
        if let Some(sel) = clicked_chip {
            state.select_entity(sel, false);
        }
    }
}

fn observation_target(obs: &Observation) -> SelectedEntity {
    if let Some(bssid) = obs.bssid {
        SelectedEntity::Bssid(bssid)
    } else {
        SelectedEntity::Channel(obs.band, obs.channel)
    }
}

fn first_physical_ap_bssid(
    state: &RadAirState,
    band: Band,
    channel: u8,
    key: PhysicalApKey,
) -> Option<MacAddr> {
    let active_ap_tree = state.active_tree();
    active_ap_tree
        .channels
        .iter()
        .find(|c| c.band == band && c.channel == channel)
        .and_then(|c| c.physical_aps.iter().find(|ap| ap.key == key))
        .and_then(|ap| ap.bssids.first())
        .map(|b| b.meta.bssid)
}

fn show_kpi_strip(
    ui: &mut Ui,
    tree: &NodeTree,
    observations: &[Observation],
    quality: &MeasurementQualitySummary,
    explain_mode: bool,
) {
    let busiest_ch = tree
        .channels
        .iter()
        .max_by(|a, b| a.utilization_pct.total_cmp(&b.utilization_pct));
    let ap_count: usize = tree.channels.iter().map(|c| c.physical_aps.len()).sum();
    let bssid_count = tree.all_bssids().len();
    let crit_count = observations
        .iter()
        .filter(|o| o.severity == ObservationSeverity::Critical)
        .count();
    let warn_count = observations
        .iter()
        .filter(|o| o.severity == ObservationSeverity::Warning)
        .count();
    let trace_conf = confidence_for_trace(quality);

    egui::Frame::new()
        .fill(ThemeTokens::BG_PANEL)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                let (ch_val, ch_col, ch_tip) = if let Some(ch) = busiest_ch {
                    let c = if ch.utilization_pct > 50.0 {
                        ThemeTokens::STATUS_CRITICAL
                    } else if ch.utilization_pct > 35.0 {
                        ThemeTokens::STATUS_WARNING
                    } else {
                        ThemeTokens::STATUS_HEALTHY
                    };
                    let ch_conf = confidence_for_channel(quality, ch.band, ch.channel);
                    (
                        format!("CH {} · {:.1}%", ch.channel, ch.utilization_pct),
                        c,
                        format!(
                            "{}\n{}",
                            ch_conf.detail_tooltip,
                            if explain_mode {
                                help_text(MetricHelpKey::ChannelUtilization)
                            } else {
                                ""
                            }
                        ),
                    )
                } else {
                    ("—".into(), ThemeTokens::TEXT_MUTED, String::new())
                };
                kpi_metric(ui, "Busiest", &ch_val, ch_col, &ch_tip);

                let mgmt_col = if tree.overall_mgmt_pct > 25.0 {
                    ThemeTokens::STATUS_WARNING
                } else {
                    ThemeTokens::TEXT_PRIMARY
                };
                kpi_metric(
                    ui,
                    "Mgmt",
                    &format!("{:.1}%", tree.overall_mgmt_pct),
                    mgmt_col,
                    if explain_mode {
                        help_text(MetricHelpKey::MgmtOverhead)
                    } else {
                        ""
                    },
                );

                let ret_col = if tree.overall_retry_pct > 40.0 {
                    ThemeTokens::STATUS_CRITICAL
                } else if tree.overall_retry_pct > 15.0 {
                    ThemeTokens::STATUS_WARNING
                } else {
                    ThemeTokens::STATUS_HEALTHY
                };
                kpi_metric(
                    ui,
                    "Retry",
                    &format!("{:.1}%", tree.overall_retry_pct),
                    ret_col,
                    if explain_mode {
                        help_text(MetricHelpKey::RetryRate)
                    } else {
                        ""
                    },
                );

                kpi_metric(
                    ui,
                    "Topology",
                    &format!("{ap_count} AP / {bssid_count} BSS"),
                    ThemeTokens::TEXT_PRIMARY,
                    &trace_conf.detail_tooltip,
                );

                let obs_tip = if crit_count == 0 && warn_count == 0 {
                    "No critical or warning RF/WIDS observations detected in this slice".to_owned()
                } else {
                    format!(
                        "{crit_count} critical and {warn_count} warning observations — click to toggle alert list"
                    )
                };
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let r = ui
                        .scope(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            ui.label(
                                RichText::new(format!("{warn_count} Warn"))
                                    .monospace()
                                    .family(semibold_family())
                                    .size(12.0)
                                    .color(if warn_count > 0 {
                                        ThemeTokens::STATUS_WARNING
                                    } else {
                                        ThemeTokens::TEXT_SECONDARY
                                    }),
                            );
                            ui.label(
                                RichText::new("·")
                                    .size(12.0)
                                    .color(ThemeTokens::TEXT_MUTED),
                            );
                            ui.label(
                                RichText::new(format!("{crit_count} Crit"))
                                    .monospace()
                                    .family(semibold_family())
                                    .size(12.0)
                                    .color(if crit_count > 0 {
                                        ThemeTokens::STATUS_CRITICAL
                                    } else {
                                        ThemeTokens::STATUS_HEALTHY
                                    }),
                            );
                            ui.label(
                                RichText::new("Alerts")
                                    .size(11.0)
                                    .color(ThemeTokens::TEXT_MUTED),
                            );
                        })
                        .response
                        .interact(Sense::click())
                        .on_hover_text(&obs_tip);
                    if r.clicked() && !observations.is_empty() {
                        let id = egui::Id::new("obs_overflow_open");
                        let cur = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
                        ui.ctx().data_mut(|d| d.insert_temp(id, !cur));
                    }
                });
            });
        });
}

fn kpi_metric(ui: &mut Ui, label: &str, value: &str, value_color: Color32, extra_tip: &str) {
    let tip = if extra_tip.trim().is_empty() {
        value.to_owned()
    } else {
        format!("{value}\n{extra_tip}")
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.label(
            RichText::new(label)
                .size(11.0)
                .color(ThemeTokens::TEXT_MUTED),
        );
        ui.label(
            RichText::new(value)
                .monospace()
                .family(semibold_family())
                .size(12.5)
                .color(value_color),
        )
        .on_hover_text(&tip);
    });
}

fn health_fill(utilization_or_airtime: f32, retry_pct: f32, warnings: usize) -> Color32 {
    if utilization_or_airtime > 50.0 || retry_pct > 40.0 {
        ThemeTokens::STATUS_CRITICAL.gamma_multiply(0.26)
    } else if utilization_or_airtime > 35.0 || retry_pct > 15.0 || warnings > 0 {
        ThemeTokens::STATUS_WARNING.gamma_multiply(0.22)
    } else {
        ThemeTokens::STATUS_HEALTHY.gamma_multiply(0.20)
    }
}

fn build_treemap_items(
    tree: &NodeTree,
    drill_level: &TreemapDrillLevel,
    treemap_color: TreemapColorMode,
    selected_entity: &SelectedEntity,
) -> Vec<TreemapItem<CellMeta>> {
    let mut items = Vec::new();

    match drill_level {
        TreemapDrillLevel::AllChannels => {
            for ch in &tree.channels {
                if ch.counters.total_airtime_us == 0 {
                    continue;
                }
                let warn_sum: usize = ch
                    .physical_aps
                    .iter()
                    .flat_map(|p| &p.bssids)
                    .map(|b| b.warning_count)
                    .sum();
                let fill = match treemap_color {
                    TreemapColorMode::HealthStatus => {
                        health_fill(ch.utilization_pct, ch.counters.retry_pct(), warn_sum)
                    }
                    TreemapColorMode::Band => ThemeTokens::band_color(ch.band).gamma_multiply(0.45),
                    TreemapColorMode::FrameType => {
                        if ch.counters.data_airtime_us >= ch.counters.mgmt_airtime_us {
                            ThemeTokens::TREEMAP_DATA.gamma_multiply(0.50)
                        } else {
                            ThemeTokens::TREEMAP_MGMT.gamma_multiply(0.50)
                        }
                    }
                };
                let selected = matches!(
                    selected_entity,
                    SelectedEntity::Channel(b, c) if *b == ch.band && *c == ch.channel
                );
                let sub_blocks: Vec<TreemapItem<(String, Color32)>> = ch
                    .physical_aps
                    .iter()
                    .flat_map(|ap| ap.bssids.iter())
                    .filter(|b| b.counters.total_airtime_us > 0)
                    .map(|b| {
                        let b_retry = b.counters.retry_pct();
                        let sub_col = if b.airtime_pct_of_channel > 50.0 || b_retry > 40.0 {
                            ThemeTokens::STATUS_CRITICAL
                        } else if b.warning_count > 0 || b_retry > 15.0 {
                            ThemeTokens::STATUS_WARNING
                        } else {
                            ThemeTokens::ACCENT_PRIMARY
                        };
                        TreemapItem {
                            id: (b.meta.ssid.clone(), sub_col),
                            label: b.meta.ssid.clone(),
                            weight: b.counters.total_airtime_us as f64,
                        }
                    })
                    .collect();
                items.push(TreemapItem {
                    id: CellMeta {
                        target: CellTarget::Channel(ch.band, ch.channel),
                        title: format!("CH {} ({})", ch.channel, ch.band.label()),
                        subtitle: format!(
                            "{} AP · Retry {:.0}%",
                            ch.physical_aps.len(),
                            ch.counters.retry_pct()
                        ),
                        airtime_us: ch.counters.total_airtime_us,
                        pct: ch.utilization_pct,
                        fill,
                        is_selected: selected,
                        data_us: ch.counters.data_airtime_us,
                        mgmt_us: ch.counters.mgmt_airtime_us,
                        retry_us: ch.counters.retry_airtime_us,
                        sub_blocks,
                    },
                    label: format!("CH {}", ch.channel),
                    weight: ch.counters.total_airtime_us as f64,
                });
            }
        }
        TreemapDrillLevel::Channel(band, ch_num) => {
            if let Some(ch) = tree
                .channels
                .iter()
                .find(|c| c.band == *band && c.channel == *ch_num)
            {
                for ap in &ch.physical_aps {
                    if ap.total_airtime_us == 0 {
                        continue;
                    }
                    let warn_sum: usize = ap.bssids.iter().map(|b| b.warning_count).sum();
                    let max_retry = ap
                        .bssids
                        .iter()
                        .map(|b| b.counters.retry_pct())
                        .fold(0.0_f32, f32::max);
                    let data_us: u64 = ap.bssids.iter().map(|b| b.counters.data_airtime_us).sum();
                    let mgmt_us: u64 = ap.bssids.iter().map(|b| b.counters.mgmt_airtime_us).sum();
                    let retry_us: u64 = ap.bssids.iter().map(|b| b.counters.retry_airtime_us).sum();
                    let fill = match treemap_color {
                        TreemapColorMode::HealthStatus => {
                            health_fill(ap.airtime_pct_of_channel, max_retry, warn_sum)
                        }
                        TreemapColorMode::Band => {
                            ThemeTokens::band_color(ap.band).gamma_multiply(0.45)
                        }
                        TreemapColorMode::FrameType => {
                            ThemeTokens::TREEMAP_DATA.gamma_multiply(0.48)
                        }
                    };
                    let selected = matches!(
                        selected_entity,
                        SelectedEntity::Bssid(mac) if ap.bssids.iter().any(|b| b.meta.bssid == *mac)
                    );
                    let sub_blocks: Vec<TreemapItem<(String, Color32)>> = ap
                        .bssids
                        .iter()
                        .filter(|b| b.counters.total_airtime_us > 0)
                        .map(|b| {
                            let c = if b.warning_count > 0 || b.counters.retry_pct() > 40.0 {
                                ThemeTokens::STATUS_WARNING
                            } else {
                                ThemeTokens::ACCENT_PRIMARY
                            };
                            TreemapItem {
                                id: (b.meta.ssid.clone(), c),
                                label: b.meta.ssid.clone(),
                                weight: b.counters.total_airtime_us as f64,
                            }
                        })
                        .collect();
                    items.push(TreemapItem {
                        id: CellMeta {
                            target: CellTarget::PhysicalAp(ap.band, ch.channel, ap.key),
                            title: ap.label.clone(),
                            subtitle: format!("{} BSSID", ap.bssids.len()),
                            airtime_us: ap.total_airtime_us,
                            pct: ap.airtime_pct_of_channel,
                            fill,
                            is_selected: selected,
                            data_us,
                            mgmt_us,
                            retry_us,
                            sub_blocks,
                        },
                        label: ap.label.clone(),
                        weight: ap.total_airtime_us as f64,
                    });
                }
            }
        }
        TreemapDrillLevel::PhysicalAp(band, ch_num, key) => {
            if let Some(ch) = tree
                .channels
                .iter()
                .find(|c| c.band == *band && c.channel == *ch_num)
                && let Some(ap) = ch.physical_aps.iter().find(|a| a.key == *key)
            {
                for b in &ap.bssids {
                    if b.counters.total_airtime_us == 0 {
                        continue;
                    }
                    let fill = match treemap_color {
                        TreemapColorMode::HealthStatus => health_fill(
                            b.airtime_pct_of_channel,
                            b.counters.retry_pct(),
                            b.warning_count,
                        ),
                        TreemapColorMode::Band => {
                            ThemeTokens::band_color(b.meta.band).gamma_multiply(0.45)
                        }
                        TreemapColorMode::FrameType => {
                            if b.counters.data_airtime_us >= b.counters.mgmt_airtime_us {
                                ThemeTokens::TREEMAP_DATA.gamma_multiply(0.50)
                            } else {
                                ThemeTokens::TREEMAP_MGMT.gamma_multiply(0.50)
                            }
                        }
                    };
                    let selected = matches!(
                        selected_entity,
                        SelectedEntity::Bssid(mac) if *mac == b.meta.bssid
                    );
                    let sub_blocks: Vec<TreemapItem<(String, Color32)>> = b
                        .clients
                        .iter()
                        .filter(|c| c.counters.total_airtime_us > 0)
                        .map(|c| TreemapItem {
                            id: (c.vendor_short.clone(), ThemeTokens::ACCENT_PRIMARY),
                            label: c.vendor_short.clone(),
                            weight: c.counters.total_airtime_us as f64,
                        })
                        .collect();
                    items.push(TreemapItem {
                        id: CellMeta {
                            target: CellTarget::Bssid(b.meta.bssid),
                            title: format!("{} ({})", b.meta.ssid, b.meta.bssid),
                            subtitle: format!(
                                "{} · Retry {:.1}%",
                                b.meta.security.label(),
                                b.counters.retry_pct()
                            ),
                            airtime_us: b.counters.total_airtime_us,
                            pct: b.airtime_pct_of_channel,
                            fill,
                            is_selected: selected,
                            data_us: b.counters.data_airtime_us,
                            mgmt_us: b.counters.mgmt_airtime_us,
                            retry_us: b.counters.retry_airtime_us,
                            sub_blocks,
                        },
                        label: b.meta.ssid.clone(),
                        weight: b.counters.total_airtime_us as f64,
                    });
                }
            }
        }
        TreemapDrillLevel::Bssid(bssid) => {
            if let Some(b) = tree
                .all_bssids()
                .into_iter()
                .find(|n| n.meta.bssid == *bssid)
            {
                let mut accounted_us = 0u64;
                for c in &b.clients {
                    if c.counters.total_airtime_us == 0 {
                        continue;
                    }
                    accounted_us += c.counters.total_airtime_us;
                    let selected = matches!(
                        selected_entity,
                        SelectedEntity::Client { client, .. } if *client == c.mac
                    );
                    let fill = match treemap_color {
                        TreemapColorMode::HealthStatus => health_fill(
                            c.airtime_pct_of_channel * 4.0,
                            c.counters.retry_pct(),
                            usize::from(c.airtime_pct_of_channel > 10.0),
                        ),
                        TreemapColorMode::Band => {
                            ThemeTokens::band_color(c.band).gamma_multiply(0.45)
                        }
                        TreemapColorMode::FrameType => ThemeTokens::frame_kind_color(
                            FrameKind::Data,
                            c.counters.retry_pct() > 25.0,
                        )
                        .gamma_multiply(0.50),
                    };
                    items.push(TreemapItem {
                        id: CellMeta {
                            target: CellTarget::Client {
                                bssid: b.meta.bssid,
                                client: c.mac,
                            },
                            title: format!("{} ({})", c.vendor_short, c.mac),
                            subtitle: format!("Retry {:.1}%", c.counters.retry_pct()),
                            airtime_us: c.counters.total_airtime_us,
                            pct: c.airtime_pct_of_channel,
                            fill,
                            is_selected: selected,
                            data_us: c.counters.data_airtime_us,
                            mgmt_us: c.counters.mgmt_airtime_us,
                            retry_us: c.counters.retry_airtime_us,
                            sub_blocks: Vec::new(),
                        },
                        label: c.vendor_short.clone(),
                        weight: c.counters.total_airtime_us as f64,
                    });
                }
                let rem_us = b.counters.total_airtime_us.saturating_sub(accounted_us);
                if rem_us > 0 {
                    let rem_pct = if b.counters.total_airtime_us > 0 {
                        b.airtime_pct_of_channel
                            * (rem_us as f32 / b.counters.total_airtime_us as f32)
                    } else {
                        0.0
                    };
                    let ov_selected = matches!(
                        selected_entity,
                        SelectedEntity::Bssid(mac) if *mac == b.meta.bssid
                    );
                    items.push(TreemapItem {
                        id: CellMeta {
                            target: CellTarget::ApOverhead(b.meta.bssid),
                            title: format!("{} (Beacon/Mgmt/Ctrl)", b.meta.ssid),
                            subtitle: format!("{:.2} ms", rem_us as f64 / 1000.0),
                            airtime_us: rem_us,
                            pct: rem_pct,
                            fill: ThemeTokens::frame_kind_color(FrameKind::Management, false)
                                .gamma_multiply(0.50),
                            is_selected: ov_selected,
                            data_us: 0,
                            mgmt_us: rem_us,
                            retry_us: 0,
                            sub_blocks: Vec::new(),
                        },
                        label: "Mgmt/Ctrl".into(),
                        weight: rem_us as f64,
                    });
                }
            }
        }
    }
    items
}
