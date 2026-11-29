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
use crate::theme::ThemeTokens;
use crate::ui::help_text::{MetricHelpKey, help_text};
use crate::ui::widgets::{
    confidence_color, explain_banner, industrial_button, status_dot_label, truncate_label,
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
}

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    let _ = state.ensure_what_if_cache();
    let active_sim = state
        .what_if_enabled
        .then_some(state.what_if_cache.as_ref())
        .flatten()
        .filter(|_| state.what_if_config.is_active());
    let active_tree: &NodeTree = active_sim
        .map(|entry| &entry.result.simulated_tree)
        .unwrap_or(&state.snapshot.tree);
    let active_observations: &[Observation] = active_sim
        .and_then(|entry| entry.observations.as_deref())
        .unwrap_or(&state.snapshot.observations);

    // 1. Compact 5-card KPI Strip (Progressive Disclosure Level 0 metrics)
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
            if industrial_button(ui, "What-If Sim", state.what_if_enabled)
                .on_hover_text(
                    "Simulate disabling 802.11b rates, capping retries, and tuning beacon intervals",
                )
                .clicked()
            {
                state.what_if_enabled = !state.what_if_enabled;
            }
            if industrial_button(
                ui,
                "Color: Frame",
                state.treemap_color == TreemapColorMode::FrameType,
            )
            .on_hover_text("Color cells by dominant frame category (Data, Mgmt, Ctrl, Retry)")
            .clicked()
            {
                state.treemap_color = TreemapColorMode::FrameType;
            }
            if industrial_button(
                ui,
                "Color: Band",
                state.treemap_color == TreemapColorMode::Band,
            )
            .on_hover_text("Color cells by 2.4 / 5 / 6 GHz frequency band")
            .clicked()
            {
                state.treemap_color = TreemapColorMode::Band;
            }
            if industrial_button(
                ui,
                "Color: Health",
                state.treemap_color == TreemapColorMode::HealthStatus,
            )
            .on_hover_text("Color cells by RF health severity (utilization, retries, alerts)")
            .clicked()
            {
                state.treemap_color = TreemapColorMode::HealthStatus;
            }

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

        let mut hovered_tooltip: Option<String> = None;
        let mut clicked_target: Option<CellTarget> = None;
        let mut dbl_target: Option<CellTarget> = None;

        for cell in cells {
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
                painter.text(
                    egui::pos2(r.min.x + 6.0, r.min.y + 5.0),
                    Align2::LEFT_TOP,
                    truncate_label(&meta.title, ((r.width() - 12.0) / 7.5) as usize),
                    FontId::monospace(12.0),
                    text_col,
                );
                if r.height() >= 48.0 {
                    painter.text(
                        egui::pos2(r.min.x + 6.0, r.min.y + 22.0),
                        Align2::LEFT_TOP,
                        truncate_label(&meta.subtitle, ((r.width() - 12.0) / 7.0) as usize),
                        FontId::monospace(11.0),
                        ThemeTokens::TEXT_PRIMARY.gamma_multiply(0.85),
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
                hovered_tooltip = Some(format!(
                    "{}\n{}\nAirtime: {:.2} ms ({:.1}%)\n{}\n(Click: Inspect  |  Double-click: Drill Down)",
                    meta.title,
                    meta.subtitle,
                    meta.airtime_us as f64 / 1000.0,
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

        if let Some(tip) = hovered_tooltip {
            resp.on_hover_text(tip);
        }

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
            let active_obs: &[Observation] = state
                .what_if_enabled
                .then_some(state.what_if_cache.as_ref())
                .flatten()
                .filter(|_| state.what_if_config.is_active())
                .and_then(|entry| entry.observations.as_deref())
                .unwrap_or(&state.snapshot.observations);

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

            egui::Frame::new()
                .fill(ThemeTokens::BG_ELEVATED)
                .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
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
                            ThemeTokens::ACCENT_PRIMARY
                        };
                        status_dot_label(
                            ui,
                            &format!(
                                "Alerts ({}): {} Crit · {} Warn",
                                active_obs.len(),
                                crit_count,
                                warn_count
                            ),
                            summary_col,
                        )
                        .on_hover_text(
                            "Grouped RF & WIDS alerts sorted by severity. Click a group to inspect its AP or channel.",
                        );
                        ui.separator();

                        let overflow_reserve = 96.0_f32;
                        let mut rendered_groups = 0usize;
                        for (idx, grp) in groups.iter().enumerate() {
                            let label = if grp.items.len() > 1 {
                                format!(
                                    "{} (x{}) · CH {} ({})",
                                    friendly_observation_name(grp.kind),
                                    grp.items.len(),
                                    grp.channel,
                                    grp.band.label()
                                )
                            } else {
                                format!(
                                    "{} · CH {} ({})",
                                    friendly_observation_name(grp.kind),
                                    grp.channel,
                                    grp.band.label()
                                )
                            };
                            let col = ThemeTokens::severity_color(grp.severity);
                            let font = FontId::monospace(11.0);
                            let chip_w = ui.fonts(|f| {
                                f.layout_no_wrap(label.clone(), font.clone(), col)
                                    .rect
                                    .width()
                            }) + 18.0;
                            let remaining_after = groups.len().saturating_sub(idx + 1);
                            let reserve = if remaining_after > 0 {
                                overflow_reserve
                            } else {
                                4.0
                            };
                            if ui.available_width() - chip_w < reserve {
                                break;
                            }

                            let mut tip = String::new();
                            for (i, o) in grp.items.iter().take(4).enumerate() {
                                if i > 0 {
                                    tip.push_str("\n—\n");
                                }
                                tip.push_str(&format!("{}\n{}", o.title, o.recommendation));
                            }
                            if grp.items.len() > 4 {
                                tip.push_str(&format!("\n(+{} more)", grp.items.len() - 4));
                            }

                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(label).monospace().size(11.0).color(col),
                                    )
                                    .fill(col.gamma_multiply(0.14))
                                    .stroke(Stroke::new(1.0_f32, col))
                                    .corner_radius(CornerRadius::same(2))
                                    .min_size(egui::vec2(0.0, 22.0)),
                                )
                                .on_hover_text(tip)
                                .clicked()
                            {
                                clicked_chip = Some(grp.target.clone());
                            }
                            rendered_groups += 1;
                        }

                        if rendered_groups < groups.len() {
                            let hidden_obs: usize = groups[rendered_groups..]
                                .iter()
                                .map(|g| g.items.len())
                                .sum();
                            let more_label = format!("+{hidden_obs} more ▾");
                            let more_btn = egui::Button::new(
                                RichText::new(&more_label)
                                    .size(11.0)
                                    .color(ThemeTokens::TEXT_PRIMARY),
                            )
                            .fill(ThemeTokens::BG_ELEVATED)
                            .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
                            .corner_radius(CornerRadius::same(2))
                            .min_size(egui::vec2(0.0, 22.0));
                            egui::menu::menu_custom_button(ui, more_btn, |ui| {
                                ui.set_min_width(340.0);
                                ui.label(
                                    RichText::new(format!("All {} observations", active_obs.len()))
                                        .size(11.0)
                                        .strong()
                                        .color(ThemeTokens::TEXT_SECONDARY),
                                );
                                ui.separator();
                                egui::ScrollArea::vertical()
                                    .id_salt("obs_overflow_menu_scroll")
                                    .max_height(320.0)
                                    .show(ui, |ui| {
                                        for grp in &groups {
                                            for obs in &grp.items {
                                                let col = ThemeTokens::severity_color(obs.severity);
                                                let item_label = format!(
                                                    "[CH {}] {} — {}",
                                                    obs.channel,
                                                    friendly_observation_name(obs.kind),
                                                    truncate_label(&obs.title, 44)
                                                );
                                                if ui
                                                    .selectable_label(
                                                        false,
                                                        RichText::new(item_label)
                                                            .size(11.0)
                                                            .color(col),
                                                    )
                                                    .on_hover_text(format!(
                                                        "{}\n{}",
                                                        obs.title, obs.recommendation
                                                    ))
                                                    .clicked()
                                                {
                                                    clicked_chip = Some(observation_target(obs));
                                                    ui.close_menu();
                                                }
                                            }
                                        }
                                    });
                            })
                            .response
                            .on_hover_text("Browse all RF & WIDS observations");
                        }
                    });
                });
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

fn friendly_observation_name(kind: ObservationKind) -> &'static str {
    match kind {
        ObservationKind::BusyBssid => "Busy AP",
        ObservationKind::TopTalker => "Top Talker",
        ObservationKind::HighRetryRate => "High Retry",
        ObservationKind::HighMgmtOverhead => "High Mgmt",
        ObservationKind::NonStandard24Ghz => "Non-Std 2.4G",
        ObservationKind::Wide24GhzChannel => "Wide 2.4G 40M",
        ObservationKind::WeakSecurity => "Weak Security",
        ObservationKind::SecurityMismatch => "Security Mismatch",
        ObservationKind::HpPrinterDirectRisk => "HP Wi-Fi Direct",
        ObservationKind::DeauthFlood => "Deauth Flood",
        ObservationKind::BeaconFlood => "Beacon Flood",
        ObservationKind::AuthFlood => "Auth Flood",
        ObservationKind::EvilTwinSuspect => "Evil Twin",
        ObservationKind::TsfEvilTwin => "TSF Evil Twin",
        ObservationKind::StickyClient => "Sticky Client",
        ObservationKind::MissingPmf => "Missing PMF",
    }
}

fn first_physical_ap_bssid(
    state: &RadAirState,
    band: Band,
    channel: u8,
    key: PhysicalApKey,
) -> Option<MacAddr> {
    let active_ap_tree = state
        .what_if_enabled
        .then_some(state.what_if_cache.as_ref())
        .flatten()
        .filter(|_| state.what_if_config.is_active())
        .map(|entry| &entry.result.simulated_tree)
        .unwrap_or(&state.snapshot.tree);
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
    let warn_count = observations.len().saturating_sub(crit_count);
    let trace_conf = confidence_for_trace(quality);

    ui.columns(5, |cols| {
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
        kpi_box(&mut cols[0], "Busiest Channel", &ch_val, ch_col, &ch_tip);

        let mgmt_col = if tree.overall_mgmt_pct > 25.0 {
            ThemeTokens::STATUS_WARNING
        } else {
            ThemeTokens::TEXT_PRIMARY
        };
        kpi_box(
            &mut cols[1],
            "Mgmt Overhead",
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
        kpi_box(
            &mut cols[2],
            "Retry Rate",
            &format!("{:.1}%", tree.overall_retry_pct),
            ret_col,
            if explain_mode {
                help_text(MetricHelpKey::RetryRate)
            } else {
                ""
            },
        );

        kpi_box(
            &mut cols[3],
            "Radios / BSSID",
            &format!("{ap_count} AP / {bssid_count} BSS"),
            ThemeTokens::TEXT_PRIMARY,
            &trace_conf.detail_tooltip,
        );

        let obs_col = if crit_count > 0 {
            ThemeTokens::STATUS_CRITICAL
        } else if warn_count > 0 {
            ThemeTokens::STATUS_WARNING
        } else {
            ThemeTokens::STATUS_HEALTHY
        };
        let obs_tip = if crit_count == 0 && warn_count == 0 {
            "No critical or warning RF/WIDS observations detected in this slice".to_owned()
        } else {
            format!(
                "{crit_count} critical and {warn_count} warning observations detected across active channels"
            )
        };
        kpi_box(
            &mut cols[4],
            "RF & WIDS Alerts",
            &format!("{crit_count} Crit · {warn_count} Warn"),
            obs_col,
            &obs_tip,
        );
    });
}

fn kpi_box(ui: &mut Ui, label: &str, value: &str, value_color: Color32, extra_tip: &str) {
    let tip = if extra_tip.trim().is_empty() {
        value.to_owned()
    } else {
        format!("{value}\n{extra_tip}")
    };
    egui::Frame::new()
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(36.0);
            ui.add(
                egui::Label::new(
                    RichText::new(label)
                        .size(10.0)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                )
                .truncate(),
            )
            .on_hover_text(label);
            ui.add(
                egui::Label::new(
                    RichText::new(value)
                        .monospace()
                        .strong()
                        .size(14.0)
                        .color(value_color),
                )
                .truncate(),
            )
            .on_hover_text(&tip);
        });
}

fn health_fill(utilization_or_airtime: f32, retry_pct: f32, warnings: usize) -> Color32 {
    if utilization_or_airtime > 50.0 || retry_pct > 40.0 {
        ThemeTokens::STATUS_CRITICAL.gamma_multiply(0.55)
    } else if utilization_or_airtime > 35.0 || retry_pct > 15.0 || warnings > 0 {
        ThemeTokens::STATUS_WARNING.gamma_multiply(0.45)
    } else {
        ThemeTokens::STATUS_HEALTHY.gamma_multiply(0.40)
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
                    TreemapColorMode::Band => ThemeTokens::band_color(ch.band).gamma_multiply(0.55),
                    TreemapColorMode::FrameType => {
                        if ch.counters.data_airtime_us >= ch.counters.mgmt_airtime_us {
                            ThemeTokens::TREEMAP_DATA.gamma_multiply(0.65)
                        } else {
                            ThemeTokens::TREEMAP_MGMT.gamma_multiply(0.65)
                        }
                    }
                };
                let selected = matches!(
                    selected_entity,
                    SelectedEntity::Channel(b, c) if *b == ch.band && *c == ch.channel
                );
                items.push(TreemapItem {
                    id: CellMeta {
                        target: CellTarget::Channel(ch.band, ch.channel),
                        title: format!("CH {} ({})", ch.channel, ch.band.label()),
                        subtitle: format!(
                            "{:.1}% util · {} AP · Retry {:.0}%",
                            ch.utilization_pct,
                            ch.physical_aps.len(),
                            ch.counters.retry_pct()
                        ),
                        airtime_us: ch.counters.total_airtime_us,
                        pct: ch.utilization_pct,
                        fill,
                        is_selected: selected,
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
                    let fill = match treemap_color {
                        TreemapColorMode::HealthStatus => {
                            health_fill(ap.airtime_pct_of_channel, max_retry, warn_sum)
                        }
                        TreemapColorMode::Band => {
                            ThemeTokens::band_color(ap.band).gamma_multiply(0.55)
                        }
                        TreemapColorMode::FrameType => {
                            ThemeTokens::TREEMAP_DATA.gamma_multiply(0.60)
                        }
                    };
                    let selected = matches!(
                        selected_entity,
                        SelectedEntity::Bssid(mac) if ap.bssids.iter().any(|b| b.meta.bssid == *mac)
                    );
                    items.push(TreemapItem {
                        id: CellMeta {
                            target: CellTarget::PhysicalAp(ap.band, ch.channel, ap.key),
                            title: ap.label.clone(),
                            subtitle: format!(
                                "{:.1}% ch · {} BSSID",
                                ap.airtime_pct_of_channel,
                                ap.bssids.len()
                            ),
                            airtime_us: ap.total_airtime_us,
                            pct: ap.airtime_pct_of_channel,
                            fill,
                            is_selected: selected,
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
                            ThemeTokens::band_color(b.meta.band).gamma_multiply(0.55)
                        }
                        TreemapColorMode::FrameType => {
                            if b.counters.data_airtime_us >= b.counters.mgmt_airtime_us {
                                ThemeTokens::TREEMAP_DATA.gamma_multiply(0.65)
                            } else {
                                ThemeTokens::TREEMAP_MGMT.gamma_multiply(0.65)
                            }
                        }
                    };
                    let selected = matches!(
                        selected_entity,
                        SelectedEntity::Bssid(mac) if *mac == b.meta.bssid
                    );
                    items.push(TreemapItem {
                        id: CellMeta {
                            target: CellTarget::Bssid(b.meta.bssid),
                            title: format!("{} ({})", b.meta.ssid, b.meta.bssid),
                            subtitle: format!(
                                "{:.1}% · {} · Retry {:.1}%",
                                b.airtime_pct_of_channel,
                                b.meta.security.label(),
                                b.counters.retry_pct()
                            ),
                            airtime_us: b.counters.total_airtime_us,
                            pct: b.airtime_pct_of_channel,
                            fill,
                            is_selected: selected,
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
                            ThemeTokens::band_color(c.band).gamma_multiply(0.55)
                        }
                        TreemapColorMode::FrameType => ThemeTokens::frame_kind_color(
                            FrameKind::Data,
                            c.counters.retry_pct() > 25.0,
                        )
                        .gamma_multiply(0.65),
                    };
                    items.push(TreemapItem {
                        id: CellMeta {
                            target: CellTarget::Client {
                                bssid: b.meta.bssid,
                                client: c.mac,
                            },
                            title: format!("{} ({})", c.vendor_short, c.mac),
                            subtitle: format!(
                                "{:.1}% ch · Retry {:.1}%",
                                c.airtime_pct_of_channel,
                                c.counters.retry_pct()
                            ),
                            airtime_us: c.counters.total_airtime_us,
                            pct: c.airtime_pct_of_channel,
                            fill,
                            is_selected: selected,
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
                            subtitle: format!("{:.2} ms ({:.1}%)", rem_us as f64 / 1000.0, rem_pct),
                            airtime_us: rem_us,
                            pct: rem_pct,
                            fill: ThemeTokens::frame_kind_color(FrameKind::Management, false)
                                .gamma_multiply(0.65),
                            is_selected: ov_selected,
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
