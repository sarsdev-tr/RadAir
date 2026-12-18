// SPDX-License-Identifier: GPL-3.0-or-later
//! 40px Top Command Bar: Categorized menus (File, Capture, Analyze, Help), Filter DSL, and 5 View Tabs.

use egui::{CornerRadius, FontId, Margin, RichText, Stroke, TextEdit, Ui};
use wifi_capture::{ChannelWidth, LiveChannelPlan};
use wifi_core::{FcsFilterMode, RfPolicyProfile};

use crate::state::{ProductState, RadAirState, ViewMode};
use crate::theme::{ThemeTokens, semibold_family};
use crate::ui::widgets::{
    compact_button, industrial_button, menu_item_with_shortcut, menu_trigger_button, mode_tab,
    stop_button, truncate_label,
};

fn channel_plan_short_label(plan: LiveChannelPlan) -> String {
    match plan {
        LiveChannelPlan::Hopper => "All Hop".to_owned(),
        LiveChannelPlan::Hopper24Ghz => "2.4G Hop".to_owned(),
        LiveChannelPlan::Hopper5Ghz => "5G Hop".to_owned(),
        LiveChannelPlan::Hopper6Ghz => "6G Hop".to_owned(),
        LiveChannelPlan::Fixed(ch) if ch >= 5955 => format!("{ch} MHz"),
        LiveChannelPlan::Fixed(ch) => format!("CH {ch}"),
        LiveChannelPlan::FixedWithWidth(ch, bw) => format!("CH {ch} {}", bw.iw_token()),
    }
}

fn radair_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let key = egui::Id::new("radair_logo_tex");
    if let Some(cached) = ctx.data_mut(|d| d.get_temp::<Option<egui::TextureHandle>>(key)) {
        return cached;
    }
    let loaded = eframe::icon_data::from_png_bytes(crate::APP_ICON_PNG)
        .ok()
        .map(|icon| {
            let img = egui::ColorImage::from_rgba_unmultiplied(
                [icon.width as usize, icon.height as usize],
                &icon.rgba,
            );
            ctx.load_texture("radair_logo", img, egui::TextureOptions::LINEAR)
        });
    ctx.data_mut(|d| d.insert_temp(key, loaded.clone()));
    loaded
}

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    let has_trace = !matches!(state.product_state, ProductState::Empty);
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;

        // 1. Left group: Logo + Brand + 4 categorized dropdown menus + single Capture/Stop action
        if let Some(tex) = radair_logo_texture(ui.ctx()) {
            ui.add(egui::Image::new((tex.id(), egui::vec2(20.0, 20.0))));
        }
        ui.label(
            RichText::new("RadAir")
                .font(FontId::new(14.0, semibold_family()))
                .color(ThemeTokens::ACCENT_PRIMARY),
        );
        ui.add_space(6.0);

        menu_trigger_button(ui, "File", false, |ui| show_file_menu(ui, state));
        menu_trigger_button(
            ui,
            "Capture",
            state.ring_record_enabled || state.show_remote_modal,
            |ui| show_capture_menu(ui, state),
        );

        // Quick-access primary live capture toggle next to Capture menu
        if state.is_live_capturing {
            if state.is_stopping_live {
                ui.add_enabled_ui(false, |ui| {
                    stop_button(ui, "Stopping...").on_disabled_hover_text(
                        "Restoring Monitor Mode and finishing capture worker teardown...",
                    );
                });
            } else if stop_button(ui, "Stop")
                .on_hover_text("Stop live capture (Space)")
                .clicked()
            {
                state.stop_live_capture();
            }
        } else {
            let can_capture = state.selected_adapter_supports_monitor();
            let plan_lbl = channel_plan_short_label(state.live_channel_plan);
            let adapter_name = state
                .adapters
                .get(state.selected_adapter_idx)
                .map(|a| a.name.as_str())
                .unwrap_or("No Adapter");
            let hover_note = state
                .adapters
                .get(state.selected_adapter_idx)
                .map(|a| {
                    format!(
                        "Start live capture on {adapter_name} ({plan_lbl}) [Space]\n{}",
                        a.status_note
                    )
                })
                .unwrap_or_else(|| "No wireless adapter detected".to_owned());
            let disabled_reason = state
                .adapters
                .get(state.selected_adapter_idx)
                .map(|a| {
                    format!(
                        "Live Monitor capture unavailable on {}: {} Open an offline .pcap/.pcapng trace instead.",
                        a.name, a.status_note
                    )
                })
                .unwrap_or_else(|| {
                    "No wireless adapter detected. Connect an adapter or open an offline .pcap/.pcapng trace.".to_owned()
                });
            let clicked = ui
                .add_enabled_ui(can_capture, |ui| {
                    industrial_button(ui, "Live", false)
                        .on_hover_text(hover_note)
                        .on_disabled_hover_text(disabled_reason)
                        .clicked()
                })
                .inner;
            if clicked {
                state.start_live_capture();
            }
        }

        let analyze_active = state.config.explain_mode
            || state.analyzer.wpa_decryptor.has_configured_psk()
            || state.fcs_mode != FcsFilterMode::AcceptValidOnly
            || state.analyzer.policy.profile != RfPolicyProfile::Default;
        menu_trigger_button(ui, "Analyze", analyze_active, |ui| {
            show_analyze_menu(ui, state);
        });
        menu_trigger_button(
            ui,
            "Help",
            state.show_filter_help || state.show_about_modal,
            |ui| show_help_menu(ui, state),
        );

        ui.add_space(6.0);

        // 2. Right-pinned group: 5 concise View Tabs (shortcuts in tooltips)
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.add_enabled_ui(has_trace, |ui| {
                if mode_tab(ui, "Spectrum", state.view_mode == ViewMode::Spectrum)
                    .on_hover_text("2.4 / 5 / 6 GHz spectrum and Unexplained Occupancy (Key: 5)")
                    .on_disabled_hover_text("Open or capture a trace first")
                    .clicked()
                {
                    state.view_mode = ViewMode::Spectrum;
                }
                if mode_tab(ui, "Frames", state.view_mode == ViewMode::Packets)
                    .on_hover_text("Packet list, dissector and hex dump (Key: 4)")
                    .on_disabled_hover_text("Open or capture a trace first")
                    .clicked()
                {
                    state.view_mode = ViewMode::Packets;
                }
                if mode_tab(
                    ui,
                    "Vendor-IE",
                    state.view_mode == ViewMode::VendorIeDetective,
                )
                .on_hover_text("0xDD Vendor Information Element mutation lab (Key: 3)")
                .on_disabled_hover_text("Open or capture a trace first")
                .clicked()
                {
                    state.view_mode = ViewMode::VendorIeDetective;
                }
                if mode_tab(ui, "Networks", state.view_mode == ViewMode::Networks)
                    .on_hover_text("Physical APs, BSSIDs, channels and stations (Key: 2)")
                    .on_disabled_hover_text("Open or capture a trace first")
                    .clicked()
                {
                    state.view_mode = ViewMode::Networks;
                }
                if mode_tab(ui, "Treemap", state.view_mode == ViewMode::Treemap)
                    .on_hover_text("Airtime Treemap and What-If Simulator (Key: 1)")
                    .on_disabled_hover_text("Open or capture a trace first")
                    .clicked()
                {
                    state.view_mode = ViewMode::Treemap;
                }
            });

            ui.add_space(6.0);

            // 3. Center flexible filter area (takes remaining space cleanly down to 1024px)
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                show_filter_box(ui, state, has_trace);
            });
        });
    });

    super::modals::show_all_modals(ui.ctx(), state);
}

fn show_file_menu(ui: &mut Ui, state: &mut RadAirState) {
    ui.set_min_width(230.0);
    if menu_item_with_shortcut(ui, "Open Trace...", "Ctrl+O")
        .on_hover_text("Open or drag-and-drop a .pcap or .pcapng trace file")
        .clicked()
    {
        ui.close_menu();
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("802.11 Capture", &["pcapng", "pcap", "cap"])
            .pick_file()
        {
            state.start_loading_file(path);
        }
    }

    if !state.config.recent_files.is_empty() {
        let recent: Vec<String> = state.config.recent_files.iter().take(10).cloned().collect();
        let labels = super::empty_state::disambiguate_recent_labels(&recent);
        ui.menu_button("Open Recent", |ui| {
            for (path_str, label) in recent.iter().zip(labels.iter()) {
                if ui.button(label).on_hover_text(path_str).clicked() {
                    state.start_loading_file(std::path::PathBuf::from(path_str));
                    ui.close_menu();
                }
            }
        });
    }

    let sample_hover = format!(
        "Load built-in {}-frame RF, WIDS, IE-cluster and WPA2-PSK sample trace",
        wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
    );
    if ui
        .button("Load Sample Trace")
        .on_hover_text(sample_hover)
        .clicked()
    {
        state.load_sample_capture();
        ui.close_menu();
    }

    ui.separator();

    ui.add_enabled_ui(!state.raw_packets.is_empty(), |ui| {
        if ui
            .button("Export Filtered PCAPNG...")
            .on_hover_text("Save currently filtered frames to a .pcapng capture file")
            .on_disabled_hover_text("Load or capture frames first")
            .clicked()
        {
            state.export_filtered_pcapng();
            ui.close_menu();
        }
    });

    ui.add_enabled_ui(state.snapshot.tree.total_packets > 0, |ui| {
        if ui
            .button("Export Audit Report...")
            .on_hover_text("Export RF Health Audit Report as HTML, Markdown, JSON, or CSV")
            .on_disabled_hover_text("Load or capture frames first")
            .clicked()
        {
            state.export_audit_report();
            ui.close_menu();
        }
    });
}

fn show_capture_menu(ui: &mut Ui, state: &mut RadAirState) {
    ui.set_min_width(240.0);
    let adapter_label = state
        .adapters
        .get(state.selected_adapter_idx)
        .map(|a| truncate_label(&a.name, 22))
        .unwrap_or_else(|| "None".to_owned());

    ui.add_enabled_ui(!state.is_live_capturing, |ui| {
        let resp = ui.menu_button(format!("Adapter: {adapter_label}"), |ui| {
            for (idx, ad) in state.adapters.iter().enumerate() {
                let selected = idx == state.selected_adapter_idx;
                let text = format!("{} - {}", ad.name, ad.status_note);
                if ui
                    .selectable_label(selected, &ad.description)
                    .on_hover_text(text)
                    .clicked()
                {
                    state.selected_adapter_idx = idx;
                    ui.close_menu();
                }
            }
        });
        if state.is_live_capturing {
            resp.response
                .on_disabled_hover_text("Stop live capture (Space) before switching adapters.");
        }
    });

    let ch_short = channel_plan_short_label(state.live_channel_plan);
    let mut next_plan = state.live_channel_plan;
    let plan_enabled = !state.is_live_capturing && state.selected_adapter_supports_monitor();
    ui.add_enabled_ui(plan_enabled, |ui| {
        let plan_resp = ui.menu_button(format!("Channel: {ch_short}"), |ui| {
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Hopper,
                "Hopper: All (2.4+5+6G)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Hopper24Ghz,
                "Hopper: 2.4 GHz Only",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Hopper5Ghz,
                "Hopper: 5 GHz (+DFS)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Hopper6Ghz,
                "Hopper: 6 GHz PSC",
            );
            ui.separator();
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Fixed(1),
                "CH 1 (2.4G · 20MHz)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Fixed(6),
                "CH 6 (2.4G · 20MHz)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Fixed(11),
                "CH 11 (2.4G · 20MHz)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Fixed(36),
                "CH 36 (5G · 20MHz)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::FixedWithWidth(36, ChannelWidth::Width80),
                "CH 36 (5G · 80MHz)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Fixed(44),
                "CH 44 (5G · 20MHz)",
            );
            ui.selectable_value(&mut next_plan, LiveChannelPlan::Fixed(52), "CH 52 (5G DFS)");
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Fixed(100),
                "CH 100 (5G DFS)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::FixedWithWidth(149, ChannelWidth::Width80),
                "CH 149 (5G · 80MHz)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::Fixed(5975),
                "6G CH 5 (5975 MHz)",
            );
            ui.selectable_value(
                &mut next_plan,
                LiveChannelPlan::FixedWithWidth(5975, ChannelWidth::Width160),
                "6G CH 5 (160MHz)",
            );
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Custom CH/MHz:")
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                ui.add(
                    TextEdit::singleline(&mut state.custom_channel_input)
                        .desired_width(54.0)
                        .font(egui::TextStyle::Monospace),
                );
                if compact_button(ui, "Lock", false).clicked()
                    && let Ok(ch) = state.custom_channel_input.trim().parse::<u32>()
                    && ch > 0
                {
                    next_plan = LiveChannelPlan::Fixed(ch);
                }
            });
        });
        if !plan_enabled {
            plan_resp
                .response
                .on_disabled_hover_text(if state.is_live_capturing {
                    "Stop live capture (Space) before changing the channel plan."
                } else {
                    "Channel tuning requires a Monitor-capable wireless adapter."
                });
        }
    });
    if next_plan != state.live_channel_plan {
        state.set_live_channel_plan(next_plan);
    }

    ui.separator();

    ui.add_enabled_ui(!state.is_live_capturing, |ui| {
        ui.checkbox(&mut state.ring_record_enabled, "Ring Recording to Disk")
            .on_hover_text(format!(
                "Stream live/remote capture to rotating .pcapng files (50 MiB x 10) in {}",
                state.ring_record_dir.display()
            ))
            .on_disabled_hover_text("Cannot toggle Ring Recording while capture is running");
    });

    if ui
        .button("Remote Sensor (SSH / TCP / FIFO)…")
        .on_hover_text("Stream live Radiotap 802.11 frames from a remote Linux sensor")
        .clicked()
    {
        state.show_remote_modal = true;
        ui.close_menu();
    }
}

fn show_analyze_menu(ui: &mut Ui, state: &mut RadAirState) {
    ui.set_min_width(220.0);
    let fcs_label = match state.fcs_mode {
        FcsFilterMode::AcceptValidOnly => "Valid",
        FcsFilterMode::AcceptEverything => "All (Partial)",
        FcsFilterMode::AcceptCorruptOnly => "Bad Only",
    };
    let mut next_fcs = state.fcs_mode;
    let is_loading = matches!(state.product_state, ProductState::Loading(_));
    ui.add_enabled_ui(!is_loading, |ui| {
        let resp = ui.menu_button(format!("FCS Filter: {fcs_label}"), |ui| {
            ui.selectable_value(
                &mut next_fcs,
                FcsFilterMode::AcceptValidOnly,
                "Valid Frames Only",
            );
            ui.selectable_value(
                &mut next_fcs,
                FcsFilterMode::AcceptEverything,
                "All Frames (Partial)",
            );
            ui.selectable_value(
                &mut next_fcs,
                FcsFilterMode::AcceptCorruptOnly,
                "Bad FCS Only",
            );
        });
        if is_loading {
            resp.response
                .on_disabled_hover_text("Wait for trace loading to finish.");
        }
    });
    if next_fcs != state.fcs_mode {
        state.set_fcs_mode(next_fcs);
    }

    let cur_profile = state.analyzer.policy.profile;
    let mut next_profile = cur_profile;
    ui.menu_button(format!("RF Policy: {}", cur_profile.label()), |ui| {
        ui.selectable_value(
            &mut next_profile,
            RfPolicyProfile::Default,
            "Default (50% / 40% retry)",
        );
        ui.selectable_value(
            &mut next_profile,
            RfPolicyProfile::EnterpriseHighDensity,
            "Enterprise HD (35% / 25% retry)",
        );
        ui.selectable_value(
            &mut next_profile,
            RfPolicyProfile::Campus,
            "Campus (45% / 35% retry)",
        );
        ui.selectable_value(
            &mut next_profile,
            RfPolicyProfile::WidsStrict,
            "WIDS Strict (sensitive floods)",
        );
    });
    if next_profile != cur_profile {
        state.set_policy_profile(next_profile);
    }

    ui.separator();

    let psk_label = if state.analyzer.wpa_decryptor.has_configured_psk() {
        "WPA2/WPA3 Keyring… (active)"
    } else {
        "WPA2/WPA3 Keyring…"
    };
    if ui
        .button(psk_label)
        .on_hover_text(
            "Configure SSID:passphrase, PMK:<64-hex>, or TK:<BSSID>:<STA>:<hex> decryption keys",
        )
        .clicked()
    {
        state.show_wpa_modal = true;
        ui.close_menu();
    }

    if ui
        .button("Compare Traces (Diff)…")
        .on_hover_text("Compare current trace against another .pcap/.pcapng or sample trace")
        .clicked()
    {
        state.show_diff_modal = true;
        ui.close_menu();
    }

    ui.separator();

    if ui
        .checkbox(&mut state.config.explain_mode, "Explain Mode")
        .on_hover_text("Show inline RF metric explanations and formulas across views")
        .changed()
    {
        state.config.save_default_best_effort();
    }
}

fn show_help_menu(ui: &mut Ui, state: &mut RadAirState) {
    ui.set_min_width(210.0);
    if menu_item_with_shortcut(ui, "Filter DSL Reference", "?")
        .on_hover_text("Open Filter DSL v2 syntax and operator cheat sheet")
        .clicked()
    {
        state.show_filter_help = true;
        ui.close_menu();
    }
    if menu_item_with_shortcut(ui, "About RadAir", "")
        .on_hover_text("Version, keyboard shortcuts, and GPL-3.0-or-later license")
        .clicked()
    {
        state.show_about_modal = true;
        ui.close_menu();
    }
}

const FILTER_DSL_COMPLETIONS: [(&str, &str); 16] = [
    ("band:5", "Filter 5 GHz radios"),
    ("band:2.4", "Filter 2.4 GHz radios"),
    ("band:6", "Filter 6 GHz radios"),
    ("sec:weak", "Open, WEP, or TKIP networks"),
    ("warn:any", "Entities with RF or WIDS alerts"),
    ("wids:any", "Entities with WIDS intrusion alerts"),
    ("retry>40", "Retry percentage above 40%"),
    ("airtime>10", "Channel airtime share above 10%"),
    ("rssi>-65", "Strong signals above -65 dBm"),
    ("phy:11ax", "Wi-Fi 6 (HE) frames / radios"),
    ("bw:80", "80 MHz channel width"),
    ("type:mgmt", "Management frames (Frames view)"),
    ("subtype:deauth", "Deauthentication frames"),
    ("ie:0xdd", "Vendor-specific 0xDD elements"),
    ("decrypted:true", "Decrypted WPA2/WPA3 frames"),
    ("ch:", "Specific channel number (e.g. ch:36)"),
];

fn show_filter_box(ui: &mut Ui, state: &mut RadAirState, has_trace: bool) {
    let trailing_reserve =
        30.0 + if state.filter_text.is_empty() {
            0.0
        } else {
            28.0
        } + if state.filter_invalid_tokens.is_empty() {
            0.0
        } else {
            22.0
        };
    let filter_w = (ui.available_width() - trailing_reserve).clamp(72.0, 260.0);
    let filter_resp = ui
        .add_enabled_ui(has_trace, |ui| {
            ui.scope(|ui| {
                if !state.filter_invalid_tokens.is_empty() {
                    let s = Stroke::new(1.0_f32, ThemeTokens::STATUS_CRITICAL);
                    ui.visuals_mut().widgets.inactive.bg_stroke = s;
                    ui.visuals_mut().widgets.hovered.bg_stroke = s;
                    ui.visuals_mut().selection.stroke = s;
                } else if !state.filter_text.trim().is_empty() {
                    let s = Stroke::new(1.0_f32, ThemeTokens::STATUS_HEALTHY.gamma_multiply(0.75));
                    ui.visuals_mut().widgets.inactive.bg_stroke = s;
                }
                ui.add(
                    TextEdit::singleline(&mut state.filter_text)
                        .desired_width(filter_w)
                        .hint_text("Filter... (Ctrl+F)")
                        .font(egui::TextStyle::Monospace),
                )
            })
            .inner
        })
        .inner
        .on_disabled_hover_text("Open or capture a trace before filtering");

    if has_trace && state.focus_filter_next_frame {
        filter_resp.request_focus();
        state.focus_filter_next_frame = false;
    }
    if filter_resp.changed() {
        state.mark_filter_edited();
    }
    if state.filter_dirty
        && filter_resp.lost_focus()
        && ui.input(|i| i.key_pressed(egui::Key::Enter))
    {
        state.rebuild_snapshot();
    }

    let ac_keep_id = egui::Id::new("radair_filter_ac_hover");
    let was_popup_hovered = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(ac_keep_id))
        .unwrap_or(false);
    let any_modal = state.show_about_modal
        || state.show_filter_help
        || state.show_wpa_modal
        || state.show_remote_modal
        || state.show_diff_modal;
    let show_ac = has_trace && !any_modal && (filter_resp.has_focus() || was_popup_hovered);
    let mut keep_hover = false;
    if show_ac {
        let trailing = state
            .filter_text
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_start_matches(['!', '-', '('])
            .to_owned();
        let has_trailing_word = !state.filter_text.ends_with(' ') && !trailing.is_empty();
        let needle = trailing.to_ascii_lowercase();
        let suggestions: Vec<(&str, &str)> = FILTER_DSL_COMPLETIONS
            .iter()
            .copied()
            .filter(|(tok, desc)| {
                !has_trailing_word
                    || tok.to_ascii_lowercase().contains(&needle)
                    || desc.to_ascii_lowercase().contains(&needle)
            })
            .take(6)
            .collect();
        let recents: Vec<String> = state.recent_filters.iter().take(4).cloned().collect();

        if !suggestions.is_empty() || !recents.is_empty() || !state.filter_invalid_tokens.is_empty()
        {
            let popup_pos = egui::pos2(filter_resp.rect.left(), filter_resp.rect.bottom() + 4.0);
            let popup_w = filter_w.max(320.0);
            let area_resp = egui::Area::new(egui::Id::new("filter_autocomplete_popup"))
                .order(egui::Order::Foreground)
                .fixed_pos(popup_pos)
                .show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style())
                        .fill(ThemeTokens::BG_ELEVATED)
                        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.set_width(popup_w);
                            if !state.filter_invalid_tokens.is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "Ignored invalid token(s): {}",
                                        state.filter_invalid_tokens.join(", ")
                                    ))
                                    .size(11.0)
                                    .color(ThemeTokens::STATUS_WARNING),
                                );
                                ui.add_space(4.0);
                            }
                            if !recents.is_empty() {
                                ui.label(
                                    RichText::new("Recent filters")
                                        .size(10.5)
                                        .color(ThemeTokens::TEXT_MUTED),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
                                    for rf in &recents {
                                        if compact_button(ui, rf, state.filter_text == *rf)
                                            .clicked()
                                        {
                                            state.filter_text = rf.clone();
                                            state.rebuild_snapshot();
                                        }
                                    }
                                });
                                ui.add_space(4.0);
                            }
                            if !suggestions.is_empty() {
                                ui.label(
                                    RichText::new("Filter operators")
                                        .size(10.5)
                                        .color(ThemeTokens::TEXT_MUTED),
                                );
                                for (tok, desc) in suggestions {
                                    let (r, row_r) = ui.allocate_exact_size(
                                        egui::vec2(ui.available_width(), 22.0),
                                        egui::Sense::click(),
                                    );
                                    if row_r.hovered() {
                                        ui.painter().rect_filled(
                                            r,
                                            CornerRadius::same(3),
                                            ThemeTokens::BG_HOVER,
                                        );
                                    }
                                    ui.painter().text(
                                        egui::pos2(r.min.x + 6.0, r.center().y),
                                        egui::Align2::LEFT_CENTER,
                                        tok,
                                        FontId::monospace(11.5),
                                        ThemeTokens::ACCENT_PRIMARY,
                                    );
                                    ui.painter().text(
                                        egui::pos2(r.max.x - 6.0, r.center().y),
                                        egui::Align2::RIGHT_CENTER,
                                        desc,
                                        FontId::proportional(11.0),
                                        ThemeTokens::TEXT_SECONDARY,
                                    );
                                    if row_r.clicked() {
                                        if has_trailing_word {
                                            if let Some(pos) = state.filter_text.rfind(&trailing) {
                                                state.filter_text.truncate(pos);
                                            }
                                            state.filter_text.push_str(tok);
                                        } else {
                                            let trimmed = state.filter_text.trim_end();
                                            if trimmed.is_empty() {
                                                state.filter_text = tok.to_owned();
                                            } else {
                                                state.filter_text = format!("{trimmed} {tok}");
                                            }
                                        }
                                        if !tok.ends_with(':') {
                                            state.filter_text.push(' ');
                                        }
                                        state.mark_filter_edited();
                                        state.rebuild_snapshot();
                                        state.focus_filter_next_frame = true;
                                    }
                                }
                            }
                        });
                });
            keep_hover = area_resp.response.hovered()
                || ui
                    .input(|i| i.pointer.hover_pos())
                    .is_some_and(|p| area_resp.response.rect.contains(p));
        }
    }
    ui.ctx().data_mut(|d| d.insert_temp(ac_keep_id, keep_hover));

    if !state.filter_text.is_empty()
        && compact_button(ui, "Clear", false)
            .on_hover_text("Clear search filter")
            .clicked()
    {
        state.filter_text.clear();
        state.rebuild_snapshot();
    }
    if !state.filter_invalid_tokens.is_empty() {
        ui.label(
            RichText::new("!")
                .strong()
                .monospace()
                .color(ThemeTokens::STATUS_WARNING),
        )
        .on_hover_text(format!(
            "Ignored invalid filter token(s): {}",
            state.filter_invalid_tokens.join(", ")
        ));
    }
    if compact_button(ui, "?", state.show_filter_help)
        .on_hover_text("Open Filter DSL v2 reference")
        .clicked()
    {
        state.show_filter_help = !state.show_filter_help;
    }
}
