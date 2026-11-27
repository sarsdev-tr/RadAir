// SPDX-License-Identifier: GPL-3.0-or-later
//! 40px Top Command Bar: Source controls, Adapter/Monitor toggle, FCS filter, Search DSL, and 4 View Tabs.

use egui::{ComboBox, RichText, TextEdit, Ui};
use wifi_capture::{ChannelWidth, LiveChannelPlan};
use wifi_core::{FcsFilterMode, RfPolicyProfile};

use crate::state::{ProductState, RadAirState, ViewMode};
use crate::theme::ThemeTokens;
use crate::ui::widgets::{industrial_button, mode_tab, stop_button};

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    ui.horizontal_centered(|ui| {
        // Pin primary View Tabs to the right outside the horizontal scroll area so they never overlap left controls.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if mode_tab(
                ui,
                "[5] Spectrum",
                state.view_mode == ViewMode::Spectrum,
            )
            .clicked()
            {
                state.view_mode = ViewMode::Spectrum;
            }
            if mode_tab(
                ui,
                "[4] Raw Frames",
                state.view_mode == ViewMode::Packets,
            )
            .clicked()
            {
                state.view_mode = ViewMode::Packets;
            }
            if mode_tab(
                ui,
                "[3] 0xDD Vendor-IE",
                state.view_mode == ViewMode::VendorIeDetective,
            )
            .clicked()
            {
                state.view_mode = ViewMode::VendorIeDetective;
            }
            if mode_tab(
                ui,
                "[2] BSSIDs & Channels",
                state.view_mode == ViewMode::Networks,
            )
            .clicked()
            {
                state.view_mode = ViewMode::Networks;
            }
            if mode_tab(
                ui,
                "[1] Airtime Treemap",
                state.view_mode == ViewMode::Treemap,
            )
            .clicked()
            {
                state.view_mode = ViewMode::Treemap;
            }

            ui.separator();

            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                egui::ScrollArea::horizontal()
                    .id_salt("top_command_bar_scroll")
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(
                        egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded,
                    )
                    .show(ui, |ui| {
                        ui.horizontal_centered(|ui| {
                            ui.label(
                                RichText::new("RADAIR")
                                    .strong()
                                    .monospace()
                                    .size(13.5)
                                    .color(ThemeTokens::ACCENT_PRIMARY),
                            );
                            ui.separator();

                            if industrial_button(ui, "Open (Ctrl+O)", false)
                                .on_hover_text("Open or drag-and-drop a .pcap or .pcapng trace file")
                                .clicked()
                                && let Some(path) = rfd::FileDialog::new()
                                    .add_filter("802.11 Capture", &["pcapng", "pcap", "cap"])
                                    .pick_file()
                            {
                                state.start_loading_file(path);
                            }

                            if !state.config.recent_files.is_empty() {
                                let recent = state.config.recent_files.clone();
                                ui.menu_button("Recent", |ui| {
                                    for path_str in recent.iter().take(10) {
                                        let label = std::path::Path::new(path_str)
                                            .file_name()
                                            .and_then(|n| n.to_str())
                                            .unwrap_or(path_str.as_str());
                                        if ui.button(label).on_hover_text(path_str).clicked() {
                                            state.start_loading_file(std::path::PathBuf::from(
                                                path_str,
                                            ));
                                            ui.close_menu();
                                        }
                                    }
                                });
                            }

                            let sample_hover = format!(
                                "Load built-in {}-frame RF, WIDS, IE-cluster & WPA2-PSK test capture",
                                wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
                            );
                            if industrial_button(ui, "Sample", false)
                                .on_hover_text(sample_hover)
                                .clicked()
                            {
                                state.load_sample_capture();
                            }

                            ui.separator();

                            let adapter_label = state
                                .adapters
                                .get(state.selected_adapter_idx)
                                .map(|a| a.name.clone())
                                .unwrap_or_else(|| "No Adapter".to_owned());

                            ui.add_enabled_ui(!state.is_live_capturing, |ui| {
                                let combo_resp = ComboBox::from_id_salt("adapter_combo")
                                    .width(130.0)
                                    .selected_text(adapter_label)
                                    .show_ui(ui, |ui| {
                                        for (idx, ad) in state.adapters.iter().enumerate() {
                                            let selected = idx == state.selected_adapter_idx;
                                            if ui
                                                .selectable_label(selected, &ad.description)
                                                .clicked()
                                            {
                                                state.selected_adapter_idx = idx;
                                            }
                                        }
                                    });
                                if state.is_live_capturing {
                                    combo_resp.response.on_disabled_hover_text(
                                        "Adapter cannot be switched during live capture; stop capture (Space) first.",
                                    );
                                }
                            });

                            let ch_label = match state.live_channel_plan {
                                LiveChannelPlan::Hopper => "Ch: All Hop".to_owned(),
                                LiveChannelPlan::Hopper24Ghz => "Ch: 2.4G Hop".to_owned(),
                                LiveChannelPlan::Hopper5Ghz => "Ch: 5G Hop".to_owned(),
                                LiveChannelPlan::Hopper6Ghz => "Ch: 6G Hop".to_owned(),
                                LiveChannelPlan::Fixed(ch) if ch >= 5955 => format!("{ch} MHz"),
                                LiveChannelPlan::Fixed(ch) => format!("CH {ch}"),
                                LiveChannelPlan::FixedWithWidth(ch, bw) => {
                                    format!("CH {ch} {}", bw.iw_token())
                                }
                            };
                            let mut next_plan = state.live_channel_plan;
                            let plan_enabled = !state.is_live_capturing
                                && state.selected_adapter_supports_monitor();
                            ui.add_enabled_ui(plan_enabled, |ui| {
                                let plan_resp = ComboBox::from_id_salt("channel_plan_combo")
                                    .width(104.0)
                                    .selected_text(ch_label)
                                    .show_ui(ui, |ui| {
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
                                            LiveChannelPlan::FixedWithWidth(
                                                36,
                                                ChannelWidth::Width80,
                                            ),
                                            "CH 36 (5G · 80MHz)",
                                        );
                                        ui.selectable_value(
                                            &mut next_plan,
                                            LiveChannelPlan::Fixed(44),
                                            "CH 44 (5G · 20MHz)",
                                        );
                                        ui.selectable_value(
                                            &mut next_plan,
                                            LiveChannelPlan::Fixed(52),
                                            "CH 52 (5G DFS)",
                                        );
                                        ui.selectable_value(
                                            &mut next_plan,
                                            LiveChannelPlan::Fixed(100),
                                            "CH 100 (5G DFS)",
                                        );
                                        ui.selectable_value(
                                            &mut next_plan,
                                            LiveChannelPlan::FixedWithWidth(
                                                149,
                                                ChannelWidth::Width80,
                                            ),
                                            "CH 149 (5G · 80MHz)",
                                        );
                                        ui.selectable_value(
                                            &mut next_plan,
                                            LiveChannelPlan::Fixed(5975),
                                            "6G CH 5 (5975 MHz)",
                                        );
                                        ui.selectable_value(
                                            &mut next_plan,
                                            LiveChannelPlan::FixedWithWidth(
                                                5975,
                                                ChannelWidth::Width160,
                                            ),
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
                                            if industrial_button(ui, "Lock", false).clicked()
                                                && let Ok(ch) =
                                                    state.custom_channel_input.trim().parse::<u32>()
                                                && ch > 0
                                            {
                                                next_plan = LiveChannelPlan::Fixed(ch);
                                            }
                                        });
                                    });
                                if !plan_enabled {
                                    plan_resp.response.on_disabled_hover_text(
                                        if state.is_live_capturing {
                                            "Stop live capture (Space) before changing the channel plan."
                                        } else {
                                            "Channel tuning requires a Monitor-capable wireless adapter."
                                        },
                                    );
                                }
                            });
                            if next_plan != state.live_channel_plan {
                                state.set_live_channel_plan(next_plan);
                            }

                            if state.is_live_capturing {
                                if state.is_stopping_live {
                                    ui.add_enabled_ui(false, |ui| {
                                        stop_button(ui, "Stopping...").on_disabled_hover_text(
                                            "Restoring Monitor Mode and finishing capture worker teardown...",
                                        );
                                    });
                                } else if stop_button(ui, "Stop (Space)").clicked() {
                                    state.stop_live_capture();
                                }
                            } else {
                                let can_capture = state.selected_adapter_supports_monitor();
                                let hover_note = state
                                    .adapters
                                    .get(state.selected_adapter_idx)
                                    .map(|a| a.status_note.as_str())
                                    .unwrap_or("No wireless adapter detected");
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
                                        industrial_button(ui, "Live Capture", false)
                                            .on_hover_text(hover_note)
                                            .on_disabled_hover_text(disabled_reason)
                                            .clicked()
                                    })
                                    .inner;
                                if clicked {
                                    state.start_live_capture();
                                }
                            }

                            ui.add_enabled_ui(!state.is_live_capturing, |ui| {
                                if industrial_button(ui, "Ring Rec", state.ring_record_enabled)
                                    .on_hover_text(format!(
                                        "Stream live/remote capture continuously to rotating .pcapng files (50 MiB x 10 files) in {}",
                                        state.ring_record_dir.display()
                                    ))
                                    .on_disabled_hover_text(
                                        "Ring recording mode cannot be toggled while capture is running",
                                    )
                                    .clicked()
                                {
                                    state.ring_record_enabled = !state.ring_record_enabled;
                                }
                            });

                            let fcs_text = match state.fcs_mode {
                                FcsFilterMode::AcceptValidOnly => "FCS: Valid",
                                FcsFilterMode::AcceptEverything => "FCS: All",
                                FcsFilterMode::AcceptCorruptOnly => "FCS: Bad",
                            };
                            let mut next_fcs = state.fcs_mode;
                            let is_loading = matches!(state.product_state, ProductState::Loading(_));
                            ui.add_enabled_ui(!is_loading, |ui| {
                                let fcs_resp = ComboBox::from_id_salt("fcs_combo")
                                    .width(96.0)
                                    .selected_text(fcs_text)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(
                                            &mut next_fcs,
                                            FcsFilterMode::AcceptValidOnly,
                                            "FCS: Valid Frames",
                                        );
                                        ui.selectable_value(
                                            &mut next_fcs,
                                            FcsFilterMode::AcceptEverything,
                                            "FCS: All (Partial)",
                                        );
                                        ui.selectable_value(
                                            &mut next_fcs,
                                            FcsFilterMode::AcceptCorruptOnly,
                                            "FCS: Bad FCS Only",
                                        );
                                    });
                                if is_loading {
                                    fcs_resp.response.on_disabled_hover_text(
                                        "Wait for trace loading to complete before switching FCS filter.",
                                    );
                                }
                            });
                            if next_fcs != state.fcs_mode {
                                state.set_fcs_mode(next_fcs);
                            }

                            let cur_profile = state.analyzer.policy.profile;
                            let mut next_profile = cur_profile;
                            ComboBox::from_id_salt("policy_profile_combo")
                                .width(102.0)
                                .selected_text(format!("RF: {}", cur_profile.label()))
                                .show_ui(ui, |ui| {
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

                            let filter_resp = ui.add(
                                TextEdit::singleline(&mut state.filter_text)
                                    .desired_width(130.0)
                                    .hint_text("Filter (Ctrl+F): ssid: band:5")
                                    .font(egui::TextStyle::Monospace),
                            );
                            if state.focus_filter_next_frame {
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
                            if !state.filter_text.is_empty()
                                && industrial_button(ui, "×", false)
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
                            if industrial_button(ui, "?", state.show_filter_help)
                                .on_hover_text(super::modals::FILTER_DSL_HELP)
                                .clicked()
                            {
                                state.show_filter_help = !state.show_filter_help;
                            }
                            if industrial_button(
                                ui,
                                "PSK",
                                state.show_wpa_modal
                                    || state.analyzer.wpa_decryptor.has_configured_psk(),
                            )
                            .on_hover_text(
                                "Configure WPA2/WPA3 Keyring (SSID:passphrase, PMK:<64-hex>, or TK:<BSSID>:<STA>:<32-or-64-hex>)",
                            )
                            .clicked()
                            {
                                state.show_wpa_modal = !state.show_wpa_modal;
                            }
                            if industrial_button(ui, "Remote", state.show_remote_modal)
                                .on_hover_text(
                                    "Stream live Radiotap 802.11 frames from Remote SSH / TCP / FIFO Sensor",
                                )
                                .clicked()
                            {
                                state.show_remote_modal = !state.show_remote_modal;
                            }
                            if industrial_button(ui, "Diff", state.show_diff_modal)
                                .on_hover_text(
                                    "Compare current trace against another .pcap/.pcapng or sample trace (Before / After diff)",
                                )
                                .clicked()
                            {
                                state.show_diff_modal = !state.show_diff_modal;
                            }
                            if industrial_button(ui, "Explain", state.config.explain_mode)
                                .on_hover_text(
                                    "Toggle inline English metric guidance, tooltips, and formula explanations",
                                )
                                .clicked()
                            {
                                state.config.explain_mode = !state.config.explain_mode;
                                state.config.save_default_best_effort();
                            }
                            if industrial_button(ui, "About", state.show_about_modal)
                                .on_hover_text("License, copyright, and warranty information (GPL-3.0-or-later)")
                                .clicked()
                            {
                                state.show_about_modal = !state.show_about_modal;
                            }
                        });
                    });
            });
        });
    });

    super::modals::show_all_modals(ui.ctx(), state);
}
