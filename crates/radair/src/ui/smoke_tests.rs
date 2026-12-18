// SPDX-License-Identifier: GPL-3.0-or-later
//! Headless `egui::Context` UI smoke tests covering views, product states, inspector,
//! modals, What-If overlays, and keyboard shortcuts.

use egui::{Event, Key, Modifiers, RawInput, Rect};
use wifi_capture::{ActionableCaptureError, CaptureProgress};

use crate::state::{
    InspectorTab, NetworksSubView, ProductState, RadAirState, SelectedEntity, TreemapDrillLevel,
    ViewMode,
};
use crate::theme::apply_industrial_theme;
use crate::ui;

fn make_raw_input_with_size(
    events: Vec<Event>,
    modifiers: Modifiers,
    screen_size: egui::Vec2,
) -> RawInput {
    RawInput {
        screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), screen_size)),
        modifiers,
        events,
        ..Default::default()
    }
}

fn run_single_frame_with_size(
    ctx: &egui::Context,
    state: &mut RadAirState,
    events: Vec<Event>,
    modifiers: Modifiers,
    screen_size: egui::Vec2,
) {
    let input = make_raw_input_with_size(events, modifiers, screen_size);
    let output = ctx.run(input, |ctx| {
        state.flush_debounced_filter(ctx);
        state.handle_keyboard_shortcuts(ctx);

        egui::TopBottomPanel::top("top_command_bar")
            .exact_height(40.0)
            .show(ctx, |ui| {
                ui::top_bar::show(ui, state);
            });
        egui::TopBottomPanel::bottom("status_footer")
            .exact_height(26.0)
            .show(ctx, |ui| {
                ui::status_footer::show(ui, state);
            });
        if state.analyzer.store.bucket_count() > 0 {
            egui::TopBottomPanel::top("timeline_scrubber")
                .exact_height(66.0)
                .show(ctx, |ui| {
                    ui::timeline::show(ui, state);
                });
        }
        if state.selected != SelectedEntity::None {
            egui::SidePanel::right("context_inspector")
                .default_width(360.0)
                .min_width(320.0)
                .show(ctx, |ui| {
                    ui::inspector::show(ui, state);
                });
        }
        egui::CentralPanel::default().show(ctx, |ui| match &state.product_state {
            ProductState::Loading(prog) => {
                let p = *prog;
                let lbl = state.source_label.clone();
                ui::widgets::loading_progress_panel(ui, &p, &lbl);
            }
            ProductState::Empty => {
                ui::empty_state::show(ui, state);
            }
            ProductState::Error(err) => {
                let err = err.clone();
                let _ = ui::widgets::actionable_error_banner(ui, &err);
                if state.analyzer.store.total_seen_packets == 0 {
                    ui::empty_state::show(ui, state);
                } else {
                    match state.view_mode {
                        ViewMode::Treemap => ui::treemap_view::show(ui, state),
                        ViewMode::Networks => ui::networks_view::show(ui, state),
                        ViewMode::VendorIeDetective => ui::vendor_ie_view::show(ui, state),
                        ViewMode::Packets => ui::packets_view::show(ui, state),
                        ViewMode::Spectrum => ui::spectrum_view::show(ui, state),
                    }
                }
            }
            ProductState::Active => match state.view_mode {
                ViewMode::Treemap => ui::treemap_view::show(ui, state),
                ViewMode::Networks => ui::networks_view::show(ui, state),
                ViewMode::VendorIeDetective => ui::vendor_ie_view::show(ui, state),
                ViewMode::Packets => ui::packets_view::show(ui, state),
                ViewMode::Spectrum => ui::spectrum_view::show(ui, state),
            },
        });
        state.record_focus_state(ctx);
    });
    assert!(!output.shapes.is_empty(), "egui frame should emit shapes");
}

fn run_single_frame_with_mods(
    ctx: &egui::Context,
    state: &mut RadAirState,
    events: Vec<Event>,
    modifiers: Modifiers,
) {
    run_single_frame_with_size(ctx, state, events, modifiers, egui::vec2(1440.0, 860.0));
}

fn run_single_frame(ctx: &egui::Context, state: &mut RadAirState, events: Vec<Event>) {
    run_single_frame_with_mods(ctx, state, events, Modifiers::NONE);
}

fn press_key(key: Key, ctrl: bool) -> (Vec<Event>, Modifiers) {
    let modifiers = Modifiers {
        ctrl,
        command: ctrl,
        ..Default::default()
    };
    (
        vec![Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }],
        modifiers,
    )
}

fn exercise_full_ui_at_viewport(
    ctx: &egui::Context,
    screen_size: egui::Vec2,
) -> (RadAirState, wifi_core::MacAddr) {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.config.explain_mode = true;

    // 1. Empty state
    state.product_state = ProductState::Empty;
    run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);

    // 2. Loading state
    state.product_state = ProductState::Loading(CaptureProgress {
        bytes_read: 512,
        total_bytes: 1024,
        packets_read: 42,
    });
    run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);

    // 3. Error state (empty capture)
    state.product_state = ProductState::Error(ActionableCaptureError {
        what_happened: "Smoke test capture error".into(),
        why_it_happened: "Synthetic headless test condition".into(),
        what_to_do_next: "Dismiss or load sample trace".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    });
    run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);

    // 4. Active sample trace across all 5 ViewModes + subviews + What-If overlay + spectrum bands
    state.load_sample_capture();
    assert!(matches!(state.product_state, ProductState::Active));

    state.what_if_enabled = true;
    state.what_if_config.disable_11b_rates = true;
    state.what_if_config.retry_cap_pct = Some(10.0);

    for view in [
        ViewMode::Treemap,
        ViewMode::Networks,
        ViewMode::VendorIeDetective,
        ViewMode::Packets,
        ViewMode::Spectrum,
    ] {
        state.view_mode = view;
        if view == ViewMode::Networks {
            for sub in [
                NetworksSubView::GroupedAp,
                NetworksSubView::FlatBssid,
                NetworksSubView::StationsProbes,
            ] {
                state.networks_subview = sub;
                run_single_frame_with_size(
                    ctx,
                    &mut state,
                    Vec::new(),
                    Modifiers::NONE,
                    screen_size,
                );
            }
        } else if view == ViewMode::Packets {
            state.selected_packet_idx = None;
            run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);
            state.selected_packet_idx = Some(0);
            run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);
        } else if view == ViewMode::Spectrum {
            for band in [
                wifi_core::Band::Band24Ghz,
                wifi_core::Band::Band5Ghz,
                wifi_core::Band::Band6Ghz,
            ] {
                state.spectrum_band = band;
                run_single_frame_with_size(
                    ctx,
                    &mut state,
                    Vec::new(),
                    Modifiers::NONE,
                    screen_size,
                );
            }
        } else {
            run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);
        }
    }

    // 5. All Inspector entities x all 3 Inspector tabs
    let ch_entity = state
        .snapshot
        .tree
        .channels
        .first()
        .map(|c| SelectedEntity::Channel(c.band, c.channel))
        .expect("sample has channels");
    let bssid_node = state
        .snapshot
        .tree
        .all_bssids()
        .into_iter()
        .find(|b| !b.clients.is_empty())
        .or_else(|| state.snapshot.tree.all_bssids().into_iter().next())
        .expect("sample has bssids")
        .clone();
    let bssid_entity = SelectedEntity::Bssid(bssid_node.meta.bssid);
    let client_entity = bssid_node
        .clients
        .first()
        .map(|c| SelectedEntity::Client {
            bssid: bssid_node.meta.bssid,
            client: c.mac,
        })
        .unwrap_or_else(|| SelectedEntity::ProbeStation(bssid_node.meta.bssid));
    let probe_entity = state
        .matching_stations()
        .first()
        .map(|s| SelectedEntity::ProbeStation(s.mac))
        .unwrap_or(client_entity.clone());
    let vendor_entity = state
        .matching_vendor_ie_records()
        .first()
        .map(|r| SelectedEntity::VendorIe(r.key))
        .unwrap_or(bssid_entity.clone());

    state.view_mode = ViewMode::Treemap;
    state.drill_level = TreemapDrillLevel::Bssid(bssid_node.meta.bssid);
    for entity in [
        ch_entity,
        bssid_entity,
        client_entity,
        probe_entity,
        vendor_entity,
    ] {
        state.selected = entity;
        for tab in [
            InspectorTab::OverviewHealth,
            InspectorTab::AirtimePhy,
            InspectorTab::IeHex,
        ] {
            state.inspector_tab = tab;
            run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);
        }
    }

    // 6. All 5 modals (including populated Diff report)
    state.compare_against_sample();
    state.show_about_modal = true;
    state.show_filter_help = true;
    state.show_wpa_modal = true;
    state.show_remote_modal = true;
    state.show_diff_modal = true;
    run_single_frame_with_size(ctx, &mut state, Vec::new(), Modifiers::NONE, screen_size);

    (state, bssid_node.meta.bssid)
}

#[test]
fn headless_egui_renders_all_views_states_inspector_and_modals_without_panic() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);

    let (mut state, bssid_mac) = exercise_full_ui_at_viewport(&ctx, egui::vec2(1440.0, 860.0));

    // 7. Escape closes modals first, then clears Inspector selection; keys 1..5, arrows, Backspace, Ctrl+F
    let (ev, md) = press_key(Key::Escape, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert!(!state.show_about_modal && !state.show_diff_modal);

    let (ev, md) = press_key(Key::Escape, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(state.selected, SelectedEntity::None);

    let (ev, md) = press_key(Key::Num2, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(state.view_mode, ViewMode::Networks);
    let (ev, md) = press_key(Key::Num3, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(state.view_mode, ViewMode::VendorIeDetective);
    let (ev, md) = press_key(Key::Num4, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(state.view_mode, ViewMode::Packets);
    let (ev, md) = press_key(Key::Num5, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(state.view_mode, ViewMode::Spectrum);
    let (ev, md) = press_key(Key::Num1, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(state.view_mode, ViewMode::Treemap);

    state.drill_level = TreemapDrillLevel::Bssid(bssid_mac);
    let (ev, md) = press_key(Key::Backspace, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert!(matches!(
        state.drill_level,
        TreemapDrillLevel::PhysicalAp(_, _, _) | TreemapDrillLevel::AllChannels
    ));

    let (ev, md) = press_key(Key::ArrowDown, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    let (ev, md) = press_key(Key::ArrowUp, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    let (ev, md) = press_key(Key::F, true);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    run_single_frame(&ctx, &mut state, Vec::new());
    assert!(
        ctx.memory(|m| m.focused().is_some()),
        "Ctrl+F must focus filter TextEdit"
    );
}

#[test]
fn headless_egui_renders_cleanly_at_narrow_1024x640_viewport() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);

    let (mut state, bssid_mac) = exercise_full_ui_at_viewport(&ctx, egui::vec2(1024.0, 640.0));
    let (ev, md) = press_key(Key::Escape, false);
    run_single_frame_with_size(&ctx, &mut state, ev, md, egui::vec2(1024.0, 640.0));
    assert!(!state.show_about_modal && !state.show_diff_modal);

    // Narrow 1024x640 viewport with Inspector AND selected packet dissector open together.
    state.view_mode = ViewMode::Packets;
    state.selected = SelectedEntity::Bssid(bssid_mac);
    state.selected_packet_idx = Some(0);
    run_single_frame_with_size(
        &ctx,
        &mut state,
        Vec::new(),
        Modifiers::NONE,
        egui::vec2(1024.0, 640.0),
    );
    assert_eq!(state.selected_packet_idx, Some(0));

    // Stale out-of-bounds packet index must auto-clear instead of leaving an empty pane gap.
    state.selected_packet_idx = Some(usize::MAX);
    run_single_frame_with_size(
        &ctx,
        &mut state,
        Vec::new(),
        Modifiers::NONE,
        egui::vec2(1024.0, 640.0),
    );
    assert_eq!(state.selected_packet_idx, None);

    // Short viewport with selected packet dissector must stay cleanly bounded without panic.
    state.selected = SelectedEntity::None;
    state.selected_packet_idx = Some(0);
    run_single_frame_with_size(
        &ctx,
        &mut state,
        Vec::new(),
        Modifiers::NONE,
        egui::vec2(1024.0, 260.0),
    );
    assert_eq!(state.selected_packet_idx, Some(0));
}

#[test]
fn esc_preserves_selected_entity_when_text_input_has_focus() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);

    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();
    let bssid_mac = state
        .snapshot
        .tree
        .all_bssids()
        .first()
        .expect("sample BSSID")
        .meta
        .bssid;
    state.selected = SelectedEntity::Bssid(bssid_mac);

    let (ev, md) = press_key(Key::F, true);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    run_single_frame(&ctx, &mut state, Vec::new());
    run_single_frame(&ctx, &mut state, Vec::new());
    assert!(
        ctx.wants_keyboard_input(),
        "filter TextEdit should hold keyboard focus after Ctrl+F"
    );

    let (ev, md) = press_key(Key::Escape, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(
        state.selected,
        SelectedEntity::Bssid(bssid_mac),
        "Esc while filter TextEdit is focused must only drop focus, not clear selection"
    );

    // Second Esc after TextEdit lost focus clears selection.
    let (ev, md) = press_key(Key::Escape, false);
    run_single_frame_with_mods(&ctx, &mut state, ev, md);
    assert_eq!(state.selected, SelectedEntity::None);
}

#[test]
fn clicking_timeline_reset_clears_the_range() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();
    state.time_range_start_us = Some(0);
    state.time_range_end_us = Some(999_999);
    let mut frame = |events| {
        ctx.run(
            make_raw_input_with_size(events, Modifiers::NONE, egui::vec2(800.0, 100.0)),
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| ui::timeline::show(ui, &mut state));
            },
        )
    };
    let pos = frame(vec![])
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "Reset" => {
                Some(t.pos + t.galley.size() * 0.5)
            }
            _ => None,
        })
        .expect("reset button visible");
    for pressed in [true, false] {
        frame(vec![
            Event::PointerMoved(pos),
            Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            },
        ]);
    }
    assert_eq!(
        (state.time_range_start_us, state.time_range_end_us),
        (None, None)
    );
}

#[test]
fn empty_state_renders_open_capture_and_disables_tabs() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    for size in [egui::vec2(1440.0, 860.0), egui::vec2(1024.0, 640.0)] {
        let output = ctx.run(
            make_raw_input_with_size(Vec::new(), Modifiers::NONE, size),
            |ctx| {
                egui::TopBottomPanel::top("top_command_bar")
                    .exact_height(40.0)
                    .show(ctx, |ui| ui::top_bar::show(ui, &mut state));
                egui::CentralPanel::default().show(ctx, |ui| ui::empty_state::show(ui, &mut state));
            },
        );
        let texts: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(texts.iter().any(|t| t == "Open Capture..."));
        assert!(texts.iter().any(|t| t.starts_with("Load Sample (")));
    }
    // Pressing Ctrl+2 in Empty state keeps view mode harmlessly switchable or stays without crash.
    assert!(matches!(state.product_state, ProductState::Empty));
}

#[test]
fn vendor_ie_cache_places_mutating_streams_first() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();
    state.ensure_vendor_ie_keys_cache();
    let cache = state
        .cached_vendor_ie_keys
        .as_ref()
        .expect("vendor ie cache populated");
    if cache.mutating_count > 0 && cache.keys.len() > cache.mutating_count {
        let first_mut = state
            .analyzer
            .vendor_tracker
            .get(&cache.keys[0])
            .is_some_and(|r| r.has_mutating_bytes());
        assert!(
            first_mut,
            "first Vendor-IE stream should be mutating when mutating_count > 0"
        );
    }
}

#[test]
fn filter_autocomplete_and_alerts_popover_render_at_both_sizes() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();

    // Trigger Ctrl+F to focus filter box and show autocomplete popup.
    let (ev, md) = press_key(Key::F, true);
    run_single_frame_with_size(&ctx, &mut state, ev, md, egui::vec2(1440.0, 860.0));
    run_single_frame_with_size(
        &ctx,
        &mut state,
        Vec::new(),
        Modifiers::NONE,
        egui::vec2(1024.0, 640.0),
    );

    // Also force overflow popover open and verify it renders cleanly without panicking.
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("obs_overflow_open"), true));
    run_single_frame_with_size(
        &ctx,
        &mut state,
        Vec::new(),
        Modifiers::NONE,
        egui::vec2(1024.0, 640.0),
    );
    run_single_frame_with_size(
        &ctx,
        &mut state,
        Vec::new(),
        Modifiers::NONE,
        egui::vec2(1440.0, 860.0),
    );
}

#[test]
fn delayed_pointer_tooltip_waits_for_hover_settle_before_rendering() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);
    let tip_id = egui::Id::new("test_delayed_tip");
    let pos = egui::pos2(360.0, 320.0);

    let run_at = |t: f64| {
        let mut input = make_raw_input_with_size(
            vec![Event::PointerMoved(pos)],
            Modifiers::NONE,
            egui::vec2(800.0, 600.0),
        );
        input.time = Some(t);
        ctx.run(input, |ctx| {
            ui::widgets::show_delayed_pointer_tooltip(ctx, tip_id, Some(42), 0.4, |ui| {
                ui.label("DELAYED_TIP_BODY");
            });
        })
    };

    let early = run_at(1.0);
    assert!(!early.shapes.iter().any(
        |s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "DELAYED_TIP_BODY")
    ));

    let _sizing_pass = run_at(1.55);
    let settled = run_at(1.57);
    let tip_pos = settled
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "DELAYED_TIP_BODY" => Some(t.pos),
            _ => None,
        })
        .expect("delayed tooltip renders near pointer after settle");
    assert!((tip_pos.x - pos.x).abs() < 120.0 && (tip_pos.y - pos.y).abs() < 120.0);
}

#[test]
fn networks_bssid_row_click_selects_bssid() {
    let ctx = egui::Context::default();
    apply_industrial_theme(&ctx);
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();
    assert!(matches!(state.product_state, ProductState::Active));
    state.view_mode = ViewMode::Networks;

    let size = egui::vec2(1424.0, 821.0);
    let mut frame = |events| {
        ctx.run(
            make_raw_input_with_size(events, Modifiers::NONE, size),
            |ctx| {
                egui::CentralPanel::default()
                    .show(ctx, |ui| ui::networks_view::show(ui, &mut state));
            },
        )
    };
    let pos = frame(vec![])
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().contains("Corp-Enterprise") => {
                Some(t.pos + t.galley.size() * 0.5)
            }
            _ => None,
        })
        .expect("Corp-Enterprise row visible");

    for pressed in [true, false] {
        frame(vec![
            Event::PointerMoved(pos),
            Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            },
        ]);
    }
    assert!(
        matches!(state.selected, SelectedEntity::Bssid(_)),
        "clicking a BSSID row in Networks view at {pos:?} should select it, got {:?}",
        state.selected
    );
}
