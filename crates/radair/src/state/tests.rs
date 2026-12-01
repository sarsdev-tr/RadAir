// SPDX-License-Identifier: GPL-3.0-or-later
use std::time::Instant;

use wifi_capture::CaptureEvent;
use wifi_core::vendor_ie::DecodedVendorIe;

use super::*;

#[test]
fn initial_state_is_empty_with_hidden_inspector() {
    let state = RadAirState::new();
    assert!(matches!(state.product_state, ProductState::Empty));
    assert_eq!(state.selected, SelectedEntity::None);
    assert_eq!(state.view_mode, ViewMode::Treemap);
}

#[test]
fn loads_sample_switches_views_filters_and_steps_selection() {
    let mut state = RadAirState::new();
    state.load_sample_capture();

    assert!(matches!(state.product_state, ProductState::Active));
    assert_eq!(
        state.raw_packets.len(),
        wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
    );
    assert!(!state.snapshot.tree.all_bssids().is_empty());
    state.ensure_packet_indices();
    assert!(!state.cached_packet_indices.is_empty());

    state.step_selection(1);
    assert!(matches!(state.selected, SelectedEntity::Channel(_, _)));

    state.view_mode = ViewMode::Networks;
    state.networks_subview = NetworksSubView::FlatBssid;
    state.sort_column = NetworkSortColumn::Ssid;
    state.sort_descending = false;
    state.step_selection(1);
    assert!(matches!(state.selected, SelectedEntity::Bssid(_)));

    state.networks_subview = NetworksSubView::StationsProbes;
    state.step_selection(1);
    assert!(matches!(state.selected, SelectedEntity::ProbeStation(_)));

    state.view_mode = ViewMode::VendorIeDetective;
    state.step_selection(1);
    assert!(matches!(state.selected, SelectedEntity::VendorIe(_)));

    state.view_mode = ViewMode::Packets;
    let first_pkt = state.selected_packet_idx;
    state.step_selection(1);
    assert_ne!(state.selected_packet_idx, first_pkt);

    state.filter_text = "band:5 warn:any".into();
    state.rebuild_snapshot();
    assert!(!state.snapshot.tree.channels.is_empty());
    assert!(
        state
            .snapshot
            .tree
            .channels
            .iter()
            .all(|ch| ch.band == Band::Band5Ghz)
    );

    state.set_fcs_mode(FcsFilterMode::AcceptEverything);
    assert_eq!(state.fcs_mode, FcsFilterMode::AcceptEverything);

    state.set_bucket_range(0, 2);
    assert!(state.time_range_start_us.is_some());
    assert!(state.time_range_end_us.is_some());
    state.clear_time_range();
    assert!(state.time_range_start_us.is_none());
    assert!(state.time_range_end_us.is_none());
}

#[test]
fn what_if_cache_reuses_result_until_config_or_snapshot_changes() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    state.what_if_enabled = true;
    state.what_if_config.disable_11b_rates = true;

    let first = state
        .ensure_what_if_cache()
        .expect("cached sim")
        .result
        .total_saved_us;
    assert_eq!(state.what_if_recompute_count, 1);
    let second = state
        .ensure_what_if_cache()
        .expect("reused sim")
        .result
        .total_saved_us;
    assert_eq!(first, second);
    assert_eq!(state.what_if_recompute_count, 1);

    state.what_if_config.beacon_interval_multiplier = 2;
    let _ = state.ensure_what_if_cache();
    assert_eq!(state.what_if_recompute_count, 2);

    state.rebuild_snapshot();
    let _ = state.ensure_what_if_cache();
    assert_eq!(state.what_if_recompute_count, 3);
}

#[test]
fn filtered_export_preserves_original_packet_length() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.pcapng");
    let dest = dir.path().join("filtered.pcapng");
    let bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
    let packets = wifi_core::extract_raw_packets_from_bytes(&bytes).unwrap();
    let (ts, packet) = &packets[0];
    let original_len = packet.len() as u32 + 1000;
    let file = std::fs::File::create(&source).unwrap();
    wifi_capture::offline::write_packet_slices_to_pcapng(
        &file,
        [(*ts, packet.as_slice(), original_len)],
        &wifi_capture::offline::build_write_metadata(None),
    )
    .unwrap();
    drop(file);

    let mut state = RadAirState::new_headless(RfPolicyProfile::Default);
    state.start_loading_file(source);
    let worker = state.worker.as_mut().unwrap();
    worker.pending_recent_file = None;
    worker.join_handle.take().unwrap().join().unwrap();
    state.poll_worker(&egui::Context::default());
    assert_eq!(state.raw_packets[0].2, original_len);
    assert_eq!(state.export_filtered_pcapng_to_path(&dest).unwrap(), 1);

    let file = std::fs::File::open(&dest).unwrap();
    struct Length(Option<u32>);
    impl wifi_core::CaptureVisitor for Length {
        fn on_frame(&mut self, _: u64, _: &[u8]) -> std::ops::ControlFlow<()> {
            panic!("expected original length");
        }
        fn on_frame_with_len(&mut self, _: u64, _: &[u8], len: u32) -> std::ops::ControlFlow<()> {
            self.0 = Some(len);
            std::ops::ControlFlow::Continue(())
        }
    }
    let mut length = Length(None);
    wifi_core::visit_capture_reader_controlled(file, &mut length).unwrap();
    assert_eq!(length.0, Some(original_len));
}

#[test]
fn exports_pcapng_to_path_and_reloads() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    state.set_fcs_mode(FcsFilterMode::AcceptEverything);

    let tmp_all = std::env::temp_dir().join("radair_studio_test_export_all.pcapng");
    let unfiltered_count = state
        .export_filtered_pcapng_to_path(&tmp_all)
        .expect("export sample packets to pcapng");
    assert_eq!(unfiltered_count, wifi_core::synth_pcap::SAMPLE_PACKET_COUNT);

    let all_bytes = std::fs::read(&tmp_all).expect("read exported pcapng");
    let _ = std::fs::remove_file(&tmp_all);

    let mut reload_all = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
    let reloaded_all = reload_all
        .ingest_capture_bytes(&all_bytes)
        .expect("re-parse exported pcapng");
    assert_eq!(reloaded_all, wifi_core::synth_pcap::SAMPLE_PACKET_COUNT);

    // Filtered export must respect active FilterQuery (band:5)
    state.filter_text = "band:5".into();
    state.rebuild_snapshot();
    let tmp_filtered = std::env::temp_dir().join("radair_studio_test_export_5g.pcapng");
    let filtered_count = state
        .export_filtered_pcapng_to_path(&tmp_filtered)
        .expect("export filtered 5 GHz packets");
    assert!(filtered_count > 0 && filtered_count < unfiltered_count);

    let filtered_bytes = std::fs::read(&tmp_filtered).expect("read filtered pcapng");
    let _ = std::fs::remove_file(&tmp_filtered);

    let mut reload_5g = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
    let reloaded_5g = reload_5g
        .ingest_capture_bytes(&filtered_bytes)
        .expect("re-parse filtered pcapng");
    assert_eq!(reloaded_5g, filtered_count);
    let snap_5g = reload_5g.snapshot(None, None, &FilterQuery::default());
    assert!(!snap_5g.tree.channels.is_empty());
    assert!(
        snap_5g
            .tree
            .channels
            .iter()
            .all(|c| c.band == Band::Band5Ghz)
    );
}

#[test]
fn builds_html_and_markdown_audit_reports_and_tracks_invalid_filter_tokens() {
    let mut state = RadAirState::new();
    state.load_sample_capture();

    let html = state.build_audit_report_html();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("RadAir RF Audit Report"));
    assert!(html.contains("Channel Summary"));
    assert!(html.contains("Detected BSSIDs"));
    assert!(html.contains("Vendor IE (0xDD) Anomalies"));
    assert!(html.contains("DE:AD:BE:00:00:01"));
    assert!(html.contains("DE:AD:BE"));
    assert!(html.contains("MUTATING"));
    assert!(html.contains("FW_2.4.1"));

    let md = state.build_audit_report_markdown();
    assert!(md.contains("# RadAir RF Audit Report"));
    assert!(md.contains("## RF Health Observations"));
    assert!(md.contains("## Channel Summary"));
    assert!(md.contains("| Channel | Utilization | Physical APs | Frames | Retry % |"));
    assert!(md.contains("CH 36 (5 GHz)"));
    assert!(md.contains("## BSSIDs & Channels"));
    assert!(md.contains("## Vendor IE (0xDD) Anomalies"));
    assert!(md.contains("| BSSID | OUI / Vendor | Summary |"));
    assert!(md.contains("DE:AD:BE:00:00:01"));
    assert!(md.contains("DE:AD:BE"));
    assert!(md.contains("MUTATING"));
    assert!(md.contains("FW_2.4.1"));

    // Invalid DSL tokens + Tab 4 ACK/CTS isolation when channel filter is active
    state.filter_text = "ch:36 band:99 unknown:token".into();
    state.rebuild_snapshot();
    assert_eq!(
        state.filter_invalid_tokens,
        vec!["band:99", "unknown:token"]
    );
    state.ensure_packet_indices();
    assert!(state.cached_packet_indices.iter().all(|&idx| {
        state
            .raw_packet_meta
            .get(idx)
            .and_then(|opt| opt.as_ref())
            .is_some_and(|m| m.channel == 36)
    }));
}

#[test]
fn escape_md_cell_and_audit_reports_escape_pipes_newlines_and_html() {
    assert_eq!(sanitize_md_inline("a|b"), "a\\|b");
    assert_eq!(sanitize_md_inline("a\r\nb\nc\rd"), "a b c d");
    assert_eq!(
        sanitize_md_inline("Corp|Guest\nFloor\\2"),
        "Corp\\|Guest Floor\\\\2"
    );
    assert_eq!(
        escape_csv_cell("=HYPERLINK(\"http://evil\",\"Click\")"),
        "\"'=HYPERLINK(\"\"http://evil\"\",\"\"Click\"\")\""
    );
    assert_eq!(escape_csv_cell("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");

    let mut state = RadAirState::new();
    state.load_sample_capture();

    let target_bssid = {
        let meta = state
            .analyzer
            .catalog
            .values_mut()
            .next()
            .expect("sample catalog has at least one BSSID");
        meta.ssid = "Evil|Twin\r\nAP<script>".into();
        meta.bssid
    };
    state.analyzer.vendor_tracker.observe(
        target_bssid,
        &DecodedVendorIe {
            oui: [0x12, 0x34, 0x56],
            oui_hex: "12:34:56".into(),
            vendor_name: "Rogue|Vendor\nCorp".into(),
            vendor_type: Some(0x7F),
            signature_name: None,
            category: "Unknown".into(),
            summary: "synthetic".into(),
            raw_after_oui: vec![0x7F, 0x01],
            fields: Vec::new(),
            ascii_strings: vec!["TAG|1\nLINE2".into()],
            entropy_bits: 1.0,
            tlv_candidates: Vec::new(),
        },
    );
    state.rebuild_snapshot();

    let md = state.build_audit_report_markdown();
    assert!(md.contains("Evil\\|Twin AP&lt;script&gt;"));
    assert!(!md.contains("<script>"));
    assert!(md.contains("Rogue\\|Vendor Corp"));
    assert!(md.contains("TAG\\|1 LINE2"));
    assert!(
        md.lines()
            .filter(|line| line.starts_with("| "))
            .all(|line| !line.contains("Evil|Twin") && !line.contains("TAG|1"))
    );

    let html = state.build_audit_report_html();
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("<script>"));
}

#[test]
fn audit_reports_handle_empty_vendor_ie_anomalies_when_filtered_to_clean_slice() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    state.filter_text = "band:5".into();
    state.rebuild_snapshot();

    let html = state.build_audit_report_html();
    assert!(html.contains("No Vendor IE (0xDD) anomalies detected"));
    assert!(!html.contains("DE:AD:BE:00:00:01"));

    let md = state.build_audit_report_markdown();
    assert!(md.contains("No Vendor IE (0xDD) anomalies detected"));
    assert!(!md.contains("DE:AD:BE:00:00:01"));
    assert!(md.contains("## Channel Summary"));
    assert!(md.contains("CH 36 (5 GHz)"));
}

#[test]
fn builds_json_and_csv_audit_reports_with_rfc4180_and_json_escaping() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    if let Some(meta) = state.analyzer.catalog.values_mut().next() {
        meta.ssid = "Quote\"Comma,Newline\nAP".into();
    }
    state.rebuild_snapshot();

    let json = state.build_audit_report_json();
    assert!(json.contains("\"source\":"));
    assert!(json.contains("\"channels\": ["));
    assert!(json.contains("\"bssids\": ["));
    assert!(json.contains("\"vendor_ie_anomalies\": ["));
    assert!(json.contains("Quote\\\"Comma,Newline\\nAP"));

    let csv = state.build_audit_report_csv();
    assert!(csv.starts_with("record_type,id_or_bssid,name_or_ssid,"));
    assert!(csv.contains("\"Quote\"\"Comma,Newline\nAP\""));
    assert!(csv.contains("CHANNEL,CH36,"));
    assert!(csv.contains("VENDOR_IE_0XDD,DE:AD:BE:00:00:01,"));
}

#[test]
fn evicts_oldest_raw_packets_above_cap_in_memory() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    let mut rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    rt_ack.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6]);
    for i in 0..5u64 {
        state.push_raw_packet_capped((i * 1000, rt_ack.clone(), rt_ack.len() as u32), None, 2);
    }

    assert_eq!(state.raw_packets.len(), 2);
    assert_eq!(state.dropped_raw_packets, 3);
    assert_eq!(state.raw_packets[0].0, 3_000);
    assert_eq!(state.raw_packets[1].0, 4_000);
}

#[test]
fn push_raw_packet_capped_truncates_oversized_data_and_preserves_original_len() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("oversized.pcapng");
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    let mut oversized = vec![0u8; MAX_PACKET_BYTES + 128];
    oversized[..18].copy_from_slice(&[
        0, 0, 8, 0, 0, 0, 0, 0, 0xD4, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6,
    ]);
    let original_len = (MAX_PACKET_BYTES + 512) as u32;
    let meta = wifi_core::parse_80211_frame(&oversized, 1_000, None)
        .ok()
        .map(|f| PacketFilterMeta::from_frame(&f));
    assert!(meta.is_some());

    state.push_raw_packet_capped((1_000, oversized, original_len), meta, 4);

    assert_eq!(state.raw_packets.len(), 1);
    assert_eq!(state.raw_packets[0].1.len(), MAX_PACKET_BYTES);
    assert_eq!(state.raw_buffer_bytes, MAX_PACKET_BYTES);
    assert_eq!(state.raw_packets[0].2, original_len);

    assert_eq!(state.export_filtered_pcapng_to_path(&dest).unwrap(), 1);

    let file = std::fs::File::open(&dest).unwrap();
    struct Observed(Vec<(usize, u32)>);
    impl wifi_core::CaptureVisitor for Observed {
        fn on_frame(&mut self, _: u64, _: &[u8]) -> std::ops::ControlFlow<()> {
            panic!("expected original length");
        }
        fn on_frame_with_len(
            &mut self,
            _: u64,
            data: &[u8],
            len: u32,
        ) -> std::ops::ControlFlow<()> {
            self.0.push((data.len(), len));
            std::ops::ControlFlow::Continue(())
        }
    }
    let mut observed = Observed(Vec::new());
    wifi_core::visit_capture_reader_controlled(file, &mut observed).unwrap();
    assert_eq!(observed.0, vec![(MAX_PACKET_BYTES, original_len)]);
}

#[test]
fn applies_wpa2_psk_and_decrypts_ccmp_frame_via_state() {
    use wifi_core::crypto_wpa::{derive_ptk, encrypt_ccmp_mpdu, hmac_sha1, pbkdf2_hmac_sha1};

    let ap = MacAddr([0xAA, 0xBB, 0xCC, 0x10, 0x20, 0x30]);
    let sta = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let ssid = "Corp-WPA2";
    let pass = "hunter22secret";
    let anonce = [0x33u8; 32];
    let snonce = [0x44u8; 32];

    let mut m1 = vec![0u8, 0, 8, 0, 0, 0, 0, 0, 0x88, 0x02, 0, 0];
    m1.extend_from_slice(&sta.0);
    m1.extend_from_slice(&ap.0);
    m1.extend_from_slice(&ap.0);
    m1.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
    m1.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut eapol1 = vec![0u8; 99];
    eapol1[0] = 2;
    eapol1[1] = 3;
    eapol1[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol1[4] = 2;
    eapol1[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
    eapol1[17..49].copy_from_slice(&anonce);
    m1.extend_from_slice(&eapol1);

    let pmk = pbkdf2_hmac_sha1(pass, ssid, 4_096);
    let ptk = derive_ptk(&pmk, ap, sta, &anonce, &snonce);
    let mut m2 = vec![0u8, 0, 8, 0, 0, 0, 0, 0, 0x88, 0x01, 0, 0];
    m2.extend_from_slice(&ap.0);
    m2.extend_from_slice(&sta.0);
    m2.extend_from_slice(&ap.0);
    m2.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    m2.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut eapol2 = vec![0u8; 99];
    eapol2[0] = 2;
    eapol2[1] = 3;
    eapol2[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol2[4] = 2;
    eapol2[5..7].copy_from_slice(&0x010Au16.to_be_bytes());
    eapol2[17..49].copy_from_slice(&snonce);
    let mic = hmac_sha1(&ptk[..16], &eapol2);
    eapol2[81..97].copy_from_slice(&mic[..16]);
    m2.extend_from_slice(&eapol2);

    let mut mac_hdr = vec![0x88, 0x41, 0x00, 0x00];
    mac_hdr.extend_from_slice(&ap.0);
    mac_hdr.extend_from_slice(&sta.0);
    mac_hdr.extend_from_slice(&ap.0);
    mac_hdr.extend_from_slice(&[0x30, 0x00, 0x00, 0x00]);
    let mut llc_arp = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x06];
    llc_arp.extend_from_slice(&[0u8; 28]);
    let mut tk = [0u8; 16];
    tk.copy_from_slice(&ptk[32..48]);
    let enc_mpdu = encrypt_ccmp_mpdu(&mac_hdr, [1, 0, 0, 0x20, 0, 0, 0, 0], &llc_arp, &tk).unwrap();
    let mut enc_rt = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    enc_rt.extend_from_slice(&enc_mpdu);

    let mut state = RadAirState::new();
    for (idx, bytes) in [m1, m2, enc_rt.clone()].into_iter().enumerate() {
        let ts = (idx as u64 + 1) * 1_000;
        let meta = state
            .analyzer
            .ingest_radiotap_packet(&bytes, ts)
            .map(|f| PacketFilterMeta::from_frame(&f));
        state
            .raw_packets
            .push_back((ts, bytes.clone(), bytes.len() as u32));
        state.raw_packet_meta.push_back(meta);
    }

    state.wpa_psk_input = format!("{ssid}:{pass}");
    state.apply_wpa_psk();

    assert_eq!(state.analyzer.wpa_decryptor.handshakes_captured, 1);
    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 1);
    let (pt, summary) = state
        .analyzer
        .wpa_decryptor
        .try_decrypt_frame(&enc_rt)
        .expect("decrypt ARP frame");
    assert_eq!(pt, llc_arp);
    assert!(summary.contains("ARP"));
}

#[test]
fn streams_remote_tcp_sensor_into_active_state() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    let pcapng_bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();

    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept RadAir remote client");
        sock.write_all(&pcapng_bytes).unwrap();
        sock.flush().unwrap();
    });

    let mut state = RadAirState::new();
    state.remote_sensor_input = format!("tcp://127.0.0.1:{port}");
    state.start_remote_capture();
    assert!(state.is_live_capturing);

    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while state.is_live_capturing && Instant::now() < deadline {
        if let Some(ref w) = state.worker {
            while let Ok(ev) = w.rx.try_recv() {
                match ev {
                    CaptureEvent::Packet {
                        ts_us,
                        data,
                        original_len,
                    } => {
                        let meta = state
                            .analyzer
                            .ingest_radiotap_packet(&data, ts_us)
                            .map(|f| PacketFilterMeta::from_frame(&f));
                        state.raw_packets.push_back((ts_us, data, original_len));
                        state.raw_packet_meta.push_back(meta);
                    }
                    CaptureEvent::Completed { .. } | CaptureEvent::Error(_) => {
                        state.is_live_capturing = false;
                        break;
                    }
                    CaptureEvent::Progress(_)
                    | CaptureEvent::ChannelSwitch { .. }
                    | CaptureEvent::FileMetadata(_)
                    | CaptureEvent::Notice(_) => {}
                }
            }
        } else {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let _ = server.join();
    assert!(!state.is_live_capturing);
    assert_eq!(
        state.raw_packets.len(),
        wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
    );
    state.rebuild_snapshot();
    assert!(!state.snapshot.tree.all_bssids().is_empty());
}

#[test]
fn sample_capture_supports_wpa2_psk_decryption_what_if_sim_and_station_reports() {
    let mut state = RadAirState::new();
    state.load_sample_capture();

    // 1. Built-in WPA2-PSK demo decryption on 'Corp-Voice'
    state.wpa_psk_input = "Corp-Voice:radair2026".into();
    state.apply_wpa_psk();
    assert_eq!(state.analyzer.wpa_decryptor.handshakes_captured, 1);
    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 1);

    // 2. What-If Airtime Simulator reduces airtime on sample snapshot
    let sim = wifi_core::simulate_what_if(
        &state.snapshot.tree,
        &WhatIfConfig {
            disable_11b_rates: true,
            retry_cap_pct: Some(10.0),
            beacon_interval_multiplier: 2,
        },
    );
    assert!(sim.total_saved_us > 0);
    assert!(sim.overall_reduction_pct > 0.0);

    // 3. Audit reports include WIDS alerts and Randomized-MAC IE clusters
    let html = state.build_audit_report_html();
    assert!(html.contains("WIDS"));
    assert!(html.contains("Station Forensics"));
    assert!(html.contains("Eduroam-Campus"));

    let md = state.build_audit_report_markdown();
    assert!(md.contains("## Station Forensics & Randomized-MAC Clusters"));
    assert!(md.contains("Eduroam-Campus"));

    let json = state.build_audit_report_json();
    assert!(json.contains("\"station_ie_clusters\": ["));

    let csv = state.build_audit_report_csv();
    assert!(csv.contains("STATION_IE_CLUSTER,"));

    // 4. Filter backtick wrapping uses CommonMark fence length > max inner backtick run
    state.filter_text = "ssid:`a``b`<script>".into();
    let fenced_md = state.build_audit_report_markdown();
    assert!(fenced_md.contains("```ssid:`a``b`<script>```"));
}

#[test]
fn offline_worker_enforces_byte_cap_and_matching_stations_respects_time_slice() {
    let mut worker = ActiveWorker {
        rx: crossbeam_channel::never(),
        stop_flag: None,
        join_handle: None,
        detach_join_on_drop: false,
        is_live: false,
        source_label: "test".into(),
        pending_recent_file: None,
        last_refresh: Instant::now(),
        pending_refresh: false,
        received_packets: VecDeque::new(),
        received_meta: VecDeque::new(),
        received_bytes: 0,
    };
    let evicted1 = worker.push_offline_packet((1, vec![0xAA; 600], 600), None, 100, 1024);
    let evicted2 = worker.push_offline_packet((2, vec![0xBB; 600], 600), None, 100, 1024);
    assert_eq!(evicted1, 0);
    assert_eq!(evicted2, 1);
    assert_eq!(worker.received_packets.len(), 1);
    assert_eq!(worker.received_bytes, 600);

    let mut state = RadAirState::new();
    state.load_sample_capture();
    assert!(!state.matching_stations().is_empty());
    // Filtering to Corp-Voice must not leak unrelated unassociated probe stations
    state.filter_text = "ssid:Corp-Voice".into();
    state.rebuild_snapshot();
    assert!(state.matching_fingerprint_clusters().is_empty());

    // Time slicing t=0..1s excludes Scenario 6 probe stations (which transmit at t=2..5s)
    state.filter_text.clear();
    state.set_bucket_range(0, 0);
    assert!(state.matching_fingerprint_clusters().is_empty());
}

#[test]
fn authorized_ap_allowlist_and_what_if_respect_policy() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    state.config.authorized_aps.clear();
    state.analyzer.policy = state.config.to_observation_policy();
    state.rebuild_snapshot();

    let target = state
        .snapshot
        .tree
        .all_bssids()
        .into_iter()
        .find(|b| {
            !b.meta.is_hidden_ssid
                && !b.meta.ssid.trim().is_empty()
                && b.meta.ssid != "<Unknown SSID>"
        })
        .expect("non-hidden BSSID in sample")
        .clone();
    let ssid = target.meta.ssid.clone();
    let bssid = target.meta.bssid;

    assert_eq!(state.is_bssid_authorized(&ssid, bssid), None);

    // Authorize an unrelated synthetic BSSID for `ssid` -> real BSSID becomes unauthorized rogue.
    let other_bssid = wifi_core::MacAddr([0x02, 0x99, 0x88, 0x77, 0x66, 0x55]);
    state.authorize_bssid_for_ssid(&ssid, other_bssid);
    assert_eq!(state.is_bssid_authorized(&ssid, other_bssid), Some(true));
    assert_eq!(state.is_bssid_authorized(&ssid, bssid), Some(false));
    assert!(state.snapshot.observations.iter().any(|o| {
        o.kind == wifi_core::ObservationKind::EvilTwinSuspect && o.bssid == Some(bssid)
    }));

    // Verify What-If uses the active ObservationPolicy rather than default thresholds/allowlist.
    state.what_if_enabled = true;
    state.what_if_config.disable_11b_rates = true;
    let what_if = state.ensure_what_if_cache().expect("what-if cache");
    assert!(
        what_if
            .observations
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|o| {
                o.kind == wifi_core::ObservationKind::EvilTwinSuspect && o.bssid == Some(bssid)
            })
    );

    // Authorize real BSSID as well, then revoke both and verify clean allowlist removal.
    state.authorize_bssid_for_ssid(&ssid, bssid);
    assert_eq!(state.is_bssid_authorized(&ssid, bssid), Some(true));

    state.revoke_authorized_bssid_for_ssid(&ssid, other_bssid);
    state.revoke_authorized_bssid_for_ssid(&ssid, bssid);
    assert_eq!(state.is_bssid_authorized(&ssid, bssid), None);
    assert!(!state.config.authorized_aps.contains_key(&ssid));
}

#[test]
fn gui_compare_against_sample_produces_zero_delta_diff_report() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    state.compare_against_sample();

    assert!(state.show_diff_modal);
    assert!(state.diff_error.is_none());
    let report = state.diff_report.as_ref().expect("diff report populated");
    assert_eq!(report.before_packets, report.after_packets);
    assert!(report.delta_retry_pct.abs() < 0.01);
    assert!(report.added_bssids.is_empty());
    assert!(report.removed_bssids.is_empty());

    let md = report.to_markdown(
        &state.source_label,
        state.diff_target_label.as_deref().unwrap_or("After"),
    );
    assert!(md.contains("Channel"));
}

#[test]
fn ring_recorder_captures_live_stream_to_valid_pcapng() {
    let mut ring_dir = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    ring_dir.push(format!("radair-ring-test-{nanos}"));
    let _ = std::fs::remove_dir_all(&ring_dir);

    let mut state = RadAirState::new();
    state.ring_record_dir = ring_dir.clone();
    state.ring_record_enabled = true;
    state.reset_capture_buffers();
    state.arm_ring_writer_if_enabled();
    state.is_live_capturing = true;

    let sample_bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
    let packets = wifi_core::extract_raw_packets_from_bytes(&sample_bytes).expect("sample packets");
    let feed: Vec<(u64, Vec<u8>)> = packets.into_iter().take(12).collect();
    let expected = feed.len() as u64;

    let (tx, rx) = crossbeam_channel::unbounded();
    for (ts_us, data) in feed {
        tx.send(CaptureEvent::Packet {
            ts_us,
            original_len: data.len() as u32,
            data,
        })
        .expect("send");
    }
    tx.send(CaptureEvent::Completed {
        total_packets: expected,
        duration_ms: 5,
    })
    .expect("completed");

    state.worker = Some(ActiveWorker {
        rx,
        stop_flag: None,
        join_handle: None,
        detach_join_on_drop: false,
        is_live: true,
        source_label: "test-ring".into(),
        pending_recent_file: None,
        last_refresh: Instant::now(),
        pending_refresh: false,
        received_packets: VecDeque::new(),
        received_meta: VecDeque::new(),
        received_bytes: 0,
    });

    state.poll_worker(&egui::Context::default());
    assert_eq!(state.ring_recorded_packets, expected);

    let retained = state
        .ring_writer
        .as_ref()
        .expect("ring writer active")
        .retained_files()
        .to_vec();
    assert!(!retained.is_empty());

    let mut read_back = 0u64;
    for path in &retained {
        wifi_capture::offline::read_file_packets(
            path,
            |_ts, _data| {
                read_back += 1;
                true
            },
            |_| {},
        )
        .expect("read ring pcapng");
    }
    assert_eq!(read_back, expected);

    state.reset_capture_buffers();
    let _ = std::fs::remove_dir_all(&ring_dir);
}

#[test]
fn direct_tk_keyring_parses_128_and_256_bit_keys_and_survives_fcs_toggle() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    state.wpa_psk_input = concat!(
        "TK:00:11:22:33:44:55:aa:bb:cc:dd:ee:ff:00112233445566778899aabbccddeeff; ",
        "TK:02:11:22:33:44:55:66:77:88:99:aa:bb:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    )
    .to_owned();
    state.apply_wpa_psk();
    assert!(state.wpa_modal_error.is_none());
    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 2);

    // Invalid input preserves already-loaded active keys and surfaces inline modal error.
    state.wpa_psk_input = "TK:bad:nothex".to_owned();
    state.apply_wpa_psk();
    assert!(state.wpa_modal_error.is_some());
    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 2);

    state.set_fcs_mode(FcsFilterMode::AcceptEverything);
    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 2);

    state.wpa_psk_input.clear();
    state.apply_wpa_psk();
    assert!(state.wpa_modal_error.is_none());
    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 0);
}

#[test]
fn allowlist_preserves_untrimmed_ssid_and_revokes_compact_hex_mac() {
    let mut state = RadAirState::new();
    let ssid_with_space = " Guest Space ";
    let bssid = wifi_core::MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

    state.authorize_bssid_for_ssid(ssid_with_space, bssid);
    assert_eq!(
        state.is_bssid_authorized(ssid_with_space, bssid),
        Some(true)
    );

    // Compact hex MAC and OUI prefix in manually edited config.toml
    state.config.authorized_aps.insert(
        ssid_with_space.to_owned(),
        vec!["001122334455".into(), "aa:bb:cc".into()],
    );
    state.analyzer.policy = state.config.to_observation_policy();
    state.revoke_authorized_bssid_for_ssid(ssid_with_space, bssid);
    let remaining = state
        .config
        .authorized_aps
        .get(ssid_with_space)
        .expect("OUI prefix preserved");
    assert_eq!(remaining, &vec![String::from("aa:bb:cc")]);
}

#[test]
fn compare_against_file_runs_in_background_and_completes_via_poll_worker() {
    let mut tmp = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    tmp.push(format!("radair-diff-bg-{nanos}.pcapng"));
    let sample_bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
    std::fs::write(&tmp, &sample_bytes).expect("write temp pcapng");

    let mut state = RadAirState::new();
    state.load_sample_capture();
    state.compare_against_file(&tmp);
    assert!(state.diff_in_progress);
    assert!(state.show_diff_modal);

    let ctx = egui::Context::default();
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while state.diff_in_progress && Instant::now() < deadline {
        state.poll_worker(&ctx);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = std::fs::remove_file(&tmp);

    assert!(!state.diff_in_progress);
    assert!(state.diff_error.is_none());
    let report = state
        .diff_report
        .as_ref()
        .expect("background diff finished");
    assert_eq!(report.before_packets, report.after_packets);
    assert!(report.delta_retry_pct.abs() < 0.01);
}

#[test]
fn filter_dsl_kleene_negation_consistent_across_all_views() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();

    let (total_bssid_count, guest_bssid) = {
        let all_bssids = state.snapshot.tree.all_bssids();
        assert!(!all_bssids.is_empty());
        let guest = all_bssids
            .iter()
            .find(|b| b.meta.ssid == "Corp-Guest")
            .map(|b| b.meta.bssid)
            .expect("sample capture contains Corp-Guest BSSID");
        (all_bssids.len(), guest)
    };

    // 1. Complex parenthesized OR + quoted negated SSID + RSSI threshold
    let q1_text = r#"(band:5 OR band:6) !ssid:"Guest WiFi" rssi>-95"#;
    let q1 = wifi_core::FilterQuery::parse(q1_text);
    assert!(!q1.is_empty());
    state.filter_text = q1_text.into();
    state.rebuild_snapshot();
    assert!(!state.snapshot.tree.all_bssids().is_empty());

    // 2. Quoted hyphen-negation + packet-only predicate (`type:mgmt`) must not double-negate
    //    BSSIDs, stations, or Vendor-IE records, nor collapse non-excluded APs.
    let q2_text = r#"-ssid:"Corp-Guest" type:mgmt"#;
    state.filter_text = q2_text.into();
    state.rebuild_snapshot();
    let bssids_q2: Vec<_> = state
        .snapshot
        .tree
        .all_bssids()
        .into_iter()
        .map(|b| b.meta.bssid)
        .collect();
    assert!(
        !bssids_q2.is_empty() && !bssids_q2.contains(&guest_bssid),
        "Corp-Guest should be excluded without dropping all other BSSIDs"
    );
    let stations_q2 = state.matching_stations();
    assert!(
        !stations_q2.is_empty()
            && stations_q2
                .iter()
                .all(|s| !s.associated_bssids.contains(&guest_bssid)),
        "stations associated with Corp-Guest must be excluded without double negation"
    );
    let ie_q2 = state.matching_vendor_ie_records();
    assert!(
        ie_q2.iter().all(|rec| rec.key.bssid != guest_bssid),
        "Vendor-IE records for Corp-Guest must be excluded without double negation"
    );
    let pkts_q2 = state.matching_packet_indices();
    assert!(
        !pkts_q2.is_empty()
            && pkts_q2.iter().all(|&idx| {
                state
                    .raw_packet_meta
                    .get(idx)
                    .and_then(|m| m.as_ref())
                    .is_some_and(|m| m.kind == wifi_core::FrameKind::Management)
            }),
        "matching packets for -ssid:\"Corp-Guest\" type:mgmt must only contain management frames"
    );

    // 3. Negating a packet-only predicate (`!type:ctrl`) must keep non-packet views intact
    //    while removing Control frames from matching_packet_indices().
    state.filter_text = "!type:ctrl".into();
    state.rebuild_snapshot();
    assert_eq!(state.snapshot.tree.all_bssids().len(), total_bssid_count);
    assert!(!state.matching_stations().is_empty());
    let pkts_q3 = state.matching_packet_indices();
    assert!(
        !pkts_q3.is_empty()
            && pkts_q3.iter().all(|&idx| {
                state
                    .raw_packet_meta
                    .get(idx)
                    .and_then(|m| m.as_ref())
                    .is_some_and(|m| m.kind != wifi_core::FrameKind::Control)
            }),
        "!type:ctrl must exclude control frames from matching_packet_indices"
    );
}

#[test]
fn selected_packet_idx_adjusts_on_eviction_and_oui_override_applies() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    for ts in [1_000u64, 2_000, 3_000] {
        state.push_raw_packet_capped((ts, vec![0u8; 32], 32), None, 3);
    }
    state.selected_packet_idx = Some(2);
    state.push_raw_packet_capped((4_000, vec![0u8; 32], 32), None, 3);
    assert_eq!(state.selected_packet_idx, Some(1));

    state.selected_packet_idx = Some(0);
    state.push_raw_packet_capped((5_000, vec![0u8; 32], 32), None, 3);
    assert_eq!(state.selected_packet_idx, None);
    drop(state);

    let tsv_path =
        std::env::temp_dir().join(format!("radair_oui_override_{}.tsv", std::process::id()));
    std::fs::write(&tsv_path, "AA:BB:CC\tCustomOem\tCustom OEM Corp\n").unwrap();
    let cfg = crate::config::RadAirConfig {
        oui_override_path: Some(tsv_path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let mut override_state = RadAirState::init_with_config(cfg, false);
    assert_eq!(
        override_state
            .analyzer
            .oui_db
            .lookup([0xAA, 0xBB, 0xCC])
            .expect("custom OUI lookup")
            .short_name,
        "CustomOem"
    );
    override_state.set_fcs_mode(wifi_core::FcsFilterMode::AcceptEverything);
    assert_eq!(
        override_state
            .analyzer
            .oui_db
            .lookup([0xAA, 0xBB, 0xCC])
            .expect("custom OUI survives FCS toggle")
            .short_name,
        "CustomOem"
    );
    let _ = std::fs::remove_file(&tsv_path);
}

#[test]
fn apply_wpa_psk_handles_datapad_handshake_and_protected_gtk_rotation() {
    use wifi_core::MacAddr;
    use wifi_core::crypto_wpa::{
        aes_key_wrap, derive_ptk, encrypt_ccmp_mpdu, hmac_sha1, pbkdf2_hmac_sha1,
    };

    let bssid = MacAddr([0xAA, 0xBB, 0xCC, 0x44, 0x55, 0x66]);
    let sta = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x99]);
    let ssid = "DatapadNet";
    let pass = "datapadsecret";
    let anonce = [0x33u8; 32];
    let snonce = [0x44u8; 32];
    let pmk = pbkdf2_hmac_sha1(pass, ssid, 4_096);
    let ptk = derive_ptk(&pmk, bssid, sta, &anonce, &snonce);

    let wrap_rt_datapad = |mpdu_no_pad: &[u8]| -> Vec<u8> {
        let mut out = vec![0x00, 0x00, 9, 0, 0x02, 0x00, 0x00, 0x00, 0x20]; // Flags = F_DATAPAD
        out.extend_from_slice(&mpdu_no_pad[..26]);
        out.extend_from_slice(&[0x00, 0x00]); // 2-byte Atheros pad after 26B QoS header
        out.extend_from_slice(&mpdu_no_pad[26..]);
        out
    };

    // Clear QoS M1 with F_DATAPAD
    let mut m1 = vec![0x88, 0x02, 0, 0];
    m1.extend_from_slice(&sta.0);
    m1.extend_from_slice(&bssid.0);
    m1.extend_from_slice(&bssid.0);
    m1.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
    m1.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut e1 = vec![0u8; 99];
    e1[0] = 2;
    e1[1] = 3;
    e1[2..4].copy_from_slice(&95u16.to_be_bytes());
    e1[4] = 2;
    e1[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
    e1[17..49].copy_from_slice(&anonce);
    m1.extend_from_slice(&e1);

    // Clear QoS M2 with F_DATAPAD
    let mut m2 = vec![0x88, 0x01, 0, 0];
    m2.extend_from_slice(&bssid.0);
    m2.extend_from_slice(&sta.0);
    m2.extend_from_slice(&bssid.0);
    m2.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    m2.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut e2 = vec![0u8; 99];
    e2[0] = 2;
    e2[1] = 3;
    e2[2..4].copy_from_slice(&95u16.to_be_bytes());
    e2[4] = 2;
    e2[5..7].copy_from_slice(&0x010Au16.to_be_bytes());
    e2[17..49].copy_from_slice(&snonce);
    let mic2 = hmac_sha1(&ptk[..16], &e2);
    e2[81..97].copy_from_slice(&mic2[..16]);
    m2.extend_from_slice(&e2);

    // Protected QoS Group Key M1 rotation (Encrypted=1 + F_DATAPAD) delivering KeyID=2 GTK
    let mut gtk_hdr = vec![0x88, 0x42, 0, 0];
    gtk_hdr.extend_from_slice(&sta.0);
    gtk_hdr.extend_from_slice(&bssid.0);
    gtk_hdr.extend_from_slice(&bssid.0);
    gtk_hdr.extend_from_slice(&[0x30, 0x00, 0x00, 0x00]);
    let gtk = [0x99u8; 16];
    let mut kde = vec![0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x02, 0x00];
    kde.extend_from_slice(&gtk);
    while !kde.len().is_multiple_of(8) {
        kde.push(0xDD);
    }
    let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
    let wrapped_kde = aes_key_wrap(&kek, &kde).expect("wrap GTK");
    let mut g1_eapol = vec![0u8; 99 + wrapped_kde.len()];
    g1_eapol[0] = 2;
    g1_eapol[1] = 3;
    g1_eapol[2..4].copy_from_slice(&((95 + wrapped_kde.len()) as u16).to_be_bytes());
    g1_eapol[4] = 2;
    g1_eapol[5..7].copy_from_slice(&0x1382u16.to_be_bytes()); // Pairwise=0, Install=0, ACK=1, MIC=1, Secure=1, Encr=1
    g1_eapol[97..99].copy_from_slice(&(wrapped_kde.len() as u16).to_be_bytes());
    g1_eapol[99..].copy_from_slice(&wrapped_kde);
    let g1_mic = hmac_sha1(&ptk[..16], &g1_eapol);
    g1_eapol[81..97].copy_from_slice(&g1_mic[..16]);
    let mut g1_llc = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E];
    g1_llc.extend_from_slice(&g1_eapol);
    let tk: [u8; 16] = ptk[32..48].try_into().unwrap();
    let enc_g1 = encrypt_ccmp_mpdu(&gtk_hdr, [1, 0, 0, 0x20, 0, 0, 0, 0], &g1_llc, &tk).unwrap();

    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    for (ts, pkt) in [
        (1_000_000, wrap_rt_datapad(&m1)),
        (1_010_000, wrap_rt_datapad(&m2)),
        (1_020_000, wrap_rt_datapad(&enc_g1)),
    ] {
        let meta = state
            .analyzer
            .ingest_radiotap_packet(&pkt, ts)
            .map(|f| PacketFilterMeta::from_frame(&f));
        let len = pkt.len() as u32;
        state.push_raw_packet_in_memory((ts, pkt, len), meta);
    }

    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 0);
    state.wpa_psk_input = format!("{ssid}:{pass}");
    state.apply_wpa_psk();

    assert_eq!(state.analyzer.wpa_decryptor.handshakes_captured, 1);
    assert_eq!(state.analyzer.wpa_decryptor.active_key_count(), 1);
    assert_eq!(state.analyzer.wpa_decryptor.active_gtk_count(), 1);
}

#[test]
fn json_reports_sanitize_non_finite_floats() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();
    assert!(!state.snapshot.tree.channels.is_empty());
    state.snapshot.tree.channels[0].utilization_pct = f32::NAN;
    if state.snapshot.tree.channels.len() > 1 {
        state.snapshot.tree.channels[1].utilization_pct = f32::INFINITY;
    }
    let json = state.build_audit_report_json();
    assert!(!json.contains("NaN"));
    assert!(!json.contains(": inf"));
    assert!(!json.contains(": -inf"));
    assert!(json.contains("\"utilization_pct\": 0.00"));
}

#[test]
fn filter_debounce_and_ui_derivation_caches_reuse_results() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();
    let base_epoch = state.snapshot_epoch;

    state.filter_text = "band:5".into();
    state.mark_filter_edited();
    assert!(state.filter_dirty);
    assert!(state.filter_dirty_since.is_some());
    assert_eq!(state.snapshot_epoch, base_epoch);

    let ctx = egui::Context::default();
    state.flush_debounced_filter(&ctx);
    assert!(state.filter_dirty, "debounce must not flush immediately");

    // Backdating timestamp triggers flush on next frame
    state.filter_dirty_since = Some(Instant::now() - std::time::Duration::from_millis(200));
    state.flush_debounced_filter(&ctx);
    assert!(!state.filter_dirty);
    assert_eq!(state.snapshot_epoch, base_epoch + 1);

    let (st_cnt, cl_cnt) = {
        let (st, cl) = state.cached_matching_stations_and_clusters();
        (st.len(), cl.len())
    };
    assert!(st_cnt > 0);
    let _ = state.cached_alert_buckets();
    assert!(state.cached_alert_buckets.is_some());
    assert!(state.cached_station_clusters.is_some());
    assert_eq!(
        state
            .cached_station_clusters
            .as_ref()
            .expect("cache populated")
            .clusters
            .len(),
        cl_cnt
    );

    let rev0 = state.wpa_key_revision;
    state.wpa_psk_input = "Corp-Voice:radair2026".into();
    state.apply_wpa_psk();
    assert!(state.wpa_key_revision > rev0);
    assert!(state.cached_station_clusters.is_none());
    assert!(state.cached_alert_buckets.is_none());
}

#[test]
fn remote_label_strips_query_poll_respects_filter_debounce_and_pending_refresh() {
    use std::io::Write;
    use std::net::TcpListener;

    let ssh_label = super::worker::format_remote_source_label(
        "ssh://pi@10.0.0.5/wlan0?key=/home/pi/.ssh/secret_ed25519&reconnect=1",
        1,
    );
    assert_eq!(ssh_label, "Remote (ssh://pi@10.0.0.5/wlan0)");
    assert!(!ssh_label.contains("secret_ed25519") && !ssh_label.contains("?key="));
    assert_eq!(
        super::worker::format_remote_source_label("tcp://a:1; tcp://b:2", 2),
        "Multi-Sensor (2 streams)"
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    let sample_bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
    let pcap_payload = sample_bytes.clone();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept RadAir remote client");
        let _ = sock.write_all(&pcap_payload);
        let _ = sock.flush();
    });

    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.show_remote_modal = true;
    state.remote_sensor_input = format!("tcp://127.0.0.1:{port}?reconnect=0");
    state.start_remote_capture();
    assert!(state.is_live_capturing);
    assert!(!state.show_remote_modal);
    assert!(!state.source_label.contains("?reconnect"));

    let ctx = egui::Context::default();
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while state.is_live_capturing && Instant::now() < deadline {
        state.poll_worker(&ctx);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    state.shutdown_worker();
    let _ = server.join();

    // poll_worker preserves filter_dirty while idle and flushes pending_refresh once 120ms elapse.
    let (tx, rx) = crossbeam_channel::bounded(8);
    let sample_pkts =
        wifi_core::extract_raw_packets_from_bytes(&sample_bytes).expect("sample pkts");
    let (pkt_ts, pkt_data) = sample_pkts.into_iter().next().expect("at least one pkt");
    tx.send(CaptureEvent::Packet {
        ts_us: pkt_ts,
        original_len: pkt_data.len() as u32,
        data: pkt_data,
    })
    .unwrap();

    state.reset_capture_buffers();
    state.worker = Some(ActiveWorker {
        rx,
        stop_flag: None,
        join_handle: None,
        detach_join_on_drop: false,
        is_live: true,
        source_label: "test-debounce".into(),
        pending_recent_file: None,
        last_refresh: Instant::now(),
        pending_refresh: false,
        received_packets: VecDeque::new(),
        received_meta: VecDeque::new(),
        received_bytes: 0,
    });
    state.filter_text = "band:5".into();
    state.mark_filter_edited();
    let base_epoch = state.snapshot_epoch;

    state.poll_worker(&ctx);
    assert!(
        state.filter_dirty,
        "poll_worker must not bypass the 150ms filter debounce"
    );
    assert_eq!(state.snapshot_epoch, base_epoch);
    assert!(
        state
            .worker
            .as_ref()
            .expect("worker active")
            .pending_refresh,
        "throttled refresh must mark pending_refresh"
    );

    state.worker.as_mut().unwrap().last_refresh =
        Instant::now() - std::time::Duration::from_millis(200);
    state.poll_worker(&ctx);
    assert!(state.snapshot_epoch > base_epoch);
    assert!(
        !state
            .worker
            .as_ref()
            .expect("worker active")
            .pending_refresh
    );
    let _ = tx;
    state.shutdown_worker();
}

#[test]
fn decrypt_cache_tracks_absolute_index_and_clears_on_eviction() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    let bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
    let pkts = wifi_core::extract_raw_packets_from_bytes(&bytes).expect("sample pkts");
    assert!(pkts.len() >= 4);

    for (ts, data) in pkts.iter().take(3) {
        state.push_raw_packet_capped((*ts, data.clone(), data.len() as u32), None, 3);
    }
    let raw0 = state.raw_packets[0].1.clone();
    let _ = state.cached_decrypted_packet(0, &raw0);
    assert_eq!(
        state
            .cached_packet_decrypt
            .as_ref()
            .expect("decrypt cache populated")
            .abs_pkt_idx,
        0
    );

    // Triggering front eviction must clear stale decrypt cache and increment dropped_raw_packets.
    let (ts3, data3) = &pkts[3];
    state.push_raw_packet_capped((*ts3, data3.clone(), data3.len() as u32), None, 3);
    assert!(state.dropped_raw_packets >= 1);
    assert!(state.cached_packet_decrypt.is_none());

    let shifted_raw0 = state.raw_packets[0].1.clone();
    let _ = state.cached_decrypted_packet(0, &shifted_raw0);
    assert_eq!(
        state
            .cached_packet_decrypt
            .as_ref()
            .expect("decrypt cache repopulated")
            .abs_pkt_idx,
        state.dropped_raw_packets
    );
}

#[test]
fn audit_reports_anonymize_macs_in_filter_dsl_and_html() {
    let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
    state.load_sample_capture();
    state.filter_text = "bssid:AA:BB:CC:DD:EE:01".into();
    state.rebuild_snapshot();

    let opts = ReportExportOptions {
        cli_args: "analyze --sample".into(),
        anonymize_key: Some("testkey".into()),
        keep_oui: false,
        deterministic: true,
        include_csv_comments: true,
    };
    let json = state.build_audit_report_json_with_opts(&opts);
    let md = state.build_audit_report_markdown_with_opts(&opts);
    let html = state.build_audit_report_html_with_opts(&opts);
    for out in [&json, &md, &html] {
        assert!(!out.contains("AA:BB:CC:DD:EE:01"));
        assert!(!out.to_ascii_lowercase().contains("aa:bb:cc:dd:ee:01"));
    }
    assert!(json.contains("\"anonymized_macs\":true"));
}

#[test]
fn excluding_wids_uses_all_alerts_for_packet_and_vendor_rows() {
    let mut state = RadAirState::new();
    state.load_sample_capture();
    let excluded = state.snapshot.wids_bssids.clone();
    assert!(!excluded.is_empty());
    state.filter_text = "!wids:any".into();
    state.rebuild_snapshot();
    state.ensure_packet_indices();
    for &idx in &state.cached_packet_indices {
        assert!(
            !state
                .packet_meta_at(idx)
                .and_then(|m| m.bssid)
                .is_some_and(|b| excluded.contains(&b))
        );
    }
    assert!(
        state
            .matching_vendor_ie_records()
            .iter()
            .all(|r| !excluded.contains(&r.key.bssid))
    );
}
