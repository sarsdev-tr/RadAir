// SPDX-License-Identifier: GPL-3.0-or-later
//! Background capture workers, adapter enumeration, spill writer, and WPA2-PSK replay.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use crossbeam_channel::{Receiver, TryRecvError};
use wifi_capture::{
    ActionableCaptureError, CaptureEvent, CaptureProgress, enumerate_wireless_adapters, offline,
};
use wifi_core::{FcsFilterMode, parse_80211_frame};

use super::{
    MAX_PACKET_BYTES, MAX_RAW_BUFFER_BYTES, MAX_RAW_PACKETS, PacketFilterMeta, ProductState,
    RadAirState, SelectedEntity, SourceKind, TreemapDrillLevel, WORKER_CHANNEL_CAPACITY,
};

pub(crate) struct ActiveWorker {
    pub(crate) rx: Receiver<CaptureEvent>,
    pub(crate) stop_flag: Option<Arc<AtomicBool>>,
    pub(crate) join_handle: Option<JoinHandle<()>>,
    pub(crate) detach_join_on_drop: bool,
    pub(crate) is_live: bool,
    pub(crate) source_label: String,
    pub(crate) pending_recent_file: Option<PathBuf>,
    pub(crate) last_refresh: Instant,
    pub(crate) received_packets: VecDeque<(u64, Vec<u8>)>,
    pub(crate) received_meta: VecDeque<Option<PacketFilterMeta>>,
    pub(crate) received_bytes: usize,
}

impl ActiveWorker {
    pub(crate) fn push_offline_packet(
        &mut self,
        ts_us: u64,
        data: Vec<u8>,
        meta: Option<PacketFilterMeta>,
        max_packets: usize,
        max_bytes: usize,
    ) -> u64 {
        let mut evicted = 0u64;
        while !self.received_packets.is_empty()
            && (self.received_packets.len() >= max_packets
                || self.received_bytes.saturating_add(data.len()) > max_bytes)
        {
            if let Some((_, ev_data)) = self.received_packets.pop_front() {
                self.received_bytes = self.received_bytes.saturating_sub(ev_data.len());
            }
            self.received_meta.pop_front();
            evicted = evicted.saturating_add(1);
        }
        self.received_bytes = self.received_bytes.saturating_add(data.len());
        self.received_packets.push_back((ts_us, data));
        self.received_meta.push_back(meta);
        evicted
    }
}

impl Drop for ActiveWorker {
    fn drop(&mut self) {
        if let Some(ref flag) = self.stop_flag {
            flag.store(true, Ordering::Relaxed);
        }
        // Drop the live receiver channel first so a worker blocked in a bounded `send()` wakes up.
        let _ = std::mem::replace(&mut self.rx, crossbeam_channel::never());
        if let Some(handle) = self.join_handle.take() {
            if self.detach_join_on_drop {
                let _ = std::thread::Builder::new()
                    .name("radair-worker-reaper".into())
                    .spawn(move || {
                        let _ = handle.join();
                    });
            } else {
                let _ = handle.join();
            }
        }
    }
}

fn parse_tk_keyring_entry(raw: &str) -> Option<(wifi_core::MacAddr, wifi_core::MacAddr, Vec<u8>)> {
    let trimmed = raw.trim();
    let (mac_pair, hex_tk) = trimmed.rsplit_once(':')?;
    let bytes = wifi_core::crypto_wpa::parse_hex_bytes(hex_tk.trim())?;
    if bytes.len() != 16 && bytes.len() != 32 {
        return None;
    }
    for (idx, _) in mac_pair.match_indices(':') {
        let bssid_str = mac_pair[..idx].trim();
        let sta_str = mac_pair[idx + 1..].trim();
        if !(12..=17).contains(&bssid_str.len()) || !(12..=17).contains(&sta_str.len()) {
            continue;
        }
        if let (Ok(bssid), Ok(sta)) = (
            bssid_str.parse::<wifi_core::MacAddr>(),
            sta_str.parse::<wifi_core::MacAddr>(),
        ) {
            return Some((bssid, sta, bytes));
        }
    }
    None
}

fn apply_keyring_entry(
    decryptor: &mut wifi_core::crypto_wpa::Wpa2Decryptor,
    trimmed: &str,
) -> bool {
    if let Some(hex_pmk) = trimmed
        .strip_prefix("PMK:")
        .or_else(|| trimmed.strip_prefix("pmk:"))
    {
        return decryptor.add_pmk_hex("PMK", hex_pmk.trim());
    }
    if let Some(tk_spec) = trimmed
        .strip_prefix("TK:")
        .or_else(|| trimmed.strip_prefix("tk:"))
    {
        if let Some((bssid, sta, bytes)) = parse_tk_keyring_entry(tk_spec) {
            if bytes.len() == 16 {
                let mut tk = [0u8; 16];
                tk.copy_from_slice(&bytes);
                decryptor.register_tk(bssid, sta, tk);
                return true;
            } else if bytes.len() == 32 {
                let mut tk = [0u8; 32];
                tk.copy_from_slice(&bytes);
                decryptor.register_tk_256(bssid, sta, tk);
                return true;
            }
        }
        return false;
    }
    if let Some((ssid, pass)) = trimmed.split_once(':')
        && pass.len() >= 8
    {
        return decryptor.add_passphrase(ssid, pass);
    }
    false
}

impl RadAirState {
    /// Spawns a non-blocking background thread to enumerate WLAN interfaces so UI startup never stalls.
    pub fn refresh_adapters(&mut self) {
        let (tx, rx) = crossbeam_channel::bounded(1);
        std::thread::spawn(move || {
            let adapters = enumerate_wireless_adapters();
            let _ = tx.send(adapters);
        });
        self.adapter_rx = Some(rx);
    }

    fn reinit_analyzer_preserving_psk(&mut self, mode: FcsFilterMode) {
        self.analyzer = self.make_configured_analyzer(mode);
    }

    pub(crate) fn reset_capture_buffers(&mut self) {
        self.trace_epoch = self.trace_epoch.saturating_add(1);
        self.cancel_diff_worker();
        self.show_diff_modal = false;
        self.what_if_cache = None;
        self.diff_report = None;
        self.diff_target_label = None;
        self.diff_error = None;
        self.wpa_modal_error = None;
        self.last_file_metadata = None;
        self.status_notice = None;
        self.dropped_raw_packets = 0;
        self.spilled_raw_packets = 0;
        self.spill_failed = false;
        self.spill_writer = None;
        if let Some(mut w) = self.ring_writer.take() {
            let _ = w.flush();
        }
        self.ring_recorded_packets = 0;
        self.ring_record_failed = false;
        if let Some(old_path) = self.spill_file_path.take() {
            let _ = std::fs::remove_file(old_path);
        }
        self.raw_buffer_bytes = 0;
        self.reinit_analyzer_preserving_psk(self.fcs_mode);
        self.raw_packets.clear();
        self.raw_packet_meta.clear();
        self.cached_packet_indices.clear();
        self.selected_packet_idx = None;
        self.time_range_start_us = None;
        self.time_range_end_us = None;
        self.drill_level = TreemapDrillLevel::AllChannels;
        self.selected = SelectedEntity::None;
    }

    /// Initializes the rotating `.pcapng` ring writer if `ring_record_enabled` is active.
    pub(crate) fn arm_ring_writer_if_enabled(&mut self) {
        if !self.ring_record_enabled {
            return;
        }
        self.ring_record_failed = false;
        self.ring_last_flush = Instant::now();
        let _ = std::fs::create_dir_all(&self.ring_record_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &self.ring_record_dir,
                std::fs::Permissions::from_mode(0o700),
            );
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        self.ring_writer = Some(offline::PcapNgRingWriter::new(
            self.ring_record_dir.clone(),
            format!("radair_ring_{}_{nanos}", std::process::id()),
            50 * 1024 * 1024,
            10,
        ));
    }

    fn flush_capture_writers(&mut self) {
        if let Some(ref mut w) = self.spill_writer {
            let _ = w.flush();
        }
        if let Some(ref mut w) = self.ring_writer {
            let _ = w.flush();
        }
    }

    pub fn set_fcs_mode(&mut self, mode: FcsFilterMode) {
        if self.fcs_mode == mode {
            return;
        }
        self.fcs_mode = mode;
        let packets = std::mem::take(&mut self.raw_packets);
        let (dwells, pending_dwell) = self.analyzer.take_dwell_state();
        self.reinit_analyzer_preserving_psk(mode);
        self.analyzer.restore_dwell_state(dwells, pending_dwell);
        self.raw_packet_meta.clear();
        self.raw_packet_meta.reserve(packets.len());
        for (ts_us, data) in &packets {
            let meta = self
                .analyzer
                .ingest_radiotap_packet(data, *ts_us)
                .map(|f| PacketFilterMeta::from_frame(&f));
            self.raw_packet_meta.push_back(meta);
        }
        self.raw_packets = packets;
        if self.dropped_raw_packets > 0 {
            self.status_notice = Some(format!(
                "Note: {} oldest packets evicted above buffer cap; FCS totals reflect retained buffer.",
                self.dropped_raw_packets
            ));
        }
        self.rebuild_snapshot();
    }

    pub fn load_sample_capture(&mut self) {
        self.shutdown_worker_async();
        self.reset_capture_buffers();
        let bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
        self.last_file_metadata = Some(offline::CaptureFileMetadata {
            file_bytes: bytes.len() as u64,
            file_sha256: wifi_core::sha256_hex_bytes(&bytes),
            ..Default::default()
        });
        match wifi_core::extract_raw_packets_from_bytes(&bytes) {
            Ok(raw) => {
                let n = raw.len();
                self.raw_packet_meta.reserve(n);
                for (ts_us, mut data) in raw {
                    if data.len() > MAX_PACKET_BYTES {
                        data.truncate(MAX_PACKET_BYTES);
                        data.shrink_to_fit();
                    }
                    let meta = self
                        .analyzer
                        .ingest_radiotap_packet(&data, ts_us)
                        .map(|f| PacketFilterMeta::from_frame(&f));
                    self.raw_buffer_bytes = self.raw_buffer_bytes.saturating_add(data.len());
                    self.raw_packets.push_back((ts_us, data));
                    self.raw_packet_meta.push_back(meta);
                }
                self.source_kind = SourceKind::Sample(n);
                self.refresh_source_label();
                self.selected_packet_idx = if self.raw_packets.is_empty() {
                    None
                } else {
                    Some(0)
                };
                self.product_state = ProductState::Active;
                self.rebuild_snapshot();
            }
            Err(e) => {
                self.source_kind = SourceKind::Empty;
                self.refresh_source_label();
                self.rebuild_snapshot();
                self.product_state = ProductState::Error(ActionableCaptureError {
                    what_happened: "Failed to load sample trace.".into(),
                    why_it_happened: e.to_string(),
                    what_to_do_next: "Open a .pcap or .pcapng trace from disk.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
        }
    }

    pub fn start_loading_file(&mut self, path: PathBuf) {
        self.shutdown_worker_async();
        self.reset_capture_buffers();
        let dwell_path = offline::dwell_sidecar_path(&path);
        if dwell_path.is_file()
            && let Ok(segs) = offline::read_dwell_csv(&dwell_path)
        {
            self.analyzer.set_dwell_segments(segs);
        }
        self.rebuild_snapshot();

        let file_name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());

        let (tx, rx) = crossbeam_channel::bounded(WORKER_CHANNEL_CAPACITY);
        self.source_kind = SourceKind::File(file_name.clone(), None);
        self.refresh_source_label();
        self.product_state = ProductState::Loading(CaptureProgress::default());

        let path_bg = path.clone();
        let join_handle = std::thread::spawn(move || {
            if let Err(err) = offline::stream_capture_file(&path_bg, &tx) {
                let _ = tx.send(CaptureEvent::Error(err));
            }
        });

        self.worker = Some(ActiveWorker {
            rx,
            stop_flag: None,
            join_handle: Some(join_handle),
            detach_join_on_drop: false,
            is_live: false,
            source_label: file_name,
            pending_recent_file: Some(path),
            last_refresh: Instant::now(),
            received_packets: VecDeque::new(),
            received_meta: VecDeque::new(),
            received_bytes: 0,
        });
    }

    pub fn start_live_capture(&mut self) {
        let Some(adapter) = self.adapters.get(self.selected_adapter_idx).cloned() else {
            self.product_state = ProductState::Error(ActionableCaptureError {
                what_happened: "No wireless adapter selected or detected.".into(),
                why_it_happened:
                    "No active IEEE 802.11 wireless interface was enumerated on this host.".into(),
                what_to_do_next:
                    "Connect your Wi-Fi adapter and press Refresh, or open an offline .pcapng trace."
                        .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
            return;
        };

        if !adapter.monitor_supported {
            self.product_state = ProductState::Error(ActionableCaptureError {
                what_happened: format!("Live Monitor capture is unavailable on {}.", adapter.name),
                why_it_happened: adapter.status_note,
                what_to_do_next:
                    "Select a Monitor-capable adapter or open an offline .pcap / .pcapng trace."
                        .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
            return;
        }

        self.shutdown_worker_async();
        self.reset_capture_buffers();
        self.arm_ring_writer_if_enabled();
        self.rebuild_snapshot();

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let (tx, rx) = crossbeam_channel::bounded(WORKER_CHANNEL_CAPACITY);
        let guid = adapter.id_guid.clone();
        let dev = adapter.npf_device_name.clone();
        let plan = self.live_channel_plan;

        self.is_live_capturing = true;
        self.is_stopping_live = false;
        self.source_kind = SourceKind::Live(adapter.name, None);
        self.refresh_source_label();
        self.product_state = ProductState::Active;

        let join_handle = std::thread::spawn(move || {
            wifi_capture::live::run_live_capture_loop_with_channel(
                &guid,
                &dev,
                plan,
                &stop_clone,
                &tx,
            );
        });

        self.worker = Some(ActiveWorker {
            rx,
            stop_flag: Some(stop_flag),
            join_handle: Some(join_handle),
            detach_join_on_drop: false,
            is_live: true,
            source_label: self.source_label.clone(),
            pending_recent_file: None,
            last_refresh: Instant::now(),
            received_packets: VecDeque::new(),
            received_meta: VecDeque::new(),
            received_bytes: 0,
        });
    }

    /// Starts streaming live Radiotap frames from one or more semicolon/newline-separated
    /// Remote 802.11 Sensors (`ssh://`, `tcp://`, `fifo://`).
    pub fn start_remote_capture(&mut self) {
        let spec_str = self.remote_sensor_input.trim().to_owned();
        let parsed_specs = match wifi_capture::remote::parse_multi_sensor_specs(&spec_str) {
            Ok(s) => s,
            Err(err) => {
                self.product_state = ProductState::Error(err);
                self.show_remote_modal = false;
                return;
            }
        };

        self.config.record_remote_sensor(&spec_str);
        self.config.save_default_best_effort();
        self.shutdown_worker_async();
        self.reset_capture_buffers();
        self.arm_ring_writer_if_enabled();
        self.show_remote_modal = false;
        self.rebuild_snapshot();

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let (tx, rx) = crossbeam_channel::bounded(WORKER_CHANNEL_CAPACITY);

        self.is_live_capturing = true;
        self.is_stopping_live = false;
        let label = if parsed_specs.len() > 1 {
            format!("Multi-Sensor ({} streams)", parsed_specs.len())
        } else {
            format!("Remote ({spec_str})")
        };
        self.source_kind = SourceKind::Live(label, None);
        self.refresh_source_label();
        self.product_state = ProductState::Active;

        let join_handle = std::thread::spawn(move || {
            wifi_capture::remote::run_multi_remote_sensor_capture(&parsed_specs, &stop_clone, &tx);
        });

        self.worker = Some(ActiveWorker {
            rx,
            stop_flag: Some(stop_flag),
            join_handle: Some(join_handle),
            detach_join_on_drop: false,
            is_live: true,
            source_label: self.source_label.clone(),
            pending_recent_file: None,
            last_refresh: Instant::now(),
            received_packets: VecDeque::new(),
            received_meta: VecDeque::new(),
            received_bytes: 0,
        });
    }

    pub fn stop_live_capture(&mut self) {
        if let Some(ref worker) = self.worker
            && let Some(ref flag) = worker.stop_flag
        {
            flag.store(true, Ordering::Relaxed);
            if self.is_live_capturing {
                self.is_stopping_live = true;
            }
        } else {
            self.is_live_capturing = false;
            self.is_stopping_live = false;
        }
    }

    /// Stops any active capture/file worker and joins its thread cleanly (e.g. on exit or live start).
    pub fn shutdown_worker(&mut self) {
        self.stop_live_capture();
        self.worker = None;
        if let Some(reaper) = self.pending_live_reaper.take() {
            let _ = reaper.join();
        }
        self.flush_capture_writers();
        self.is_live_capturing = false;
        self.is_stopping_live = false;
    }

    /// Signals any active worker to stop and detaches thread join to avoid stalling the UI thread
    /// during file open / sample switching.
    pub fn shutdown_worker_async(&mut self) {
        self.stop_live_capture();
        let mut live_join: Option<JoinHandle<()>> = None;
        let mut detached_rx = None;
        if let Some(mut worker) = self.worker.take() {
            if worker.is_live {
                live_join = worker.join_handle.take();
                detached_rx = Some(std::mem::replace(
                    &mut worker.rx,
                    crossbeam_channel::never(),
                ));
            } else {
                worker.detach_join_on_drop = true;
            }
        }
        if let Some(handle) = live_join {
            if let Some(prev) = self.pending_live_reaper.take() {
                let _ = prev.join();
            }
            drop(detached_rx);
            self.pending_live_reaper = std::thread::Builder::new()
                .name("radair-worker-reaper".into())
                .spawn(move || {
                    let _ = handle.join();
                })
                .ok();
        }
        self.flush_capture_writers();
        self.is_live_capturing = false;
        self.is_stopping_live = false;
    }

    /// Appends one packet into `raw_packets`, keeping memory within `MAX_RAW_PACKETS` and
    /// `MAX_RAW_BUFFER_BYTES` without spilling evicted packets to disk.
    pub(crate) fn push_raw_packet_in_memory(
        &mut self,
        ts_us: u64,
        data: Vec<u8>,
        meta: Option<PacketFilterMeta>,
    ) {
        self.push_raw_packet_inner(ts_us, data, meta, MAX_RAW_PACKETS, false);
    }

    /// Appends one packet into `raw_packets`, streaming oldest evicted frames into a rolling
    /// `.pcapng` spill file when `cap` (`MAX_RAW_PACKETS`) or `MAX_RAW_BUFFER_BYTES` is reached.
    pub fn push_raw_packet_with_spill_at(
        &mut self,
        ts_us: u64,
        data: Vec<u8>,
        meta: Option<PacketFilterMeta>,
        cap: usize,
    ) {
        self.push_raw_packet_inner(ts_us, data, meta, cap, true);
    }

    fn push_raw_packet_inner(
        &mut self,
        ts_us: u64,
        mut data: Vec<u8>,
        meta: Option<PacketFilterMeta>,
        cap: usize,
        allow_spill: bool,
    ) {
        const MAX_SPILL_BYTES: u64 = 512 * 1024 * 1024;
        let cap = cap.max(1);
        if data.len() > MAX_PACKET_BYTES {
            data.truncate(MAX_PACKET_BYTES);
            data.shrink_to_fit();
        }
        while !self.raw_packets.is_empty()
            && (self.raw_packets.len() >= cap
                || self.raw_buffer_bytes.saturating_add(data.len()) > MAX_RAW_BUFFER_BYTES)
        {
            let Some((ev_ts, ev_data)) = self.raw_packets.pop_front() else {
                break;
            };
            self.selected_packet_idx = match self.selected_packet_idx {
                Some(0) => None,
                Some(idx) => Some(idx - 1),
                None => None,
            };
            self.raw_buffer_bytes = self.raw_buffer_bytes.saturating_sub(ev_data.len());
            self.raw_packet_meta.pop_front();
            self.dropped_raw_packets = self.dropped_raw_packets.saturating_add(1);
            if allow_spill && !self.spill_failed && self.spill_writer.is_none() {
                let path = self.spill_file_path.get_or_insert_with(|| {
                    let nanos = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    std::env::temp_dir().join(format!(
                        "radair_spill_{}_{nanos}.pcapng",
                        std::process::id()
                    ))
                });
                match offline::PcapNgSpillWriter::create(path) {
                    Ok(writer) => self.spill_writer = Some(writer),
                    Err(err) => {
                        self.spill_failed = true;
                        let _ = self.spill_file_path.take();
                        if self.status_notice.is_none() {
                            self.status_notice =
                                Some(format!("Spill file disabled: {}", err.what_happened));
                        }
                    }
                }
            }
            if !self.spill_failed
                && let Some(ref mut writer) = self.spill_writer
            {
                if writer.bytes_written() >= MAX_SPILL_BYTES {
                    let _ = writer.flush();
                    self.spill_writer = None;
                    self.spill_failed = true;
                    self.status_notice = Some(
                        "Spill file reached 512 MiB cap; further evicted packets remain in analytics only."
                            .into(),
                    );
                } else {
                    match writer.append_packet(ev_ts, &ev_data) {
                        Ok(()) => {
                            self.spilled_raw_packets = self.spilled_raw_packets.saturating_add(1);
                        }
                        Err(err) => {
                            self.spill_writer = None;
                            self.spill_failed = true;
                            if self.status_notice.is_none() {
                                self.status_notice =
                                    Some(format!("Spill write stopped: {}", err.what_happened));
                            }
                        }
                    }
                }
            }
        }
        self.raw_buffer_bytes = self.raw_buffer_bytes.saturating_add(data.len());
        self.raw_packets.push_back((ts_us, data));
        self.raw_packet_meta.push_back(meta);
    }

    /// Stages WPA2/WPA3 PSK/PMK/TK entries onto the active analyzer before packet streaming.
    pub fn stage_wpa_keyring_from_str(&mut self, raw_cfg: &str) -> usize {
        let mut staged = wifi_core::crypto_wpa::Wpa2Decryptor::default();
        let mut loaded_entries = 0usize;
        for entry in raw_cfg.split([';', '\n']) {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if apply_keyring_entry(&mut staged, trimmed) {
                loaded_entries += 1;
            }
        }
        if loaded_entries > 0 {
            self.analyzer.wpa_decryptor = staged;
            self.wpa_modal_error = None;
        }
        loaded_entries
    }

    /// Parses one or more semicolon/newline-separated entries in `self.wpa_psk_input`
    /// (`SSID:passphrase`, `PMK:<64-hex>`, or `TK:<BSSID>:<STA>:<32-or-64-hex>`) and replays
    /// buffered EAPOL handshakes to derive active CCMP/GCMP session keys.
    pub fn apply_wpa_psk(&mut self) {
        let raw_cfg = self.wpa_psk_input.trim().to_owned();
        if raw_cfg.is_empty() {
            self.wpa_modal_error = None;
            self.analyzer.wpa_decryptor.clear_keys();
            self.rebuild_snapshot();
            self.status_notice = Some("WPA2/WPA3 decryption keys cleared.".into());
            return;
        }
        let loaded_entries = self.stage_wpa_keyring_from_str(&raw_cfg);
        if loaded_entries == 0 {
            let msg = String::from(
                "No valid key entry parsed. Expected 'SSID:passphrase' (8+ chars), 'PMK:<64-hex>', or 'TK:<BSSID>:<STA>:<32-or-64-hex>'.",
            );
            self.wpa_modal_error = Some(msg.clone());
            self.status_notice = Some(msg);
            return;
        }
        for (ts_us, pkt_bytes) in &self.raw_packets {
            if let Ok(frame) = parse_80211_frame(pkt_bytes, *ts_us, None) {
                self.analyzer
                    .observe_eapol_from_raw_frame(pkt_bytes, &frame);
            }
        }
        self.rebuild_snapshot();
        self.status_notice = Some(format!(
            "Decryption keyring applied ({loaded_entries} entry/entries): {} handshake(s), {} TK(s), {} GTK(s).",
            self.analyzer.wpa_decryptor.handshakes_captured,
            self.analyzer.wpa_decryptor.active_key_count(),
            self.analyzer.wpa_decryptor.active_gtk_count()
        ));
    }

    /// Drains pending background capture events without blocking the 60 FPS UI loop.
    pub fn poll_worker(&mut self, ctx: &egui::Context) {
        if let Some(ref rx) = self.adapter_rx {
            match rx.try_recv() {
                Ok(adapters) => {
                    let prev_guid = self
                        .adapters
                        .get(self.selected_adapter_idx)
                        .map(|a| a.id_guid.clone());
                    let preserved = prev_guid
                        .as_deref()
                        .and_then(|g| adapters.iter().position(|a| a.id_guid == g));
                    #[cfg(target_os = "linux")]
                    let default_idx = 0usize;
                    #[cfg(not(target_os = "linux"))]
                    let default_idx = adapters
                        .iter()
                        .position(|a| {
                            a.description.contains("802.11ac") || a.description.contains("MediaTek")
                        })
                        .unwrap_or(0);
                    self.selected_adapter_idx = preserved.unwrap_or(default_idx);
                    self.adapters = adapters;
                    self.adapter_rx = None;
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(200));
                }
                Err(TryRecvError::Disconnected) => {
                    self.adapter_rx = None;
                }
            }
        }

        if let Some(ref rx) = self.diff_rx {
            match rx.try_recv() {
                Ok(Ok((label, report))) => {
                    self.diff_target_label = Some(label);
                    self.diff_report = Some(report);
                    self.diff_error = None;
                    self.diff_in_progress = false;
                    self.diff_rx = None;
                    self.diff_stop_flag = None;
                }
                Ok(Err(err)) => {
                    self.diff_report = None;
                    self.diff_error = Some(err);
                    self.diff_in_progress = false;
                    self.diff_rx = None;
                    self.diff_stop_flag = None;
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(50));
                }
                Err(TryRecvError::Disconnected) => {
                    self.diff_in_progress = false;
                    self.diff_rx = None;
                    self.diff_stop_flag = None;
                }
            }
        }

        let mut finished = false;
        let mut dirty = false;
        let mut new_error: Option<ActionableCaptureError> = None;
        let mut live_incoming: Vec<(u64, Vec<u8>, Option<PacketFilterMeta>)> = Vec::new();
        let mut completed_recent_file: Option<PathBuf> = None;

        if let Some(ref mut w) = self.worker {
            // Drain up to 1500 events per frame to stay responsive
            for _ in 0..1500 {
                match w.rx.try_recv() {
                    Ok(CaptureEvent::Progress(prog)) => {
                        if !w.is_live {
                            self.product_state = ProductState::Loading(prog);
                        }
                    }
                    Ok(CaptureEvent::Packet { ts_us, mut data }) => {
                        if data.len() > MAX_PACKET_BYTES {
                            data.truncate(MAX_PACKET_BYTES);
                            data.shrink_to_fit();
                        }
                        let meta = self
                            .analyzer
                            .ingest_radiotap_packet(&data, ts_us)
                            .map(|f| PacketFilterMeta::from_frame(&f));
                        if w.is_live {
                            live_incoming.push((ts_us, data, meta));
                            dirty = true;
                        } else {
                            let evicted = w.push_offline_packet(
                                ts_us,
                                data,
                                meta,
                                MAX_RAW_PACKETS,
                                MAX_RAW_BUFFER_BYTES,
                            );
                            self.dropped_raw_packets =
                                self.dropped_raw_packets.saturating_add(evicted);
                        }
                    }
                    Ok(CaptureEvent::ChannelSwitch {
                        ts_us,
                        channel,
                        width_mhz,
                        ok,
                    }) => {
                        self.analyzer
                            .record_channel_switch(ts_us, channel, width_mhz, ok);
                    }
                    Ok(CaptureEvent::FileMetadata(meta)) => {
                        self.last_file_metadata = Some(meta);
                    }
                    Ok(CaptureEvent::Completed { total_packets, .. }) => {
                        if w.is_live
                            && let Some(last_ts) = self.analyzer.store.last_ts_us
                        {
                            self.analyzer.finish_pending_dwell(last_ts);
                        }
                        self.source_kind = match &self.source_kind {
                            SourceKind::Live(name, _) => {
                                SourceKind::Live(name.clone(), Some(total_packets))
                            }
                            SourceKind::File(name, _) => {
                                SourceKind::File(name.clone(), Some(total_packets))
                            }
                            _ => SourceKind::File(w.source_label.clone(), Some(total_packets)),
                        };
                        if !w.is_live {
                            self.raw_packets = std::mem::take(&mut w.received_packets);
                            self.raw_packet_meta = std::mem::take(&mut w.received_meta);
                            self.raw_buffer_bytes =
                                self.raw_packets.iter().map(|(_, d)| d.len()).sum();
                        }
                        self.is_live_capturing = false;
                        self.is_stopping_live = false;
                        if total_packets > 0 {
                            completed_recent_file = w.pending_recent_file.take();
                            self.product_state = ProductState::Active;
                        } else {
                            self.product_state = ProductState::Empty;
                        }
                        dirty = true;
                        finished = true;
                        break;
                    }
                    Ok(CaptureEvent::Error(err)) => {
                        if !w.is_live && !w.received_packets.is_empty() {
                            self.raw_packets = std::mem::take(&mut w.received_packets);
                            self.raw_packet_meta = std::mem::take(&mut w.received_meta);
                            self.raw_buffer_bytes =
                                self.raw_packets.iter().map(|(_, d)| d.len()).sum();
                            dirty = true;
                        }
                        self.is_live_capturing = false;
                        self.is_stopping_live = false;
                        new_error = Some(err);
                        finished = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if !w.is_live && !w.received_packets.is_empty() {
                            self.raw_packets = std::mem::take(&mut w.received_packets);
                            self.raw_packet_meta = std::mem::take(&mut w.received_meta);
                            self.raw_buffer_bytes =
                                self.raw_packets.iter().map(|(_, d)| d.len()).sum();
                            dirty = true;
                        }
                        self.is_live_capturing = false;
                        self.is_stopping_live = false;
                        finished = true;
                        break;
                    }
                }
            }

            if dirty && !finished {
                if w.last_refresh.elapsed().as_millis() >= 120 {
                    w.last_refresh = Instant::now();
                } else {
                    dirty = false;
                }
            }
        }

        let mut ring_wrote_any = false;
        for (ts_us, data, meta) in live_incoming {
            if !self.ring_record_failed
                && let Some(ref mut ring) = self.ring_writer
            {
                match ring.append_packet(ts_us, &data) {
                    Ok(()) => {
                        self.ring_recorded_packets = self.ring_recorded_packets.saturating_add(1);
                        ring_wrote_any = true;
                    }
                    Err(err) => {
                        self.ring_writer = None;
                        self.ring_record_failed = true;
                        self.status_notice = Some(format!(
                            "Ring recorder disabled after write error: {}",
                            err.what_happened
                        ));
                    }
                }
            }
            self.push_raw_packet_with_spill_at(ts_us, data, meta, MAX_RAW_PACKETS);
        }
        if ring_wrote_any
            && self.ring_last_flush.elapsed() >= std::time::Duration::from_secs(2)
            && let Some(ref mut ring) = self.ring_writer
        {
            if let Err(err) = ring.flush() {
                self.ring_writer = None;
                self.ring_record_failed = true;
                self.status_notice = Some(format!(
                    "Ring recorder disabled after flush error: {}",
                    err.what_happened
                ));
            }
            self.ring_last_flush = Instant::now();
        }

        if let Some(recent_path) = completed_recent_file {
            self.config
                .record_recent_file(&recent_path.display().to_string());
            self.config.save_default_best_effort();
        }

        if let Some(err) = new_error {
            // Keep previously loaded data intact if any (Synsation Part 07: Help recover without wiping)
            self.product_state = ProductState::Error(err);
        }

        if finished {
            let was_live = self.worker.as_ref().is_some_and(|w| w.is_live);
            self.worker = None;
            self.flush_capture_writers();
            self.refresh_source_label();
            if was_live {
                self.refresh_adapters();
            }
        }

        if dirty || self.filter_dirty {
            self.rebuild_snapshot();
        }

        let has_backlog = self.worker.as_ref().is_some_and(|w| !w.rx.is_empty());
        if has_backlog {
            ctx.request_repaint();
        } else if self.worker.is_some() || self.diff_in_progress {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
    }
}
