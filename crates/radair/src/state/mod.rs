// SPDX-License-Identifier: GPL-3.0-or-later
//! Application state machine, time-slice cache, What-If simulation cache, and keyboard shortcuts.

mod filtering;
mod reports;
mod worker;

#[cfg(test)]
pub(crate) use filtering::build_network_rows;
pub(crate) use filtering::{NetworkRow, resolve_bssid_row};
pub use reports::ReportExportOptions;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::Receiver;
use wifi_capture::{
    ActionableCaptureError, CaptureProgress, LiveChannelPlan, WirelessAdapter, offline,
};
use wifi_core::{
    AnalysisSnapshot, BUCKET_DURATION_US, Band, CaptureAnalyzer, FcsFilterMode, FilterQuery,
    FingerprintCluster, MacAddr, Observation, ObservationEngine, ObservationSeverity,
    PhysicalApKey, RfPolicyProfile, StationProfile, VendorIeKey, WhatIfConfig, WhatIfResult,
    bootstrap_what_if_interval_for_tree, simulate_what_if,
};

use crate::config::RadAirConfig;
#[cfg(test)]
use wifi_core::{escape_csv_cell, provenance::sanitize_md_inline};
use worker::ActiveWorker;

pub const WORKER_CHANNEL_CAPACITY: usize = 4_096;
pub type BufferedPacket = (u64, Vec<u8>, u32);

pub const MAX_RAW_PACKETS: usize = 250_000;
pub const MAX_PACKET_BYTES: usize = 65_535;
pub const MAX_RAW_BUFFER_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkSortColumn {
    Status,
    Ssid,
    Bssid,
    Channel,
    Phy,
    Rssi,
    Security,
    Airtime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Treemap,
    Networks,
    VendorIeDetective,
    Packets,
    Spectrum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreemapColorMode {
    HealthStatus,
    Band,
    FrameType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreemapDrillLevel {
    AllChannels,
    Channel(Band, u8),
    PhysicalAp(Band, u8, PhysicalApKey),
    Bssid(MacAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworksSubView {
    GroupedAp,
    FlatBssid,
    StationsProbes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectedEntity {
    None,
    Channel(Band, u8),
    Bssid(MacAddr),
    Client { bssid: MacAddr, client: MacAddr },
    ProbeStation(MacAddr),
    VendorIe(VendorIeKey),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorTab {
    OverviewHealth,
    AirtimePhy,
    IeHex,
}

#[derive(Debug, Clone)]
pub enum SourceKind {
    Empty,
    Sample(usize),
    File(String, Option<u64>),
    Live(String, Option<u64>),
}

#[derive(Debug, Clone)]
pub enum ProductState {
    Empty,
    Loading(CaptureProgress),
    Active,
    Error(ActionableCaptureError),
}

#[derive(Debug, Clone, Copy)]
pub struct PacketFilterMeta {
    pub bssid: Option<MacAddr>,
    pub station_mac: Option<MacAddr>,
    pub band: Band,
    pub channel: u8,
    pub kind: wifi_core::FrameKind,
    pub subtype: wifi_core::FrameSubtype,
    pub rssi_dbm: Option<i8>,
    pub protected: bool,
    pub bad_fcs: bool,
    pub airtime_total_us: u64,
    pub is_ampdu_subframe: bool,
    pub ampdu_ref: Option<u32>,
}

impl PacketFilterMeta {
    pub(crate) fn from_frame(f: &wifi_core::ParsedFrame) -> Self {
        Self {
            bssid: f.bssid,
            station_mac: f.station_mac,
            band: f.band,
            channel: f.channel,
            kind: f.kind,
            subtype: f.subtype,
            rssi_dbm: f.rssi_dbm,
            protected: f.protected,
            bad_fcs: f.bad_fcs,
            airtime_total_us: f.airtime.total_us,
            is_ampdu_subframe: f.airtime.is_ampdu_subframe,
            ampdu_ref: f.ampdu_ref,
        }
    }
}

pub(crate) const FILTER_DEBOUNCE_DURATION: Duration = Duration::from_millis(135);

#[derive(Debug, Clone)]
pub(crate) struct PacketDecryptCache {
    pub trace_epoch: u64,
    pub abs_pkt_idx: u64,
    pub key_revision: u64,
    pub fcs_mode: FcsFilterMode,
    pub result: Option<(Vec<u8>, String, &'static str)>,
}

#[derive(Debug, Clone)]
pub(crate) struct StationClusterCache {
    pub snapshot_epoch: u64,
    pub filter_text: String,
    pub stations: Vec<StationProfile>,
    pub clusters: Vec<FingerprintCluster>,
}

#[derive(Debug, Clone)]
pub(crate) struct AlertBucketCache {
    pub snapshot_epoch: u64,
    pub policy_profile: RfPolicyProfile,
    pub buckets: BTreeMap<u64, ObservationSeverity>,
}

#[derive(Debug, Clone)]
pub(crate) struct VendorIeKeysCache {
    pub snapshot_epoch: u64,
    pub keys: Vec<VendorIeKey>,
    pub mutating_count: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct NetworkRowsCache {
    pub snapshot_epoch: u64,
    pub grouped: bool,
    pub sort_column: NetworkSortColumn,
    pub sort_descending: bool,
    pub rows: Vec<NetworkRow>,
    pub critical_bssids: std::collections::BTreeSet<wifi_core::MacAddr>,
}

/// Cached output of `simulate_what_if` + re-evaluated observations so 60 FPS UI repaints
/// avoid cloning `NodeTree` unless the snapshot or simulation parameters actually change.
#[derive(Debug, Clone)]
pub struct WhatIfCacheEntry {
    pub snapshot_epoch: u64,
    pub config: WhatIfConfig,
    pub result: WhatIfResult,
    pub observations: Option<Vec<Observation>>,
}

#[inline]
fn what_if_configs_equal(a: &WhatIfConfig, b: &WhatIfConfig) -> bool {
    a.disable_11b_rates == b.disable_11b_rates
        && a.beacon_interval_multiplier == b.beacon_interval_multiplier
        && a.retry_cap_pct.map(f32::to_bits) == b.retry_cap_pct.map(f32::to_bits)
}

/// Root UI state for `RadAir`.
pub struct RadAirState {
    pub config: RadAirConfig,
    pub analyzer: CaptureAnalyzer,
    pub snapshot: AnalysisSnapshot,
    pub unexplained: wifi_core::UnexplainedOccupancyReport,
    pub snapshot_epoch: u64,
    pub product_state: ProductState,

    pub adapters: Vec<WirelessAdapter>,
    pub selected_adapter_idx: usize,
    pub live_channel_plan: LiveChannelPlan,
    pub custom_channel_input: String,
    pub fcs_mode: FcsFilterMode,
    pub source_label: String,
    pub(crate) source_kind: SourceKind,
    pub(crate) source_path: Option<PathBuf>,
    diff_target_path: Option<PathBuf>,
    pub last_file_metadata: Option<offline::CaptureFileMetadata>,
    pub is_live_capturing: bool,
    pub is_stopping_live: bool,
    pub status_notice: Option<String>,
    pub(crate) status_notice_last_text: Option<String>,
    pub(crate) status_notice_set_at: Option<Instant>,
    pub show_filter_help: bool,
    pub show_about_modal: bool,
    pub show_wpa_modal: bool,
    pub wpa_psk_input: String,
    pub wpa_modal_error: Option<String>,
    pub show_remote_modal: bool,
    pub remote_sensor_input: String,
    pub show_diff_modal: bool,
    pub diff_target_label: Option<String>,
    pub diff_report: Option<wifi_core::TraceDiffReport>,
    pub diff_error: Option<String>,
    pub diff_in_progress: bool,
    pub(crate) diff_rx: Option<Receiver<Result<(String, wifi_core::TraceDiffReport), String>>>,
    pub(crate) diff_stop_flag: Option<Arc<AtomicBool>>,

    pub view_mode: ViewMode,
    pub spectrum_band: Band,
    pub treemap_color: TreemapColorMode,
    pub drill_level: TreemapDrillLevel,
    pub selected: SelectedEntity,
    pub inspector_tab: InspectorTab,
    pub networks_subview: NetworksSubView,
    pub what_if_enabled: bool,
    pub what_if_config: WhatIfConfig,
    pub(crate) what_if_cache: Option<WhatIfCacheEntry>,
    pub what_if_recompute_count: u64,
    pub sort_column: NetworkSortColumn,
    pub sort_descending: bool,
    pub selected_packet_idx: Option<usize>,
    packet_indices_current: bool,
    pub cached_packet_indices: Vec<usize>,

    pub filter_text: String,
    pub filter_dirty: bool,
    pub filter_dirty_since: Option<Instant>,
    pub filter_invalid_tokens: Vec<String>,
    pub recent_filters: Vec<String>,
    pub focus_filter_next_frame: bool,
    pub(crate) esc_suppressed_by_focus: bool,
    pub wpa_key_revision: u64,
    pub(crate) cached_station_clusters: Option<StationClusterCache>,
    pub(crate) cached_alert_buckets: Option<AlertBucketCache>,
    pub(crate) cached_packet_decrypt: Option<PacketDecryptCache>,
    pub(crate) cached_vendor_ie_keys: Option<VendorIeKeysCache>,
    pub(crate) cached_network_rows: Option<NetworkRowsCache>,
    pub time_range_start_us: Option<u64>,
    pub time_range_end_us: Option<u64>,
    pub raw_packets: VecDeque<BufferedPacket>,
    pub(crate) raw_packet_meta: VecDeque<Option<PacketFilterMeta>>,
    pub(crate) raw_buffer_bytes: usize,
    pub trace_epoch: u64,
    pub(crate) last_auto_band_trace_epoch: u64,
    pub dropped_raw_packets: u64,
    pub ring_record_enabled: bool,
    pub ring_record_dir: PathBuf,
    pub ring_recorded_packets: u64,
    pub(crate) ring_writer: Option<offline::PcapNgRingWriter>,
    pub(crate) ring_record_failed: bool,
    pub(crate) ring_last_flush: Instant,
    pub(crate) pending_live_reaper: Option<JoinHandle<()>>,

    pub(crate) worker: Option<ActiveWorker>,
    pub(crate) adapter_rx: Option<Receiver<Vec<WirelessAdapter>>>,
}

impl Drop for RadAirState {
    fn drop(&mut self) {
        self.cancel_diff_worker();
        self.shutdown_worker();
        if let Some(reaper) = self.pending_live_reaper.take() {
            let _ = reaper.join();
        }
        if let Some(ref mut w) = self.ring_writer {
            let _ = w.flush();
        }
        self.ring_writer = None;
        wifi_core::crypto_wpa::zeroize_string(&mut self.wpa_psk_input);
    }
}

impl Default for RadAirState {
    fn default() -> Self {
        Self::new()
    }
}

impl RadAirState {
    pub fn new() -> Self {
        let (cfg, warning) = RadAirConfig::load_default_with_warning();
        let mut state = Self::init_with_config(cfg, true);
        if warning.is_some() {
            state.status_notice = warning;
        }
        state
    }

    /// Creates an isolated headless CLI state without reading user `config.toml` or spawning
    /// background wireless adapter discovery threads.
    pub fn new_headless(profile: wifi_core::RfPolicyProfile) -> Self {
        let mut config = RadAirConfig::default();
        config.set_rf_profile(profile);
        Self::init_with_config(config, false)
    }

    fn init_with_config(config: RadAirConfig, discover_adapters: bool) -> Self {
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        analyzer.policy = config.to_observation_policy();
        let mut init_notice: Option<String> = None;
        if let Some(ref raw_path) = config.oui_override_path {
            let trimmed = raw_path.trim();
            if !trimmed.is_empty() {
                const MAX_OUI_OVERRIDE_BYTES: u64 = 16 * 1024 * 1024;
                let p = std::path::Path::new(trimmed);
                let read_res = (|| -> std::io::Result<String> {
                    use std::io::Read;
                    let meta = p.metadata()?;
                    if !meta.is_file() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "OUI override path is not a regular file",
                        ));
                    }
                    let mut buf = String::new();
                    let f = std::fs::File::open(p)?;
                    f.take(MAX_OUI_OVERRIDE_BYTES + 1)
                        .read_to_string(&mut buf)?;
                    if buf.len() as u64 > MAX_OUI_OVERRIDE_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "OUI override file exceeds 16 MiB limit",
                        ));
                    }
                    Ok(buf)
                })();
                match read_res {
                    Ok(tsv) => {
                        let mut db = wifi_oui::OuiDatabase::embedded().clone();
                        db.merge_tsv(&tsv);
                        analyzer.set_oui_database(db);
                    }
                    Err(err) => {
                        init_notice = Some(format!(
                            "Could not load OUI override '{}': {err}",
                            p.display()
                        ));
                    }
                }
            }
        }
        let snapshot = analyzer.snapshot(None, None, &FilterQuery::default());
        let unexplained = wifi_core::UnexplainedOccupancyReport::default();
        let default_remote = config
            .saved_remote_sensors
            .first()
            .cloned()
            .unwrap_or_default();

        let init_notice_set_at = init_notice.as_ref().map(|_| Instant::now());
        let mut state = Self {
            config,
            analyzer,
            snapshot,
            unexplained,
            snapshot_epoch: 0,
            product_state: ProductState::Empty,
            adapters: Vec::new(),
            selected_adapter_idx: 0,
            live_channel_plan: LiveChannelPlan::Hopper,
            custom_channel_input: String::from("36"),
            fcs_mode: FcsFilterMode::AcceptValidOnly,
            source_label: String::from("No source selected"),
            source_kind: SourceKind::Empty,
            source_path: None,
            diff_target_path: None,
            last_file_metadata: None,
            is_live_capturing: false,
            is_stopping_live: false,
            status_notice: init_notice.clone(),
            status_notice_last_text: init_notice,
            status_notice_set_at: init_notice_set_at,
            show_filter_help: false,
            show_about_modal: false,
            show_wpa_modal: false,
            wpa_psk_input: String::new(),
            wpa_modal_error: None,
            show_remote_modal: false,
            remote_sensor_input: default_remote,
            show_diff_modal: false,
            diff_target_label: None,
            diff_report: None,
            diff_error: None,
            diff_in_progress: false,
            diff_rx: None,
            diff_stop_flag: None,
            view_mode: ViewMode::Treemap,
            spectrum_band: Band::Band5Ghz,
            treemap_color: TreemapColorMode::HealthStatus,
            drill_level: TreemapDrillLevel::AllChannels,
            selected: SelectedEntity::None,
            inspector_tab: InspectorTab::OverviewHealth,
            networks_subview: NetworksSubView::GroupedAp,
            what_if_enabled: false,
            what_if_config: WhatIfConfig::default(),
            what_if_cache: None,
            what_if_recompute_count: 0,
            sort_column: NetworkSortColumn::Airtime,
            sort_descending: true,
            selected_packet_idx: None,
            packet_indices_current: false,
            cached_packet_indices: Vec::new(),
            filter_text: String::new(),
            filter_dirty: false,
            filter_dirty_since: None,
            filter_invalid_tokens: Vec::new(),
            recent_filters: Vec::new(),
            focus_filter_next_frame: false,
            esc_suppressed_by_focus: false,
            wpa_key_revision: 0,
            cached_station_clusters: None,
            cached_alert_buckets: None,
            cached_packet_decrypt: None,
            cached_vendor_ie_keys: None,
            cached_network_rows: None,
            time_range_start_us: None,
            time_range_end_us: None,
            raw_packets: VecDeque::new(),
            raw_packet_meta: VecDeque::new(),
            raw_buffer_bytes: 0,
            trace_epoch: 0,
            last_auto_band_trace_epoch: u64::MAX,
            dropped_raw_packets: 0,
            ring_record_enabled: false,
            ring_record_dir: RadAirConfig::default_ring_dir(),
            ring_recorded_packets: 0,
            ring_writer: None,
            ring_record_failed: false,
            ring_last_flush: Instant::now(),
            pending_live_reaper: None,
            worker: None,
            adapter_rx: None,
        };
        if discover_adapters {
            state.refresh_adapters();
        }
        state
    }

    pub fn selected_adapter_supports_monitor(&self) -> bool {
        self.adapters
            .get(self.selected_adapter_idx)
            .is_some_and(|a| a.monitor_supported)
    }

    pub(crate) fn refresh_source_label(&mut self) {
        self.source_label = match &self.source_kind {
            SourceKind::Empty => "No source selected".to_owned(),
            SourceKind::Sample(n) => format!("Sample RF Capture ({n} frames)"),
            SourceKind::File(name, None) => name.clone(),
            SourceKind::File(name, Some(n)) => format!("{name} ({n} frames)"),
            SourceKind::Live(adapter_name, None) => format!("Live: {adapter_name}"),
            SourceKind::Live(adapter_name, Some(n)) => format!("Live: {adapter_name} ({n} frames)"),
        };
    }

    pub fn set_live_channel_plan(&mut self, plan: LiveChannelPlan) {
        if !self.is_live_capturing {
            self.live_channel_plan = plan;
        }
    }

    pub fn set_policy_profile(&mut self, profile: wifi_core::RfPolicyProfile) {
        self.config.set_rf_profile(profile);
        self.analyzer.policy = self.config.to_observation_policy();
        self.config.save_default_best_effort();
        self.rebuild_snapshot();
    }

    pub(crate) fn make_configured_analyzer(
        &self,
        mode: FcsFilterMode,
    ) -> wifi_core::CaptureAnalyzer {
        let mut next_analyzer = wifi_core::CaptureAnalyzer::new(mode);
        next_analyzer.wpa_decryptor = self.analyzer.wpa_decryptor.clone();
        next_analyzer
            .wpa_decryptor
            .pending_anonces_reset_preserve_psk();
        next_analyzer.policy = self.analyzer.policy.clone();
        next_analyzer.set_oui_database(self.analyzer.oui_db.clone());
        next_analyzer
    }

    pub fn is_bssid_authorized(&self, ssid: &str, bssid: wifi_core::MacAddr) -> Option<bool> {
        self.analyzer.policy.check_authorized_bssid(ssid, bssid)
    }

    pub fn authorize_bssid_for_ssid(&mut self, ssid: &str, bssid: wifi_core::MacAddr) {
        if ssid.trim().is_empty() || ssid == "<Unknown SSID>" {
            return;
        }
        let mac_str = format!("{bssid}");
        let entries = self
            .config
            .authorized_aps
            .entry(ssid.to_owned())
            .or_default();
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(&mac_str)) {
            entries.push(mac_str.clone());
        }
        self.analyzer.policy = self.config.to_observation_policy();
        self.config.save_default_best_effort();
        self.rebuild_snapshot();
        self.status_notice = Some(format!("Authorized {mac_str} for SSID \"{ssid}\"."));
    }

    pub fn revoke_authorized_bssid_for_ssid(&mut self, ssid: &str, bssid: wifi_core::MacAddr) {
        let mac_str = format!("{bssid}");
        let mac_norm: String = mac_str
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_lowercase();
        let mut removed_exact = false;
        if let Some(entries) = self.config.authorized_aps.get_mut(ssid) {
            let before = entries.len();
            entries.retain(|e| {
                let e_norm: String = e
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect::<String>()
                    .to_ascii_lowercase();
                if e_norm.len() == 12 {
                    e_norm != mac_norm
                } else {
                    !e.eq_ignore_ascii_case(&mac_str)
                }
            });
            removed_exact = entries.len() != before;
            if entries.is_empty() {
                self.config.authorized_aps.remove(ssid);
            }
        }
        self.analyzer.policy = self.config.to_observation_policy();
        self.config.save_default_best_effort();
        self.rebuild_snapshot();
        self.status_notice = Some(if removed_exact {
            format!("Removed {mac_str} from \"{ssid}\" AP allowlist.")
        } else {
            format!("BSSID {mac_str} is governed by an OUI prefix entry in config.toml.")
        });
    }

    pub fn cancel_diff_worker(&mut self) {
        if let Some(ref flag) = self.diff_stop_flag {
            flag.store(true, Ordering::Relaxed);
        }
        self.diff_stop_flag = None;
        self.diff_rx = None;
        self.diff_in_progress = false;
    }

    fn ingest_truncated_packet(analyzer: &mut wifi_core::CaptureAnalyzer, ts_us: u64, data: &[u8]) {
        let slice = if data.len() > MAX_PACKET_BYTES {
            &data[..MAX_PACKET_BYTES]
        } else {
            data
        };
        let _ = analyzer.ingest_radiotap_packet(slice, ts_us);
    }

    fn finish_diff_comparison(
        &mut self,
        analyzer: &wifi_core::CaptureAnalyzer,
        target_label: String,
    ) {
        let other_snap = analyzer.snapshot(None, None, &FilterQuery::parse(&self.filter_text));
        self.diff_report = Some(wifi_core::diff_snapshots(&self.snapshot, &other_snap));
        self.diff_target_label = Some(target_label);
        self.diff_error = None;
        self.diff_in_progress = false;
        self.show_diff_modal = true;
    }

    pub fn compare_against_file(&mut self, path: &std::path::Path) {
        self.cancel_diff_worker();
        if self.filter_dirty {
            self.rebuild_snapshot();
        }
        let mut fallback_label = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("after.pcapng")
            .to_owned();
        if self.time_range_start_us.is_some() || self.time_range_end_us.is_some() {
            fallback_label.push_str(" (vs time-sliced baseline)");
            self.status_notice = Some(
                "Note: Before/After Diff compares the active time-sliced baseline against the full target trace."
                    .into(),
            );
        }
        self.diff_target_path = Some(path.to_owned());
        let path_owned = path.to_path_buf();
        let baseline = self.snapshot.clone();
        let mut analyzer = self.make_configured_analyzer(self.fcs_mode);
        let filter_text = self.filter_text.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let (tx, rx) = crossbeam_channel::bounded(1);
        let label_bg = fallback_label.clone();

        self.diff_in_progress = true;
        self.diff_report = None;
        self.diff_error = None;
        self.diff_target_label = Some(fallback_label);
        self.diff_stop_flag = Some(stop_flag);
        self.diff_rx = Some(rx);
        self.show_diff_modal = true;

        if let Err(err) = std::thread::Builder::new()
            .name("radair-diff".into())
            .spawn(move || {
                let res = offline::read_file_packets(
                    &path_owned,
                    |ts_us, data| {
                        if stop_bg.load(Ordering::Relaxed) {
                            return false;
                        }
                        Self::ingest_truncated_packet(&mut analyzer, ts_us, &data);
                        true
                    },
                    |_| {},
                );
                if stop_bg.load(Ordering::Relaxed) {
                    return;
                }
                let out = match res {
                    Ok(_) => {
                        if let Ok(segs) =
                            offline::read_dwell_csv(&offline::dwell_sidecar_path(&path_owned))
                        {
                            analyzer.set_dwell_segments(segs);
                        }
                        let other_snap =
                            analyzer.snapshot(None, None, &FilterQuery::parse(&filter_text));
                        Ok((label_bg, wifi_core::diff_snapshots(&baseline, &other_snap)))
                    }
                    Err(err) => Err(format!("{}: {}", err.what_happened, err.why_it_happened)),
                };
                let _ = tx.send(out);
            })
        {
            self.diff_in_progress = false;
            self.diff_rx = None;
            self.diff_stop_flag = None;
            self.diff_error = Some(format!("Failed to start diff worker: {err}"));
        }
    }

    pub fn compare_against_sample(&mut self) {
        self.diff_target_path = None;
        self.cancel_diff_worker();
        if self.filter_dirty {
            self.rebuild_snapshot();
        }
        let bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
        match wifi_core::extract_raw_packets_from_bytes(&bytes) {
            Ok(packets) => {
                let mut analyzer = self.make_configured_analyzer(self.fcs_mode);
                for (ts_us, data) in &packets {
                    Self::ingest_truncated_packet(&mut analyzer, *ts_us, data);
                }
                let label = format!(
                    "Built-in Sample ({} frames)",
                    wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
                );
                self.finish_diff_comparison(&analyzer, label);
            }
            Err(msg) => {
                self.diff_report = None;
                self.diff_target_label = Some("Built-in Sample".into());
                self.diff_error = Some(msg.to_string());
                self.show_diff_modal = true;
            }
        }
    }

    pub fn toggle_sort(&mut self, col: NetworkSortColumn) {
        if self.sort_column == col {
            self.sort_descending = !self.sort_descending;
        } else {
            self.sort_column = col;
            self.sort_descending = true;
        }
    }

    pub fn rebuild_snapshot(&mut self) {
        let query = FilterQuery::parse(&self.filter_text);
        self.filter_invalid_tokens = query.invalid_tokens.clone();
        let trimmed_filter = self.filter_text.trim();
        if !trimmed_filter.is_empty() && query.invalid_tokens.is_empty() {
            self.recent_filters.retain(|f| f != trimmed_filter);
            self.recent_filters.insert(0, trimmed_filter.to_owned());
            self.recent_filters.truncate(8);
        }
        self.snapshot =
            self.analyzer
                .snapshot(self.time_range_start_us, self.time_range_end_us, &query);
        self.unexplained = wifi_core::compute_unexplained_occupancy(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            &self.analyzer.effective_dwell_segments(),
        );
        if self.last_auto_band_trace_epoch != self.trace_epoch
            && !self.snapshot.tree.channels.is_empty()
        {
            self.last_auto_band_trace_epoch = self.trace_epoch;
            let cur_has = self
                .snapshot
                .tree
                .channels
                .iter()
                .any(|c| c.band == self.spectrum_band);
            if !cur_has {
                if self
                    .snapshot
                    .tree
                    .channels
                    .iter()
                    .any(|c| c.band == Band::Band5Ghz)
                {
                    self.spectrum_band = Band::Band5Ghz;
                } else if self
                    .snapshot
                    .tree
                    .channels
                    .iter()
                    .any(|c| c.band == Band::Band24Ghz)
                {
                    self.spectrum_band = Band::Band24Ghz;
                } else if let Some(first) = self.snapshot.tree.channels.first() {
                    self.spectrum_band = first.band;
                }
            }
        }
        self.snapshot_epoch = self.snapshot_epoch.saturating_add(1);
        self.what_if_cache = None;
        self.cached_station_clusters = None;
        self.cached_alert_buckets = None;
        self.cached_vendor_ie_keys = None;
        self.cached_network_rows = None;
        self.filter_dirty = false;
        self.filter_dirty_since = None;
        self.packet_indices_current = false;
    }

    pub(crate) fn ensure_packet_indices(&mut self) {
        if self.packet_indices_current {
            return;
        }
        self.packet_indices_current = true;
        self.cached_packet_indices = self.matching_packet_indices();
        if let Some(sel) = self.selected_packet_idx {
            if !self.cached_packet_indices.contains(&sel) {
                self.selected_packet_idx = self.cached_packet_indices.first().copied();
            }
        } else {
            self.selected_packet_idx = self.cached_packet_indices.first().copied();
        }
    }

    pub(crate) fn active_tree(&self) -> &wifi_core::NodeTree {
        if self.what_if_enabled
            && self.what_if_config.is_active()
            && let Some(ref cache) = self.what_if_cache
        {
            &cache.result.simulated_tree
        } else {
            &self.snapshot.tree
        }
    }

    pub(crate) fn active_observations(&self) -> &[wifi_core::Observation] {
        if self.what_if_enabled
            && self.what_if_config.is_active()
            && let Some(ref cache) = self.what_if_cache
            && let Some(ref obs) = cache.observations
        {
            obs.as_slice()
        } else {
            &self.snapshot.observations
        }
    }

    /// Computes or reuses the cached What-If simulation output for the current snapshot and config.
    pub fn ensure_what_if_cache(&mut self) -> Option<&WhatIfCacheEntry> {
        if !self.what_if_enabled {
            return None;
        }
        let cache_hit = self.what_if_cache.as_ref().is_some_and(|entry| {
            entry.snapshot_epoch == self.snapshot_epoch
                && what_if_configs_equal(&entry.config, &self.what_if_config)
        });
        if !cache_hit {
            let mut result = simulate_what_if(&self.snapshot.tree, &self.what_if_config);
            if self.what_if_config.is_active() {
                let buckets = self
                    .analyzer
                    .store
                    .buckets_in_range(self.time_range_start_us, self.time_range_end_us);
                let (lo, hi) = bootstrap_what_if_interval_for_tree(
                    &buckets,
                    &self.snapshot.quality,
                    &self.what_if_config,
                    result.overall_reduction_pct,
                    Some(&self.snapshot.tree),
                );
                result.ci_low_pct = lo;
                result.ci_high_pct = hi;
            }
            let observations = if self.what_if_config.is_active() {
                let evaluated = ObservationEngine::filter_for_tree(
                    ObservationEngine::evaluate_with_policy(
                        &result.simulated_tree,
                        &self.snapshot.slice,
                        &self.analyzer.policy,
                    ),
                    &result.simulated_tree,
                );
                let warn_map = ObservationEngine::warning_counts_by_bssid(&evaluated);
                for ch in &mut result.simulated_tree.channels {
                    for ap in &mut ch.physical_aps {
                        for b in &mut ap.bssids {
                            b.warning_count = warn_map.get(&b.meta.bssid).copied().unwrap_or(0);
                        }
                    }
                }
                Some(evaluated)
            } else {
                None
            };
            self.what_if_recompute_count = self.what_if_recompute_count.saturating_add(1);
            self.what_if_cache = Some(WhatIfCacheEntry {
                snapshot_epoch: self.snapshot_epoch,
                config: self.what_if_config,
                result,
                observations,
            });
        }
        self.what_if_cache.as_ref()
    }

    /// Marks the filter input as edited and arms the debounce window before rescanning raw frames.
    pub fn mark_filter_edited(&mut self) {
        self.filter_dirty = true;
        self.filter_dirty_since = Some(Instant::now());
    }

    /// Rebuilds the filtered snapshot once the debounce interval elapses and expires old notices.
    pub fn flush_debounced_filter(&mut self, ctx: &egui::Context) {
        if self.status_notice != self.status_notice_last_text {
            self.status_notice_last_text = self.status_notice.clone();
            self.status_notice_set_at = self.status_notice.as_ref().map(|_| Instant::now());
        }
        if let Some(set_at) = self.status_notice_set_at
            && self.status_notice.is_some()
        {
            let elapsed = set_at.elapsed();
            const NOTICE_TTL: Duration = Duration::from_secs(4);
            if elapsed >= NOTICE_TTL {
                self.status_notice = None;
                self.status_notice_last_text = None;
                self.status_notice_set_at = None;
            } else {
                ctx.request_repaint_after(
                    NOTICE_TTL
                        .saturating_sub(elapsed)
                        .min(Duration::from_millis(500)),
                );
            }
        }

        let Some(since) = self.filter_dirty_since else {
            return;
        };
        let elapsed = since.elapsed();
        if elapsed >= FILTER_DEBOUNCE_DURATION {
            self.rebuild_snapshot();
        } else {
            let remaining = FILTER_DEBOUNCE_DURATION
                .saturating_sub(elapsed)
                .max(Duration::from_millis(10));
            ctx.request_repaint_after(remaining);
        }
    }

    pub(crate) fn cached_matching_stations_and_clusters(
        &mut self,
    ) -> (&[StationProfile], &[FingerprintCluster]) {
        static EMPTY_STATIONS: Vec<StationProfile> = Vec::new();
        static EMPTY_CLUSTERS: Vec<FingerprintCluster> = Vec::new();
        let cache_hit = self.cached_station_clusters.as_ref().is_some_and(|c| {
            c.snapshot_epoch == self.snapshot_epoch && c.filter_text == self.filter_text
        });
        if !cache_hit {
            let stations = self.matching_stations();
            let clusters = self.matching_fingerprint_clusters();
            let cache = self.cached_station_clusters.insert(StationClusterCache {
                snapshot_epoch: self.snapshot_epoch,
                filter_text: self.filter_text.clone(),
                stations,
                clusters,
            });
            return (&cache.stations, &cache.clusters);
        }
        self.cached_station_clusters
            .as_ref()
            .map_or((&EMPTY_STATIONS, &EMPTY_CLUSTERS), |c| {
                (&c.stations, &c.clusters)
            })
    }

    pub(crate) fn cached_alert_buckets(&mut self) -> &BTreeMap<u64, ObservationSeverity> {
        static EMPTY_BUCKETS: BTreeMap<u64, ObservationSeverity> = BTreeMap::new();
        let policy_profile = self.analyzer.policy.profile;
        let cache_hit = self.cached_alert_buckets.as_ref().is_some_and(|c| {
            c.snapshot_epoch == self.snapshot_epoch && c.policy_profile == policy_profile
        });
        if !cache_hit {
            let buckets = self
                .analyzer
                .store
                .all_alert_buckets_with_policy(&self.analyzer.policy);
            let cache = self.cached_alert_buckets.insert(AlertBucketCache {
                snapshot_epoch: self.snapshot_epoch,
                policy_profile,
                buckets,
            });
            return &cache.buckets;
        }
        self.cached_alert_buckets
            .as_ref()
            .map_or(&EMPTY_BUCKETS, |c| &c.buckets)
    }

    pub(crate) fn cached_decrypted_packet(
        &mut self,
        pkt_idx: usize,
        raw_bytes: &[u8],
    ) -> Option<&(Vec<u8>, String, &'static str)> {
        let abs_pkt_idx = self.dropped_raw_packets.saturating_add(pkt_idx as u64);
        let cache_hit = self.cached_packet_decrypt.as_ref().is_some_and(|c| {
            c.trace_epoch == self.trace_epoch
                && c.abs_pkt_idx == abs_pkt_idx
                && c.key_revision == self.wpa_key_revision
                && c.fcs_mode == self.fcs_mode
        });
        if !cache_hit {
            let result = self
                .analyzer
                .wpa_decryptor
                .try_decrypt_frame_with_cipher(raw_bytes);
            self.cached_packet_decrypt = Some(PacketDecryptCache {
                trace_epoch: self.trace_epoch,
                abs_pkt_idx,
                key_revision: self.wpa_key_revision,
                fcs_mode: self.fcs_mode,
                result,
            });
        }
        self.cached_packet_decrypt
            .as_ref()
            .and_then(|c| c.result.as_ref())
    }

    pub(crate) fn ensure_vendor_ie_keys_cache(&mut self) {
        let cache_hit = self
            .cached_vendor_ie_keys
            .as_ref()
            .is_some_and(|c| c.snapshot_epoch == self.snapshot_epoch);
        if !cache_hit {
            let mut mutating_count = 0usize;
            let mut recs = self.matching_vendor_ie_records();
            recs.sort_by(|a, b| {
                b.has_mutating_bytes()
                    .cmp(&a.has_mutating_bytes())
                    .then_with(|| b.entropy_bits.total_cmp(&a.entropy_bits))
                    .then_with(|| a.key.cmp(&b.key))
            });
            let keys: Vec<VendorIeKey> = recs
                .into_iter()
                .map(|rec| {
                    if rec.has_mutating_bytes() {
                        mutating_count += 1;
                    }
                    rec.key
                })
                .collect();
            self.cached_vendor_ie_keys = Some(VendorIeKeysCache {
                snapshot_epoch: self.snapshot_epoch,
                keys,
                mutating_count,
            });
        }
    }

    pub(crate) fn ensure_network_rows_cache(&mut self) {
        let grouped = self.networks_subview == NetworksSubView::GroupedAp;
        let sort_column = self.sort_column;
        let sort_descending = self.sort_descending;
        let cache_hit = self.cached_network_rows.as_ref().is_some_and(|c| {
            c.snapshot_epoch == self.snapshot_epoch
                && c.grouped == grouped
                && c.sort_column == sort_column
                && c.sort_descending == sort_descending
        });
        if !cache_hit {
            let critical_bssids = ObservationEngine::critical_bssids(&self.snapshot.observations);
            let rows = filtering::build_network_rows_with_critical(
                &self.snapshot.tree,
                grouped,
                sort_column,
                sort_descending,
                &critical_bssids,
            );
            self.cached_network_rows = Some(NetworkRowsCache {
                snapshot_epoch: self.snapshot_epoch,
                grouped,
                sort_column,
                sort_descending,
                rows,
                critical_bssids,
            });
        }
    }

    pub fn select_entity(&mut self, entity: SelectedEntity, open_ie_tab: bool) {
        self.selected = entity;
        if open_ie_tab {
            self.inspector_tab = InspectorTab::IeHex;
        }
    }

    pub fn record_focus_state(&mut self, ctx: &egui::Context) {
        self.esc_suppressed_by_focus =
            ctx.wants_keyboard_input() || ctx.memory(|m| m.any_popup_open());
    }

    pub fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context) {
        let popup_open = ctx.memory(|m| m.any_popup_open());
        let any_modal = self.show_wpa_modal
            || self.show_remote_modal
            || self.show_filter_help
            || self.show_about_modal
            || self.show_diff_modal;
        let no_text_focus = !ctx.wants_keyboard_input() && !popup_open && !any_modal;
        let no_any_focus = no_text_focus && ctx.memory(|m| m.focused().is_none());
        let (
            esc,
            ctrl_o,
            ctrl_f,
            space,
            key1,
            key2,
            key3,
            key4,
            key5,
            backspace,
            arrow_down,
            arrow_up,
        ) = ctx.input(|i| {
            (
                i.key_pressed(egui::Key::Escape),
                !any_modal && i.modifiers.command && i.key_pressed(egui::Key::O),
                !any_modal && i.modifiers.command && i.key_pressed(egui::Key::F),
                no_any_focus && i.key_pressed(egui::Key::Space),
                no_text_focus && i.key_pressed(egui::Key::Num1),
                no_text_focus && i.key_pressed(egui::Key::Num2),
                no_text_focus && i.key_pressed(egui::Key::Num3),
                no_text_focus && i.key_pressed(egui::Key::Num4),
                no_text_focus && i.key_pressed(egui::Key::Num5),
                no_text_focus && i.key_pressed(egui::Key::Backspace),
                no_text_focus && i.key_pressed(egui::Key::ArrowDown),
                no_text_focus && i.key_pressed(egui::Key::ArrowUp),
            )
        });

        if esc {
            let suppress_esc =
                self.esc_suppressed_by_focus || popup_open || ctx.wants_keyboard_input();
            if self.show_wpa_modal
                || self.show_remote_modal
                || self.show_filter_help
                || self.show_about_modal
                || self.show_diff_modal
            {
                self.show_wpa_modal = false;
                self.show_remote_modal = false;
                self.show_filter_help = false;
                self.show_about_modal = false;
                self.show_diff_modal = false;
                self.cancel_diff_worker();
            } else if !suppress_esc {
                self.selected = SelectedEntity::None;
            }
        }
        if ctrl_f {
            self.focus_filter_next_frame = true;
        }
        if ctrl_o
            && let Some(path) = rfd::FileDialog::new()
                .add_filter("802.11 Capture", &["pcapng", "pcap", "cap"])
                .pick_file()
        {
            self.start_loading_file(path);
        }
        if space {
            if self.is_live_capturing {
                self.stop_live_capture();
            } else if self.selected_adapter_supports_monitor() {
                self.start_live_capture();
            }
        }
        if key1 {
            self.view_mode = ViewMode::Treemap;
        } else if key2 {
            self.view_mode = ViewMode::Networks;
        } else if key3 {
            self.view_mode = ViewMode::VendorIeDetective;
        } else if key4 {
            self.view_mode = ViewMode::Packets;
        } else if key5 {
            self.view_mode = ViewMode::Spectrum;
        }
        if backspace && self.view_mode == ViewMode::Treemap {
            self.drill_up_treemap();
        }
        if arrow_down {
            self.step_selection(1);
        } else if arrow_up {
            self.step_selection(-1);
        }
    }
}

fn cycle_index(current: Option<usize>, len: usize, delta: isize) -> usize {
    match current {
        Some(i) => (i as isize + delta).rem_euclid(len as isize) as usize,
        None if delta >= 0 => 0,
        None => len - 1,
    }
}

impl RadAirState {
    /// Moves selection forward or backward across the active view's entity list.
    pub fn step_selection(&mut self, delta: isize) {
        if self.view_mode == ViewMode::Packets {
            self.ensure_packet_indices();
            if self.cached_packet_indices.is_empty() {
                return;
            }
            let current_pos = self.selected_packet_idx.and_then(|sel| {
                self.cached_packet_indices
                    .iter()
                    .position(|&idx| idx == sel)
            });
            let next_pos = cycle_index(current_pos, self.cached_packet_indices.len(), delta);
            self.selected_packet_idx = Some(self.cached_packet_indices[next_pos]);
        } else if self.view_mode == ViewMode::VendorIeDetective {
            let keys: Vec<VendorIeKey> = self
                .matching_vendor_ie_records()
                .into_iter()
                .map(|rec| rec.key)
                .collect();

            if keys.is_empty() {
                return;
            }
            let current_idx = match self.selected {
                SelectedEntity::VendorIe(k) => keys.iter().position(|&item| item == k),
                _ => None,
            };
            let next_idx = cycle_index(current_idx, keys.len(), delta);
            self.selected = SelectedEntity::VendorIe(keys[next_idx]);
        } else if self.view_mode == ViewMode::Networks
            && self.networks_subview == NetworksSubView::StationsProbes
        {
            let macs: Vec<MacAddr> = self
                .matching_stations()
                .into_iter()
                .map(|p| p.mac)
                .collect();
            if macs.is_empty() {
                return;
            }
            let current_idx = match self.selected {
                SelectedEntity::ProbeStation(m) | SelectedEntity::Client { client: m, .. } => {
                    macs.iter().position(|&item| item == m)
                }
                _ => None,
            };
            let next_idx = cycle_index(current_idx, macs.len(), delta);
            self.selected = SelectedEntity::ProbeStation(macs[next_idx]);
        } else if self.view_mode == ViewMode::Treemap
            && self.drill_level == TreemapDrillLevel::AllChannels
        {
            let channels: Vec<(Band, u8)> = self
                .snapshot
                .tree
                .channels
                .iter()
                .filter(|c| c.counters.total_airtime_us > 0)
                .map(|c| (c.band, c.channel))
                .collect();
            if channels.is_empty() {
                return;
            }
            let current_idx = match self.selected {
                SelectedEntity::Channel(band, ch) => channels.iter().position(|&c| c == (band, ch)),
                _ => None,
            };
            let next_idx = cycle_index(current_idx, channels.len(), delta);
            let (band, ch) = channels[next_idx];
            self.selected = SelectedEntity::Channel(band, ch);
        } else if self.view_mode == ViewMode::Treemap
            && let TreemapDrillLevel::Bssid(bssid) = self.drill_level
        {
            let clients: Vec<MacAddr> = self
                .snapshot
                .tree
                .all_bssids()
                .into_iter()
                .find(|b| b.meta.bssid == bssid)
                .map(|b| b.clients.iter().map(|c| c.mac).collect())
                .unwrap_or_default();
            if clients.is_empty() {
                return;
            }
            let current_idx = match self.selected {
                SelectedEntity::Client { client, .. } => clients.iter().position(|&c| c == client),
                _ => None,
            };
            let next_idx = cycle_index(current_idx, clients.len(), delta);
            self.selected = SelectedEntity::Client {
                bssid,
                client: clients[next_idx],
            };
        } else {
            let bssids: Vec<MacAddr> = match (&self.view_mode, &self.drill_level) {
                (ViewMode::Networks, _) => {
                    self.ensure_network_rows_cache();
                    self.cached_network_rows
                        .as_ref()
                        .map(|c| {
                            c.rows
                                .iter()
                                .filter_map(|row| match *row {
                                    NetworkRow::Bssid {
                                        ch_idx,
                                        ap_idx,
                                        bssid_idx,
                                    } => resolve_bssid_row(
                                        &self.snapshot.tree,
                                        ch_idx,
                                        ap_idx,
                                        bssid_idx,
                                    )
                                    .map(|b| b.meta.bssid),
                                    NetworkRow::ApHeader { .. } => None,
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                }
                (ViewMode::Treemap, TreemapDrillLevel::Channel(band, ch)) => self
                    .snapshot
                    .tree
                    .channels
                    .iter()
                    .find(|c| c.band == *band && c.channel == *ch)
                    .map(|c| {
                        c.physical_aps
                            .iter()
                            .flat_map(|ap| ap.bssids.iter().map(|b| b.meta.bssid))
                            .collect()
                    })
                    .unwrap_or_default(),
                (ViewMode::Treemap, TreemapDrillLevel::PhysicalAp(band, ch, key)) => self
                    .snapshot
                    .tree
                    .channels
                    .iter()
                    .find(|c| c.band == *band && c.channel == *ch)
                    .and_then(|c| c.physical_aps.iter().find(|ap| ap.key == *key))
                    .map(|ap| ap.bssids.iter().map(|b| b.meta.bssid).collect())
                    .unwrap_or_default(),
                _ => self
                    .snapshot
                    .tree
                    .all_bssids()
                    .into_iter()
                    .map(|b| b.meta.bssid)
                    .collect(),
            };

            if bssids.is_empty() {
                return;
            }
            let current_idx = match self.selected {
                SelectedEntity::Bssid(b) => bssids.iter().position(|&item| item == b),
                _ => None,
            };
            let next_idx = cycle_index(current_idx, bssids.len(), delta);
            self.selected = SelectedEntity::Bssid(bssids[next_idx]);
        }
    }

    pub fn drill_up_treemap(&mut self) {
        self.drill_level = match self.drill_level {
            TreemapDrillLevel::AllChannels => TreemapDrillLevel::AllChannels,
            TreemapDrillLevel::Channel(_, _) => TreemapDrillLevel::AllChannels,
            TreemapDrillLevel::PhysicalAp(b, ch, _) => TreemapDrillLevel::Channel(b, ch),
            TreemapDrillLevel::Bssid(bssid) => {
                if let Some(meta) = self.analyzer.catalog.get(&bssid) {
                    TreemapDrillLevel::PhysicalAp(meta.band, meta.channel, meta.physical_ap)
                } else {
                    TreemapDrillLevel::AllChannels
                }
            }
        };
    }

    pub fn set_bucket_range(&mut self, start_bucket: u64, end_bucket: u64) {
        let lo = start_bucket.min(end_bucket);
        let hi = start_bucket.max(end_bucket);
        self.time_range_start_us = Some(lo.saturating_mul(BUCKET_DURATION_US));
        self.time_range_end_us = Some(
            hi.saturating_add(1)
                .saturating_mul(BUCKET_DURATION_US)
                .saturating_sub(1),
        );
        self.rebuild_snapshot();
    }

    pub fn clear_time_range(&mut self) {
        self.time_range_start_us = None;
        self.time_range_end_us = None;
        self.rebuild_snapshot();
    }
}
