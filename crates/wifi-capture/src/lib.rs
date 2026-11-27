// SPDX-License-Identifier: GPL-3.0-or-later
//! Cross-platform 802.11 offline streaming and live capture for RadAir.

pub mod live;
pub mod multi_local;
pub mod offline;
#[cfg(target_os = "linux")]
pub mod radio_linux;
#[cfg(any(not(any(windows, target_os = "linux")), test))]
pub mod radio_macos;
#[cfg(windows)]
pub mod radio_win;
pub mod remote;
#[cfg(any(windows, test))]
pub(crate) mod win_helpers;

pub use live::{ChannelWidth, LiveChannelPlan};
pub use offline::CaptureFileMetadata;
pub use wifi_core;

pub(crate) fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

pub(crate) fn spawn_bounded_stderr_reader(
    stderr: Option<std::process::ChildStderr>,
) -> Option<std::thread::JoinHandle<String>> {
    use std::io::Read as _;
    stderr.map(|mut err_pipe| {
        std::thread::spawn(move || {
            const MAX_STDERR: usize = 65_536;
            let mut buf = Vec::new();
            let _ = err_pipe
                .by_ref()
                .take(MAX_STDERR as u64)
                .read_to_end(&mut buf);
            let _ = std::io::copy(&mut err_pipe, &mut std::io::sink());
            String::from_utf8_lossy(&buf).into_owned()
        })
    })
}

/// Operating mode of a wireless capture interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode {
    Normal,
    Monitor,
}

impl CaptureMode {
    pub fn label(self) -> &'static str {
        match self {
            CaptureMode::Normal => "Normal (Station)",
            CaptureMode::Monitor => "Monitor (802.11 Raw)",
        }
    }
}

/// Discovered wireless interface reported by the host OS API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirelessAdapter {
    pub id_guid: String,
    pub name: String,
    pub description: String,
    pub npf_device_name: String,
    pub current_mode: CaptureMode,
    pub current_channel: Option<u32>,
    pub monitor_supported: bool,
    pub status_note: String,
}

/// Determinate loading/streaming progress for file ingestion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureProgress {
    pub bytes_read: u64,
    pub total_bytes: u64,
    pub packets_read: u64,
}

impl CaptureProgress {
    pub fn fraction(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.bytes_read as f32 / self.total_bytes as f32).clamp(0.0, 1.0)
        }
    }
}

/// Synsation 3-part actionable error state (What happened / Why / What to do next).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what_happened} — {why_it_happened}")]
pub struct ActionableCaptureError {
    pub what_happened: String,
    pub why_it_happened: String,
    pub what_to_do_next: String,
    pub can_fallback_to_offline: bool,
    pub requires_elevation: bool,
}

/// Events emitted from background offline/live capture workers to the UI thread.
#[derive(Debug, Clone)]
pub enum CaptureEvent {
    Progress(CaptureProgress),
    Packet {
        ts_us: u64,
        data: Vec<u8>,
    },
    Completed {
        total_packets: u64,
        duration_ms: u64,
    },
    ChannelSwitch {
        ts_us: u64,
        channel: u32,
        width_mhz: u16,
        ok: bool,
    },
    FileMetadata(offline::CaptureFileMetadata),
    Notice(String),
    Error(ActionableCaptureError),
}

/// Enumerates native Wi-Fi adapters detected on the current platform.
pub fn enumerate_wireless_adapters() -> Vec<WirelessAdapter> {
    #[cfg(windows)]
    {
        radio_win::enumerate_adapters()
    }
    #[cfg(target_os = "linux")]
    {
        radio_linux::enumerate_adapters()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        radio_macos::enumerate_adapters()
    }
}

/// Switches a native Wi-Fi interface between Normal and Monitor mode.
pub fn set_adapter_monitor_mode(
    adapter_id: &str,
    mode: CaptureMode,
) -> Result<(), ActionableCaptureError> {
    #[cfg(windows)]
    {
        radio_win::set_monitor_mode(adapter_id, mode)
    }
    #[cfg(target_os = "linux")]
    {
        radio_linux::set_monitor_mode(adapter_id, mode)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        radio_macos::set_monitor_mode(adapter_id, mode)
    }
}

/// On Windows, launches a new UAC-elevated instance of the current executable via `"runas"`.
pub fn request_windows_uac_relaunch() -> Result<(), String> {
    #[cfg(windows)]
    {
        radio_win::relaunch_as_administrator()
    }
    #[cfg(not(windows))]
    {
        Err("Windows UAC elevation is only supported on Windows hosts.".into())
    }
}

/// Tunes a monitor-mode interface to a specific 802.11 channel number (or 6 GHz MHz).
pub fn set_adapter_channel(adapter_id: &str, channel: u32) -> Result<(), ActionableCaptureError> {
    set_adapter_channel_with_width(adapter_id, channel, None)
}

/// Tunes a monitor-mode interface to `channel` with an optional channel bandwidth (`HT20..160MHz`).
pub fn set_adapter_channel_with_width(
    adapter_id: &str,
    channel: u32,
    width: Option<ChannelWidth>,
) -> Result<(), ActionableCaptureError> {
    #[cfg(windows)]
    {
        let _ = width;
        radio_win::set_channel(adapter_id, channel)
    }
    #[cfg(target_os = "linux")]
    {
        radio_linux::set_channel_with_width(adapter_id, channel, width.map(ChannelWidth::iw_token))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = width;
        radio_macos::set_channel(adapter_id, channel)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use wifi_core::synth_pcap::generate_sample_pcapng_bytes;
    use wifi_core::{CaptureAnalyzer, FcsFilterMode};

    use super::*;

    #[test]
    fn offline_streaming_and_pcapng_export_roundtrip() {
        let dir = std::env::temp_dir().join("radair_phase4_test");
        std::fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("in.pcapng");
        let dst_path = dir.join("out.pcapng");

        let bytes = generate_sample_pcapng_bytes();
        std::fs::write(&src_path, &bytes).unwrap();

        let (tx, rx) = crossbeam_channel::unbounded();
        let count = offline::stream_capture_file(&src_path, &tx).expect("stream in.pcapng");
        assert_eq!(count, wifi_core::synth_pcap::SAMPLE_PACKET_COUNT as u64);

        let mut packets = Vec::new();
        let mut saw_progress = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::Progress(p) => {
                    assert!(p.total_bytes > 0);
                    saw_progress = true;
                }
                CaptureEvent::Packet { ts_us, data } => {
                    packets.push((ts_us, data));
                }
                CaptureEvent::Completed { total_packets, .. } => {
                    assert_eq!(
                        total_packets,
                        wifi_core::synth_pcap::SAMPLE_PACKET_COUNT as u64
                    );
                }
                CaptureEvent::ChannelSwitch { .. }
                | CaptureEvent::FileMetadata(_)
                | CaptureEvent::Notice(_) => {}
                CaptureEvent::Error(e) => panic!("unexpected error: {e}"),
            }
        }
        assert!(saw_progress);
        assert_eq!(packets.len(), wifi_core::synth_pcap::SAMPLE_PACKET_COUNT);

        // Export subset and reload into CaptureAnalyzer
        let subset = &packets[..100];
        let written = offline::export_packet_slices_to_pcapng(
            &dst_path,
            subset.iter().map(|(ts, data)| (*ts, data.as_slice())),
        )
        .expect("export");
        assert_eq!(written, 100);

        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let reloaded = offline::load_capture_file_into_analyzer(&dst_path, &mut analyzer, |_| {})
            .expect("reload exported pcapng");
        assert_eq!(reloaded, 100);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_adapter_enumeration_does_not_panic() {
        let adapters = enumerate_wireless_adapters();
        println!("Detected wireless adapters: {adapters:?}");
        // Must succeed cleanly on any machine regardless of adapter count
        assert!(adapters.iter().all(|a| !a.description.is_empty()));
    }

    #[test]
    fn loads_workspace_sample_capture_if_present() {
        let sample = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("assets")
            .join("sample_capture.pcapng");
        if sample.exists() {
            let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
            let n = offline::load_capture_file_into_analyzer(&sample, &mut analyzer, |_| {})
                .expect("load sample");
            assert_eq!(n, wifi_core::synth_pcap::SAMPLE_PACKET_COUNT as u64);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_mt76x2u_monitor_and_live_capture_smoke() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        use wifi_core::FilterQuery;

        let adapters = enumerate_wireless_adapters();
        let Some((_idx, _mt)) = adapters
            .iter()
            .enumerate()
            .find(|(_, a)| a.description.contains("mt76x2u") || a.id_guid.starts_with("wlx"))
        else {
            println!("No mt76x2u USB adapter detected; skipping live radio check.");
            return;
        };

        let (idx, mt) = adapters
            .iter()
            .enumerate()
            .find(|(_, a)| a.description.contains("mt76x2u") || a.id_guid.starts_with("wlx"))
            .unwrap_or_else(|| unreachable!());

        let has_internal_before = adapters[..idx]
            .iter()
            .any(|a| !a.id_guid.starts_with("wlx") && !a.description.contains("mt76"));
        assert!(
            !has_internal_before,
            "External mt76x2u adapter should be sorted before internal interfaces: {adapters:?}"
        );
        assert!(mt.monitor_supported);

        let is_root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .is_some_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "0"
            });

        if !is_root {
            println!(
                "Detected MT7612U adapter {:?}; skipping privileged Monitor/pcap capture (run with sudo to exercise live RF).",
                mt.description
            );
            return;
        }

        struct RestoreNormalOnDrop(String);
        impl Drop for RestoreNormalOnDrop {
            fn drop(&mut self) {
                let _ = set_adapter_monitor_mode(&self.0, CaptureMode::Normal);
            }
        }

        let iface = mt.id_guid.clone();
        let _guard = RestoreNormalOnDrop(iface.clone());

        set_adapter_monitor_mode(&iface, CaptureMode::Monitor)
            .expect("enter monitor mode on mt76x2u");
        let sysfs_type = format!("/sys/class/net/{iface}/type");
        assert_eq!(
            std::fs::read_to_string(&sysfs_type).unwrap().trim(),
            "803",
            "expected ARPHRD_IEEE80211_RADIOTAP (803) in monitor mode"
        );

        for ch in [1u32, 6, 11, 36] {
            set_adapter_channel(&iface, ch)
                .unwrap_or_else(|e| panic!("failed to tune {iface} to channel {ch}: {e}"));
        }

        set_adapter_monitor_mode(&iface, CaptureMode::Normal)
            .expect("restore managed mode on mt76x2u");
        assert_ne!(
            std::fs::read_to_string(&sysfs_type).unwrap().trim(),
            "803",
            "expected managed mode after restore"
        );

        // Exercise full live Radiotap capture loop with Hopper plan
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let (tx, rx) = crossbeam_channel::unbounded();
        let guid = mt.id_guid.clone();
        let dev = mt.npf_device_name.clone();

        let handle = std::thread::spawn(move || {
            live::run_live_capture_loop_with_channel(
                &guid,
                &dev,
                LiveChannelPlan::Hopper,
                &stop_clone,
                &tx,
            );
        });

        let start = Instant::now();
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let mut raw_count = 0usize;
        let mut errors = Vec::new();
        let mut completed_count = None;

        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(CaptureEvent::Packet { ts_us, data }) => {
                    raw_count += 1;
                    analyzer.ingest_radiotap_packet(&data, ts_us);
                }
                Ok(CaptureEvent::Completed { total_packets, .. }) => {
                    completed_count = Some(total_packets);
                    break;
                }
                Ok(CaptureEvent::Error(err)) => {
                    errors.push(err);
                    break;
                }
                Ok(CaptureEvent::Progress(_))
                | Ok(CaptureEvent::ChannelSwitch { .. })
                | Ok(CaptureEvent::FileMetadata(_))
                | Ok(CaptureEvent::Notice(_)) => {}
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
            }
            if start.elapsed() >= Duration::from_secs(4)
                || (raw_count >= 25 && start.elapsed() >= Duration::from_millis(2200))
            {
                stop_flag.store(true, Ordering::Relaxed);
            }
        }

        stop_flag.store(true, Ordering::Relaxed);
        let _ = handle.join();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                CaptureEvent::Packet { ts_us, data } => {
                    raw_count += 1;
                    analyzer.ingest_radiotap_packet(&data, ts_us);
                }
                CaptureEvent::Completed { total_packets, .. } => {
                    completed_count = Some(total_packets);
                }
                CaptureEvent::Error(err) => errors.push(err),
                CaptureEvent::Progress(_)
                | CaptureEvent::ChannelSwitch { .. }
                | CaptureEvent::FileMetadata(_)
                | CaptureEvent::Notice(_) => {}
            }
        }

        assert!(
            errors.is_empty(),
            "live capture emitted error(s): {errors:?}"
        );
        assert!(
            raw_count > 0,
            "expected > 0 live 802.11 Radiotap packets on {iface}"
        );
        assert_ne!(
            std::fs::read_to_string(&sysfs_type).unwrap().trim(),
            "803",
            "live capture Drop guard must restore Normal mode on exit"
        );

        let snap = analyzer.snapshot(None, None, &FilterQuery::default());
        println!(
            "Live MT7612U capture ({iface}): {raw_count} packets (completed={completed_count:?}), {} channels, {} BSSIDs",
            snap.tree.channels.len(),
            snap.tree.all_bssids().len()
        );
        assert!(
            !snap.tree.channels.is_empty(),
            "expected analyzed snapshot to contain at least one RF channel"
        );
    }
}
