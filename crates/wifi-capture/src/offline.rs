// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline `.pcap` and `.pcapng` streaming reader and filtered exporter (`pcap-file`).

use std::borrow::Cow;
use std::cell::Cell;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crossbeam_channel::Sender;
use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::blocks::section_header::{SectionHeaderBlock, SectionHeaderOption};
use pcap_file::pcapng::{Block, PcapNgBlock, PcapNgReader, PcapNgWriter};
use wifi_core::CaptureAnalyzer;
use wifi_core::crypto_wpa::Sha256Hasher;
use wifi_core::provenance::to_lower_hex;

use crate::{ActionableCaptureError, CaptureEvent, CaptureProgress};

pub use wifi_core::MAX_PCAPNG_INTERFACES;

/// Hard per-packet payload byte ceiling enforced before copying decoded packet slices into heap buffers.
pub const MAX_CAPTURED_PACKET_BYTES: usize = 65_536;

pub(crate) fn bounded_packet_vec(data: &[u8]) -> Vec<u8> {
    data[..data.len().min(MAX_CAPTURED_PACKET_BYTES)].to_vec()
}

struct CountingReader<'a, R: Read> {
    inner: R,
    bytes_read: &'a Cell<u64>,
    hasher: Option<&'a mut Sha256Hasher>,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read.set(self.bytes_read.get() + n as u64);
        if let Some(hasher) = self.hasher.as_deref_mut()
            && n > 0
        {
            hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn record_shb_options(shb: &SectionHeaderBlock<'_>, meta: &mut CaptureFileMetadata) {
    for opt in &shb.options {
        match opt {
            SectionHeaderOption::Hardware(s) if !s.is_empty() && meta.shb_hardware.is_none() => {
                meta.shb_hardware = Some(s.as_ref().to_owned());
            }
            SectionHeaderOption::OS(s) if !s.is_empty() && meta.shb_os.is_none() => {
                meta.shb_os = Some(s.as_ref().to_owned());
            }
            SectionHeaderOption::UserApplication(s)
                if !s.is_empty() && meta.shb_userappl.is_none() =>
            {
                meta.shb_userappl = Some(s.as_ref().to_owned());
            }
            _ => {}
        }
    }
}

fn record_idb_options(idb: &InterfaceDescriptionBlock<'_>, meta: &mut CaptureFileMetadata) {
    for opt in &idb.options {
        match opt {
            InterfaceDescriptionOption::IfName(s) if !s.is_empty() && meta.if_name.is_none() => {
                meta.if_name = Some(s.as_ref().to_owned());
            }
            InterfaceDescriptionOption::IfDescription(s)
                if !s.is_empty() && meta.if_description.is_none() =>
            {
                meta.if_description = Some(s.as_ref().to_owned());
            }
            _ => {}
        }
    }
}

fn ensure_radiotap(link: DataLink, path: &Path) -> Result<(), ActionableCaptureError> {
    if link == DataLink::IEEE802_11_RADIOTAP {
        Ok(())
    } else {
        Err(ActionableCaptureError {
            what_happened: format!(
                "'{}' is not in 802.11 Radiotap format ({link:?}).",
                path.display()
            ),
            why_it_happened: "This trace was captured in Ethernet (EN10MB) or raw IP mode; RF signal (RSSI), MCS rate, and 802.11 Management/IE headers are missing.".into(),
            what_to_do_next: "Enable Monitor Mode on your adapter and re-capture, or open a .pcap/.pcapng trace with Radiotap (DLT 127).".into(),
            can_fallback_to_offline: true,
        requires_elevation: false,
        })
    }
}

pub fn read_file_packets(
    path: &Path,
    on_packet: impl FnMut(u64, Vec<u8>) -> bool,
    on_progress: impl FnMut(CaptureProgress),
) -> Result<(u64, u64), ActionableCaptureError> {
    let (count, dur, _) = read_file_packets_with_meta(path, on_packet, on_progress, false)?;
    Ok((count, dur))
}

/// Reads packets from a `.pcap` or `.pcapng` file while optionally computing SHA-256 and SHB/IDB provenance.
pub fn read_file_packets_with_meta(
    path: &Path,
    mut on_packet: impl FnMut(u64, Vec<u8>) -> bool,
    mut on_progress: impl FnMut(CaptureProgress),
    compute_metadata: bool,
) -> Result<(u64, u64, CaptureFileMetadata), ActionableCaptureError> {
    let started = Instant::now();
    let total_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let file = File::open(path).map_err(|e| ActionableCaptureError {
        what_happened: format!("Failed to open capture file: {}", path.display()),
        why_it_happened: format!("OS file error: {e}"),
        what_to_do_next:
            "Verify the file path and read permissions, or choose another .pcap/.pcapng file."
                .into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    })?;

    let mut peek = [0u8; 4];
    let mut raw_reader = BufReader::new(file);
    if let Err(e) = raw_reader.read_exact(&mut peek) {
        let is_short = e.kind() == std::io::ErrorKind::UnexpectedEof;
        return Err(ActionableCaptureError {
            what_happened: if is_short {
                "Capture file is too short or empty.".into()
            } else {
                "Failed to read capture file.".into()
            },
            why_it_happened: if is_short {
                "No valid PCAP/PCAPNG header found (< 4 bytes).".into()
            } else {
                e.to_string()
            },
            what_to_do_next: "Select a valid .pcap or .pcapng trace.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    let is_pcapng = peek == [0x0A, 0x0D, 0x0D, 0x0A];
    let chained = std::io::Cursor::new(peek).chain(raw_reader);
    let bytes_counter = Cell::new(0u64);
    let mut hasher = compute_metadata.then(Sha256Hasher::new);
    let mut meta = CaptureFileMetadata::default();
    let mut reader = CountingReader {
        inner: chained,
        bytes_read: &bytes_counter,
        hasher: hasher.as_mut(),
    };

    let mut packet_count = 0u64;
    let mut stopped_early = false;
    if is_pcapng {
        let mut ng = PcapNgReader::new(&mut reader).map_err(|e| ActionableCaptureError {
            what_happened: "Failed to parse PCAPNG stream.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next: "Inspect the file in Wireshark or re-save it as standard PCAP.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })?;
        record_shb_options(ng.section(), &mut meta);
        let mut interfaces: Vec<wifi_core::PcapNgIfaceMeta> = Vec::new();
        while let Some(block_res) = ng.next_block() {
            let block = block_res.map_err(|e| ActionableCaptureError {
                what_happened: "Error while reading PCAPNG block.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "The trace may be truncated; try another valid capture file."
                    .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            })?;
            match block {
                Block::SectionHeader(shb) => {
                    record_shb_options(&shb, &mut meta);
                    interfaces.clear();
                }
                Block::InterfaceDescription(idb) => {
                    if interfaces.len() >= MAX_PCAPNG_INTERFACES {
                        return Err(ActionableCaptureError {
                            what_happened: format!(
                                "PCAPNG exceeds maximum supported interfaces ({MAX_PCAPNG_INTERFACES})."
                            ),
                            why_it_happened:
                                "Too many InterfaceDescriptionBlocks in a single PCAPNG section."
                                    .into(),
                            what_to_do_next:
                                "Split the trace or export a subset before opening in RadAir."
                                    .into(),
                            can_fallback_to_offline: true,
                            requires_elevation: false,
                        });
                    }
                    record_idb_options(&idb, &mut meta);
                    interfaces.push(wifi_core::PcapNgIfaceMeta::from_idb(&idb));
                }
                Block::EnhancedPacket(epb) => {
                    let iface = if interfaces.is_empty() {
                        wifi_core::PcapNgIfaceMeta {
                            linktype: DataLink::IEEE802_11_RADIOTAP,
                            tsresol: None,
                            tsoffset_s: 0,
                        }
                    } else {
                        *interfaces
                            .get(epb.interface_id as usize)
                            .ok_or_else(|| ActionableCaptureError {
                                what_happened: format!(
                                    "PCAPNG packet references unknown interface_id {}.",
                                    epb.interface_id
                                ),
                                why_it_happened:
                                    "EnhancedPacketBlock interface_id exceeds declared InterfaceDescriptionBlocks."
                                        .into(),
                                what_to_do_next:
                                    "Re-save the capture in Wireshark or check PCAPNG section integrity."
                                        .into(),
                                can_fallback_to_offline: true,
                                requires_elevation: false,
                            })?
                    };
                    ensure_radiotap(iface.linktype, path)?;
                    let raw_ticks = epb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                    let ts_us = iface.epb_ts_us(raw_ticks);
                    if !on_packet(ts_us, bounded_packet_vec(epb.data.as_ref())) {
                        stopped_early = true;
                        break;
                    }
                    packet_count += 1;
                    if packet_count.is_multiple_of(250) {
                        on_progress(CaptureProgress {
                            bytes_read: bytes_counter.get(),
                            total_bytes,
                            packets_read: packet_count,
                        });
                    }
                }
                Block::SimplePacket(spb) => {
                    let link = interfaces
                        .first()
                        .map(|m| m.linktype)
                        .unwrap_or(DataLink::IEEE802_11_RADIOTAP);
                    ensure_radiotap(link, path)?;
                    if !on_packet(0, bounded_packet_vec(spb.data.as_ref())) {
                        stopped_early = true;
                        break;
                    }
                    packet_count += 1;
                    if packet_count.is_multiple_of(250) {
                        on_progress(CaptureProgress {
                            bytes_read: bytes_counter.get(),
                            total_bytes,
                            packets_read: packet_count,
                        });
                    }
                }
                _ => {}
            }
        }
    } else {
        let mut pcap = PcapReader::new(&mut reader).map_err(|e| ActionableCaptureError {
            what_happened: "Invalid PCAP header.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next: "Verify that the file is in .pcap or .pcapng format.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })?;
        ensure_radiotap(pcap.header().datalink, path)?;
        while let Some(pkt_res) = pcap.next_packet() {
            let pkt = pkt_res.map_err(|e| ActionableCaptureError {
                what_happened: "Error while reading PCAP packet.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "The end of the trace file may be truncated.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            })?;
            let ts_us = pkt.timestamp.as_micros().min((u64::MAX / 2) as u128) as u64;
            if !on_packet(ts_us, bounded_packet_vec(pkt.data.as_ref())) {
                stopped_early = true;
                break;
            }
            packet_count += 1;
            if packet_count.is_multiple_of(250) {
                on_progress(CaptureProgress {
                    bytes_read: bytes_counter.get(),
                    total_bytes,
                    packets_read: packet_count,
                });
            }
        }
    }

    if stopped_early {
        return Ok((packet_count, started.elapsed().as_millis() as u64, meta));
    }

    if compute_metadata {
        let mut tail = [0u8; 4096];
        loop {
            match reader.read(&mut tail) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    if let Some(h) = hasher {
        meta.file_bytes = bytes_counter.get().max(total_bytes);
        meta.file_sha256 = to_lower_hex(&h.finalize());
    }

    on_progress(CaptureProgress {
        bytes_read: total_bytes,
        total_bytes,
        packets_read: packet_count,
    });

    Ok((packet_count, started.elapsed().as_millis() as u64, meta))
}

/// Streams packets, inline file provenance metadata, and progress events from `path` over `tx`.
pub fn stream_capture_file(
    path: &Path,
    tx: &Sender<CaptureEvent>,
) -> Result<u64, ActionableCaptureError> {
    let mut channel_closed = false;
    let (count, duration_ms, meta) = read_file_packets_with_meta(
        path,
        |ts_us, data| {
            if tx.send(CaptureEvent::Packet { ts_us, data }).is_err() {
                channel_closed = true;
                false
            } else {
                true
            }
        },
        |prog| {
            let _ = tx.send(CaptureEvent::Progress(prog));
        },
        true,
    )?;
    if !channel_closed {
        let _ = tx.send(CaptureEvent::FileMetadata(meta));
        let _ = tx.send(CaptureEvent::Completed {
            total_packets: count,
            duration_ms,
        });
    }
    Ok(count)
}

/// Synchronously streams `path` into `analyzer`, reporting determinate progress.
pub fn load_capture_file_into_analyzer(
    path: &Path,
    analyzer: &mut CaptureAnalyzer,
    on_progress: impl FnMut(CaptureProgress),
) -> Result<u64, ActionableCaptureError> {
    let (count, _) = read_file_packets(
        path,
        |ts_us, data| {
            analyzer.ingest_radiotap_packet(&data, ts_us);
            true
        },
        on_progress,
    )?;
    Ok(count)
}

/// Provenance metadata read from an existing capture file (SHA-256 + PCAPNG SHB/IDB blocks).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaptureFileMetadata {
    pub file_bytes: u64,
    pub file_sha256: String,
    pub shb_hardware: Option<String>,
    pub shb_os: Option<String>,
    pub shb_userappl: Option<String>,
    pub if_name: Option<String>,
    pub if_description: Option<String>,
}

/// Optional SHB/IDB provenance metadata embedded when writing `.pcapng` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PcapNgWriteMetadata {
    pub shb_hardware: Option<String>,
    pub shb_os: Option<String>,
    pub if_name: Option<String>,
    pub if_description: Option<String>,
}

/// Host hardware/driver/kernel provenance tuple (`adapter_model`, `driver_name`, `kernel_release`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCaptureInfo {
    pub adapter_model: Option<String>,
    pub driver_name: Option<String>,
    pub kernel_release: Option<String>,
}

/// Collects host OS/kernel and optional Linux adapter driver metadata safely without panicking.
pub fn collect_host_capture_info(adapter_iface: Option<&str>) -> HostCaptureInfo {
    #[cfg(target_os = "linux")]
    {
        let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut driver_name = None;
        let mut adapter_model = None;
        if let Some(iface) = adapter_iface
            && crate::radio_linux::is_safe_adapter_ident(iface)
        {
            let dev_dir = Path::new("/sys/class/net").join(iface).join("device");
            if let Ok(uevent) = std::fs::read_to_string(dev_dir.join("uevent")) {
                driver_name = uevent
                    .lines()
                    .find_map(|l| l.strip_prefix("DRIVER=").map(|d| d.trim().to_owned()));
            }
            for candidate in [dev_dir.clone(), dev_dir.join("..")] {
                let mfg = std::fs::read_to_string(candidate.join("manufacturer"))
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                let prod = std::fs::read_to_string(candidate.join("product"))
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                match (mfg, prod) {
                    (Some(m), Some(p)) => {
                        adapter_model = Some(format!("{m} {p}"));
                        break;
                    }
                    (None, Some(p)) => {
                        adapter_model = Some(p);
                        break;
                    }
                    _ => {}
                }
            }
        }
        HostCaptureInfo {
            adapter_model,
            driver_name,
            kernel_release,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = adapter_iface;
        HostCaptureInfo {
            adapter_model: None,
            driver_name: None,
            kernel_release: Some(format!(
                "{}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )),
        }
    }
}

/// Builds `PcapNgWriteMetadata` from runtime OS/adapter info.
pub fn build_write_metadata(adapter_iface: Option<&str>) -> PcapNgWriteMetadata {
    let host = collect_host_capture_info(adapter_iface);
    let shb_os = Some(match host.kernel_release {
        Some(ref k) if cfg!(target_os = "linux") => format!("Linux {k}"),
        Some(ref k) => k.clone(),
        None => std::env::consts::OS.to_owned(),
    });
    let if_description = match (
        adapter_iface,
        host.driver_name.as_deref(),
        host.adapter_model.as_deref(),
    ) {
        (Some(iface), Some(drv), Some(mdl)) => Some(format!("{iface} ({drv}; {mdl})")),
        (Some(iface), Some(drv), None) => Some(format!("{iface} ({drv})")),
        (Some(iface), None, Some(mdl)) => Some(format!("{iface} ({mdl})")),
        (Some(iface), None, None) => Some(iface.to_owned()),
        _ => None,
    };
    PcapNgWriteMetadata {
        shb_hardware: host.adapter_model,
        shb_os,
        if_name: adapter_iface.map(str::to_owned),
        if_description,
    }
}

/// Computes streaming SHA-256 + byte length and reads PCAPNG SHB/IDB provenance options.
pub fn read_pcapng_capture_metadata(
    path: &Path,
) -> Result<CaptureFileMetadata, ActionableCaptureError> {
    let mut f = File::open(path).map_err(|e| ActionableCaptureError {
        what_happened: format!("Failed to open capture file for digest: {}", path.display()),
        why_it_happened: e.to_string(),
        what_to_do_next: "Verify file path and read permissions.".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    })?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; 65_536];
    let mut file_bytes = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| ActionableCaptureError {
            what_happened: format!("Failed while hashing capture file: {}", path.display()),
            why_it_happened: e.to_string(),
            what_to_do_next: "Check storage health and retry.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file_bytes = file_bytes.saturating_add(n as u64);
    }
    let file_sha256 = to_lower_hex(&hasher.finalize());
    let mut meta = CaptureFileMetadata {
        file_bytes,
        file_sha256,
        ..Default::default()
    };

    if let Ok(mut hdr_file) = File::open(path) {
        let mut peek = [0u8; 4];
        if hdr_file.read_exact(&mut peek).is_ok()
            && peek == [0x0A, 0x0D, 0x0D, 0x0A]
            && let Ok(reopened) = File::open(path)
            && let Ok(mut ng) = PcapNgReader::new(BufReader::new(reopened))
        {
            for opt in &ng.section().options {
                match opt {
                    SectionHeaderOption::Hardware(s) if !s.is_empty() => {
                        meta.shb_hardware = Some(s.as_ref().to_owned());
                    }
                    SectionHeaderOption::OS(s) if !s.is_empty() => {
                        meta.shb_os = Some(s.as_ref().to_owned());
                    }
                    SectionHeaderOption::UserApplication(s) if !s.is_empty() => {
                        meta.shb_userappl = Some(s.as_ref().to_owned());
                    }
                    _ => {}
                }
            }
            while let Some(Ok(block)) = ng.next_block() {
                match block {
                    Block::InterfaceDescription(idb) => {
                        for opt in &idb.options {
                            match opt {
                                InterfaceDescriptionOption::IfName(s)
                                    if !s.is_empty() && meta.if_name.is_none() =>
                                {
                                    meta.if_name = Some(s.as_ref().to_owned());
                                }
                                InterfaceDescriptionOption::IfDescription(s)
                                    if !s.is_empty() && meta.if_description.is_none() =>
                                {
                                    meta.if_description = Some(s.as_ref().to_owned());
                                }
                                _ => {}
                            }
                        }
                    }
                    Block::EnhancedPacket(_) | Block::SimplePacket(_) => break,
                    _ => {}
                }
            }
        }
    }
    Ok(meta)
}

fn make_section_header(meta: &PcapNgWriteMetadata) -> SectionHeaderBlock<'static> {
    let mut shb = SectionHeaderBlock::default();
    if let Some(ref hw) = meta.shb_hardware {
        shb.options
            .push(SectionHeaderOption::Hardware(Cow::Owned(hw.clone())));
    }
    if let Some(ref os) = meta.shb_os {
        shb.options
            .push(SectionHeaderOption::OS(Cow::Owned(os.clone())));
    }
    shb.options
        .push(SectionHeaderOption::UserApplication(Cow::Owned(format!(
            "RadAir {}",
            env!("CARGO_PKG_VERSION")
        ))));
    shb
}

fn make_radiotap_idb(meta: &PcapNgWriteMetadata) -> InterfaceDescriptionBlock<'static> {
    let mut options = Vec::new();
    if let Some(ref name) = meta.if_name {
        options.push(InterfaceDescriptionOption::IfName(Cow::Owned(name.clone())));
    }
    if let Some(ref desc) = meta.if_description {
        options.push(InterfaceDescriptionOption::IfDescription(Cow::Owned(
            desc.clone(),
        )));
    }
    options.push(InterfaceDescriptionOption::IfTsResol(9));
    InterfaceDescriptionBlock {
        linktype: DataLink::IEEE802_11_RADIOTAP,
        snaplen: 65535,
        options,
    }
}

/// Writes borrowed `(ts_us, radiotap_bytes)` slices directly to `.pcapng` without cloning buffers.
pub fn export_packet_slices_to_pcapng<'a>(
    path: &Path,
    packets: impl IntoIterator<Item = (u64, &'a [u8])>,
) -> Result<usize, ActionableCaptureError> {
    export_packet_slices_to_pcapng_with_meta(path, packets, &build_write_metadata(None))
}

/// Writes borrowed `(ts_us, radiotap_bytes)` slices directly to `.pcapng` with SHB/IDB provenance.
pub fn export_packet_slices_to_pcapng_with_meta<'a>(
    path: &Path,
    packets: impl IntoIterator<Item = (u64, &'a [u8])>,
    meta: &PcapNgWriteMetadata,
) -> Result<usize, ActionableCaptureError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = File::create(path).map_err(|e| ActionableCaptureError {
        what_happened: format!("Failed to create export file: {}", path.display()),
        why_it_happened: e.to_string(),
        what_to_do_next: "Select a writable folder such as Desktop or Documents.".into(),
        can_fallback_to_offline: false,
        requires_elevation: false,
    })?;

    let mut writer =
        PcapNgWriter::with_section_header(BufWriter::new(file), make_section_header(meta))
            .map_err(|e| ActionableCaptureError {
                what_happened: "Failed to initialize PCAPNG writer.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space and try again.".into(),
                can_fallback_to_offline: false,
                requires_elevation: false,
            })?;

    let idb = make_radiotap_idb(meta);
    writer
        .write_block(&idb.into_block())
        .map_err(|e| ActionableCaptureError {
            what_happened: "Failed to write PCAPNG interface block.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next: "Try exporting again.".into(),
            can_fallback_to_offline: false,
            requires_elevation: false,
        })?;

    let mut written = 0usize;
    for (ts_us, data) in packets {
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_micros(ts_us),
            original_len: data.len().min(u32::MAX as usize) as u32,
            data: Cow::Borrowed(data),
            options: vec![],
        };
        writer
            .write_block(&epb.into_block())
            .map_err(|e| ActionableCaptureError {
                what_happened: "Error while writing PCAPNG packet block.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space.".into(),
                can_fallback_to_offline: false,
                requires_elevation: false,
            })?;
        written += 1;
    }
    writer
        .get_mut()
        .flush()
        .map_err(|e| ActionableCaptureError {
            what_happened: "Failed to flush exported PCAPNG file.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next: "Check available disk space.".into(),
            can_fallback_to_offline: false,
            requires_elevation: false,
        })?;
    Ok(written)
}

struct StagedFileSink {
    file: File,
    file_len: u64,
    pending: Vec<u8>,
    staged: Vec<u8>,
}

impl StagedFileSink {
    fn new(file: File) -> Self {
        Self {
            file,
            file_len: 0,
            pending: Vec::with_capacity(65_536),
            staged: Vec::with_capacity(2_048),
        }
    }

    fn discard_staged(&mut self) {
        self.staged.clear();
    }

    fn flush_pending(&mut self) -> std::io::Result<()> {
        if self.pending.is_empty() {
            return self.file.flush();
        }
        match self.file.write_all(&self.pending) {
            Ok(()) => {
                self.file_len = self.file_len.saturating_add(self.pending.len() as u64);
                self.pending.clear();
                self.file.flush()
            }
            Err(e) => {
                let _ = self.file.set_len(self.file_len);
                let _ = self.file.seek(SeekFrom::Start(self.file_len));
                self.pending.clear();
                Err(e)
            }
        }
    }

    fn commit_staged(&mut self, force_flush: bool) -> std::io::Result<()> {
        self.pending.extend_from_slice(&self.staged);
        self.staged.clear();
        if force_flush || self.pending.len() >= 65_536 {
            self.flush_pending()?;
        }
        Ok(())
    }

    fn total_bytes(&self) -> u64 {
        self.file_len.saturating_add(self.pending.len() as u64)
    }
}

impl Write for StagedFileSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.staged.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_pending()
    }
}

impl Drop for StagedFileSink {
    fn drop(&mut self) {
        self.staged.clear();
        let _ = self.flush_pending();
    }
}

/// Rolling streaming `.pcapng` writer for packets evicted above the in-memory UI buffer cap.
pub struct PcapNgSpillWriter {
    writer: PcapNgWriter<StagedFileSink>,
}

impl PcapNgSpillWriter {
    pub fn create(path: &Path) -> Result<Self, ActionableCaptureError> {
        Self::create_with_meta(path, &build_write_metadata(None))
    }

    pub fn create_with_meta(
        path: &Path,
        meta: &PcapNgWriteMetadata,
    ) -> Result<Self, ActionableCaptureError> {
        Self::open_internal(path, meta, false)
    }

    /// Creates or truncates a user-chosen `.pcapng` output path with SHB/IDB provenance.
    pub fn create_output_with_meta(
        path: &Path,
        meta: &PcapNgWriteMetadata,
    ) -> Result<Self, ActionableCaptureError> {
        Self::open_internal(path, meta, true)
    }

    pub fn bytes_written(&self) -> u64 {
        self.writer.get_ref().total_bytes()
    }

    fn open_internal(
        path: &Path,
        meta: &PcapNgWriteMetadata,
        allow_overwrite: bool,
    ) -> Result<Self, ActionableCaptureError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true);
        if allow_overwrite {
            opts.create(true).truncate(true);
        } else {
            opts.create_new(true);
        }
        #[cfg(unix)]
        if !allow_overwrite {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path).map_err(|e| ActionableCaptureError {
            what_happened: format!("Failed to create capture file: {}", path.display()),
            why_it_happened: e.to_string(),
            what_to_do_next: "Ensure output directory is writable.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })?;
        let mut writer = match PcapNgWriter::with_section_header(
            StagedFileSink::new(file),
            make_section_header(meta),
        ) {
            Ok(w) => w,
            Err(e) => {
                if !allow_overwrite {
                    let _ = std::fs::remove_file(path);
                }
                return Err(ActionableCaptureError {
                    what_happened: "Failed to initialize PCAPNG writer.".into(),
                    why_it_happened: e.to_string(),
                    what_to_do_next: "Check available disk space.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
        };
        if let Err(e) = writer.get_mut().commit_staged(false) {
            drop(writer);
            if !allow_overwrite {
                let _ = std::fs::remove_file(path);
            }
            return Err(ActionableCaptureError {
                what_happened: "Failed to write PCAPNG section header.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        }
        let idb = make_radiotap_idb(meta);
        if let Err(e) = writer
            .write_block(&idb.into_block())
            .map_err(|e| std::io::Error::other(e.to_string()))
            .and_then(|_| writer.get_mut().commit_staged(true))
        {
            drop(writer);
            if !allow_overwrite {
                let _ = std::fs::remove_file(path);
            }
            return Err(ActionableCaptureError {
                what_happened: "Failed to write PCAPNG interface block.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        }
        Ok(Self { writer })
    }

    pub fn append_packet(&mut self, ts_us: u64, data: &[u8]) -> Result<(), ActionableCaptureError> {
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_micros(ts_us),
            original_len: data.len().min(u32::MAX as usize) as u32,
            data: Cow::Borrowed(data),
            options: vec![],
        };
        if let Err(e) = self.writer.write_block(&epb.into_block()) {
            self.writer.get_mut().discard_staged();
            return Err(ActionableCaptureError {
                what_happened: "Failed to append packet to PCAPNG spill file.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        }
        self.writer
            .get_mut()
            .commit_staged(false)
            .map_err(|e| ActionableCaptureError {
                what_happened: "Failed to write packet block to PCAPNG spill file.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            })
    }

    pub fn flush(&mut self) -> Result<(), ActionableCaptureError> {
        self.writer
            .get_mut()
            .commit_staged(true)
            .map_err(|e| ActionableCaptureError {
                what_happened: "Failed to flush PCAPNG capture file.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            })
    }
}

/// Size-bounded rotating `.pcapng` ring-buffer recorder for long unattended field captures.
pub struct PcapNgRingWriter {
    dir: std::path::PathBuf,
    base_name: String,
    max_bytes_per_file: u64,
    max_files: usize,
    seq: u64,
    current_bytes: u64,
    active: Option<PcapNgSpillWriter>,
    created_files: std::collections::VecDeque<std::path::PathBuf>,
}

impl PcapNgRingWriter {
    pub fn new(
        dir: std::path::PathBuf,
        base_name: impl Into<String>,
        max_bytes_per_file: u64,
        max_files: usize,
    ) -> Self {
        let base = base_name.into();
        let initial_seq = scan_max_ring_seq(&dir, &base);
        Self {
            dir,
            base_name: base,
            max_bytes_per_file: max_bytes_per_file.max(1_024),
            max_files: max_files.max(1),
            seq: initial_seq,
            current_bytes: 0,
            active: None,
            created_files: std::collections::VecDeque::new(),
        }
    }

    fn rotate(&mut self) -> Result<(), ActionableCaptureError> {
        if let Some(mut old_writer) = self.active.take() {
            old_writer.flush()?;
        }
        while self.created_files.len() >= self.max_files {
            if let Some(old) = self.created_files.pop_front() {
                let _ = std::fs::remove_file(old);
            }
        }
        for _ in 0..10_000 {
            self.seq = self.seq.saturating_add(1);
            let path = self
                .dir
                .join(format!("{}_{:04}.pcapng", self.base_name, self.seq));
            if path.exists() {
                continue;
            }
            let writer = PcapNgSpillWriter::create(&path)?;
            self.current_bytes = writer.bytes_written().max(64);
            self.active = Some(writer);
            self.created_files.push_back(path);
            return Ok(());
        }
        Err(ActionableCaptureError {
            what_happened: "Exhausted sequence slots when rotating PCAPNG ring buffer.".into(),
            why_it_happened: "Too many existing ring buffer files in output directory.".into(),
            what_to_do_next: "Clean old .pcapng files from the ring directory.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })
    }

    pub fn append_packet(&mut self, ts_us: u64, data: &[u8]) -> Result<(), ActionableCaptureError> {
        let approx_block = (data.len() as u64).saturating_add(40);
        if self.active.is_none()
            || self.current_bytes.saturating_add(approx_block) > self.max_bytes_per_file
        {
            self.rotate()?;
        }
        if let Some(ref mut w) = self.active {
            w.append_packet(ts_us, data)?;
            self.current_bytes = self.current_bytes.saturating_add(approx_block);
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), ActionableCaptureError> {
        if let Some(ref mut w) = self.active {
            w.flush()?;
        }
        Ok(())
    }

    pub fn retained_files(&self) -> Vec<std::path::PathBuf> {
        self.created_files.iter().cloned().collect()
    }
}

fn scan_max_ring_seq(dir: &Path, base_name: &str) -> u64 {
    let prefix = format!("{base_name}_");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut max_seq = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix(&prefix)
            && let Some(num_str) = rest.strip_suffix(".pcapng")
            && let Ok(n) = num_str.parse::<u64>()
        {
            max_seq = max_seq.max(n);
        }
    }
    max_seq
}

/// Computes the `.dwell.csv` sidecar path paired with a `.pcap` or `.pcapng` trace file.
pub fn dwell_sidecar_path(capture_path: &Path) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}.dwell.csv", capture_path.display()))
}

/// Writes channel dwell segments as a CSV sidecar (`start_ts_us,end_ts_us,band,channel,width_mhz,ok`).
pub fn write_dwell_csv(
    path: &Path,
    segments: &[wifi_core::ChannelDwellSegment],
) -> Result<(), ActionableCaptureError> {
    use std::io::Write;
    let file = File::create(path).map_err(|e| ActionableCaptureError {
        what_happened: format!("Failed to create dwell log: {}", path.display()),
        why_it_happened: e.to_string(),
        what_to_do_next: "Verify directory write permissions.".into(),
        can_fallback_to_offline: false,
        requires_elevation: false,
    })?;
    let mut w = BufWriter::new(file);
    if let Err(e) = writeln!(w, "start_ts_us,end_ts_us,band,channel,width_mhz,ok") {
        return Err(ActionableCaptureError {
            what_happened: "Failed writing dwell CSV header.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next: "Check available disk space.".into(),
            can_fallback_to_offline: false,
            requires_elevation: false,
        });
    }
    for s in segments {
        if let Err(e) = writeln!(
            w,
            "{},{},{},{},{},{}",
            s.start_ts_us,
            s.end_ts_us,
            s.band.label(),
            s.channel,
            s.width_mhz,
            s.ok
        ) {
            return Err(ActionableCaptureError {
                what_happened: "Failed writing dwell segment row.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Check available disk space.".into(),
                can_fallback_to_offline: false,
                requires_elevation: false,
            });
        }
    }
    w.flush().map_err(|e| ActionableCaptureError {
        what_happened: "Failed flushing dwell log CSV.".into(),
        why_it_happened: e.to_string(),
        what_to_do_next: "Check available disk space.".into(),
        can_fallback_to_offline: false,
        requires_elevation: false,
    })?;
    Ok(())
}

/// Reads a `.dwell.csv` sidecar written by RadAir live/headless capture.
pub fn read_dwell_csv(
    path: &Path,
) -> Result<Vec<wifi_core::ChannelDwellSegment>, ActionableCaptureError> {
    let raw = std::fs::read_to_string(path).map_err(|e| ActionableCaptureError {
        what_happened: format!("Failed to read dwell log: {}", path.display()),
        why_it_happened: e.to_string(),
        what_to_do_next: "Verify dwell sidecar file permissions.".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    })?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("start_ts_us,") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() < 6 {
            continue;
        }
        let Ok(start_ts_us) = cols[0].trim().parse::<u64>() else {
            continue;
        };
        let Ok(end_ts_us) = cols[1].trim().parse::<u64>() else {
            continue;
        };
        let band = match cols[2].trim() {
            "2.4 GHz" => wifi_core::Band::Band24Ghz,
            "5 GHz" => wifi_core::Band::Band5Ghz,
            "6 GHz" => wifi_core::Band::Band6Ghz,
            _ => wifi_core::Band::Unknown,
        };
        let Ok(channel) = cols[3].trim().parse::<u8>() else {
            continue;
        };
        let width_mhz = cols[4].trim().parse::<u16>().unwrap_or(20);
        let ok = cols[5].trim() == "true" || cols[5].trim() == "1";
        out.push(wifi_core::ChannelDwellSegment {
            start_ts_us,
            end_ts_us,
            band,
            channel,
            width_mhz,
            ok,
        });
    }
    Ok(out)
}

fn resolve_headless_adapter_pair(
    iface: &str,
    adapters: &[crate::WirelessAdapter],
) -> (String, String) {
    let trimmed = iface.trim();
    if let Some(found) = adapters.iter().find(|a| {
        a.id_guid.eq_ignore_ascii_case(trimmed)
            || a.npf_device_name.eq_ignore_ascii_case(trimmed)
            || a.name.eq_ignore_ascii_case(trimmed)
    }) {
        return (found.id_guid.clone(), found.npf_device_name.clone());
    }
    const NPF_PREFIX: &str = r"\Device\NPF_";
    if trimmed
        .get(..NPF_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(NPF_PREFIX))
        && trimmed.len() > NPF_PREFIX.len()
    {
        return (trimmed[NPF_PREFIX.len()..].to_owned(), trimmed.to_owned());
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return (trimmed.to_owned(), format!(r"\Device\NPF_{trimmed}"));
    }
    (trimmed.to_owned(), trimmed.to_owned())
}

fn system_now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Captures live 802.11 Radiotap frames headlessly on `iface` for `duration`, saving `<out_path>`
/// and its paired `<out_path>.dwell.csv` sidecar.
pub fn run_headless_capture_to_file(
    iface: &str,
    plan: crate::LiveChannelPlan,
    duration: Duration,
    out_path: &Path,
) -> Result<(u64, usize), ActionableCaptureError> {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    crate::live::reset_signal_stop();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sig_guard = crate::live::install_signal_stop_watcher(&stop_flag);
    let res =
        run_headless_capture_to_file_internal(iface, plan, duration, out_path, false, &stop_flag);
    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(h) = sig_guard {
        let _ = h.join();
    }
    res
}

pub(crate) fn run_headless_capture_to_file_internal(
    iface: &str,
    plan: crate::LiveChannelPlan,
    duration: Duration,
    out_path: &Path,
    exclusive_0600: bool,
    stop_flag: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(u64, usize), ActionableCaptureError> {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    let adapters = crate::enumerate_wireless_adapters();
    let (guid_owned, dev_owned) = resolve_headless_adapter_pair(iface, &adapters);
    let meta = build_write_metadata(Some(&guid_owned));
    let mut writer = if exclusive_0600 {
        PcapNgSpillWriter::create_with_meta(out_path, &meta)?
    } else {
        PcapNgSpillWriter::create_output_with_meta(out_path, &meta)?
    };
    let stop_worker = Arc::clone(stop_flag);
    let (tx, rx) = crossbeam_channel::bounded::<CaptureEvent>(4_096);

    let worker = std::thread::spawn(move || {
        crate::live::run_live_capture_loop_with_channel(
            &guid_owned,
            &dev_owned,
            plan,
            &stop_worker,
            &tx,
        );
    });

    let effective_dur = duration.max(Duration::from_millis(200));
    let mut deadline: Option<Instant> = None;
    let mut analyzer = CaptureAnalyzer::default();
    let mut written = 0u64;
    let mut last_pkt_ts = 0u64;
    let mut capture_err: Option<ActionableCaptureError> = None;
    let mut write_err: Option<ActionableCaptureError> = None;

    loop {
        if crate::live::signal_stop_requested() || deadline.is_some_and(|d| Instant::now() >= d) {
            stop_flag.store(true, Ordering::Relaxed);
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(CaptureEvent::Packet { ts_us, data }) => {
                deadline.get_or_insert_with(|| Instant::now() + effective_dur);
                last_pkt_ts = last_pkt_ts.max(ts_us);
                if let Err(e) = writer.append_packet(ts_us, &data) {
                    write_err = Some(e);
                    stop_flag.store(true, Ordering::Relaxed);
                    break;
                }
                written += 1;
            }
            Ok(CaptureEvent::ChannelSwitch {
                ts_us,
                channel,
                width_mhz,
                ok,
            }) => {
                deadline.get_or_insert_with(|| Instant::now() + effective_dur);
                analyzer.record_channel_switch(ts_us, channel, width_mhz, ok);
            }
            Ok(CaptureEvent::Completed { .. }) => break,
            Ok(CaptureEvent::Error(e)) => {
                capture_err = Some(e);
                break;
            }
            Ok(CaptureEvent::Progress(_)) | Ok(CaptureEvent::FileMetadata(_)) => {}
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }
    }

    stop_flag.store(true, Ordering::Relaxed);
    drop(rx);
    let _ = worker.join();
    if let Err(e) = writer.flush() {
        write_err.get_or_insert(e);
    }

    let end_ts = system_now_us().max(last_pkt_ts);
    if end_ts > 0 {
        analyzer.finish_pending_dwell(end_ts);
    }
    let dwells = analyzer.effective_dwell_segments();
    if !dwells.is_empty() {
        write_dwell_csv(&dwell_sidecar_path(out_path), &dwells)?;
    }
    if let Some(err) = write_err {
        return Err(err);
    }
    if let Some(err) = capture_err
        && written == 0
    {
        return Err(err);
    }
    Ok((written, dwells.len()))
}

/// Captures live 802.11 Radiotap frames directly into an in-memory [`CaptureAnalyzer`]
/// without writing temporary files to disk.
pub fn run_headless_capture_to_analyzer(
    iface: &str,
    plan: crate::LiveChannelPlan,
    duration: Duration,
    fcs_mode: wifi_core::FcsFilterMode,
) -> Result<CaptureAnalyzer, ActionableCaptureError> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    crate::live::reset_signal_stop();
    let adapters = crate::enumerate_wireless_adapters();
    let (guid_owned, dev_owned) = resolve_headless_adapter_pair(iface, &adapters);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sig_guard = crate::live::install_signal_stop_watcher(&stop_flag);
    let stop_worker = Arc::clone(&stop_flag);
    let (tx, rx) = crossbeam_channel::bounded::<CaptureEvent>(4_096);

    let worker = std::thread::spawn(move || {
        crate::live::run_live_capture_loop_with_channel(
            &guid_owned,
            &dev_owned,
            plan,
            &stop_worker,
            &tx,
        );
    });

    let effective_dur = duration.max(Duration::from_millis(200));
    let mut deadline: Option<Instant> = None;
    let mut analyzer = CaptureAnalyzer::new(fcs_mode);
    let mut written = 0u64;
    let mut last_pkt_ts = 0u64;
    let mut capture_err: Option<ActionableCaptureError> = None;

    loop {
        if crate::live::signal_stop_requested() || deadline.is_some_and(|d| Instant::now() >= d) {
            stop_flag.store(true, Ordering::Relaxed);
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(CaptureEvent::Packet { ts_us, data }) => {
                deadline.get_or_insert_with(|| Instant::now() + effective_dur);
                last_pkt_ts = last_pkt_ts.max(ts_us);
                let _ = analyzer.ingest_radiotap_packet(&data, ts_us);
                written += 1;
            }
            Ok(CaptureEvent::ChannelSwitch {
                ts_us,
                channel,
                width_mhz,
                ok,
            }) => {
                deadline.get_or_insert_with(|| Instant::now() + effective_dur);
                analyzer.record_channel_switch(ts_us, channel, width_mhz, ok);
            }
            Ok(CaptureEvent::Completed { .. }) => break,
            Ok(CaptureEvent::Error(e)) => {
                capture_err = Some(e);
                break;
            }
            Ok(CaptureEvent::Progress(_)) | Ok(CaptureEvent::FileMetadata(_)) => {}
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }
    }

    stop_flag.store(true, Ordering::Relaxed);
    drop(rx);
    let _ = worker.join();
    if let Some(h) = sig_guard {
        let _ = h.join();
    }

    let end_ts = system_now_us().max(last_pkt_ts);
    if end_ts > 0 {
        analyzer.finish_pending_dwell(end_ts);
    }
    if let Some(err) = capture_err
        && written == 0
    {
        return Err(err);
    }
    Ok(analyzer)
}

/// Continuously streams live 802.11 frames across rolling sensor intervals while holding
/// Monitor Mode open once for the full session until stopped or `max_intervals` completes.
pub fn run_headless_sensor_stream(
    iface: &str,
    plan: crate::LiveChannelPlan,
    interval: Duration,
    max_intervals: Option<u64>,
    fcs_mode: wifi_core::FcsFilterMode,
    on_interval: impl FnMut(u64, &CaptureAnalyzer, u64) -> Result<bool, String>,
) -> Result<(), ActionableCaptureError> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    crate::live::reset_signal_stop();
    let adapters = crate::enumerate_wireless_adapters();
    let (guid_owned, dev_owned) = resolve_headless_adapter_pair(iface, &adapters);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sig_guard = crate::live::install_signal_stop_watcher(&stop_flag);
    let stop_worker = Arc::clone(&stop_flag);
    let (tx, rx) = crossbeam_channel::bounded::<CaptureEvent>(4_096);

    let worker = std::thread::spawn(move || {
        crate::live::run_live_capture_loop_with_channel(
            &guid_owned,
            &dev_owned,
            plan,
            &stop_worker,
            &tx,
        );
    });

    let res = run_sensor_stream_from_receiver(
        &rx,
        &stop_flag,
        interval,
        max_intervals,
        fcs_mode,
        on_interval,
    );

    stop_flag.store(true, Ordering::Relaxed);
    drop(rx);
    let _ = worker.join();
    if let Some(h) = sig_guard {
        let _ = h.join();
    }
    res
}

pub(crate) fn run_sensor_stream_from_receiver(
    rx: &crossbeam_channel::Receiver<CaptureEvent>,
    stop_flag: &std::sync::atomic::AtomicBool,
    interval: Duration,
    max_intervals: Option<u64>,
    fcs_mode: wifi_core::FcsFilterMode,
    mut on_interval: impl FnMut(u64, &CaptureAnalyzer, u64) -> Result<bool, String>,
) -> Result<(), ActionableCaptureError> {
    use std::sync::atomic::Ordering;

    let effective_interval = interval.max(Duration::from_millis(200));
    let mut interval_idx = 0u64;
    let mut last_switch: Option<(u32, u16, bool)> = None;
    let mut capture_err: Option<ActionableCaptureError> = None;

    loop {
        if let Some(max) = max_intervals
            && interval_idx >= max
        {
            break;
        }
        if stop_flag.load(Ordering::Relaxed) || crate::live::signal_stop_requested() {
            break;
        }

        let mut started: Option<Instant> = (interval_idx > 0).then(Instant::now);
        let mut deadline: Option<Instant> = started.map(|s| s + effective_interval);
        let mut analyzer = CaptureAnalyzer::new(fcs_mode);
        let mut seeded_switch = false;
        let mut interval_packets = 0u64;
        let mut last_pkt_ts = 0u64;
        let mut stream_ended = false;

        loop {
            if stop_flag.load(Ordering::Relaxed) || crate::live::signal_stop_requested() {
                stop_flag.store(true, Ordering::Relaxed);
                break;
            }
            let wait = if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    break;
                }
                (dl - now).min(Duration::from_millis(50))
            } else {
                Duration::from_millis(50)
            };
            match rx.recv_timeout(wait) {
                Ok(CaptureEvent::Packet { ts_us, data }) => {
                    if started.is_none() {
                        let s = Instant::now();
                        started = Some(s);
                        deadline = Some(s + effective_interval);
                    }
                    if !seeded_switch && let Some((ch, bw, ok)) = last_switch {
                        analyzer.record_channel_switch(ts_us, ch, bw, ok);
                        seeded_switch = true;
                    }
                    last_pkt_ts = last_pkt_ts.max(ts_us);
                    let _ = analyzer.ingest_radiotap_packet(&data, ts_us);
                    interval_packets += 1;
                }
                Ok(CaptureEvent::ChannelSwitch {
                    ts_us,
                    channel,
                    width_mhz,
                    ok,
                }) => {
                    if started.is_none() {
                        let s = Instant::now();
                        started = Some(s);
                        deadline = Some(s + effective_interval);
                    }
                    last_switch = Some((channel, width_mhz, ok));
                    seeded_switch = true;
                    analyzer.record_channel_switch(ts_us, channel, width_mhz, ok);
                }
                Ok(CaptureEvent::Completed { .. }) => {
                    stream_ended = true;
                    break;
                }
                Ok(CaptureEvent::Error(e)) => {
                    capture_err = Some(e);
                    stream_ended = true;
                    break;
                }
                Ok(CaptureEvent::Progress(_)) | Ok(CaptureEvent::FileMetadata(_)) => {}
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                    stream_ended = true;
                    break;
                }
            }
        }

        if interval_packets == 0 && capture_err.is_some() {
            if interval_idx == 0
                && let Some(err) = capture_err.take()
            {
                return Err(err);
            }
            break;
        }

        let end_ts = system_now_us().max(last_pkt_ts);
        if end_ts > 0 {
            analyzer.finish_pending_dwell(end_ts);
        }
        let elapsed_s = started.map_or(1, |s| s.elapsed().as_secs().max(1));
        let should_continue = on_interval(interval_idx, &analyzer, elapsed_s).map_err(|msg| {
            ActionableCaptureError {
                what_happened: "Sensor interval handler failed.".into(),
                why_it_happened: msg,
                what_to_do_next: "Verify sensor output directory permissions and disk space."
                    .into(),
                can_fallback_to_offline: false,
                requires_elevation: false,
            }
        })?;
        interval_idx += 1;

        if !should_continue
            || stream_ended
            || stop_flag.load(Ordering::Relaxed)
            || crate::live::signal_stop_requested()
        {
            break;
        }
    }

    if let Some(err) = capture_err {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_file::pcapng::blocks::simple_packet::SimplePacketBlock;

    #[test]
    fn reads_simple_packet_block_and_rejects_bad_interface_id() {
        let mut rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt_ack.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let spb_path = std::env::temp_dir().join("radair_offline_spb_test.pcapng");
        {
            let file = File::create(&spb_path).unwrap();
            let mut writer = PcapNgWriter::new(file).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![],
            };
            writer.write_block(&idb.into_block()).unwrap();
            let spb = SimplePacketBlock {
                original_len: rt_ack.len() as u32,
                data: Cow::Borrowed(&rt_ack),
            };
            writer.write_block(&spb.into_block()).unwrap();
        }
        let mut count = 0usize;
        let (n, _) = read_file_packets(
            &spb_path,
            |_, _| {
                count += 1;
                true
            },
            |_| {},
        )
        .unwrap();
        let _ = std::fs::remove_file(&spb_path);
        assert_eq!(n, 1);
        assert_eq!(count, 1);

        let mut raw_bad = Vec::new();
        let epb_offset;
        {
            let mut writer = PcapNgWriter::new(&mut raw_bad).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![],
            };
            writer.write_block(&idb.into_block()).unwrap();
            epb_offset = writer.get_ref().len();
            let epb = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_micros(10),
                original_len: rt_ack.len() as u32,
                data: Cow::Borrowed(&rt_ack),
                options: vec![],
            };
            writer.write_block(&epb.into_block()).unwrap();
        }
        raw_bad[epb_offset + 8..epb_offset + 12].copy_from_slice(&42u32.to_le_bytes());
        let bad_id_path = std::env::temp_dir().join("radair_offline_bad_id_test.pcapng");
        std::fs::write(&bad_id_path, &raw_bad).unwrap();
        let err = read_file_packets(&bad_id_path, |_, _| true, |_| {}).unwrap_err();
        let _ = std::fs::remove_file(&bad_id_path);
        assert!(err.what_happened.contains("unknown interface_id 42"));
    }

    #[test]
    fn ring_writer_rotates_and_caps_file_count_preserving_valid_pcapng() {
        let dir = std::env::temp_dir().join(format!("radair_ring_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut ring = PcapNgRingWriter::new(dir.clone(), "field", 1_024, 2);

        let mut rt_frame = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt_frame.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6]);
        rt_frame.extend(std::iter::repeat_n(0xAA, 300));

        for i in 0..12u64 {
            ring.append_packet(i * 1_000, &rt_frame)
                .expect("ring append");
        }
        ring.flush().expect("ring flush");

        let files = ring.retained_files();
        assert_eq!(files.len(), 2, "must retain at most max_files=2");
        for f in &files {
            assert!(f.exists(), "retained ring file must exist: {}", f.display());
            let mut count = 0usize;
            let _ = read_file_packets(
                f,
                |_, _| {
                    count += 1;
                    true
                },
                |_| {},
            )
            .expect("ring file must be valid pcapng");
            assert!(count > 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dwell_sidecar_csv_roundtrips_segments() {
        let dir = std::env::temp_dir().join(format!("radair_dwell_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let pcap = dir.join("run1.pcapng");
        let dwell_path = dwell_sidecar_path(&pcap);
        assert!(dwell_path.ends_with("run1.pcapng.dwell.csv"));

        let segs = vec![
            wifi_core::ChannelDwellSegment {
                start_ts_us: 1_000,
                end_ts_us: 251_000,
                band: wifi_core::Band::Band5Ghz,
                channel: 36,
                width_mhz: 80,
                ok: true,
            },
            wifi_core::ChannelDwellSegment {
                start_ts_us: 251_000,
                end_ts_us: 501_000,
                band: wifi_core::Band::Band24Ghz,
                channel: 6,
                width_mhz: 20,
                ok: false,
            },
        ];
        write_dwell_csv(&dwell_path, &segs).expect("write dwell csv");
        let loaded = read_dwell_csv(&dwell_path).expect("read dwell csv");
        assert_eq!(loaded, segs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_windows_guid_npf_and_linux_iface_pairs() {
        let adapters = vec![crate::WirelessAdapter {
            id_guid: "{11111111-2222-3333-4444-555555555555}".into(),
            name: "Wi-Fi 2".into(),
            description: "MediaTek Wi-Fi Adapter".into(),
            npf_device_name: r"\Device\NPF_{11111111-2222-3333-4444-555555555555}".into(),
            current_mode: crate::CaptureMode::Normal,
            current_channel: Some(6),
            monitor_supported: true,
            status_note: String::new(),
        }];

        assert_eq!(
            resolve_headless_adapter_pair("{11111111-2222-3333-4444-555555555555}", &adapters),
            (
                "{11111111-2222-3333-4444-555555555555}".into(),
                r"\Device\NPF_{11111111-2222-3333-4444-555555555555}".into()
            )
        );
        assert_eq!(
            resolve_headless_adapter_pair(
                r"\device\npf_{11111111-2222-3333-4444-555555555555}",
                &adapters
            ),
            (
                "{11111111-2222-3333-4444-555555555555}".into(),
                r"\Device\NPF_{11111111-2222-3333-4444-555555555555}".into()
            )
        );
        assert_eq!(
            resolve_headless_adapter_pair("wi-fi 2", &adapters),
            (
                "{11111111-2222-3333-4444-555555555555}".into(),
                r"\Device\NPF_{11111111-2222-3333-4444-555555555555}".into()
            )
        );
        // Unlisted GUID and NPF fallback
        assert_eq!(
            resolve_headless_adapter_pair("{AAAA-BBBB}", &[]),
            ("{AAAA-BBBB}".into(), r"\Device\NPF_{AAAA-BBBB}".into())
        );
        assert_eq!(
            resolve_headless_adapter_pair(r"\Device\NPF_{CCCC-DDDD}", &[]),
            ("{CCCC-DDDD}".into(), r"\Device\NPF_{CCCC-DDDD}".into())
        );
        // Linux passthrough
        assert_eq!(
            resolve_headless_adapter_pair("wlx90de80b6a540", &[]),
            ("wlx90de80b6a540".into(), "wlx90de80b6a540".into())
        );
    }

    #[test]
    fn stream_capture_emits_inline_metadata_and_ring_skips_existing_seq_and_caps_idbs() {
        let dir = std::env::temp_dir().join(format!("radair_offline_v020_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");

        // 1. stream_capture_file emits FileMetadata matching read_pcapng_capture_metadata
        let sample_path = dir.join("sample.pcapng");
        let bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
        std::fs::write(&sample_path, &bytes).expect("write sample");
        let expected_meta = read_pcapng_capture_metadata(&sample_path).expect("standalone meta");

        let (tx, rx) = crossbeam_channel::unbounded();
        let _ = stream_capture_file(&sample_path, &tx).expect("stream sample");
        let streamed_meta = rx
            .try_iter()
            .find_map(|ev| match ev {
                CaptureEvent::FileMetadata(m) => Some(m),
                _ => None,
            })
            .expect("CaptureEvent::FileMetadata emitted");
        assert_eq!(streamed_meta, expected_meta);

        // 2. PcapNgRingWriter picks non-colliding seq after restart
        std::fs::write(dir.join("field_0001.pcapng"), b"old1").unwrap();
        std::fs::write(dir.join("field_0002.pcapng"), b"old2").unwrap();
        let mut ring = PcapNgRingWriter::new(dir.clone(), "field", 2_048, 2);
        let rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0, 0xD4, 0, 0, 0, 1, 2, 3, 4, 5, 6];
        ring.append_packet(1_000, &rt_ack)
            .expect("append to new seq");
        ring.flush().expect("flush ring");
        let retained = ring.retained_files();
        assert_eq!(retained.len(), 1);
        assert!(retained[0].ends_with("field_0003.pcapng"));

        // 3. Reject > MAX_PCAPNG_INTERFACES IDBs cleanly
        let many_idbs_path = dir.join("too_many_idbs.pcapng");
        {
            let f = File::create(&many_idbs_path).unwrap();
            let mut w = PcapNgWriter::new(f).unwrap();
            for _ in 0..=MAX_PCAPNG_INTERFACES {
                let idb = InterfaceDescriptionBlock {
                    linktype: DataLink::IEEE802_11_RADIOTAP,
                    snaplen: 65535,
                    options: vec![],
                };
                w.write_block(&idb.into_block()).unwrap();
            }
        }
        let idb_err = read_file_packets(&many_idbs_path, |_, _| true, |_| {}).unwrap_err();
        assert!(idb_err.what_happened.contains("256"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_stream_returns_error_on_later_interval_disconnect() {
        use std::sync::atomic::AtomicBool;

        crate::live::reset_signal_stop();
        let (tx, rx) = crossbeam_channel::unbounded();
        let stop = AtomicBool::new(false);
        let rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0, 0xD4, 0, 0, 0, 1, 2, 3, 4, 5, 6];
        tx.send(CaptureEvent::Packet {
            ts_us: 1_000,
            data: rt_ack,
        })
        .unwrap();

        let err_sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(260));
            let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                what_happened: "USB adapter unplugged.".into(),
                why_it_happened: "Simulated disconnect on interval 1.".into(),
                what_to_do_next: "Reconnect adapter.".into(),
                can_fallback_to_offline: false,
                requires_elevation: false,
            }));
        });

        let mut seen_intervals = Vec::new();
        let res = run_sensor_stream_from_receiver(
            &rx,
            &stop,
            Duration::from_millis(200),
            None,
            wifi_core::FcsFilterMode::AcceptValidOnly,
            |idx, az, _| {
                seen_intervals.push((idx, az.store.total_seen_packets));
                Ok(true)
            },
        );
        let _ = err_sender.join();
        assert_eq!(seen_intervals, vec![(0, 1)]);
        let err = res.expect_err("interval 1 error must propagate instead of returning Ok(())");
        assert!(err.what_happened.contains("USB adapter unplugged"));
    }
}
