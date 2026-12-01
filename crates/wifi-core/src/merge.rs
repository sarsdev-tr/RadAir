// SPDX-License-Identifier: GPL-3.0-or-later
//! Multi-adapter TSF-aligned, cross-adapter deduplicating `.pcapng` merger.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pcap_file::DataLink;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::blocks::section_header::{SectionHeaderBlock, SectionHeaderOption};
use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};

use crate::ieee80211::{parse_80211_frame_with_radiotap, strip_mpdu_datapad};
use crate::json_min::{escape_json_string, finite_f32};
use crate::loss::SequenceLossTracker;
use crate::model::{Band, MacAddr};
use crate::provenance::ProvenanceMetadata;
use crate::radiotap_ext::{RadiotapInfo, parse_radiotap};

/// Default deduplication window when merging simultaneous capture streams from multiple adapters.
pub const DEFAULT_MERGE_DEDUP_WINDOW_US: u64 = 5_000;
const MERGE_IN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MERGE_FRAMES: usize = 2_000_000;
const MERGE_BUFFER_BYTES: usize = 256 * 1024;

/// Single capture file input alongside its adapter label for multi-IDB `.pcapng` merging.
#[derive(Debug, Clone)]
pub struct MergeSourceSpec {
    pub path: PathBuf,
    pub adapter_name: String,
}

/// Per-adapter statistics produced while merging multi-adapter traces.
#[derive(Debug, Clone)]
pub struct AdapterMergeStats {
    pub adapter_name: String,
    pub input_frames: u64,
    pub kept_frames: u64,
    pub deduped_frames: u64,
    pub tsf_offset_us: i64,
    pub tsf_matches: usize,
    pub est_loss_pct: f32,
    pub est_missed_frames: u64,
}

/// Complete report emitted by [`merge_pcapng_files`].
#[derive(Debug, Clone)]
pub struct MergeReport {
    pub total_input_frames: u64,
    pub output_frames: u64,
    pub deduped_frames: u64,
    pub dedup_window_us: u64,
    pub adapters: Vec<AdapterMergeStats>,
}

impl MergeReport {
    /// Serializes the merge summary as Markdown.
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "# RadAir Multi-Adapter Merge Report\n");
        let _ = writeln!(
            md,
            "- **Input Frames:** {} | **Output Frames:** {} | **Deduplicated:** {} | **Dedup Window:** {} us\n",
            self.total_input_frames, self.output_frames, self.deduped_frames, self.dedup_window_us
        );
        let _ = writeln!(
            md,
            "| Adapter | Input Frames | Kept Frames | Deduped | TSF Offset (us) | TSF Matches | Est. Seq Loss % | Est. Missed |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        );
        for a in &self.adapters {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} | {} | {:.2}% | {} |",
                a.adapter_name,
                a.input_frames,
                a.kept_frames,
                a.deduped_frames,
                a.tsf_offset_us,
                a.tsf_matches,
                finite_f32(a.est_loss_pct),
                a.est_missed_frames
            );
        }
        if self.adapters.iter().skip(1).any(|a| a.tsf_matches == 0) {
            let _ = writeln!(
                md,
                "\nSources without unique shared beacons use their original clock."
            );
        }
        md
    }

    /// Serializes the merge summary as JSON with optional provenance.
    pub fn to_json(&self, provenance: Option<&ProvenanceMetadata>) -> String {
        let prov = provenance.map_or_else(|| "null".to_owned(), ProvenanceMetadata::to_json_object);
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"provenance\": {prov},");
        let _ = writeln!(
            out,
            "  \"total_input_frames\": {},\n  \"output_frames\": {},\n  \"deduped_frames\": {},\n  \"dedup_window_us\": {},",
            self.total_input_frames, self.output_frames, self.deduped_frames, self.dedup_window_us
        );
        let _ = writeln!(out, "  \"adapters\": [");
        for (i, a) in self.adapters.iter().enumerate() {
            let comma = if i + 1 < self.adapters.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"adapter_name\":\"{}\",\"input_frames\":{},\"kept_frames\":{},\"deduped_frames\":{},\"tsf_offset_us\":{},\"tsf_matches\":{},\"est_loss_pct\":{:.2},\"est_missed_frames\":{}}}{comma}",
                escape_json_string(&a.adapter_name),
                a.input_frames,
                a.kept_frames,
                a.deduped_frames,
                a.tsf_offset_us,
                a.tsf_matches,
                finite_f32(a.est_loss_pct),
                a.est_missed_frames
            );
        }
        let _ = writeln!(out, "  ]");
        let _ = writeln!(out, "}}");
        out
    }
}

type MergeDedupKey = (Band, u8, u64);

fn mpdu_bytes<'a>(raw: &'a [u8], rt: &RadiotapInfo) -> Option<Cow<'a, [u8]>> {
    let frame = raw.get(rt.header_len..)?;
    let frame = if rt.has_fcs_at_end {
        frame.get(..frame.len().checked_sub(4)?)?
    } else {
        frame
    };
    Some(strip_mpdu_datapad(frame, rt.has_datapad))
}

struct LoadedPacket {
    adapter_idx: usize,
    seq_in_adapter: u64,
    host_ts_us: u64,
    aligned_ts_us: u64,
    original_len: u32,
    payload: PacketPayload,
    bssid_tsf: Option<(MacAddr, u64)>,
    dedup_key: Option<MergeDedupKey>,
}

enum PacketPayload {
    Memory(Vec<u8>),
    Disk { offset: u64, len: usize },
}

impl LoadedPacket {
    fn bytes<'a>(
        &'a self,
        spools: &mut [Option<BufReader<File>>],
        positions: &mut [u64],
        scratch: &'a mut Vec<u8>,
    ) -> Result<&'a [u8], String> {
        match &self.payload {
            PacketPayload::Memory(data) => Ok(data),
            PacketPayload::Disk { offset, len } => {
                let spool = spools[self.adapter_idx]
                    .as_mut()
                    .expect("disk payload has a scratch file");
                let position = &mut positions[self.adapter_idx];
                if *offset != *position {
                    spool
                        .seek_relative(*offset as i64 - *position as i64)
                        .map_err(|e| format!("Could not seek in merge scratch file: {e}"))?;
                }
                scratch.resize(*len, 0);
                spool
                    .read_exact(scratch)
                    .map_err(|e| format!("Could not read merge scratch file: {e}"))?;
                *position = *offset + *len as u64;
                Ok(scratch)
            }
        }
    }
}

fn same_mpdu(first: &[u8], second: &[u8]) -> bool {
    let first = parse_radiotap(first)
        .ok()
        .and_then(|rt| mpdu_bytes(first, &rt));
    let second = parse_radiotap(second)
        .ok()
        .and_then(|rt| mpdu_bytes(second, &rt));
    matches!((first, second), (Some(a), Some(b)) if a == b)
}

struct LoadedSource {
    packets: Vec<LoadedPacket>,
    loss: SequenceLossTracker,
    spool: Option<BufReader<File>>,
}

fn read_source_packets(
    spec: &MergeSourceSpec,
    adapter_idx: usize,
    remaining_frames: usize,
    spill: bool,
    dedup: bool,
) -> Result<LoadedSource, String> {
    let file = File::open(&spec.path)
        .map_err(|e| format!("Failed to open merge source '{}': {e}", spec.path.display()))?;
    let mut out = Vec::new();
    let mut loss = SequenceLossTracker::default();
    let mut spool = spill
        .then(tempfile::tempfile)
        .transpose()
        .map_err(|e| format!("Could not create merge scratch file: {e}"))?
        .map(|file| BufWriter::with_capacity(MERGE_BUFFER_BYTES, file));
    let mut spool_offset = 0u64;
    let mut visitor = |ts_us, raw: &[u8], original_len| {
        if out.len() == remaining_frames {
            return Err(format!(
                "Merge supports at most {MAX_MERGE_FRAMES} input frames. Split the captures into smaller time ranges."
            ));
        }
        let payload = if let Some(spool) = &mut spool {
            spool
                .write_all(raw)
                .map_err(|e| format!("Could not write merge scratch file: {e}"))?;
            let payload = PacketPayload::Disk {
                offset: spool_offset,
                len: raw.len(),
            };
            spool_offset += raw.len() as u64;
            payload
        } else {
            PacketPayload::Memory(raw.to_vec())
        };
        let seq_in_adapter = out.len() as u64;
        let rt = parse_radiotap(raw).ok();
        let parsed = rt
            .as_ref()
            .and_then(|rt| parse_80211_frame_with_radiotap(raw, rt.clone(), ts_us, None).ok())
            .filter(|f| !f.bad_fcs);
        if let Some(ref frame) = parsed {
            loss.observe_frame(frame, None);
        }
        let bssid_tsf = parsed
            .as_ref()
            .and_then(|f| Some((f.bssid?, f.beacon_tsf_us?)));
        let dedup_key = parsed
            .as_ref()
            .filter(|f| {
                dedup
                    && original_len as usize == raw.len()
                    && f.transmitter.is_some()
                    && f.sequence_number.is_some()
            })
            .and_then(|f| {
                let mpdu = mpdu_bytes(raw, rt.as_ref()?)?;
                let mut hasher = DefaultHasher::new();
                mpdu.hash(&mut hasher);
                Some((f.band, f.channel, hasher.finish()))
            });
        out.push(LoadedPacket {
            adapter_idx,
            seq_in_adapter,
            host_ts_us: ts_us,
            aligned_ts_us: ts_us,
            original_len,
            payload,
            bssid_tsf,
            dedup_key,
        });
        Ok(())
    };
    crate::try_visit_capture_reader_with_len(
        BufReader::with_capacity(MERGE_BUFFER_BYTES, file),
        |ts, raw, len| visitor(ts, raw, len).map_err(crate::CoreError::CaptureFormat),
    )
    .map_err(|e| format!("Failed reading source '{}': {e}", spec.path.display()))?;
    let spool = spool
        .map(|writer| {
            let mut file = writer
                .into_inner()
                .map_err(|e| format!("Could not flush merge scratch file: {e}"))?;
            file.rewind().map_err(|e| e.to_string())?;
            Ok::<_, String>(BufReader::with_capacity(MERGE_BUFFER_BYTES, file))
        })
        .transpose()?;
    Ok(LoadedSource {
        packets: out,
        loss,
        spool,
    })
}

fn unique_beacon_times(packets: &[LoadedPacket]) -> HashMap<(MacAddr, u64), Option<u64>> {
    let mut times = HashMap::new();
    for packet in packets {
        if let Some(key) = packet.bssid_tsf.filter(|&(_, tsf)| tsf != 0) {
            times
                .entry(key)
                .and_modify(|time| *time = None)
                .or_insert(Some(packet.host_ts_us));
        }
    }
    times
}

fn median_i64(values: &mut [i64]) -> i64 {
    if values.is_empty() {
        return 0;
    }
    let even = values.len().is_multiple_of(2);
    let (lower, middle, _) = values.select_nth_unstable(values.len() / 2);
    if even {
        let previous = lower.iter().copied().max().unwrap_or(*middle);
        ((i128::from(previous) + i128::from(*middle)) / 2) as i64
    } else {
        *middle
    }
}

fn shift_timestamp(ts_us: u64, offset_us: i64) -> u64 {
    let shifted = i128::from(ts_us) + i128::from(offset_us);
    shifted.clamp(0, i128::from(u64::MAX / 1_000)) as u64
}

/// Merges multiple 802.11 Radiotap captures into one multi-IDB `.pcapng` trace, aligning
/// timestamps via shared beacon `(BSSID, TSF)` pairs and deduplicating overlapping captures.
///
/// `dedup_window_us` is inclusive (`aligned_ts` difference `<= dedup_window_us`), so `0`
/// deduplicates identical frames that share the same aligned timestamp.
pub fn merge_pcapng_files(
    sources: &[MergeSourceSpec],
    out_path: &Path,
    dedup_window_us: u64,
) -> Result<MergeReport, String> {
    if sources.is_empty() {
        return Err("At least one input capture is required for 'merge'.".into());
    }

    if sources.len() > crate::MAX_PCAPNG_INTERFACES {
        return Err(format!(
            "Merge supports at most {} input captures.",
            crate::MAX_PCAPNG_INTERFACES
        ));
    }

    let sidecars: Vec<_> = sources
        .iter()
        .map(|s| crate::output::dwell_sidecar_path(&s.path))
        .collect();
    let inputs: Vec<_> = sources
        .iter()
        .map(|s| s.path.as_path())
        .chain(sidecars.iter().map(PathBuf::as_path))
        .collect();
    let spill = sources
        .iter()
        .try_fold(0u64, |bytes, source| {
            let info = source.path.metadata().ok()?;
            info.is_file().then(|| bytes.saturating_add(info.len()))
        })
        .is_none_or(|bytes| bytes > MERGE_IN_MEMORY_BYTES);
    crate::output::write_capture_output(out_path, &inputs, |file| {
        merge_into(sources, file, dedup_window_us, spill)
    })
}

fn merge_into(
    sources: &[MergeSourceSpec],
    out_file: &File,
    dedup_window_us: u64,
    spill: bool,
) -> Result<MergeReport, String> {
    let mut per_adapter_pkts: Vec<Vec<LoadedPacket>> = Vec::with_capacity(sources.len());
    let mut per_adapter_loss: Vec<SequenceLossTracker> = Vec::with_capacity(sources.len());
    let mut spool_readers = Vec::with_capacity(sources.len());
    let mut remaining_frames = MAX_MERGE_FRAMES;
    for (idx, spec) in sources.iter().enumerate() {
        let LoadedSource {
            packets,
            loss,
            spool,
        } = read_source_packets(spec, idx, remaining_frames, spill, sources.len() > 1)?;
        remaining_frames -= packets.len();
        per_adapter_pkts.push(packets);
        per_adapter_loss.push(loss);
        spool_readers.push(spool);
    }
    let ref_beacons = unique_beacon_times(&per_adapter_pkts[0]);

    let mut offsets = vec![0i64; sources.len()];
    let mut stats: Vec<AdapterMergeStats> = Vec::with_capacity(sources.len());
    for (idx, pkts) in per_adapter_pkts.iter_mut().enumerate() {
        let mut offset_us = 0i64;
        let mut tsf_matches = 0;
        if idx > 0 && !ref_beacons.is_empty() {
            let mut deltas: Vec<i64> = unique_beacon_times(pkts)
                .into_iter()
                .filter_map(|(key, time)| {
                    let ts0 = ref_beacons.get(&key).copied().flatten()?;
                    let diff = i128::from(ts0) - i128::from(time?);
                    Some(diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
                })
                .collect();
            tsf_matches = deltas.len();
            offset_us = median_i64(&mut deltas);
        }
        offsets[idx] = offset_us;

        for pkt in pkts.iter_mut() {
            pkt.aligned_ts_us = shift_timestamp(pkt.host_ts_us, offset_us);
        }
        let loss = &per_adapter_loss[idx];
        stats.push(AdapterMergeStats {
            adapter_name: sources[idx].adapter_name.clone(),
            input_frames: pkts.len() as u64,
            kept_frames: 0,
            deduped_frames: 0,
            tsf_offset_us: offset_us,
            tsf_matches,
            est_loss_pct: loss.overall.est_loss_pct(),
            est_missed_frames: loss.overall.est_missed_frames,
        });
    }

    drop(ref_beacons);
    let total_input_frames: u64 = stats.iter().map(|s| s.input_frames).sum();
    let mut all_pkts: Vec<LoadedPacket> = per_adapter_pkts.into_iter().flatten().collect();
    // Normalize timestamps so output starts at or above 0 without negative skew clipping all packets to 0.
    let min_aligned_i128 = all_pkts
        .iter()
        .map(|p| {
            let off = offsets[p.adapter_idx];
            i128::from(p.host_ts_us) + i128::from(off)
        })
        .min()
        .unwrap_or(0);
    let global_shift = if min_aligned_i128 < 0 {
        -min_aligned_i128
    } else {
        0
    };
    if global_shift > 0 {
        for pkt in &mut all_pkts {
            let off = offsets[pkt.adapter_idx];
            let shifted = i128::from(pkt.host_ts_us) + i128::from(off) + global_shift;
            pkt.aligned_ts_us = shifted.clamp(0, i128::from(u64::MAX / 1_000)) as u64;
        }
    }

    all_pkts.sort_unstable_by_key(|p| (p.aligned_ts_us, p.adapter_idx, p.seq_in_adapter));

    let mut shb = SectionHeaderBlock::default();
    shb.options
        .push(SectionHeaderOption::UserApplication(Cow::Owned(format!(
            "RadAir {} multi-adapter merge",
            env!("CARGO_PKG_VERSION")
        ))));
    let mut writer = PcapNgWriter::with_section_header(
        BufWriter::with_capacity(MERGE_BUFFER_BYTES, out_file),
        shb,
    )
    .map_err(|e| format!("Failed to initialize PCAPNG writer: {e}"))?;

    for spec in sources {
        let idb = InterfaceDescriptionBlock {
            linktype: DataLink::IEEE802_11_RADIOTAP,
            snaplen: 65535,
            options: vec![
                InterfaceDescriptionOption::IfName(Cow::Owned(spec.adapter_name.clone())),
                InterfaceDescriptionOption::IfTsResol(9),
            ],
        };
        writer
            .write_block(&idb.into_block())
            .map_err(|e| format!("Failed to write merged IDB: {e}"))?;
    }

    // O(1) recent window map + bounded time-expiry queue for cross-adapter deduplication.
    const MAX_MERGE_RECENT_KEYS: usize = 65_536;
    let mut recent_queue: VecDeque<(usize, MergeDedupKey)> = VecDeque::new();
    let mut recent_index: HashMap<MergeDedupKey, usize> = HashMap::new();
    let mut output_frames = 0u64;
    let mut deduped_frames = 0u64;

    let mut scratch = Vec::new();
    let mut candidate_scratch = Vec::new();
    let mut spool_positions = vec![0u64; sources.len()];
    for (packet_idx, pkt) in all_pkts.iter().enumerate() {
        while let Some((old_idx, old_key)) = recent_queue.front().copied() {
            if pkt.aligned_ts_us - all_pkts[old_idx].aligned_ts_us > dedup_window_us
                || recent_queue.len() > MAX_MERGE_RECENT_KEYS
            {
                recent_queue.pop_front();
                if recent_index.get(&old_key) == Some(&old_idx) {
                    recent_index.remove(&old_key);
                }
            } else {
                break;
            }
        }

        let data = pkt.bytes(&mut spool_readers, &mut spool_positions, &mut scratch)?;
        if let Some(key) = pkt.dedup_key {
            if let Some(&candidate_idx) = recent_index.get(&key) {
                let candidate = &all_pkts[candidate_idx];
                if candidate.adapter_idx != pkt.adapter_idx
                    && same_mpdu(
                        data,
                        candidate.bytes(
                            &mut spool_readers,
                            &mut spool_positions,
                            &mut candidate_scratch,
                        )?,
                    )
                {
                    stats[pkt.adapter_idx].deduped_frames += 1;
                    deduped_frames += 1;
                    continue;
                }
            }
            recent_queue.push_back((packet_idx, key));
            recent_index.insert(key, packet_idx);
        }
        let epb = EnhancedPacketBlock {
            interface_id: pkt.adapter_idx as u32,
            timestamp: Duration::from_micros(pkt.aligned_ts_us),
            original_len: pkt.original_len,
            data: Cow::Borrowed(data),
            options: vec![],
        };
        writer
            .write_block(&epb.into_block())
            .map_err(|e| format!("Failed writing merged packet block: {e}"))?;
        stats[pkt.adapter_idx].kept_frames += 1;
        output_frames += 1;
    }

    writer
        .get_mut()
        .flush()
        .map_err(|e| format!("Failed flushing merged PCAPNG: {e}"))?;

    Ok(MergeReport {
        total_input_frames,
        output_frames,
        deduped_frames,
        dedup_window_us,
        adapters: stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth_pcap::{SynthPhy, SynthRadio, build_radiotap_frame};
    use pcap_file::pcapng::{Block, PcapNgReader};

    fn make_test_beacon_raw(bssid: [u8; 6], seq: u16, ts_us: u64, freq_mhz: u16) -> Vec<u8> {
        let mut mpdu = Vec::new();
        mpdu.extend_from_slice(&0x0080u16.to_le_bytes()); // Beacon
        mpdu.extend_from_slice(&0u16.to_le_bytes());
        mpdu.extend_from_slice(&[0xFF; 6]);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        // Beacon TSF (u64) + Int (u16) + Cap (u16)
        mpdu.extend_from_slice(&(u64::from(seq) * 102_400).to_le_bytes());
        mpdu.extend_from_slice(&100u16.to_le_bytes());
        mpdu.extend_from_slice(&0x0411u16.to_le_bytes());
        mpdu.extend_from_slice(&[0x00, 4, b'M', b'E', b'R', b'G']);
        build_radiotap_frame(
            SynthRadio {
                tsft_us: ts_us,
                freq_mhz,
                rssi_dbm: -45,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &mpdu,
        )
    }

    fn write_pcapng_pkts(path: &Path, pkts: &[(u64, Vec<u8>)]) {
        let f = File::create(path).expect("create");
        let mut w = PcapNgWriter::new(f).expect("writer");
        let idb = InterfaceDescriptionBlock {
            linktype: DataLink::IEEE802_11_RADIOTAP,
            snaplen: 65535,
            options: vec![InterfaceDescriptionOption::IfTsResol(9)],
        };
        w.write_block(&idb.into_block()).expect("idb");
        for (ts, d) in pkts {
            let epb = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_micros(*ts),
                original_len: d.len() as u32,
                data: Cow::Borrowed(d),
                options: vec![],
            };
            w.write_block(&epb.into_block()).expect("epb");
        }
    }

    #[test]
    fn merge_keeps_distinct_payloads_and_dedups_identical_frames() {
        let dir = tempfile::tempdir().unwrap();
        let sources = ["first", "second", "third"].map(|name| MergeSourceSpec {
            path: dir.path().join(name),
            adapter_name: name.into(),
        });
        let bssid = [2, 0, 0, 0, 0, 1];
        let mut mpdu = vec![0x08, 0, 0, 0];
        mpdu.extend_from_slice(&[2, 0, 0, 0, 0, 2]);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&[0x10, 0, 0]);
        for (i, spec) in sources.iter().enumerate() {
            let time = 1000 + i as u64 * 200;
            mpdu[24] = u8::from(i == 1);
            let data = build_radiotap_frame(
                SynthRadio {
                    tsft_us: time,
                    freq_mhz: 2412,
                    rssi_dbm: -45 - i as i8,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &mpdu,
            );
            write_pcapng_pkts(
                &spec.path,
                &[
                    (time, make_test_beacon_raw(bssid, 1, time, 2412)),
                    (time + 100, data),
                ],
            );
        }

        for spill in [false, true] {
            let mut output = tempfile::tempfile().unwrap();
            let report = merge_into(&sources, &output, 0, spill).unwrap();
            assert_eq!(report.output_frames, 3);
            assert_eq!(report.deduped_frames, 3);
            output.rewind().unwrap();
            let mut bodies = Vec::new();
            crate::visit_capture_reader(output, |_, raw| {
                let rt = parse_radiotap(raw).unwrap();
                let frame = mpdu_bytes(raw, &rt).unwrap();
                if frame[0] == 0x08 {
                    bodies.push(frame[24]);
                }
            })
            .unwrap();
            assert_eq!(bodies, [0, 1]);
        }
    }

    #[test]
    fn merge_dedup_window_boundary_is_inclusive() {
        let dir = tempfile::tempdir().unwrap();
        let sources = ["first", "second"].map(|name| MergeSourceSpec {
            path: dir.path().join(name),
            adapter_name: name.into(),
        });
        let bssid = [2, 0, 0, 0, 0, 1];
        let mut mpdu = vec![0x08, 0, 0, 0];
        mpdu.extend_from_slice(&[2, 0, 0, 0, 0, 2]);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&[0x10, 0, 0]);

        for (ts_first, ts_second, window, expected_deduped, expected_output) in [
            (10_000u64, 15_000u64, 5_000u64, 1u64, 1u64),
            (10_000, 15_001, 5_000, 0, 2),
            (10_000, 10_000, 0, 1, 1),
            (10_000, 10_001, 0, 0, 2),
        ] {
            for (spec, time) in [(&sources[0], ts_first), (&sources[1], ts_second)] {
                let data = build_radiotap_frame(
                    SynthRadio {
                        tsft_us: time,
                        freq_mhz: 2412,
                        rssi_dbm: -45,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 12 },
                    },
                    &mpdu,
                );
                write_pcapng_pkts(&spec.path, &[(time, data)]);
            }

            let output = tempfile::tempfile().unwrap();
            let report = merge_into(&sources, &output, window, false).unwrap();
            assert_eq!(report.adapters[1].tsf_offset_us, 0);
            assert_eq!(report.deduped_frames, expected_deduped);
            assert_eq!(report.output_frames, expected_output);
        }
    }

    #[test]
    fn merge_preserves_each_input_and_its_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let sources = ["first", "second"].map(|name| MergeSourceSpec {
            path: dir.path().join(name),
            adapter_name: name.into(),
        });
        for source in &sources {
            write_pcapng_pkts(&source.path, &[]);
        }
        for source in &sources {
            let original = std::fs::read(&source.path).unwrap();
            let hard = source.path.with_extension("hard");
            std::fs::hard_link(&source.path, &hard).unwrap();
            let check = |path: &Path| {
                assert!(
                    merge_pcapng_files(&sources, path, 0)
                        .unwrap_err()
                        .contains("same file")
                );
                assert_eq!(std::fs::read(path).unwrap(), original);
            };
            check(&source.path);
            check(&hard);
            #[cfg(unix)]
            {
                let link = source.path.with_extension("link");
                std::os::unix::fs::symlink(&source.path, &link).unwrap();
                check(&link);
            }
        }
    }

    #[test]
    fn merge_protects_sidecars_and_rejects_unreadable_interface_count() {
        let dir = tempfile::tempdir().unwrap();
        let source = MergeSourceSpec {
            path: dir.path().join("input.pcapng"),
            adapter_name: "radio".into(),
        };
        write_pcapng_pkts(&source.path, &[]);
        let sidecar = crate::output::dwell_sidecar_path(&source.path);
        std::fs::write(&sidecar, b"channel dwell data").unwrap();
        let hard = dir.path().join("dwell-alias");
        std::fs::hard_link(&sidecar, &hard).unwrap();
        for dest in [&sidecar, &hard] {
            assert!(merge_pcapng_files(std::slice::from_ref(&source), dest, 0).is_err());
            assert_eq!(std::fs::read(dest).unwrap(), b"channel dwell data");
        }
        let output = dir.path().join("output.pcapng");
        std::fs::write(&output, b"previous merge").unwrap();
        assert!(
            merge_pcapng_files(&vec![source; crate::MAX_PCAPNG_INTERFACES + 1], &output, 0)
                .unwrap_err()
                .contains("256")
        );
        assert_eq!(std::fs::read(output).unwrap(), b"previous merge");
    }

    #[test]
    fn merge_ignores_ambiguous_beacon_matches_on_either_side() {
        let dir = tempfile::tempdir().unwrap();
        let sources = ["first", "second"].map(|name| MergeSourceSpec {
            path: dir.path().join(name),
            adapter_name: name.into(),
        });
        let repeated = make_test_beacon_raw([2, 0, 0, 0, 0, 1], 1, 100, 2412);
        for repeated_source in 0..2 {
            for (i, source) in sources.iter().enumerate() {
                let time = 1000 + i as u64 * 500;
                let mut packets = vec![(time, repeated.clone())];
                if i == repeated_source {
                    packets.push((time + 100, repeated.clone()));
                }
                write_pcapng_pkts(&source.path, &packets);
            }
            let dest = dir.path().join("merged");
            let report = merge_pcapng_files(&sources, &dest, 0).unwrap();
            assert_eq!(report.adapters[1].tsf_matches, 0);
            assert_eq!(report.adapters[1].tsf_offset_us, 0);
            assert_eq!(report.output_frames, 3);
            assert!(report.to_markdown().contains("original clock"));
        }
    }

    #[test]
    fn merge_scratch_preserves_packet_order_bytes_and_lengths() {
        let dir = tempfile::tempdir().unwrap();
        let sources = ["first", "second"].map(|name| MergeSourceSpec {
            path: dir.path().join(name),
            adapter_name: name.into(),
        });
        write_pcapng_pkts(&sources[0].path, &[(3, vec![3; 20]), (1, vec![1; 20])]);
        write_pcapng_pkts(&sources[1].path, &[(2, vec![2; 20])]);
        let memory = tempfile::tempfile().unwrap();
        let disk = tempfile::tempfile().unwrap();
        for (file, spills) in [(&memory, false), (&disk, true)] {
            assert_eq!(
                merge_into(&sources, file, 0, spills).unwrap().output_frames,
                3
            );
        }
        let read_packets = |mut file: File| {
            file.rewind().unwrap();
            let mut packets = Vec::new();
            crate::visit_capture_reader_with_len(file, |time, data, len| {
                packets.push((time, data.to_vec(), len));
            })
            .unwrap();
            packets
        };
        assert_eq!(read_packets(memory), read_packets(disk));
        assert!(
            read_source_packets(&sources[0], 0, 1, true, true)
                .err()
                .unwrap()
                .contains("input frames")
        );
    }

    #[test]
    fn merge_preserves_truncated_packet_length() {
        use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
        let dir =
            std::env::temp_dir().join(format!("radair_merge_truncated_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("source.pcap");
        let mut writer = PcapWriter::with_header(
            File::create(&path).unwrap(),
            PcapHeader {
                datalink: DataLink::IEEE802_11_RADIOTAP,
                ..Default::default()
            },
        )
        .unwrap();
        writer
            .write_packet(&PcapPacket::new(Duration::from_secs(1), 1474, &[0; 128]))
            .unwrap();
        drop(writer);
        let out = dir.join("result.pcapng");
        merge_pcapng_files(
            &[MergeSourceSpec {
                path,
                adapter_name: "radio".into(),
            }],
            &out,
            0,
        )
        .unwrap();
        let mut lengths = Vec::new();
        crate::visit_capture_reader_with_len(File::open(out).unwrap(), |_, data, len| {
            lengths.push((data.len(), len))
        })
        .unwrap();
        assert_eq!(lengths, [(128, 1474)]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn merges_two_adapters_with_tsf_alignment_dedup_and_multiple_idbs() {
        let dir = std::env::temp_dir().join(format!("radair_merge_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p0 = dir.join("wlan0.pcapng");
        let p1 = dir.join("wlan1.pcapng");
        let out = dir.join("merged.pcapng");

        let bssid_shared = [0x02, 0xAA, 0xBB, 0x00, 0x00, 0x01];
        let bssid_unique = [0x02, 0xAA, 0xBB, 0x00, 0x00, 0x02];
        // Shared beacons: adapter 1 has +500_000 us clock skew
        let s0_pkts = vec![
            (
                100_000,
                make_test_beacon_raw(bssid_shared, 1, 100_000, 2412),
            ),
            (
                202_400,
                make_test_beacon_raw(bssid_shared, 2, 202_400, 2412),
            ),
        ];
        let s1_pkts = vec![
            (
                600_200,
                make_test_beacon_raw(bssid_shared, 1, 600_200, 2412),
            ),
            (
                702_400,
                make_test_beacon_raw(bssid_shared, 2, 702_400, 2412),
            ),
            (
                750_000,
                make_test_beacon_raw(bssid_unique, 5, 750_000, 5180),
            ),
        ];
        write_pcapng_pkts(&p0, &s0_pkts);
        write_pcapng_pkts(&p1, &s1_pkts);

        let report = merge_pcapng_files(
            &[
                MergeSourceSpec {
                    path: p0.clone(),
                    adapter_name: "wlan0".into(),
                },
                MergeSourceSpec {
                    path: p1.clone(),
                    adapter_name: "wlan1".into(),
                },
            ],
            &out,
            DEFAULT_MERGE_DEDUP_WINDOW_US,
        )
        .expect("merge succeeds");

        assert_eq!(report.total_input_frames, 5);
        assert_eq!(report.deduped_frames, 2);
        assert_eq!(report.output_frames, 3);
        assert!((report.adapters[1].tsf_offset_us + 500_000).abs() <= 500);

        let mut reader = PcapNgReader::new(File::open(&out).expect("open merged")).expect("ng");
        let mut idb_cnt = 0usize;
        let mut epb_cnt = 0usize;
        while let Some(b) = reader.next_block() {
            match b.expect("block") {
                Block::InterfaceDescription(_) => idb_cnt += 1,
                Block::EnhancedPacket(_) => epb_cnt += 1,
                _ => {}
            }
        }
        assert_eq!(idb_cnt, 2);
        assert_eq!(epb_cnt, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_rejects_empty_sources_and_passes_through_single_source() {
        let dir = std::env::temp_dir().join("radair_merge_edge_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let out = dir.join("out.pcapng");

        let empty_err = merge_pcapng_files(&[], &out, DEFAULT_MERGE_DEDUP_WINDOW_US)
            .expect_err("empty source list must error");
        assert!(empty_err.contains("At least one input capture"));

        let single_in = dir.join("single.pcapng");
        std::fs::write(
            &single_in,
            crate::synth_pcap::generate_sample_pcapng_bytes(),
        )
        .expect("write sample");
        let report = merge_pcapng_files(
            &[MergeSourceSpec {
                path: single_in,
                adapter_name: "wlan0".into(),
            }],
            &out,
            DEFAULT_MERGE_DEDUP_WINDOW_US,
        )
        .expect("single-source merge succeeds");
        assert_eq!(report.total_input_frames, report.output_frames);
        assert_eq!(report.deduped_frames, 0);
        assert!(
            report
                .to_markdown()
                .contains("# RadAir Multi-Adapter Merge Report")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_ignores_bad_fcs_beacons_for_alignment_and_clamps_extreme_timestamps() {
        let dir =
            std::env::temp_dir().join(format!("radair_merge_fcs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let p0 = dir.join("wlan0.pcapng");
        let p1 = dir.join("wlan1.pcapng");
        let out = dir.join("merged.pcapng");

        let bssid = [0x02, 0xAA, 0xBB, 0x00, 0x00, 0x09];
        let good = make_test_beacon_raw(bssid, 1, 100_000, 2412);
        let mut corrupt_mpdu = Vec::new();
        corrupt_mpdu.extend_from_slice(&0x0080u16.to_le_bytes());
        corrupt_mpdu.extend_from_slice(&0u16.to_le_bytes());
        corrupt_mpdu.extend_from_slice(&[0xFF; 6]);
        corrupt_mpdu.extend_from_slice(&bssid);
        corrupt_mpdu.extend_from_slice(&bssid);
        corrupt_mpdu.extend_from_slice(&(1u16 << 4).to_le_bytes());
        corrupt_mpdu.extend_from_slice(&102_400u64.to_le_bytes()); // matching TSF, but bad FCS
        corrupt_mpdu.extend_from_slice(&100u16.to_le_bytes());
        corrupt_mpdu.extend_from_slice(&0x0411u16.to_le_bytes());
        corrupt_mpdu.extend_from_slice(&[0x00, 4, b'M', b'E', b'R', b'G']);
        let corrupt_beacon = build_radiotap_frame(
            SynthRadio {
                tsft_us: 900_000,
                freq_mhz: 2412,
                rssi_dbm: -50,
                bad_fcs: true,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &corrupt_mpdu,
        );

        write_pcapng_pkts(&p0, &[(100_000, good)]);
        // Write adapter 1 with microsecond IDB so an extreme u64::MAX / 2 input timestamp fits on disk.
        {
            let f = File::create(&p1).expect("create");
            let mut w = PcapNgWriter::new(f).expect("writer");
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![InterfaceDescriptionOption::IfTsResol(6)],
            };
            w.write_block(&idb.into_block()).expect("idb");
            let epb = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_micros(u64::MAX / 2),
                original_len: corrupt_beacon.len() as u32,
                data: Cow::Borrowed(&corrupt_beacon),
                options: vec![],
            };
            w.write_block(&epb.into_block()).expect("epb");
        }

        let report = merge_pcapng_files(
            &[
                MergeSourceSpec {
                    path: p0,
                    adapter_name: "wlan0".into(),
                },
                MergeSourceSpec {
                    path: p1,
                    adapter_name: "wlan1".into(),
                },
            ],
            &out,
            DEFAULT_MERGE_DEDUP_WINDOW_US,
        )
        .expect("merge with bad FCS and extreme timestamp succeeds");
        assert_eq!(report.adapters[1].tsf_offset_us, 0);
        assert_eq!(report.deduped_frames, 0);

        let mut reader = PcapNgReader::new(File::open(&out).expect("open merged")).expect("ng");
        let mut max_ts_us = 0u64;
        while let Some(b) = reader.next_block() {
            if let Block::EnhancedPacket(epb) = b.expect("block") {
                max_ts_us = max_ts_us.max(epb.timestamp.as_micros() as u64);
            }
        }
        assert!(max_ts_us <= u64::MAX / 1_000);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
