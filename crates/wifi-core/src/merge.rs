// SPDX-License-Identifier: GPL-3.0-or-later
//! Multi-adapter TSF-aligned, cross-adapter deduplicating `.pcapng` merger.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pcap_file::DataLink;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::blocks::section_header::{SectionHeaderBlock, SectionHeaderOption};
use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};

use crate::ieee80211::parse_80211_frame;
use crate::json_min::{escape_json_string, finite_f32};
use crate::loss::SequenceLossTracker;
use crate::model::{Band, FrameKind, MacAddr};
use crate::provenance::ProvenanceMetadata;

/// Default deduplication window when merging simultaneous capture streams from multiple adapters.
pub const DEFAULT_MERGE_DEDUP_WINDOW_US: u64 = 5_000;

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
            "| Adapter | Input Frames | Kept Frames | Deduped | TSF Offset (us) | Est. Seq Loss % | Est. Missed |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |"
        );
        for a in &self.adapters {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} | {:.2}% | {} |",
                a.adapter_name,
                a.input_frames,
                a.kept_frames,
                a.deduped_frames,
                a.tsf_offset_us,
                finite_f32(a.est_loss_pct),
                a.est_missed_frames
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
                "    {{\"adapter_name\":\"{}\",\"input_frames\":{},\"kept_frames\":{},\"deduped_frames\":{},\"tsf_offset_us\":{},\"est_loss_pct\":{:.2},\"est_missed_frames\":{}}}{comma}",
                escape_json_string(&a.adapter_name),
                a.input_frames,
                a.kept_frames,
                a.deduped_frames,
                a.tsf_offset_us,
                finite_f32(a.est_loss_pct),
                a.est_missed_frames
            );
        }
        let _ = writeln!(out, "  ]");
        let _ = writeln!(out, "}}");
        out
    }
}

type MergeDedupKey = (
    MacAddr,
    Option<MacAddr>,
    u16,
    u8,
    Option<u8>,
    FrameKind,
    crate::model::FrameSubtype,
    Band,
    u8,
    bool,
    usize,
);

struct LoadedPacket {
    adapter_idx: usize,
    seq_in_adapter: u64,
    host_ts_us: u64,
    aligned_ts_us: u64,
    original_len: u32,
    data: Vec<u8>,
    bssid_tsf: Option<(MacAddr, u64)>,
    dedup_key: Option<MergeDedupKey>,
}

fn read_source_packets(
    spec: &MergeSourceSpec,
    adapter_idx: usize,
) -> Result<(Vec<LoadedPacket>, SequenceLossTracker), String> {
    let file = File::open(&spec.path)
        .map_err(|e| format!("Failed to open merge source '{}': {e}", spec.path.display()))?;
    let mut out = Vec::new();
    let mut loss = SequenceLossTracker::default();
    crate::visit_capture_reader_with_len(BufReader::new(file), |ts_us, raw, original_len| {
        let data = raw.to_vec();
        let seq_in_adapter = out.len() as u64;
        let parsed = parse_80211_frame(&data, ts_us, None)
            .ok()
            .filter(|f| !f.bad_fcs);
        if let Some(ref frame) = parsed {
            loss.observe_frame(frame, None);
        }
        let bssid_tsf = parsed
            .as_ref()
            .and_then(|f| Some((f.bssid?, f.beacon_tsf_us?)));
        let dedup_key = parsed.as_ref().and_then(|f| {
            Some((
                f.transmitter?,
                f.receiver,
                f.sequence_number?,
                f.fragment_number.unwrap_or(0),
                f.qos_tid,
                f.kind,
                f.subtype,
                f.band,
                f.channel,
                f.retry,
                f.on_air_bytes,
            ))
        });
        out.push(LoadedPacket {
            adapter_idx,
            seq_in_adapter,
            host_ts_us: ts_us,
            aligned_ts_us: ts_us,
            original_len,
            data,
            bssid_tsf,
            dedup_key,
        });
    })
    .map_err(|e| format!("Failed reading source '{}': {e}", spec.path.display()))?;
    Ok((out, loss))
}

fn median_i64(values: &mut [i64]) -> i64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len().is_multiple_of(2) {
        ((i128::from(values[mid - 1]) + i128::from(values[mid])) / 2) as i64
    } else {
        values[mid]
    }
}

fn shift_timestamp(ts_us: u64, offset_us: i64) -> u64 {
    let shifted = i128::from(ts_us) + i128::from(offset_us);
    shifted.clamp(0, i128::from(u64::MAX / 1_000)) as u64
}

/// Merges multiple 802.11 Radiotap captures into one multi-IDB `.pcapng` trace, aligning
/// timestamps via shared beacon `(BSSID, TSF)` pairs and deduplicating overlapping captures.
pub fn merge_pcapng_files(
    sources: &[MergeSourceSpec],
    out_path: &Path,
    dedup_window_us: u64,
) -> Result<MergeReport, String> {
    if sources.is_empty() {
        return Err("At least one input capture is required for 'merge'.".into());
    }

    let inputs: Vec<_> = sources.iter().map(|source| source.path.as_path()).collect();
    crate::output::write_capture_output(out_path, &inputs, |file| {
        merge_into(sources, file, dedup_window_us)
    })
}

fn merge_into(
    sources: &[MergeSourceSpec],
    out_file: &File,
    dedup_window_us: u64,
) -> Result<MergeReport, String> {
    let mut per_adapter_pkts: Vec<Vec<LoadedPacket>> = Vec::with_capacity(sources.len());
    let mut per_adapter_loss: Vec<SequenceLossTracker> = Vec::with_capacity(sources.len());
    for (idx, spec) in sources.iter().enumerate() {
        let (pkts, loss) = read_source_packets(spec, idx)?;
        per_adapter_pkts.push(pkts);
        per_adapter_loss.push(loss);
    }

    // Build beacon TSF index from reference adapter 0 -> host timestamp
    let mut ref_beacons: BTreeMap<(MacAddr, u64), u64> = BTreeMap::new();
    for pkt in &per_adapter_pkts[0] {
        if let Some((bssid, tsf)) = pkt.bssid_tsf
            && tsf > 0
        {
            ref_beacons.entry((bssid, tsf)).or_insert(pkt.host_ts_us);
        }
    }

    let mut offsets = vec![0i64; sources.len()];
    let mut stats: Vec<AdapterMergeStats> = Vec::with_capacity(sources.len());
    for (idx, pkts) in per_adapter_pkts.iter_mut().enumerate() {
        let mut offset_us = 0i64;
        if idx > 0 {
            let mut deltas: Vec<i64> = pkts
                .iter()
                .filter_map(|p| {
                    let key = p.bssid_tsf?;
                    let ts0 = ref_beacons.get(&key)?;
                    let diff = i128::from(*ts0) - i128::from(p.host_ts_us);
                    Some(diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
                })
                .collect();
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
            est_loss_pct: loss.overall.est_loss_pct(),
            est_missed_frames: loss.overall.est_missed_frames,
        });
    }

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

    all_pkts.sort_by_key(|p| (p.aligned_ts_us, p.adapter_idx, p.seq_in_adapter));

    let mut shb = SectionHeaderBlock::default();
    shb.options
        .push(SectionHeaderOption::UserApplication(Cow::Owned(format!(
            "RadAir {} multi-adapter merge",
            env!("CARGO_PKG_VERSION")
        ))));
    let mut writer = PcapNgWriter::with_section_header(BufWriter::new(out_file), shb)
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
    let mut recent_queue: VecDeque<(u64, MergeDedupKey)> = VecDeque::new();
    let mut recent_index: HashMap<MergeDedupKey, (u64, usize)> = HashMap::new();
    let mut output_frames = 0u64;
    let mut deduped_frames = 0u64;

    for pkt in all_pkts {
        while let Some((ts_front, old_key)) = recent_queue.front().copied() {
            if pkt.aligned_ts_us.saturating_sub(ts_front) > dedup_window_us
                || recent_queue.len() > MAX_MERGE_RECENT_KEYS
            {
                recent_queue.pop_front();
                if recent_index
                    .get(&old_key)
                    .is_some_and(|&(stored_ts, _)| stored_ts == ts_front)
                {
                    recent_index.remove(&old_key);
                }
            } else {
                break;
            }
        }
        let is_dup = if let Some(key) = pkt.dedup_key {
            recent_index.get(&key).is_some_and(|&(r_ts, r_ad)| {
                r_ad != pkt.adapter_idx && pkt.aligned_ts_us.saturating_sub(r_ts) <= dedup_window_us
            })
        } else {
            false
        };

        if is_dup {
            stats[pkt.adapter_idx].deduped_frames += 1;
            deduped_frames += 1;
            continue;
        }

        if let Some(key) = pkt.dedup_key {
            recent_queue.push_back((pkt.aligned_ts_us, key));
            recent_index.insert(key, (pkt.aligned_ts_us, pkt.adapter_idx));
        }
        let epb = EnhancedPacketBlock {
            interface_id: pkt.adapter_idx as u32,
            timestamp: Duration::from_micros(pkt.aligned_ts_us),
            original_len: pkt.original_len,
            data: Cow::Borrowed(&pkt.data),
            options: vec![],
        };
        writer
            .write_block(&epb.into_block())
            .map_err(|e| format!("Failed writing merged packet block: {e}"))?;
        stats[pkt.adapter_idx].kept_frames += 1;
        output_frames += 1;
    }

    use std::io::Write;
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
