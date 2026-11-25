// SPDX-License-Identifier: GPL-3.0-or-later
//! Streaming per-frame CSV and JSONL export for Wireshark cross-verification and batch CLI.

use std::io::Write;

use crate::ieee80211::ParsedFrame;
use crate::json_min::escape_json_string;
use crate::model::MacAddr;
use crate::provenance::{MacPseudonymizer, escape_csv_cell, format_mac_opt};

/// Fixed CSV column header matching Wireshark `frame.number` (`frame_no`) order.
pub const FRAME_EXPORT_CSV_HEADER: &str = "frame_no,parse_ok,ts_us,rel_ts_us,band,channel,freq_mhz,phy,rate_kbps,mcs,nss,bw_mhz,gi_ns,on_air_bytes,airtime_us,preamble_us,payload_us,ampdu_ref,ampdu_subframe,rate_estimated,retry,bad_fcs,kind,subtype,seq,qos_tid,transmitter,receiver,bssid,rssi_dbm\n";

/// Flat per-frame record suitable for CSV or JSON-Lines (`jsonl`) serialization.
#[derive(Debug, Clone)]
pub struct FrameExportRow {
    pub frame_no: u64,
    pub parse_ok: bool,
    pub ts_us: u64,
    pub rel_ts_us: u64,
    pub band: &'static str,
    pub channel: Option<u8>,
    pub freq_mhz: Option<u16>,
    pub phy: Option<&'static str>,
    pub rate_kbps: Option<u32>,
    pub mcs: Option<u8>,
    pub nss: Option<u8>,
    pub bw_mhz: Option<u16>,
    pub gi_ns: Option<u16>,
    pub on_air_bytes: Option<usize>,
    pub airtime_us: Option<u64>,
    pub preamble_us: Option<u64>,
    pub payload_us: Option<u64>,
    pub ampdu_ref: Option<u32>,
    pub ampdu_subframe: Option<bool>,
    pub rate_estimated: Option<bool>,
    pub retry: Option<bool>,
    pub bad_fcs: Option<bool>,
    pub kind: Option<&'static str>,
    pub subtype: Option<&'static str>,
    pub seq: Option<u16>,
    pub qos_tid: Option<u8>,
    pub transmitter: Option<String>,
    pub receiver: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i8>,
}

impl FrameExportRow {
    /// Builds a parsed per-frame row, optionally applying consistent MAC pseudonymization.
    pub fn from_parsed(
        frame_no: u64,
        rel_ts_us: u64,
        frame: &ParsedFrame,
        pseudo: Option<&MacPseudonymizer>,
    ) -> Self {
        let map_mac = |m: Option<MacAddr>| m.map(|addr| format_mac_opt(addr, pseudo));
        Self {
            frame_no,
            parse_ok: true,
            ts_us: frame.capture_ts_us,
            rel_ts_us,
            band: frame.band.label(),
            channel: (frame.channel > 0).then_some(frame.channel),
            freq_mhz: frame.radiotap.freq_mhz,
            phy: Some(frame.airtime.phy.short_label()),
            rate_kbps: Some(frame.airtime.rate_kbps),
            mcs: frame.airtime.mcs_index,
            nss: Some(frame.airtime.nss),
            bw_mhz: Some(frame.airtime.bw_mhz),
            gi_ns: Some(frame.airtime.gi_ns),
            on_air_bytes: Some(frame.on_air_bytes),
            airtime_us: Some(frame.airtime.total_us),
            preamble_us: Some(frame.airtime.preamble_us),
            payload_us: Some(frame.airtime.payload_us),
            ampdu_ref: frame.ampdu_ref,
            ampdu_subframe: Some(frame.airtime.is_ampdu_subframe),
            rate_estimated: Some(frame.airtime.estimated),
            retry: Some(frame.retry),
            bad_fcs: Some(frame.bad_fcs),
            kind: Some(frame.kind.label()),
            subtype: Some(frame.subtype.label()),
            seq: frame.sequence_number,
            qos_tid: frame.qos_tid,
            transmitter: map_mac(frame.transmitter),
            receiver: map_mac(frame.receiver),
            bssid: map_mac(frame.bssid),
            rssi_dbm: frame.rssi_dbm,
        }
    }

    /// Emits a placeholder row for frames that failed Radiotap/802.11 decoding so `frame_no` stays synced.
    pub fn parse_error(frame_no: u64, ts_us: u64, rel_ts_us: u64) -> Self {
        Self {
            frame_no,
            parse_ok: false,
            ts_us,
            rel_ts_us,
            band: "Unknown",
            channel: None,
            freq_mhz: None,
            phy: None,
            rate_kbps: None,
            mcs: None,
            nss: None,
            bw_mhz: None,
            gi_ns: None,
            on_air_bytes: None,
            airtime_us: None,
            preamble_us: None,
            payload_us: None,
            ampdu_ref: None,
            ampdu_subframe: None,
            rate_estimated: None,
            retry: None,
            bad_fcs: None,
            kind: None,
            subtype: None,
            seq: None,
            qos_tid: None,
            transmitter: None,
            receiver: None,
            bssid: None,
            rssi_dbm: None,
        }
    }
}

fn opt_disp<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(String::new, |x| x.to_string())
}

/// Writes one frame row as CSV directly into `w` in O(1) memory.
pub fn write_frame_csv_row<W: Write>(w: &mut W, r: &FrameExportRow) -> std::io::Result<()> {
    writeln!(
        w,
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
        r.frame_no,
        r.parse_ok,
        r.ts_us,
        r.rel_ts_us,
        escape_csv_cell(r.band),
        opt_disp(r.channel),
        opt_disp(r.freq_mhz),
        r.phy.map_or_else(String::new, escape_csv_cell),
        opt_disp(r.rate_kbps),
        opt_disp(r.mcs),
        opt_disp(r.nss),
        opt_disp(r.bw_mhz),
        opt_disp(r.gi_ns),
        opt_disp(r.on_air_bytes),
        opt_disp(r.airtime_us),
        opt_disp(r.preamble_us),
        opt_disp(r.payload_us),
        opt_disp(r.ampdu_ref),
        opt_disp(r.ampdu_subframe),
        opt_disp(r.rate_estimated),
        opt_disp(r.retry),
        opt_disp(r.bad_fcs),
        r.kind.map_or_else(String::new, escape_csv_cell),
        r.subtype.map_or_else(String::new, escape_csv_cell),
        opt_disp(r.seq),
        opt_disp(r.qos_tid),
        r.transmitter
            .as_deref()
            .map_or_else(String::new, escape_csv_cell),
        r.receiver
            .as_deref()
            .map_or_else(String::new, escape_csv_cell),
        r.bssid.as_deref().map_or_else(String::new, escape_csv_cell),
        opt_disp(r.rssi_dbm),
    )
}

fn json_opt_num<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "null".to_owned(), |x| x.to_string())
}

fn json_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn json_opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("\"{}\"", escape_json_string(s)),
        None => "null".to_owned(),
    }
}

/// Writes one frame row as a single-line JSONL object directly into `w`.
pub fn write_frame_jsonl_row<W: Write>(w: &mut W, r: &FrameExportRow) -> std::io::Result<()> {
    writeln!(
        w,
        "{{\"frame_no\":{},\"parse_ok\":{},\"ts_us\":{},\"rel_ts_us\":{},\"band\":{},\"channel\":{},\"freq_mhz\":{},\"phy\":{},\"rate_kbps\":{},\"mcs\":{},\"nss\":{},\"bw_mhz\":{},\"gi_ns\":{},\"on_air_bytes\":{},\"airtime_us\":{},\"preamble_us\":{},\"payload_us\":{},\"ampdu_ref\":{},\"ampdu_subframe\":{},\"rate_estimated\":{},\"retry\":{},\"bad_fcs\":{},\"kind\":{},\"subtype\":{},\"seq\":{},\"qos_tid\":{},\"transmitter\":{},\"receiver\":{},\"bssid\":{},\"rssi_dbm\":{}}}",
        r.frame_no,
        r.parse_ok,
        r.ts_us,
        r.rel_ts_us,
        json_opt_str(Some(r.band)),
        json_opt_num(r.channel),
        json_opt_num(r.freq_mhz),
        json_opt_str(r.phy),
        json_opt_num(r.rate_kbps),
        json_opt_num(r.mcs),
        json_opt_num(r.nss),
        json_opt_num(r.bw_mhz),
        json_opt_num(r.gi_ns),
        json_opt_num(r.on_air_bytes),
        json_opt_num(r.airtime_us),
        json_opt_num(r.preamble_us),
        json_opt_num(r.payload_us),
        json_opt_num(r.ampdu_ref),
        json_opt_bool(r.ampdu_subframe),
        json_opt_bool(r.rate_estimated),
        json_opt_bool(r.retry),
        json_opt_bool(r.bad_fcs),
        json_opt_str(r.kind),
        json_opt_str(r.subtype),
        json_opt_num(r.seq),
        json_opt_num(r.qos_tid),
        json_opt_str(r.transmitter.as_deref()),
        json_opt_str(r.receiver.as_deref()),
        json_opt_str(r.bssid.as_deref()),
        json_opt_num(r.rssi_dbm),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json_min::parse_json;
    use crate::synth_pcap::{SAMPLE_PACKET_COUNT, generate_sample_pcapng_bytes};
    use crate::{CaptureAnalyzer, FcsFilterMode, extract_raw_packets_from_bytes};

    #[test]
    fn exports_exact_sample_frame_count_to_csv_and_valid_jsonl() {
        let bytes = generate_sample_pcapng_bytes();
        let packets = extract_raw_packets_from_bytes(&bytes).expect("sample raw");
        assert_eq!(packets.len(), SAMPLE_PACKET_COUNT);

        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
        let pseudo = MacPseudonymizer::new("frame-export-test", false);
        let first_ts = packets.first().map(|p| p.0).unwrap_or(0);

        let mut csv_buf = Vec::new();
        csv_buf
            .write_all(FRAME_EXPORT_CSV_HEADER.as_bytes())
            .expect("csv hdr");
        let mut jsonl_buf = Vec::new();

        for (idx, (ts_us, raw)) in packets.iter().enumerate() {
            let fno = (idx + 1) as u64;
            let rel = ts_us.saturating_sub(first_ts);
            let row = match analyzer.ingest_radiotap_packet(raw, *ts_us) {
                Some(f) => FrameExportRow::from_parsed(fno, rel, &f, Some(&pseudo)),
                None => FrameExportRow::parse_error(fno, *ts_us, rel),
            };
            write_frame_csv_row(&mut csv_buf, &row).expect("csv row");
            write_frame_jsonl_row(&mut jsonl_buf, &row).expect("jsonl row");
        }

        let csv_str = String::from_utf8(csv_buf).expect("utf8");
        assert_eq!(csv_str.lines().count(), SAMPLE_PACKET_COUNT + 1);
        assert_eq!(
            csv_str.lines().next(),
            Some(FRAME_EXPORT_CSV_HEADER.trim_end_matches('\n'))
        );

        let jsonl_str = String::from_utf8(jsonl_buf).expect("utf8");
        let lines: Vec<&str> = jsonl_str.lines().collect();
        assert_eq!(lines.len(), SAMPLE_PACKET_COUNT);
        for line in lines.iter().step_by(31) {
            let parsed = parse_json(line).expect("valid json line");
            assert_eq!(parsed.get("parse_ok").and_then(|v| v.as_bool()), Some(true));
        }
    }
}
