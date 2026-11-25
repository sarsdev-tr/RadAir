// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded QBSS Channel Load (Tag 0x0B) time-series tracker and CSV/JSONL exporters.

use std::collections::VecDeque;
use std::io::Write;

use crate::ieee80211::ParsedFrame;
use crate::json_min::escape_json_string;
use crate::model::{Band, FrameSubtype, MacAddr};
use crate::provenance::{MacPseudonymizer, ProvenanceMetadata, escape_csv_cell, format_mac_opt};

/// Maximum QBSS Load samples retained in memory (evicts oldest FIFO).
pub const MAX_QBSS_SAMPLES: usize = 250_000;

/// Single 802.11e QBSS Load observation extracted from a Beacon frame.
#[derive(Debug, Clone, PartialEq)]
pub struct QbssSample {
    pub ts_us: u64,
    pub rel_ts_us: u64,
    pub bssid: MacAddr,
    pub ssid: String,
    pub band: Band,
    pub channel: u8,
    pub station_count: u16,
    pub util_raw: u8,
    pub util_pct: f32,
    pub avail_admission_cap: u16,
}

/// Time-ordered store of Beacon QBSS Load samples.
#[derive(Debug, Clone, Default)]
pub struct QbssSeriesStore {
    first_ts_us: Option<u64>,
    pub samples: VecDeque<QbssSample>,
}

impl QbssSeriesStore {
    pub fn clear(&mut self) {
        self.first_ts_us = None;
        self.samples.clear();
    }

    pub fn observe_frame(&mut self, frame: &ParsedFrame) {
        if frame.subtype != FrameSubtype::Beacon || frame.bad_fcs {
            return;
        }
        let Some(ref ies) = frame.ies else {
            return;
        };
        let Some(qbss) = ies.qbss_load else {
            return;
        };
        let Some(bssid) = frame.bssid.or(frame.transmitter) else {
            return;
        };
        let origin = *self.first_ts_us.get_or_insert(frame.capture_ts_us);
        let rel_ts_us = frame.capture_ts_us.saturating_sub(origin);
        let ssid = ies
            .ssid
            .as_deref()
            .filter(|s| !ies.is_hidden_ssid && !s.is_empty())
            .unwrap_or("<Hidden/Unknown>")
            .to_owned();

        if self.samples.len() >= MAX_QBSS_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(QbssSample {
            ts_us: frame.capture_ts_us,
            rel_ts_us,
            bssid,
            ssid,
            band: frame.band,
            channel: frame.beacon_advertised_channel(),
            station_count: qbss.station_count,
            util_raw: qbss.utilization_raw,
            util_pct: qbss.utilization_pct,
            avail_admission_cap: qbss.avail_admission_cap,
        });
    }

    pub fn write_csv<W: Write>(
        &self,
        w: &mut W,
        provenance: Option<&ProvenanceMetadata>,
        pseudo: Option<&MacPseudonymizer>,
    ) -> std::io::Result<()> {
        if let Some(p) = provenance {
            w.write_all(p.to_csv_comment_header().as_bytes())?;
        }
        writeln!(
            w,
            "ts_us,rel_ts_us,bssid,ssid,band,channel,station_count,channel_util_raw,channel_util_pct,avail_admission_capacity"
        )?;
        for s in &self.samples {
            let bssid_str = format_mac_opt(s.bssid, pseudo);
            writeln!(
                w,
                "{},{},{},{},{},{},{},{},{:.2},{}",
                s.ts_us,
                s.rel_ts_us,
                escape_csv_cell(&bssid_str),
                escape_csv_cell(&s.ssid),
                escape_csv_cell(s.band.label()),
                s.channel,
                s.station_count,
                s.util_raw,
                s.util_pct,
                s.avail_admission_cap
            )?;
        }
        Ok(())
    }

    pub fn write_jsonl<W: Write>(
        &self,
        w: &mut W,
        pseudo: Option<&MacPseudonymizer>,
    ) -> std::io::Result<()> {
        for s in &self.samples {
            let bssid_str = format_mac_opt(s.bssid, pseudo);
            writeln!(
                w,
                "{{\"ts_us\":{},\"rel_ts_us\":{},\"bssid\":\"{}\",\"ssid\":\"{}\",\"band\":\"{}\",\"channel\":{},\"station_count\":{},\"channel_util_raw\":{},\"channel_util_pct\":{:.2},\"avail_admission_capacity\":{}}}",
                s.ts_us,
                s.rel_ts_us,
                escape_json_string(&bssid_str),
                escape_json_string(&s.ssid),
                escape_json_string(s.band.label()),
                s.channel,
                s.station_count,
                s.util_raw,
                s.util_pct,
                s.avail_admission_cap
            )?;
        }
        Ok(())
    }
}
