// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic RF health and airtime observation rules (`MetaGeek.WiFiAnalytics.Core` thresholds).

use std::collections::{BTreeMap, BTreeSet};

use crate::buckets::TimeSliceSummary;
use crate::model::{Band, MacAddr, SecurityLevel};
use crate::node_tree::NodeTree;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservationSeverity {
    Critical,
    Warning,
    Info,
}

impl ObservationSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::Warning => "WARNING",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObservationKind {
    BusyBssid,
    TopTalker,
    HighRetryRate,
    HighMgmtOverhead,
    NonStandard24Ghz,
    Wide24GhzChannel,
    WeakSecurity,
    SecurityMismatch,
    HpPrinterDirectRisk,
    DeauthFlood,
    BeaconFlood,
    AuthFlood,
    EvilTwinSuspect,
    TsfEvilTwin,
    StickyClient,
    MissingPmf,
}

impl ObservationKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::BusyBssid => "BUSY_AP_>50%",
            Self::TopTalker => "TOP_TALKER_>10%",
            Self::HighRetryRate => "HIGH_RETRY_>40%",
            Self::HighMgmtOverhead => "HIGH_MGMT_>25%",
            Self::NonStandard24Ghz => "NON_STD_24G_CH",
            Self::Wide24GhzChannel => "WIDE_40MHZ_24G",
            Self::WeakSecurity => "WEAK_SECURITY",
            Self::SecurityMismatch => "SECURITY_MISMATCH",
            Self::HpPrinterDirectRisk => "HP_WIFI_DIRECT",
            Self::DeauthFlood => "WIDS_DEAUTH_FLOOD",
            Self::BeaconFlood => "WIDS_BEACON_FLOOD",
            Self::AuthFlood => "WIDS_AUTH_FLOOD",
            Self::EvilTwinSuspect => "WIDS_EVIL_TWIN",
            Self::TsfEvilTwin => "WIDS_TSF_EVIL_TWIN",
            Self::StickyClient => "STICKY_CLIENT",
            Self::MissingPmf => "MISSING_PMF_11W",
        }
    }

    pub fn is_wids(self) -> bool {
        matches!(
            self,
            Self::DeauthFlood
                | Self::BeaconFlood
                | Self::AuthFlood
                | Self::EvilTwinSuspect
                | Self::TsfEvilTwin
        )
    }
}

/// Actionable health observation following Synsation's "What / Why / What Next" structure.
#[derive(Debug, Clone)]
pub struct Observation {
    pub kind: ObservationKind,
    pub severity: ObservationSeverity,
    pub channel: u8,
    pub band: Band,
    pub bssid: Option<MacAddr>,
    pub station_mac: Option<MacAddr>,
    pub ssid: Option<String>,
    pub title: String,
    pub reason: String,
    pub recommendation: String,
}

/// Preset RF & WIDS evaluation threshold profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RfPolicyProfile {
    #[default]
    Default,
    EnterpriseHighDensity,
    Campus,
    WidsStrict,
}

impl RfPolicyProfile {
    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::EnterpriseHighDensity => "Enterprise HD",
            Self::Campus => "Campus",
            Self::WidsStrict => "WIDS Strict",
        }
    }

    pub fn try_from_slug(slug: &str) -> Result<Self, String> {
        match slug.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "enterprise" | "enterprise_hd" | "enterprisehighdensity" => {
                Ok(Self::EnterpriseHighDensity)
            }
            "campus" => Ok(Self::Campus),
            "wids" | "wids_strict" | "widsstrict" => Ok(Self::WidsStrict),
            other => Err(format!(
                "Invalid --policy '{other}'. Valid policies: default, enterprise, campus, wids_strict."
            )),
        }
    }

    pub fn from_slug(slug: &str) -> Self {
        Self::try_from_slug(slug).unwrap_or(Self::Default)
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::EnterpriseHighDensity => "enterprise",
            Self::Campus => "campus",
            Self::WidsStrict => "wids_strict",
        }
    }
}

/// Configurable RF & WIDS thresholds plus authorized AP allowlist (`SSID -> BSSID/OUI prefixes`).
#[derive(Debug, Clone)]
pub struct ObservationPolicy {
    pub profile: RfPolicyProfile,
    pub busy_bssid_pct: f32,
    pub top_talker_pct: f32,
    pub high_retry_pct: f32,
    pub high_mgmt_pct: f32,
    pub deauth_peak_threshold: u64,
    pub beacon_flood_threshold: usize,
    pub auth_peak_threshold: u64,
    /// Map of SSID -> list of authorized BSSID or OUI prefixes (e.g. `AA:BB:CC` or full MAC).
    pub authorized_aps: BTreeMap<String, Vec<String>>,
}

impl Default for ObservationPolicy {
    fn default() -> Self {
        Self::from_profile(RfPolicyProfile::Default)
    }
}

impl ObservationPolicy {
    pub fn from_profile(profile: RfPolicyProfile) -> Self {
        match profile {
            RfPolicyProfile::Default => Self {
                profile,
                busy_bssid_pct: 50.0,
                top_talker_pct: 10.0,
                high_retry_pct: 40.0,
                high_mgmt_pct: 25.0,
                deauth_peak_threshold: 10,
                beacon_flood_threshold: 25,
                auth_peak_threshold: 25,
                authorized_aps: BTreeMap::new(),
            },
            RfPolicyProfile::EnterpriseHighDensity => Self {
                profile,
                busy_bssid_pct: 35.0,
                top_talker_pct: 8.0,
                high_retry_pct: 25.0,
                high_mgmt_pct: 15.0,
                deauth_peak_threshold: 8,
                beacon_flood_threshold: 20,
                auth_peak_threshold: 20,
                authorized_aps: BTreeMap::new(),
            },
            RfPolicyProfile::Campus => Self {
                profile,
                busy_bssid_pct: 45.0,
                top_talker_pct: 12.0,
                high_retry_pct: 35.0,
                high_mgmt_pct: 20.0,
                deauth_peak_threshold: 10,
                beacon_flood_threshold: 30,
                auth_peak_threshold: 25,
                authorized_aps: BTreeMap::new(),
            },
            RfPolicyProfile::WidsStrict => Self {
                profile,
                busy_bssid_pct: 50.0,
                top_talker_pct: 10.0,
                high_retry_pct: 35.0,
                high_mgmt_pct: 25.0,
                deauth_peak_threshold: 5,
                beacon_flood_threshold: 15,
                auth_peak_threshold: 12,
                authorized_aps: BTreeMap::new(),
            },
        }
    }

    /// Returns `Some(true)` if `ssid` has an allowlist and `bssid` matches one of its prefixes,
    /// `Some(false)` if `ssid` has an allowlist and `bssid` is NOT listed (unauthorized rogue!),
    /// or `None` if no allowlist is configured for `ssid`.
    pub fn check_authorized_bssid(&self, ssid: &str, bssid: MacAddr) -> Option<bool> {
        let allowed = self.authorized_aps.get(ssid)?;
        let prefixes: Vec<String> = allowed
            .iter()
            .map(|prefix| {
                prefix
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect::<String>()
                    .to_ascii_lowercase()
            })
            .filter(|p| !p.is_empty())
            .collect();
        if prefixes.is_empty() {
            return None;
        }
        let mac_norm: String = bssid
            .to_string()
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_lowercase();
        Some(prefixes.iter().any(|p| mac_norm.starts_with(p)))
    }
}

pub struct ObservationEngine;

#[derive(Clone, Copy)]
struct EssidBssEntry {
    bssid: MacAddr,
    channel: u8,
    band: Band,
    security: SecurityLevel,
    mfp_required: bool,
    avg_rssi_dbm: Option<i8>,
}

impl ObservationEngine {
    pub fn evaluate_with_policy(
        tree: &NodeTree,
        slice: &TimeSliceSummary,
        policy: &ObservationPolicy,
    ) -> Vec<Observation> {
        let mut out = Vec::new();
        let mut essid_security_map: BTreeMap<String, Vec<EssidBssEntry>> = BTreeMap::new();
        let mut bssid_lookup: BTreeMap<MacAddr, (Band, u8, String)> = BTreeMap::new();
        let mut active_24g_channels_with_primary_wlans: BTreeSet<u8> = BTreeSet::new();

        for ch in &tree.channels {
            for ap in &ch.physical_aps {
                for b in &ap.bssids {
                    bssid_lookup.insert(
                        b.meta.bssid,
                        (b.meta.band, b.meta.channel, b.meta.ssid.clone()),
                    );
                    let s = b.meta.ssid.as_str();
                    if ch.band == Band::Band24Ghz
                        && !s.starts_with("DIRECT-")
                        && !s.starts_with("HP-Print-")
                    {
                        active_24g_channels_with_primary_wlans.insert(ch.channel);
                    }
                    if !b.meta.is_hidden_ssid && s != "<Unknown SSID>" {
                        essid_security_map
                            .entry(b.meta.ssid.clone())
                            .or_default()
                            .push(EssidBssEntry {
                                bssid: b.meta.bssid,
                                channel: b.meta.channel,
                                band: b.meta.band,
                                security: b.meta.security,
                                mfp_required: b.meta.mfp_required,
                                avg_rssi_dbm: b.counters.avg_rssi_dbm(),
                            });
                    }
                }
            }
        }

        for ch in &tree.channels {
            // 4. High Management Overhead (> policy.high_mgmt_pct of channel airtime)
            if ch.counters.total_airtime_us > 10_000
                && ch.utilization_pct >= 2.0
                && ch.mgmt_pct_of_channel > policy.high_mgmt_pct
            {
                out.push(Observation {
                    kind: ObservationKind::HighMgmtOverhead,
                    severity: ObservationSeverity::Warning,
                    channel: ch.channel,
                    band: ch.band,
                    bssid: None,
                    station_mac: None,
                    ssid: None,
                    title: format!(
                        "CH {} ({}) Management/Beacon overhead {:.1}% (> {:.0}%)",
                        ch.channel,
                        ch.band.label(),
                        ch.mgmt_pct_of_channel,
                        policy.high_mgmt_pct
                    ),
                    reason: "Excessive SSIDs or 1 Mbps basic-rate Beacon frames are consuming channel airtime.".into(),
                    recommendation: "Disable unnecessary virtual SSIDs and raise the minimum Basic Rate to 12/24 Mbps.".into(),
                });
            }

            for ap in &ch.physical_aps {
                for b in &ap.bssids {
                    let bssid = b.meta.bssid;
                    let ssid_opt = Some(b.meta.ssid.clone());

                    // 1. Busy BSSID (> policy.busy_bssid_pct channel airtime)
                    if b.airtime_pct_of_channel > policy.busy_bssid_pct {
                        out.push(Observation {
                            kind: ObservationKind::BusyBssid,
                            severity: ObservationSeverity::Critical,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(bssid),
                            station_mac: None,
                            ssid: ssid_opt.clone(),
                            title: format!(
                                "{} ({}) consumes {:.1}% of channel airtime (> {:.0}%)",
                                b.meta.ssid, bssid, b.airtime_pct_of_channel, policy.busy_bssid_pct
                            ),
                            reason: format!(
                                "A single AP occupies over {:.0}% of the channel capacity, causing high latency for neighboring BSSs.",
                                policy.busy_bssid_pct
                            ),
                            recommendation: "Disable legacy 802.11b data rates or steer heavy clients to 5 GHz / 6 GHz.".into(),
                        });
                    }

                    // 3. High Retry Rate (> policy.high_retry_pct with >= 50 frames)
                    let bssid_retry = b.counters.retry_pct();
                    if b.counters.packet_count >= 50 && bssid_retry > policy.high_retry_pct {
                        out.push(Observation {
                            kind: ObservationKind::HighRetryRate,
                            severity: ObservationSeverity::Critical,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(bssid),
                            station_mac: None,
                            ssid: ssid_opt.clone(),
                            title: format!(
                                "{} ({}) BSSID retry rate {:.1}% (> {:.0}%)",
                                b.meta.ssid, bssid, bssid_retry, policy.high_retry_pct
                            ),
                            reason: "Retransmission rate exceeded policy threshold (interference or low SNR).".into(),
                            recommendation: "Check for hidden nodes, adjacent-channel interference, or weak client signal coverage.".into(),
                        });
                    }

                    // 5. Non-Standard 2.4 GHz Channel (outside 1, 6, 11 — or 13 ETSI / 14 JP)
                    if ch.band == Band::Band24Ghz && ch.channel > 0 {
                        let country = b.meta.country_code.as_deref().unwrap_or("");
                        let is_etsi = matches!(
                            country,
                            "TR" | "DE"
                                | "FR"
                                | "GB"
                                | "ES"
                                | "IT"
                                | "NL"
                                | "PL"
                                | "SE"
                                | "FI"
                                | "CH"
                                | "AT"
                                | "NO"
                                | "DK"
                                | "BE"
                                | "PT"
                                | "CZ"
                                | "IE"
                                | "GR"
                                | "EU"
                        );
                        let allowed = if country == "JP" {
                            (1..=14).contains(&ch.channel)
                        } else if is_etsi {
                            matches!(ch.channel, 1 | 5 | 6 | 9 | 11 | 13)
                        } else {
                            matches!(ch.channel, 1 | 6 | 11)
                        };
                        if !allowed {
                            out.push(Observation {
                                kind: ObservationKind::NonStandard24Ghz,
                                severity: ObservationSeverity::Warning,
                                channel: ch.channel,
                                band: ch.band,
                                bssid: Some(bssid),
                                station_mac: None,
                                ssid: ssid_opt.clone(),
                                title: format!(
                                    "{} operates on non-standard 2.4 GHz CH {}",
                                    b.meta.ssid, ch.channel
                                ),
                                reason: "Channels outside the non-overlapping 1/6/11 plan create adjacent-channel interference (ACI) on neighboring BSSs.".into(),
                                recommendation: "Set the AP channel to 1, 6, or 11.".into(),
                            });
                        }

                        // 6. Wide 40 MHz in 2.4 GHz
                        if b.meta.channel_width_mhz >= 40 {
                            out.push(Observation {
                                kind: ObservationKind::Wide24GhzChannel,
                                severity: ObservationSeverity::Warning,
                                channel: ch.channel,
                                band: ch.band,
                                bssid: Some(bssid),
                                station_mac: None,
                                ssid: ssid_opt.clone(),
                                title: format!(
                                    "{} (CH {}) uses {} MHz channel width in 2.4 GHz",
                                    b.meta.ssid, ch.channel, b.meta.channel_width_mhz
                                ),
                                reason: "40 MHz width in 2.4 GHz spans most of the band and causes persistent co-channel/adjacent interference.".into(),
                                recommendation: "Reduce the 2.4 GHz radio channel width to 20 MHz.".into(),
                            });
                        }
                    }

                    // 7. Weak Security (Open / WEP / WPA1-TKIP)
                    if b.meta.security.is_weak() {
                        out.push(Observation {
                            kind: ObservationKind::WeakSecurity,
                            severity: if b.meta.security == SecurityLevel::Open {
                                ObservationSeverity::Warning
                            } else {
                                ObservationSeverity::Critical
                            },
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(bssid),
                            station_mac: None,
                            ssid: ssid_opt.clone(),
                            title: format!(
                                "{} ({}) uses weak security mode: {}",
                                b.meta.ssid,
                                bssid,
                                b.meta.security.label()
                            ),
                            reason: "Open, WEP, or WPA1/TKIP exposes traffic to sniffing and caps 802.11n/ac rates to 54 Mbps.".into(),
                            recommendation: "Upgrade to WPA2-AES (CCMP) or WPA3-SAE.".into(),
                        });
                    }

                    // 9. HP Printer Wi-Fi Direct Risk (avoid flagging generic Miracast/TV DIRECT-* SSIDs)
                    let is_printer_direct = b.meta.ssid.starts_with("HP-Print-")
                        || (b.meta.ssid.starts_with("DIRECT-") && {
                            let upper = b.meta.ssid.to_ascii_uppercase();
                            upper.contains("HP")
                                || upper.contains("LASER")
                                || upper.contains("DESKJET")
                                || upper.contains("OFFICEJET")
                                || upper.contains("ENVY")
                                || upper.contains("EPSON")
                                || upper.contains("CANON")
                                || upper.contains("BROTHER")
                                || upper.contains("PRINT")
                        });
                    if is_printer_direct {
                        let same_ch = ch.band == Band::Band24Ghz
                            && active_24g_channels_with_primary_wlans.contains(&ch.channel);
                        out.push(Observation {
                            kind: ObservationKind::HpPrinterDirectRisk,
                            severity: ObservationSeverity::Warning,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(bssid),
                            station_mac: None,
                            ssid: ssid_opt.clone(),
                            title: format!(
                                "Wi-Fi Direct printer broadcast detected: {} (CH {})",
                                b.meta.ssid, ch.channel
                            ),
                            reason: if same_ch {
                                "The printer Wi-Fi Direct radio shares the primary WLAN channel, adding Beacon overhead and WPS/open attack surface.".into()
                            } else {
                                "The printer is broadcasting an active Wi-Fi Direct AP.".into()
                            },
                            recommendation: "Disable Wi-Fi Direct in printer settings if unused.".into(),
                        });
                    }

                    // Client-level checks: Top Talker & Client High Retry
                    for client in &b.clients {
                        if client.airtime_pct_of_channel > policy.top_talker_pct {
                            out.push(Observation {
                                kind: ObservationKind::TopTalker,
                                severity: ObservationSeverity::Warning,
                                channel: ch.channel,
                                band: ch.band,
                                bssid: Some(bssid),
                                station_mac: Some(client.mac),
                                ssid: ssid_opt.clone(),
                                title: format!(
                                    "Top Talker: {} ({}) uses {:.1}% of CH {} airtime (> {:.0}%)",
                                    client.vendor_short,
                                    client.mac,
                                    client.airtime_pct_of_channel,
                                    ch.channel,
                                    policy.top_talker_pct
                                ),
                                reason: "A single station is consuming a disproportionate share of channel airtime due to low MCS or heavy streaming.".into(),
                                recommendation: "Inspect the station's RSSI (-dBm), MCS rate, and background download/backup traffic.".into(),
                            });
                        }

                        let sta_retry = client.counters.retry_pct();
                        if client.counters.packet_count >= 50 && sta_retry > policy.high_retry_pct {
                            out.push(Observation {
                                kind: ObservationKind::HighRetryRate,
                                severity: ObservationSeverity::Critical,
                                channel: ch.channel,
                                band: ch.band,
                                bssid: Some(bssid),
                                station_mac: Some(client.mac),
                                ssid: ssid_opt.clone(),
                                title: format!(
                                    "Station {} ({}) Retry rate {:.1}% (> {:.0}%)",
                                    client.vendor_short, client.mac, sta_retry, policy.high_retry_pct
                                ),
                                reason: "Station retransmission rate exceeded policy threshold.".into(),
                                recommendation: "Station is at weak signal edge (below -80 dBm) or experiencing heavy channel interference.".into(),
                            });
                        }

                        // Sticky Client detection: weak RSSI (<= -78 dBm) + elevated retries while a stronger same-ESSID AP is visible
                        if client.counters.packet_count >= 30
                            && let Some(sta_rssi) = client.counters.avg_rssi_dbm()
                            && sta_rssi <= -78
                            && sta_retry >= 20.0
                            && let Some(peers) = essid_security_map.get(&b.meta.ssid)
                            && let Some(better) = peers.iter().find(|peer| {
                                peer.bssid != bssid
                                    && peer
                                        .avg_rssi_dbm
                                        .is_some_and(|r| i16::from(r) - i16::from(sta_rssi) >= 12)
                            })
                        {
                            out.push(Observation {
                                kind: ObservationKind::StickyClient,
                                severity: ObservationSeverity::Warning,
                                channel: ch.channel,
                                band: ch.band,
                                bssid: Some(bssid),
                                station_mac: Some(client.mac),
                                ssid: ssid_opt.clone(),
                                title: format!(
                                    "Sticky Client {} ({}) at {sta_rssi} dBm ({sta_retry:.1}% retry) on '{}'",
                                    client.vendor_short, client.mac, b.meta.ssid
                                ),
                                reason: format!(
                                    "Station remains associated to {} while stronger same-ESSID AP {} (CH {}, {} dBm) is available.",
                                    bssid,
                                    better.bssid,
                                    better.channel,
                                    better.avg_rssi_dbm.unwrap_or(-60)
                                ),
                                recommendation: "Enable 802.11k/v BSS Transition Management, raise minimum basic rates, or tune AP Tx power.".into(),
                            });
                        }
                    }

                    // 14. TSF Clock Skew / Rollback Evil-Twin check (dual-transmitter clock collision)
                    if b.meta.tsf_skew_detected {
                        out.push(Observation {
                            kind: ObservationKind::TsfEvilTwin,
                            severity: ObservationSeverity::Critical,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(bssid),
                            station_mac: None,
                            ssid: ssid_opt.clone(),
                            title: format!(
                                "WIDS TSF Clock Skew Evil Twin on '{}' ({}): {} rollback/jump anomalies",
                                b.meta.ssid, bssid, b.meta.tsf_rollback_count
                            ),
                            reason: "Consecutive beacons from the same BSSID exhibit non-monotonic hardware TSF timestamps, indicating two physical radios spoofing one MAC.".into(),
                            recommendation: "Locate and isolate the rogue transmitter by comparing per-beacon RSSI and IE fingerprints in Raw Frames.".into(),
                        });
                    }

                    // 15. Missing PMF (802.11w) under WIDS Strict profile or active Deauth targeting
                    if !b.meta.mfp_required
                        && matches!(
                            b.meta.security,
                            SecurityLevel::Wpa2Personal
                                | SecurityLevel::Wpa2Enterprise
                                | SecurityLevel::Wpa2Wpa3Transition
                                | SecurityLevel::Wpa3PersonalSae
                                | SecurityLevel::Wpa3Enterprise
                                | SecurityLevel::Owe
                        )
                        && (policy.profile == RfPolicyProfile::WidsStrict
                            || slice
                                .deauth_by_bssid
                                .get(&bssid)
                                .is_some_and(|&(t, _)| t >= 5))
                    {
                        out.push(Observation {
                            kind: ObservationKind::MissingPmf,
                            severity: ObservationSeverity::Warning,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(bssid),
                            station_mac: None,
                            ssid: ssid_opt.clone(),
                            title: format!(
                                "Missing PMF (802.11w) enforcement on '{}' ({})",
                                b.meta.ssid, bssid
                            ),
                            reason: "Management Frame Protection is not required on this BSS, leaving clients vulnerable to forged Deauthentication/Disassociation DoS.".into(),
                            recommendation: "Enable 802.11w MFP (Capable/Required) or transition to WPA3-SAE.".into(),
                        });
                    }
                }
            }
        }

        // 8. Security Mismatch & 13. Evil Twin Suspect across same ESSID / cloned BSSID
        let mut flagged_evil_bssids: BTreeSet<MacAddr> = BTreeSet::new();
        for ch in &tree.channels {
            for ap in &ch.physical_aps {
                for b in &ap.bssids {
                    let sec_flap = slice.security_flap_bssids.contains(&b.meta.bssid);
                    let ch_flap = slice.channel_flap_bssids.contains(&b.meta.bssid);
                    if policy.check_authorized_bssid(&b.meta.ssid, b.meta.bssid) == Some(false)
                        && flagged_evil_bssids.insert(b.meta.bssid)
                    {
                        out.push(Observation {
                            kind: ObservationKind::EvilTwinSuspect,
                            severity: ObservationSeverity::Critical,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(b.meta.bssid),
                            station_mac: None,
                            ssid: Some(b.meta.ssid.clone()),
                            title: format!(
                                "WIDS Unauthorized Rogue AP on '{}' ({}): not in allowlist",
                                b.meta.ssid, b.meta.bssid
                            ),
                            reason: "This BSSID is advertising a protected SSID but does not match any authorized BSSID/OUI prefix in the configured AP allowlist.".into(),
                            recommendation: "Verify physical ownership immediately or add the BSSID/OUI prefix to config.toml authorized_aps if legitimate.".into(),
                        });
                    } else if sec_flap && flagged_evil_bssids.insert(b.meta.bssid) {
                        out.push(Observation {
                            kind: ObservationKind::EvilTwinSuspect,
                            severity: ObservationSeverity::Critical,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(b.meta.bssid),
                            station_mac: None,
                            ssid: Some(b.meta.ssid.clone()),
                            title: format!(
                                "WIDS Cloned-BSSID Evil Twin on '{}' ({}): conflicting security advertised",
                                b.meta.ssid, b.meta.bssid
                            ),
                            reason: "The same BSSID MAC address advertised multiple incompatible security postures within this capture.".into(),
                            recommendation: "Investigate potential BSSID spoofing / Evil-Twin transmitter on this channel.".into(),
                        });
                    } else if ch_flap && flagged_evil_bssids.insert(b.meta.bssid) {
                        out.push(Observation {
                            kind: ObservationKind::EvilTwinSuspect,
                            severity: ObservationSeverity::Critical,
                            channel: ch.channel,
                            band: ch.band,
                            bssid: Some(b.meta.bssid),
                            station_mac: None,
                            ssid: Some(b.meta.ssid.clone()),
                            title: format!(
                                "WIDS Cloned-BSSID Evil Twin on '{}' ({}): oscillating beacon channel",
                                b.meta.ssid, b.meta.bssid
                            ),
                            reason: "The same BSSID MAC address oscillated between multiple RF channels within the same band, indicating simultaneous beacon spoofing.".into(),
                            recommendation: "Compare RSSI/radiotap signatures on those channels to locate the rogue Evil-Twin transmitter.".into(),
                        });
                    }
                }
            }
        }

        for (essid, entries) in essid_security_map {
            let known_entries: Vec<_> = entries
                .iter()
                .filter(|e| e.security != SecurityLevel::Unknown)
                .collect();
            let distinct: BTreeSet<SecurityLevel> =
                known_entries.iter().map(|e| e.security).collect();
            let known_ouis: BTreeSet<[u8; 3]> =
                known_entries.iter().map(|e| e.bssid.oui()).collect();
            let distinct_mfp: BTreeSet<bool> =
                known_entries.iter().map(|e| e.mfp_required).collect();
            if distinct.len() > 1 {
                let modes: Vec<&str> = distinct.iter().map(|s| s.label()).collect();
                let summary_modes = modes.join(" vs ");
                let mut seen_bssid = BTreeSet::new();
                for entry in &known_entries {
                    if !seen_bssid.insert(entry.bssid) {
                        continue;
                    }
                    out.push(Observation {
                        kind: ObservationKind::SecurityMismatch,
                        severity: ObservationSeverity::Critical,
                        channel: entry.channel,
                        band: entry.band,
                        bssid: Some(entry.bssid),
                        station_mac: None,
                        ssid: Some(essid.clone()),
                        title: format!(
                            "Mismatched security modes on '{essid}' ({}, {}): {summary_modes}",
                            entry.bssid,
                            entry.security.label()
                        ),
                        reason: "Different encryption modes on the same SSID cause roaming drops or indicate a potential Evil-Twin AP.".into(),
                        recommendation: "Align security profiles across all authorized APs and verify unknown BSSIDs.".into(),
                    });
                }
            }

            let has_cross_oui_sec_conflict =
                known_ouis.len() > 1 && (distinct.len() > 1 || distinct_mfp.len() > 1);
            let has_weak_downgrade =
                distinct.len() > 1 && known_entries.iter().any(|e| e.security.is_weak());
            let has_burned_in = entries.iter().any(|e| !e.bssid.is_locally_administered());
            let has_laa = entries.iter().any(|e| e.bssid.is_locally_administered());
            // Legitimate enterprise multi-BSSID LAA APs (UniFi/Aruba/Cisco/6 GHz) either make all
            // BSSIDs locally administered or share the lower two OUI octets with the primary radio.
            // Only flag LAA coexistence when a burned-in AP and an unrelated-OUI LAA AP share an ESSID.
            let distinct_base_ouis: BTreeSet<[u8; 2]> = entries
                .iter()
                .map(|e| [e.bssid.0[1], e.bssid.0[2]])
                .collect();
            let has_laa_rogue_coexistence =
                has_burned_in && has_laa && distinct_base_ouis.len() > 1;
            if has_cross_oui_sec_conflict || has_weak_downgrade || has_laa_rogue_coexistence {
                let reason: String = if has_weak_downgrade && known_ouis.len() == 1 {
                    "Multiple BSSIDs sharing the same ESSID and vendor OUI advertise conflicting security with a weak Open/WEP/TKIP downgrade posture.".into()
                } else if has_laa_rogue_coexistence
                    && distinct.len() <= 1
                    && distinct_mfp.len() <= 1
                {
                    "Distinct BSSIDs including a Locally Administered (randomized) MAC advertise the same ESSID concurrently.".into()
                } else {
                    "Distinct hardware OUI prefixes advertise the same ESSID with conflicting security or MFP (802.11w) posture.".into()
                };
                let mut seen_bssid = BTreeSet::new();
                for entry in &entries {
                    if !has_laa_rogue_coexistence && entry.security == SecurityLevel::Unknown {
                        continue;
                    }
                    if policy.check_authorized_bssid(&essid, entry.bssid) == Some(true) {
                        continue;
                    }
                    if !seen_bssid.insert(entry.bssid) || !flagged_evil_bssids.insert(entry.bssid) {
                        continue;
                    }
                    out.push(Observation {
                        kind: ObservationKind::EvilTwinSuspect,
                        severity: ObservationSeverity::Critical,
                        channel: entry.channel,
                        band: entry.band,
                        bssid: Some(entry.bssid),
                        station_mac: None,
                        ssid: Some(essid.clone()),
                        title: format!(
                            "WIDS Evil-Twin Suspect on '{essid}' ({}, {}, MFP={})",
                            entry.bssid,
                            entry.security.label(),
                            entry.mfp_required
                        ),
                        reason: reason.clone(),
                        recommendation: "Verify BSSID ownership against authorized AP inventory and isolate any rogue transmitter.".into(),
                    });
                }
            }
        }

        let window_secs = (slice.window_us / 1_000_000).max(1) as f64;

        // 10. WIDS Deauth / Disassoc Flood (rate-normalized + multi-BSSID aggregate fallback)
        let mut emitted_deauth = false;
        let deauth_peak = policy.deauth_peak_threshold.max(1);
        for (&bssid, &(total, peak_per_sec)) in &slice.deauth_by_bssid {
            let avg_rate = total as f64 / window_secs;
            if peak_per_sec >= deauth_peak || (total >= deauth_peak * 2 && avg_rate >= 2.0) {
                emitted_deauth = true;
                let (band, channel, ssid_opt) = bssid_lookup
                    .get(&bssid)
                    .map(|(b, c, s)| (*b, *c, Some(s.clone())))
                    .unwrap_or((Band::Unknown, 0, None));
                out.push(Observation {
                    kind: ObservationKind::DeauthFlood,
                    severity: ObservationSeverity::Critical,
                    channel,
                    band,
                    bssid: Some(bssid),
                    station_mac: None,
                    ssid: ssid_opt,
                    title: format!(
                        "WIDS Deauth/Disassoc Flood targeting {bssid} ({total} frames, peak {peak_per_sec}/s)"
                    ),
                    reason: "High-rate Deauthentication or Disassociation frames indicate active 802.11 DoS or handshake-capture interference.".into(),
                    recommendation: "Enable Management Frame Protection (802.11w / MFP) and inspect the source channel in Raw Frames.".into(),
                });
            }
        }
        let agg_deauth_rate = slice.deauth_disassoc_count as f64 / window_secs;
        if !emitted_deauth
            && (slice.peak_deauth_per_sec >= deauth_peak
                || (slice.deauth_disassoc_count >= deauth_peak * 2 && agg_deauth_rate >= 2.0))
        {
            out.push(Observation {
                kind: ObservationKind::DeauthFlood,
                severity: ObservationSeverity::Critical,
                channel: 0,
                band: Band::Unknown,
                bssid: None,
                station_mac: None,
                ssid: None,
                title: format!(
                    "WIDS Distributed Deauth/Disassoc Flood ({} frames, peak {}/s)",
                    slice.deauth_disassoc_count, slice.peak_deauth_per_sec
                ),
                reason: "High-rate Deauthentication or Disassociation frames across multiple/spoofed BSSIDs indicate active 802.11 DoS interference.".into(),
                recommendation: "Enable Management Frame Protection (802.11w / MFP) and inspect the timeline alert buckets.".into(),
            });
        }

        // 11. WIDS Beacon Flood
        let beacon_thresh = policy.beacon_flood_threshold.max(1);
        for (&(band, channel), &peak_unique) in &slice.peak_beacon_bssids_per_sec_by_channel {
            if peak_unique >= beacon_thresh {
                out.push(Observation {
                    kind: ObservationKind::BeaconFlood,
                    severity: ObservationSeverity::Critical,
                    channel,
                    band,
                    bssid: None,
                    station_mac: None,
                    ssid: None,
                    title: format!(
                        "WIDS Beacon Flood on CH {channel} ({}): {peak_unique} unique BSSIDs/sec",
                        band.label()
                    ),
                    reason: "An unusually large number of unique BSSIDs advertising Beacons in one second indicates synthetic SSID/Beacon flooding.".into(),
                    recommendation: "Check for rogue beacon-flood generators on this channel and filter by OUI/RSSI.".into(),
                });
            }
        }

        // 12. WIDS Auth Flood (rate-normalized + multi-BSSID aggregate fallback)
        let mut emitted_auth = false;
        let auth_peak = policy.auth_peak_threshold.max(1);
        for (&bssid, &(total, peak_per_sec)) in &slice.auth_by_bssid {
            let avg_rate = total as f64 / window_secs;
            if peak_per_sec >= auth_peak || (total >= auth_peak * 2 + 10 && avg_rate >= 5.0) {
                emitted_auth = true;
                let (band, channel, ssid_opt) = bssid_lookup
                    .get(&bssid)
                    .map(|(b, c, s)| (*b, *c, Some(s.clone())))
                    .unwrap_or((Band::Unknown, 0, None));
                out.push(Observation {
                    kind: ObservationKind::AuthFlood,
                    severity: ObservationSeverity::Warning,
                    channel,
                    band,
                    bssid: Some(bssid),
                    station_mac: None,
                    ssid: ssid_opt,
                    title: format!(
                        "WIDS Auth Flood against {bssid} ({total} frames, peak {peak_per_sec}/s)"
                    ),
                    reason: "Sustained 802.11 Authentication bursts suggest an auth-state exhaustion or SAE flooding attempt.".into(),
                    recommendation: "Inspect source station MACs and check AP rate-limiting / SAE anti-clogging logs.".into(),
                });
            }
        }
        let agg_auth_rate = slice.auth_frame_count as f64 / window_secs;
        if !emitted_auth
            && (slice.peak_auth_per_sec >= auth_peak
                || (slice.auth_frame_count >= auth_peak * 2 + 10 && agg_auth_rate >= 5.0))
        {
            out.push(Observation {
                kind: ObservationKind::AuthFlood,
                severity: ObservationSeverity::Warning,
                channel: 0,
                band: Band::Unknown,
                bssid: None,
                station_mac: None,
                ssid: None,
                title: format!(
                    "WIDS Distributed Auth Flood ({} frames, peak {}/s)",
                    slice.auth_frame_count, slice.peak_auth_per_sec
                ),
                reason: "Sustained Authentication bursts across multiple BSSIDs suggest an auth-state exhaustion attempt.".into(),
                recommendation: "Inspect source station MACs and timeline alert buckets.".into(),
            });
        }

        out.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.kind.cmp(&b.kind)));
        out
    }

    pub fn warning_counts_by_bssid(observations: &[Observation]) -> BTreeMap<MacAddr, usize> {
        let mut map = BTreeMap::new();
        for obs in observations {
            if let Some(bssid) = obs.bssid {
                *map.entry(bssid).or_insert(0) += 1;
            }
        }
        map
    }

    pub fn critical_bssids(observations: &[Observation]) -> BTreeSet<MacAddr> {
        observations
            .iter()
            .filter(|o| o.severity == ObservationSeverity::Critical)
            .filter_map(|o| o.bssid)
            .collect()
    }

    pub fn filter_for_tree(observations: Vec<Observation>, tree: &NodeTree) -> Vec<Observation> {
        let allowed_bssids: BTreeSet<MacAddr> = tree
            .all_bssids()
            .into_iter()
            .map(|b| b.meta.bssid)
            .collect();
        let allowed_channels: BTreeSet<(Band, u8)> =
            tree.channels.iter().map(|c| (c.band, c.channel)).collect();
        observations
            .into_iter()
            .filter(|obs| {
                obs.bssid.map_or_else(
                    || {
                        allowed_channels.contains(&(obs.band, obs.channel))
                            || (obs.kind.is_wids()
                                && obs.channel == 0
                                && !allowed_channels.is_empty())
                    },
                    |b| {
                        allowed_bssids.contains(&b)
                            || (obs.kind.is_wids()
                                && obs.channel == 0
                                && !allowed_channels.is_empty())
                    },
                )
            })
            .collect()
    }
}
