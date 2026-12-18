// SPDX-License-Identifier: GPL-3.0-or-later
//! macOS interface discovery, BPF permission checks, and best-effort `rfmon` / channel helpers.

use std::path::Path;
use std::process::Command;

use crate::{ActionableCaptureError, CaptureMode, WirelessAdapter};

const AIRPORT_BIN: &str =
    "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport";

pub(crate) fn airport_cli_available_at(path: &Path) -> bool {
    path.is_file()
}

/// Returns `true` when Apple's legacy `airport` CLI utility exists on disk (removed in macOS 14.4+).
pub fn airport_cli_available() -> bool {
    airport_cli_available_at(Path::new(AIRPORT_BIN))
}

pub(crate) fn macos_adapter_status_note(has_bpf: bool, has_airport: bool) -> String {
    match (has_bpf, has_airport) {
        (true, true) => {
            "Experimental macOS libpcap rfmon ready (active Wi-Fi disconnects during capture)"
                .to_owned()
        }
        (true, false) => {
            "Experimental macOS libpcap rfmon ready; macOS 14.4+ removed 'airport' CLI so channel hopping uses current channel (or use Remote Sensor ssh:///tcp://)"
                .to_owned()
        }
        (false, true) => {
            "Experimental macOS libpcap rfmon (install ChmodBPF / run with sudo for /dev/bpf*, or use Remote Sensor)"
                .to_owned()
        }
        (false, false) => {
            "Experimental macOS libpcap rfmon needs ChmodBPF/sudo; macOS 14.4+ removed 'airport' CLI (Remote Linux Sensor ssh:///tcp:// recommended)"
                .to_owned()
        }
    }
}

/// Validates that a macOS BSD interface name is short and alphanumeric (e.g. `en0`).
pub(crate) fn is_safe_macos_iface(iface: &str) -> bool {
    !iface.is_empty() && iface.len() <= 16 && iface.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Parses `networksetup -listallhardwareports` into `(device, port_name)` for Wi-Fi / AirPort interfaces.
pub(crate) fn parse_networksetup_hardware_ports(output: &str) -> Vec<(String, String)> {
    let mut results = Vec::new();
    let mut current_port: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
            current_port = Some(port.trim().to_owned());
        } else if let Some(dev) = trimmed.strip_prefix("Device:")
            && let Some(port_name) = current_port.take()
        {
            let lower = port_name.to_ascii_lowercase();
            let dev_clean = dev.trim();
            if (lower.contains("wi-fi") || lower.contains("airport") || lower.contains("wireless"))
                && is_safe_macos_iface(dev_clean)
            {
                results.push((dev_clean.to_owned(), port_name));
            }
        } else if trimmed.is_empty() {
            current_port = None;
        }
    }

    if results.is_empty() {
        results.push(("en0".into(), "macOS Built-in Wi-Fi".into()));
    }
    results
}

#[cfg(unix)]
unsafe extern "C" {
    fn geteuid() -> u32;
}

pub fn bpf_capture_accessible() -> bool {
    #[cfg(unix)]
    // SAFETY: POSIX geteuid() is thread-safe and takes no arguments.
    let is_root = unsafe { geteuid() == 0 };
    #[cfg(not(unix))]
    let is_root = false;

    if is_root {
        return true;
    }

    for idx in 0..=255u16 {
        let path = format!("/dev/bpf{idx}");
        match std::fs::OpenOptions::new().read(true).open(&path) {
            Ok(_) => return true,
            // EBUSY (16) means another process owns this /dev/bpfN node; try the next free node.
            Err(e) if e.raw_os_error() == Some(16) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => {}
        }
    }
    false
}

pub fn enumerate_adapters() -> Vec<WirelessAdapter> {
    let parsed = Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .map(|text| parse_networksetup_hardware_ports(&text))
        .unwrap_or_else(|| vec![("en0".into(), "macOS Built-in Wi-Fi".into())]);

    let has_bpf = bpf_capture_accessible();
    let has_airport = airport_cli_available();
    let status_note = macos_adapter_status_note(has_bpf, has_airport);

    parsed
        .into_iter()
        .map(|(dev, port_name)| WirelessAdapter {
            id_guid: dev.clone(),
            name: format!("{dev} ({port_name})"),
            description: port_name,
            npf_device_name: dev,
            current_mode: CaptureMode::Normal,
            current_channel: None,
            monitor_supported: true,
            status_note: status_note.clone(),
        })
        .collect()
}

pub fn set_monitor_mode(iface: &str, mode: CaptureMode) -> Result<(), ActionableCaptureError> {
    if !is_safe_macos_iface(iface) {
        return Err(ActionableCaptureError {
            what_happened: format!("Invalid macOS wireless interface name: '{iface}'."),
            why_it_happened: "Interface name contains disallowed characters.".into(),
            what_to_do_next: "Refresh interfaces and select e.g. 'en0'.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    if mode == CaptureMode::Normal {
        // Closing pcap_t on macOS BPF restores the interface from rfmon automatically.
        return Ok(());
    }

    if !bpf_capture_accessible() {
        return Err(ActionableCaptureError {
            what_happened: "macOS live capture lacks read permission on /dev/bpf*.".into(),
            why_it_happened:
                "Third-party macOS apps require root or ChmodBPF group access to capture raw 802.11 frames."
                    .into(),
            what_to_do_next:
                "Install Wireshark's ChmodBPF, run RadAir via 'sudo', use 'Remote Sensor (ssh:// / tcp://)', or open an offline .pcapng trace."
                    .into(),
            can_fallback_to_offline: true,
        requires_elevation: false,
        });
    }

    if Path::new(AIRPORT_BIN).exists() {
        let _ = Command::new(AIRPORT_BIN).arg(iface).arg("-z").output();
    }
    Ok(())
}

pub fn set_channel(iface: &str, channel: u32) -> Result<(), ActionableCaptureError> {
    if !is_safe_macos_iface(iface) {
        return Err(ActionableCaptureError {
            what_happened: format!("Invalid macOS wireless interface name: '{iface}'."),
            why_it_happened: "Interface name contains disallowed characters.".into(),
            what_to_do_next: "Select a valid Wi-Fi interface such as 'en0'.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }
    if channel == 0 || channel > 255 {
        return Err(ActionableCaptureError {
            what_happened: format!("Unsupported macOS channel number {channel}."),
            why_it_happened:
                "macOS wireless tools accept IEEE 802.11 channel numbers (1..=255), not MHz frequencies."
                    .into(),
            what_to_do_next:
                "Select a 2.4 GHz / 5 GHz channel (1..=255) or stream via Remote Linux Sensor ('ssh://' / 'tcp://')."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    if Path::new(AIRPORT_BIN).exists() {
        let out = Command::new(AIRPORT_BIN)
            .arg(iface)
            .arg(format!("--channel={channel}"))
            .output();
        if let Ok(o) = out
            && o.status.success()
        {
            let stdout_lower = String::from_utf8_lossy(&o.stdout).to_ascii_lowercase();
            let stderr_lower = String::from_utf8_lossy(&o.stderr).to_ascii_lowercase();
            if !stdout_lower.contains("deprecated") && !stderr_lower.contains("deprecated") {
                return Ok(());
            }
        }
    }

    Err(ActionableCaptureError {
        what_happened: format!("macOS channel switching is restricted on {iface}."),
        why_it_happened:
            "macOS 14.4+ removed the 'airport' CLI utility; third-party CoreWLAN channel hops require signed helper entitlements."
                .into(),
        what_to_do_next:
            "Use 'Ch: Fixed' on your currently tuned channel with ChmodBPF, or stream via Remote Linux Sensor ('ssh://' / 'tcp://')."
                .into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_networksetup_wifi_interfaces_with_en0_fallback() {
        let sample = "\
Hardware Port: Ethernet Adapter (en4)
Device: en4
Ethernet Address: 00:11:22:33:44:55

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:ff

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: N/A
";
        assert_eq!(
            parse_networksetup_hardware_ports(sample),
            vec![("en0".to_owned(), "Wi-Fi".to_owned())]
        );
        assert_eq!(
            parse_networksetup_hardware_ports("no ports here"),
            vec![("en0".to_owned(), "macOS Built-in Wi-Fi".to_owned())]
        );
        assert!(is_safe_macos_iface("en0"));
        assert!(!is_safe_macos_iface("en0;bad"));
        assert!(!is_safe_macos_iface(""));
    }

    #[test]
    fn detects_missing_airport_cli_and_surfaces_macos_14_4_hint() {
        let missing = std::env::temp_dir().join("radair_nonexistent_airport_bin_check");
        assert!(!airport_cli_available_at(&missing));

        let with_bpf_no_airport = macos_adapter_status_note(true, false);
        assert!(with_bpf_no_airport.contains("macOS 14.4+"));
        assert!(with_bpf_no_airport.contains("Remote Sensor"));

        let no_bpf_no_airport = macos_adapter_status_note(false, false);
        assert!(no_bpf_no_airport.contains("ChmodBPF"));
        assert!(no_bpf_no_airport.contains("macOS 14.4+"));

        let with_both = macos_adapter_status_note(true, true);
        assert!(!with_both.contains("removed"));
    }
}
