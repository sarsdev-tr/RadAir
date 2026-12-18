// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux (`nl80211` / `iw`) wireless interface discovery, USB auto-recovery, and Monitor Mode control.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{ActionableCaptureError, CaptureMode, WirelessAdapter};

/// Known MediaTek USB Wi-Fi chips affected by xHCI Scatter-Gather firmware timeouts (`-110`).
const RECOVERABLE_MT76_USB: &[(&str, &str, &str, &str)] = &[
    ("0e8d", "7612", "MediaTek MT7612U 802.11ac", "mt76x2u"),
    ("0e8d", "7610", "MediaTek MT7610U 802.11ac", "mt76x0u"),
    ("0e8d", "7630", "MediaTek MT7630U 802.11n", "mt76x0u"),
    ("0e8d", "7650", "MediaTek MT7650U 802.11ac", "mt76x0u"),
    ("0e8d", "7663", "MediaTek MT7663U 802.11ac", "mt7663u"),
    ("0e8d", "7961", "MediaTek MT7921U Wi-Fi 6", "mt7921u"),
];

#[derive(Debug, Clone)]
struct RankedAdapter {
    adapter: WirelessAdapter,
    is_usb: bool,
    is_connected: bool,
    is_recovery: bool,
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub(crate) fn resolve_tool(program: &str) -> Option<PathBuf> {
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn parse_iw_channel(iface: &str) -> Option<u32> {
    if !is_safe_adapter_ident(iface) {
        return None;
    }
    let iw_bin = resolve_tool("iw")?;
    let out = Command::new(iw_bin)
        .args(["dev", iface, "info"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("channel ")
            && let Some(num_str) = rest.split_whitespace().next()
            && let Ok(ch) = num_str.parse::<u32>()
        {
            return Some(ch);
        }
    }
    None
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

/// Returns `true` when running as effective UID 0 (`root`).
pub(crate) fn is_effective_root() -> bool {
    // SAFETY: `geteuid()` is a standard POSIX syscall with no pointer arguments or preconditions.
    unsafe { geteuid() == 0 }
}

/// Extracts a Linux kernel capability hex bitmask from `/proc/self/status` for `key` (e.g. `"CapEff:"`).
pub(crate) fn parse_proc_cap_mask(status: &str, key: &str) -> u64 {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(key)
            && let Ok(mask) = u64::from_str_radix(rest.trim(), 16)
        {
            return mask;
        }
    }
    0
}

/// Returns `true` when the current process holds effective root OR both `CAP_NET_ADMIN` (12)
/// and `CAP_NET_RAW` (13) in `/proc/self/status` `CapEff:` AND `CapAmb:` (so child tools like
/// `ip` and `iw` inherit the required capabilities).
pub fn has_capture_privileges() -> bool {
    if is_effective_root() {
        return true;
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        const REQUIRED: u64 = (1u64 << 12) | (1u64 << 13);
        let eff = parse_proc_cap_mask(&status, "CapEff:");
        let amb = parse_proc_cap_mask(&status, "CapAmb:");
        return (eff & REQUIRED) == REQUIRED && (amb & REQUIRED) == REQUIRED;
    }
    false
}

fn missing_tool_io_err(program: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!(
            "Required system tool '{program}' was not found in /usr/sbin, /sbin, /usr/bin, or /bin."
        ),
    )
}

fn run_priv_cmd_output(program: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    let bin = resolve_tool(program).ok_or_else(|| missing_tool_io_err(program))?;
    if has_capture_privileges() {
        Command::new(&bin).args(args).output()
    } else {
        let sudo = resolve_tool("sudo").ok_or_else(|| missing_tool_io_err("sudo"))?;
        Command::new(sudo).arg("-n").arg(&bin).args(args).output()
    }
}

fn is_usb_net_device(device_dir: &Path, uevent_text: Option<&str>) -> bool {
    if let Some(txt) = uevent_text
        && txt.lines().any(|l| l.trim() == "DEVTYPE=usb_interface")
    {
        return true;
    }
    std::fs::read_link(device_dir.join("subsystem"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n == "usb"))
        .unwrap_or(false)
}

fn find_usb_device_root(device_dir: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(device_dir).ok()?;
    if canon.join("idVendor").exists() {
        return Some(canon);
    }
    let parent = canon.parent()?;
    if parent.join("idVendor").exists() {
        return Some(parent.to_path_buf());
    }
    None
}

fn read_hw_label(dir: &Path) -> Option<String> {
    let mfg = read_trimmed(&dir.join("manufacturer"));
    let prod = read_trimmed(&dir.join("product"));
    match (mfg.as_deref(), prod.as_deref()) {
        (Some(m), Some(p)) => Some(format!("{m} {p}")),
        (None, Some(p)) => Some(p.to_owned()),
        (Some(m), None) => Some(m.to_owned()),
        (None, None) => None,
    }
}

fn adapter_rank_key(item: &RankedAdapter) -> (u8, bool, &str) {
    let tier = match (item.is_usb, item.is_connected) {
        (true, false) => 0,
        (true, true) => 1,
        (false, false) => 2,
        (false, true) => 3,
    };
    (tier, item.is_recovery, item.adapter.id_guid.as_str())
}

fn usb_device_has_netdev(usb_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(usb_dir) else {
        return false;
    };
    for sub in entries.flatten() {
        let net_dir = sub.path().join("net");
        if net_dir.is_dir()
            && std::fs::read_dir(&net_dir)
                .ok()
                .is_some_and(|mut it| it.next().is_some())
        {
            return true;
        }
    }
    false
}

fn collect_unbound_recoverable_usb(bound_usb_dirs: &BTreeSet<PathBuf>) -> Vec<RankedAdapter> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return out;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let dev_path = entry.path();
        let canon = std::fs::canonicalize(&dev_path).unwrap_or_else(|_| dev_path.clone());
        if bound_usb_dirs.contains(&canon) || usb_device_has_netdev(&canon) {
            continue;
        }

        let Some(vid) = read_trimmed(&canon.join("idVendor")).map(|s| s.to_ascii_lowercase())
        else {
            continue;
        };
        let Some(pid) = read_trimmed(&canon.join("idProduct")).map(|s| s.to_ascii_lowercase())
        else {
            continue;
        };

        let Some((_, _, fallback_label, driver_mod)) = RECOVERABLE_MT76_USB
            .iter()
            .find(|(v, p, _, _)| *v == vid && *p == pid)
        else {
            continue;
        };

        let hw_label = read_hw_label(&canon).unwrap_or_else(|| (*fallback_label).to_owned());
        let recover_id = format!("usb-recover:{vid}:{pid}:{name}");

        out.push(RankedAdapter {
            adapter: WirelessAdapter {
                id_guid: recover_id.clone(),
                name: format!("USB {vid}:{pid} ({name}, Driver Recovery)"),
                description: format!("{hw_label} - USB {vid}:{pid} ({driver_mod} recovery needed)"),
                npf_device_name: recover_id,
                current_mode: CaptureMode::Normal,
                current_channel: None,
                monitor_supported: true,
                status_note: "Auto-recovery ready (applies host-wide mt76_usb disable_usb_sg=1 for USB 3.0 xHCI stability)".into(),
            },
            is_usb: true,
            is_connected: false,
            is_recovery: true,
        });
    }

    out
}

pub fn enumerate_adapters() -> Vec<WirelessAdapter> {
    let mut ranked = Vec::new();
    let mut bound_usb_dirs = BTreeSet::new();

    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let iface = entry.file_name().to_string_lossy().into_owned();
            if !entry.path().join("phy80211").exists() && !entry.path().join("wireless").exists() {
                continue;
            }

            let device_dir = entry.path().join("device");
            let uevent_txt = std::fs::read_to_string(device_dir.join("uevent")).ok();
            let driver = uevent_txt
                .as_deref()
                .and_then(|txt| {
                    txt.lines()
                        .find_map(|l| l.strip_prefix("DRIVER=").map(str::to_owned))
                })
                .unwrap_or_else(|| "cfg80211".into());

            let is_usb = is_usb_net_device(&device_dir, uevent_txt.as_deref());
            let usb_root = if is_usb {
                find_usb_device_root(&device_dir)
            } else {
                None
            };
            if let Some(ref root) = usb_root {
                bound_usb_dirs.insert(root.clone());
            }

            let hw_label = usb_root
                .as_deref()
                .and_then(read_hw_label)
                .or_else(|| read_hw_label(&device_dir.join("..")));

            let description = match hw_label {
                Some(hw) => format!("{iface} - {hw} ({driver})"),
                None => format!("{iface} - {driver}"),
            };

            let is_mon = read_trimmed(&entry.path().join("type")).is_some_and(|t| t == "803");
            let is_connected =
                !is_mon && read_trimmed(&entry.path().join("operstate")).is_some_and(|s| s == "up");
            let current_channel = parse_iw_channel(&iface);
            let monitor_supported = query_phy_supports_monitor(&iface).unwrap_or(true);

            let status_note = if !monitor_supported {
                format!("Linux {driver} - phy does not list nl80211 '* monitor' interface mode")
            } else if is_connected {
                format!(
                    "Linux {driver} - Active network connection (Monitor Mode may disconnect Wi-Fi)"
                )
            } else {
                format!("Linux native {driver} driver (Monitor Mode ready)")
            };

            ranked.push(RankedAdapter {
                adapter: WirelessAdapter {
                    id_guid: iface.clone(),
                    name: format!("{iface} ({driver})"),
                    description,
                    npf_device_name: iface,
                    current_mode: if is_mon {
                        CaptureMode::Monitor
                    } else {
                        CaptureMode::Normal
                    },
                    current_channel,
                    monitor_supported,
                    status_note,
                },
                is_usb,
                is_connected,
                is_recovery: false,
            });
        }
    }

    ranked.extend(collect_unbound_recoverable_usb(&bound_usb_dirs));
    ranked.sort_by(|a, b| adapter_rank_key(a).cmp(&adapter_rank_key(b)));

    ranked.into_iter().map(|r| r.adapter).collect()
}

/// Validates that a Linux wireless interface or USB recovery ID contains safe identifier bytes only.
pub(crate) fn is_safe_adapter_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident != "."
        && ident.len() <= 64
        && !ident.starts_with('-')
        && !ident.contains("..")
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn validate_adapter_ident(ident: &str) -> Result<(), ActionableCaptureError> {
    if is_safe_adapter_ident(ident) {
        Ok(())
    } else {
        Err(ActionableCaptureError {
            what_happened: format!("Rejected unsafe or invalid adapter identifier: {ident}"),
            why_it_happened: "Interface names must be 1-64 ASCII characters in [A-Za-z0-9_.:-] without leading '-'.".into(),
            what_to_do_next: "Refresh the detected interface list and choose a valid adapter.".into(),
            can_fallback_to_offline: true,
        requires_elevation: false,
        })
    }
}

pub(crate) fn usb_unload_chain_for_driver(target_driver: &str) -> &'static [&'static str] {
    match target_driver {
        "mt76x2u" => &["mt76x2u", "mt76x2_common", "mt76x02_usb", "mt76_usb"],
        "mt76x0u" => &["mt76x0u", "mt76x0_common", "mt76x02_usb", "mt76_usb"],
        "mt7663u" => &[
            "mt7663u",
            "mt7663_usb_sdio_common",
            "mt7615_common",
            "mt76_usb",
        ],
        "mt7921u" => &["mt7921u", "mt7921_common", "mt792x_usb", "mt76_usb"],
        _ => &["mt76_usb"],
    }
}

/// Ensures an adapter ID (including `usb-recover:<vid>:<pid>[:<port>]` entries) has an active kernel netdev.
///
/// Must be called with root (`UID 0`) privileges when recovery is required.
pub fn ensure_usb_driver_ready(adapter_id: &str) -> Result<String, ActionableCaptureError> {
    validate_adapter_ident(adapter_id)?;
    let Some(rest) = adapter_id.strip_prefix("usb-recover:") else {
        return Ok(adapter_id.to_owned());
    };
    let mut parts = rest.split(':');
    let (Some(vid), Some(pid)) = (parts.next(), parts.next()) else {
        return Err(ActionableCaptureError {
            what_happened: format!("Invalid USB recovery identifier: {adapter_id}"),
            why_it_happened: "Could not parse USB Vendor:Product ID.".into(),
            what_to_do_next: "Refresh the adapter list and try again.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    };
    let target_port = match parts.next() {
        Some(p) if !p.is_empty() && parts.next().is_none() => Some(p),
        None => None,
        Some(_) => {
            return Err(ActionableCaptureError {
                what_happened: format!("Invalid USB recovery identifier: {adapter_id}"),
                why_it_happened: "Malformed USB port segment in recovery ID.".into(),
                what_to_do_next: "Refresh the adapter list and try again.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        }
    };

    let Some((_, _, _, target_driver)) = RECOVERABLE_MT76_USB
        .iter()
        .find(|(v, p, _, _)| *v == vid && *p == pid)
        .copied()
    else {
        return Err(ActionableCaptureError {
            what_happened: format!("Unsupported USB recovery target: {vid}:{pid}"),
            why_it_happened:
                "Only allowlisted MediaTek mt76_usb VID/PID devices can trigger driver recovery."
                    .into(),
            what_to_do_next: "Refresh detected interfaces or choose a supported adapter.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    };

    if !is_effective_root() {
        return Err(ActionableCaptureError {
            what_happened: format!("USB driver recovery for {vid}:{pid} requires root privileges."),
            why_it_happened:
                "Reloading kernel modules and writing USB sysfs authorization requires UID 0 (CAP_NET_RAW/CAP_NET_ADMIN alone is insufficient)."
                    .into(),
            what_to_do_next: "Allow elevation (pkexec / sudo) or start RadAir as root.".into(),
            can_fallback_to_offline: true,
            requires_elevation: true,
        });
    }

    // Update active runtime parameter if mt76_usb is already loaded; pass disable_usb_sg=1 via modprobe.
    let sg_param = Path::new("/sys/module/mt76_usb/parameters/disable_usb_sg");
    if sg_param.exists() {
        let _ = std::fs::write(sg_param, "1\n");
    }

    let modprobe = resolve_tool("modprobe").ok_or_else(|| ActionableCaptureError {
        what_happened: format!("Failed to auto-start USB {vid}:{pid} ({target_driver}) driver."),
        why_it_happened:
            "System 'modprobe' tool was not found in /usr/sbin, /sbin, /usr/bin, or /bin.".into(),
        what_to_do_next: "Install kmod (modprobe) or load the wireless driver manually.".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    })?;
    let mut modprobe_errs: Vec<String> = Vec::new();
    for module_name in usb_unload_chain_for_driver(target_driver) {
        if let Ok(out) = Command::new(&modprobe)
            .args(["-r", module_name])
            .stdin(Stdio::null())
            .output()
            && !out.status.success()
        {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if !msg.is_empty() && !msg.contains("is not currently loaded") {
                modprobe_errs.push(format!("modprobe -r {module_name}: {msg}"));
            }
        }
    }
    for args in [vec!["mt76_usb", "disable_usb_sg=1"], vec![target_driver]] {
        match Command::new(&modprobe)
            .args(&args)
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) if !out.status.success() => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                modprobe_errs.push(format!(
                    "modprobe {} exited {}: {}",
                    args.join(" "),
                    out.status,
                    if msg.is_empty() {
                        "unknown error"
                    } else {
                        &msg
                    }
                ));
            }
            Err(e) => modprobe_errs.push(format!("modprobe {} failed: {e}", args.join(" "))),
            _ => {}
        }
    }

    // Find matching unbound USB device directory (skipping already-bound siblings) and re-authorize.
    if let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(':') || name.starts_with("usb") {
                continue;
            }
            if target_port.is_some_and(|port| port != name) {
                continue;
            }
            let dev_dir = entry.path();
            let v = read_trimmed(&dev_dir.join("idVendor")).map(|s| s.to_ascii_lowercase());
            let p = read_trimmed(&dev_dir.join("idProduct")).map(|s| s.to_ascii_lowercase());
            if v.as_deref() == Some(vid) && p.as_deref() == Some(pid) {
                if usb_device_has_netdev(&dev_dir) {
                    continue;
                }
                let auth = dev_dir.join("authorized");
                if auth.exists() {
                    let _ = std::fs::write(&auth, "0\n");
                    std::thread::sleep(Duration::from_millis(250));
                    let _ = std::fs::write(&auth, "1\n");
                }
            }
        }
    }

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Some(iface) = find_bound_iface_for_usb(vid, pid, target_port) {
            return Ok(iface);
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    let detail = if modprobe_errs.is_empty() {
        "The network interface did not appear within the timeout after reloading kernel modules."
            .into()
    } else {
        modprobe_errs.join("; ")
    };

    Err(ActionableCaptureError {
        what_happened: format!("Failed to auto-start USB {vid}:{pid} ({target_driver}) driver."),
        why_it_happened: detail,
        what_to_do_next:
            "Unplug and replug the USB adapter, or try a USB 2.0/different port and click Refresh."
                .into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    })
}

fn find_bound_iface_for_usb(vid: &str, pid: &str, target_port: Option<&str>) -> Option<String> {
    let entries = std::fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        let iface = entry.file_name().to_string_lossy().into_owned();
        if !entry.path().join("phy80211").exists() && !entry.path().join("wireless").exists() {
            continue;
        }
        if let Some(usb_root) = find_usb_device_root(&entry.path().join("device")) {
            if let Some(port) = target_port
                && usb_root.file_name().and_then(|n| n.to_str()) != Some(port)
            {
                continue;
            }
            let v = read_trimmed(&usb_root.join("idVendor")).map(|s| s.to_ascii_lowercase());
            let p = read_trimmed(&usb_root.join("idProduct")).map(|s| s.to_ascii_lowercase());
            if v.as_deref() == Some(vid) && p.as_deref() == Some(pid) {
                return Some(iface);
            }
        }
    }
    None
}

pub fn set_monitor_mode(iface: &str, mode: CaptureMode) -> Result<(), ActionableCaptureError> {
    validate_adapter_ident(iface)?;
    let nmcli = resolve_tool("nmcli");
    if mode == CaptureMode::Monitor
        && let Some(ref nmcli_bin) = nmcli
    {
        let _ = Command::new(nmcli_bin)
            .args(["device", "set", iface, "managed", "no"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let target = match mode {
        CaptureMode::Monitor => "monitor",
        CaptureMode::Normal => "managed",
    };
    let down_out = run_priv_cmd_output("ip", &["link", "set", "dev", iface, "down"]);
    let iw_out = run_priv_cmd_output("iw", &["dev", iface, "set", "type", target]);
    let up_out = run_priv_cmd_output("ip", &["link", "set", "dev", iface, "up"]);
    let iw_ok = iw_out.as_ref().is_ok_and(|o| o.status.success());
    let up_ok = up_out.as_ref().is_ok_and(|o| o.status.success());
    if mode == CaptureMode::Monitor && (!iw_ok || !up_ok) {
        // Cleanly roll back managed state, link up, and NetworkManager control if either step failed.
        if iw_ok {
            let _ = run_priv_cmd_output("iw", &["dev", iface, "set", "type", "managed"]);
        }
        let _ = run_priv_cmd_output("ip", &["link", "set", "dev", iface, "up"]);
        if let Some(ref nmcli_bin) = nmcli {
            let _ = Command::new(nmcli_bin)
                .args(["device", "set", iface, "managed", "yes"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    if mode == CaptureMode::Normal
        && let Some(ref nmcli_bin) = nmcli
    {
        let _ = Command::new(nmcli_bin)
            .args(["device", "set", iface, "managed", "yes"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    match iw_out {
        Ok(out) if out.status.success() => match up_out {
            Ok(up) if up.status.success() => Ok(()),
            Ok(up) => {
                let err = String::from_utf8_lossy(&up.stderr).trim().to_owned();
                Err(ActionableCaptureError {
                    what_happened: format!(
                        "Switched {iface} to {target}, but link bring-up failed."
                    ),
                    why_it_happened: if err.is_empty() {
                        format!("'ip link set {iface} up' exit code: {:?}", up.status.code())
                    } else {
                        err
                    },
                    what_to_do_next: "Unplug/replug the USB adapter or disable USB scatter-gather."
                        .into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                })
            }
            Err(e) => Err(ActionableCaptureError {
                what_happened: format!("Failed to bring interface {iface} up."),
                why_it_happened: e.to_string(),
                what_to_do_next: "Ensure iproute2 ('ip') is installed.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            }),
        },
        Ok(out) => {
            let mut detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if detail.is_empty()
                && let Ok(ref d) = down_out
            {
                detail = String::from_utf8_lossy(&d.stderr).trim().to_owned();
            }
            Err(ActionableCaptureError {
                what_happened: format!("Failed to switch {iface} to {target} mode."),
                why_it_happened: if detail.is_empty() {
                    format!(
                        "'iw dev {iface} set type {target}' exit code: {:?}",
                        out.status.code()
                    )
                } else {
                    detail
                },
                what_to_do_next: "Run RadAir with root/CAP_NET_ADMIN privileges (sudo / pkexec)."
                    .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            })
        }
        Err(e) => Err(ActionableCaptureError {
            what_happened: "Failed to execute 'iw' command.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next:
                "Install the 'iw' package on your Linux system (e.g. sudo apt install iw).".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        }),
    }
}

/// Parses `iw phy <phy> info` text and returns `true` when `Supported interface modes:` lists `* monitor`.
pub(crate) fn parse_iw_phy_supports_monitor(iw_phy_info: &str) -> bool {
    let mut in_modes = false;
    for raw_line in iw_phy_info.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "Supported interface modes:" {
            in_modes = true;
            continue;
        }
        if in_modes {
            if let Some(mode_entry) = trimmed.strip_prefix('*') {
                if mode_entry.trim().eq_ignore_ascii_case("monitor") {
                    return true;
                }
            } else if !trimmed.is_empty() {
                in_modes = false;
            }
        }
    }
    false
}

fn run_iw_phy_info(iface: &str) -> Option<String> {
    if !is_safe_adapter_ident(iface) {
        return None;
    }
    let phy_path = Path::new("/sys/class/net")
        .join(iface)
        .join("phy80211")
        .join("name");
    let phy_name = read_trimmed(&phy_path)?;
    if !is_safe_adapter_ident(&phy_name) {
        return None;
    }
    let iw_bin = resolve_tool("iw")?;
    let out = Command::new(iw_bin)
        .args(["phy", &phy_name, "info"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn query_phy_supports_monitor(iface: &str) -> Option<bool> {
    let info = run_iw_phy_info(iface)?;
    Some(parse_iw_phy_supports_monitor(&info))
}

/// Parses `iw phy <phy> info` text and returns supported, non-disabled channel numbers (2.4/5 GHz)
/// and 6 GHz frequencies in MHz (`5955..=7125`). Passive DFS / no-IR channels remain eligible for
/// receive-only monitor capture.
pub fn parse_iw_phy_supported_channels(iw_phy_info: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for raw_line in iw_phy_info.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix('*') else {
            continue;
        };
        let rest = rest.trim_start();
        if line.contains("(disabled)") {
            continue;
        }
        let Some(mhz_idx) = rest.find(" MHz") else {
            continue;
        };
        let freq_token = rest[..mhz_idx].trim();
        let Some(freq) = freq_token
            .split('.')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if (5955..=7125).contains(&freq) {
            if !out.contains(&freq) {
                out.push(freq);
            }
            continue;
        }
        if let Some(lb) = rest[mhz_idx..].find('[')
            && let Some(rb) = rest[mhz_idx + lb + 1..].find(']')
            && let Ok(ch) = rest[mhz_idx + lb + 1..mhz_idx + lb + 1 + rb]
                .trim()
                .parse::<u32>()
            && (1..=177).contains(&ch)
            && !out.contains(&ch)
        {
            out.push(ch);
        }
    }
    out
}

/// Queries the Linux kernel `phy` device backing `iface` via `/sys/class/net/<iface>/phy80211/name`
/// and `iw phy <phy> info`, returning supported monitor-RX channels/frequencies.
pub fn query_supported_channels(iface: &str) -> Option<Vec<u32>> {
    let info = run_iw_phy_info(iface)?;
    let parsed = parse_iw_phy_supported_channels(&info);
    if parsed.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

/// Intersects a planned hopper list with hardware-supported channels while preserving plan order.
pub fn filter_hopper_channels(plan_channels: &[u32], supported: &[u32]) -> Vec<u32> {
    if supported.is_empty() {
        return plan_channels.to_vec();
    }
    plan_channels
        .iter()
        .copied()
        .filter(|ch| supported.contains(ch))
        .collect()
}

/// Tunes a Linux monitor-mode interface to `channel` (or MHz >= 5955 for 6 GHz) with an
/// optional `iw` channel width (`"HT20"`, `"HT40+"`, `"HT40-"`, `"80MHz"`, `"160MHz"`).
/// Falls back to plain 20 MHz tuning if the driver rejects the requested wide bandwidth.
pub fn set_channel_with_width(
    iface: &str,
    channel: u32,
    width_iw_token: Option<&str>,
) -> Result<(), ActionableCaptureError> {
    tune_channel(iface, channel, width_iw_token).map(|_| ())
}

/// Returns whether the requested width was accepted.
pub(crate) fn tune_channel(
    iface: &str,
    channel: u32,
    width_iw_token: Option<&str>,
) -> Result<bool, ActionableCaptureError> {
    validate_adapter_ident(iface)?;
    let val_str = channel.to_string();
    let base_cmd = if channel >= 5955 { "freq" } else { "channel" };

    let out = if let Some(w) = width_iw_token.filter(|tok| {
        matches!(
            *tok,
            "HT20" | "HT40+" | "HT40-" | "80MHz" | "160MHz" | "320MHz"
        )
    }) {
        let wide_res = run_priv_cmd_output("iw", &["dev", iface, "set", base_cmd, &val_str, w]);
        match wide_res {
            Ok(o) if o.status.success() => return Ok(true),
            _ => run_priv_cmd_output("iw", &["dev", iface, "set", base_cmd, &val_str]),
        }
    } else {
        run_priv_cmd_output("iw", &["dev", iface, "set", base_cmd, &val_str])
    };
    match out {
        Ok(o) if o.status.success() => Ok(false),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_owned();
            Err(ActionableCaptureError {
                what_happened: format!("Failed to tune {iface} to channel {channel}."),
                why_it_happened: if err.is_empty() {
                    format!("'iw' exit code: {:?}", o.status.code())
                } else {
                    err
                },
                what_to_do_next:
                    "Ensure the interface is in Monitor Mode with sufficient privileges.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            })
        }
        Err(e) => Err(ActionableCaptureError {
            what_happened: "Failed to change channel.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next: "Verify that 'iw' is installed.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ranked(id: &str, is_usb: bool, is_connected: bool, is_recovery: bool) -> RankedAdapter {
        RankedAdapter {
            adapter: WirelessAdapter {
                id_guid: id.to_owned(),
                name: id.to_owned(),
                description: id.to_owned(),
                npf_device_name: id.to_owned(),
                current_mode: CaptureMode::Normal,
                current_channel: None,
                monitor_supported: true,
                status_note: String::new(),
            },
            is_usb,
            is_connected,
            is_recovery,
        }
    }

    #[test]
    fn ranks_idle_usb_before_recovery_and_connected_internal() {
        let mut items = [
            mk_ranked("wlp4s0", false, true, false),
            mk_ranked("wlan1", false, false, false),
            mk_ranked("usb-recover:0e8d:7612", true, false, true),
            mk_ranked("wlx_usb_busy", true, true, false),
            mk_ranked("wlx_usb_free", true, false, false),
        ];
        items.sort_by(|a, b| adapter_rank_key(a).cmp(&adapter_rank_key(b)));
        let order: Vec<&str> = items.iter().map(|i| i.adapter.id_guid.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "wlx_usb_free",
                "usb-recover:0e8d:7612",
                "wlx_usb_busy",
                "wlan1",
                "wlp4s0",
            ]
        );
    }

    #[test]
    fn rejects_unsafe_adapter_identifiers() {
        assert!(is_safe_adapter_ident("wlx90de80b6a540"));
        assert!(is_safe_adapter_ident("wlan0"));
        assert!(is_safe_adapter_ident("usb-recover:0e8d:7612"));
        assert!(!is_safe_adapter_ident(""));
        assert!(!is_safe_adapter_ident("."));
        assert!(!is_safe_adapter_ident("-rf"));
        assert!(!is_safe_adapter_ident("wlan0;rm"));
        assert!(!is_safe_adapter_ident("wlan0 name"));
        assert!(!is_safe_adapter_ident("../etc/passwd"));
        assert!(!is_safe_adapter_ident("wlx..bad"));
    }

    #[test]
    fn unknown_usb_recovery_target_errors_instead_of_mt76x2u_fallback() {
        let err = ensure_usb_driver_ready("usb-recover:9999:9999").unwrap_err();
        assert!(err.what_happened.contains("9999:9999"));
    }

    #[test]
    fn filters_dual_band_mt7612u_hopper_channels_excluding_6ghz() {
        let mt7612u_phy_info = "\
Wiphy phy1
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412 MHz [1] (20.0 dBm)
\t\t\t* 2417 MHz [2] (20.0 dBm)
\t\t\t* 2422 MHz [3] (20.0 dBm)
\t\t\t* 2437 MHz [6] (20.0 dBm)
\t\t\t* 2442 MHz [7] (20.0 dBm)
\t\t\t* 2452 MHz [9] (20.0 dBm)
\t\t\t* 2462 MHz [11] (20.0 dBm)
\t\t\t* 2472 MHz [13] (disabled)
\tBand 2:
\t\tFrequencies:
\t\t\t* 5180 MHz [36] (23.0 dBm)
\t\t\t* 5200 MHz [40] (23.0 dBm)
\t\t\t* 5260 MHz [52] (20.0 dBm) (no IR, radar detection)
\t\t\t* 5500 MHz [100] (20.0 dBm) (no IR, radar detection)
\t\t\t* 5745 MHz [149] (20.0 dBm)
";
        let supported = parse_iw_phy_supported_channels(mt7612u_phy_info);
        assert!(supported.contains(&1));
        assert!(supported.contains(&52));
        assert!(supported.contains(&100));
        assert!(!supported.contains(&13));

        let plan_all: &[u32] = &[1, 6, 11, 36, 52, 100, 149, 5975, 6055, 6135, 6215];
        let filtered_all = filter_hopper_channels(plan_all, &supported);
        assert_eq!(filtered_all, vec![1, 6, 11, 36, 52, 100, 149]);

        let plan_6g: &[u32] = &[5975, 6055, 6135, 6215, 6295, 6375];
        assert!(filter_hopper_channels(plan_6g, &supported).is_empty());

        let phy_6e_info = "\
\tBand 4:
\t\tFrequencies:
\t\t\t* 5975.0 MHz [5] (12.0 dBm) (no IR)
\t\t\t* 6055.0 MHz [21] (disabled)
";
        assert_eq!(parse_iw_phy_supported_channels(phy_6e_info), vec![5975]);
    }

    #[test]
    fn parses_capabilities_phy_monitor_and_usb_unload_chains() {
        let proc_ok = "Name:\tradair\nCapEff:\t0000000000003000\nCapAmb:\t0000000000003000\n";
        assert_eq!(parse_proc_cap_mask(proc_ok, "CapEff:"), 0x3000);
        assert_eq!(parse_proc_cap_mask(proc_ok, "CapAmb:"), 0x3000);

        let proc_no_amb = "Name:\tradair\nCapEff:\t0000000000003000\nCapAmb:\t0000000000000000\n";
        assert_eq!(parse_proc_cap_mask(proc_no_amb, "CapAmb:"), 0);

        let phy_with_mon =
            "\tSupported interface modes:\n\t\t * managed\n\t\t * AP\n\t\t * monitor\n\tBand 1:\n";
        assert!(parse_iw_phy_supports_monitor(phy_with_mon));

        let phy_no_mon = "\tSupported interface modes:\n\t\t * managed\n\tsoftware interface modes (can always be added):\n\t\t * AP/VLAN\n";
        assert!(!parse_iw_phy_supports_monitor(phy_no_mon));

        assert_eq!(usb_unload_chain_for_driver("mt76x2u")[0], "mt76x2u");
        assert_eq!(usb_unload_chain_for_driver("mt76x0u")[0], "mt76x0u");
        assert_eq!(usb_unload_chain_for_driver("mt7663u")[0], "mt7663u");
        assert_eq!(usb_unload_chain_for_driver("mt7921u")[0], "mt7921u");
    }

    #[test]
    fn resolve_tool_returns_fixed_system_binary_paths_only() {
        let sh = resolve_tool("sh").expect("standard system shell should resolve");
        assert!(sh.is_file());
        let parent = sh.parent().and_then(|p| p.to_str()).unwrap_or("");
        assert!(
            ["/usr/sbin", "/sbin", "/usr/bin", "/bin"].contains(&parent),
            "unexpected tool parent: {parent}"
        );
        assert!(resolve_tool("radair_nonexistent_tool_xyz").is_none());
    }
}
