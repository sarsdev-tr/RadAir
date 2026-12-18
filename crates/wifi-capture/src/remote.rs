// SPDX-License-Identifier: GPL-3.0-or-later
//! Cross-platform Remote 802.11 Sensor capture (`tcp://`, `ssh://`, `fifo://`).
//!
//! Enables macOS, Windows, and Linux desktops to stream live Radiotap (`.pcap` / `.pcapng`)
//! traffic from a remote Linux / Raspberry Pi / VM Monitor-mode sensor without requiring
//! local Monitor Mode kernel support.

#[cfg(unix)]
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossbeam_channel::Sender;
use pcap_file::DataLink;

use crate::{ActionableCaptureError, CaptureEvent};

/// Remote Linux channel-hopping preset for `ssh://.../iface@hop:<band>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteHopBand {
    Band24,
    Band5,
    All,
}

/// Parsed remote 802.11 sensor URI / pipe specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteSensorSpec {
    /// Streams raw `.pcap` / `.pcapng` over TCP (`tcp://host:port[?reconnect=1]`).
    Tcp {
        host_port: String,
        reconnect_on_eof: bool,
    },
    /// Launches `ssh` to run `tcpdump -y IEEE802_11_RADIO -w -` on a remote host
    /// (`ssh://[user@]host[:port]/iface[@ch[/bw] | @hop:2.4g|5g|all][?key=/path&reconnect=1]`).
    Ssh {
        user_host: String,
        port: Option<u16>,
        iface: String,
        channel: Option<u32>,
        width_mhz: Option<u16>,
        hop_band: Option<RemoteHopBand>,
        identity_file: Option<PathBuf>,
        reconnect_on_eof: bool,
    },
    /// Streams from a local FIFO named pipe or capture file (`fifo:///path/to/pipe.pcap`).
    Fifo { path: PathBuf },
}

fn is_safe_identity_path(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('-') && !p.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn parse_remote_query(
    raw: &str,
    allow_key: bool,
) -> Result<(&str, Option<PathBuf>, bool), ActionableCaptureError> {
    let Some((base, query)) = raw.split_once('?') else {
        return Ok((raw, None, false));
    };
    let mut identity_file: Option<PathBuf> = None;
    let mut reconnect_on_eof = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(ActionableCaptureError {
                what_happened: format!("Invalid query parameter '{pair}' in remote sensor URI."),
                why_it_happened: "Expected key=value query syntax.".into(),
                what_to_do_next: "Use e.g. '?key=/path/to/id_ed25519' or '?reconnect=1'.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        };
        match k {
            "key" if allow_key => {
                if !is_safe_identity_path(v) {
                    return Err(ActionableCaptureError {
                        what_happened: format!("Rejected unsafe SSH key path '{v}'."),
                        why_it_happened: "Identity path cannot be empty, start with '-', or contain control characters.".into(),
                        what_to_do_next: "Provide a valid file path such as '?key=/home/user/.ssh/id_ed25519'.".into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                }
                identity_file = Some(PathBuf::from(v));
            }
            "reconnect" => match v {
                "1" | "true" => reconnect_on_eof = true,
                "0" | "false" => reconnect_on_eof = false,
                _ => {
                    return Err(ActionableCaptureError {
                        what_happened: format!("Invalid '?reconnect={v}' parameter."),
                        why_it_happened: "Expected '1', '0', 'true', or 'false'.".into(),
                        what_to_do_next: "Use '?reconnect=1' to auto-reconnect on stream EOF."
                            .into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                }
            },
            other => {
                return Err(ActionableCaptureError {
                    what_happened: format!("Unsupported remote sensor parameter '{other}'."),
                    why_it_happened: "Unrecognized URI query option.".into(),
                    what_to_do_next: if allow_key {
                        "Supported ssh:// query options: 'key', 'reconnect'.".into()
                    } else {
                        "Supported tcp:// query option: 'reconnect'.".into()
                    },
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
        }
    }
    Ok((base, identity_file, reconnect_on_eof))
}

fn is_safe_ssh_target(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 128
        || s.starts_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@'))
    {
        return false;
    }
    match s.split_once('@') {
        Some((user, host)) => {
            !user.is_empty() && !host.is_empty() && !host.starts_with('-') && !host.contains('@')
        }
        None => true,
    }
}

fn is_safe_remote_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

impl RemoteSensorSpec {
    pub fn parse(raw: &str) -> Result<Self, ActionableCaptureError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ActionableCaptureError {
                what_happened: "Remote sensor address is empty.".into(),
                why_it_happened: "No tcp://, ssh://, or fifo:// endpoint was specified.".into(),
                what_to_do_next:
                    "Enter a valid endpoint such as 'ssh://root@192.168.1.50/wlan0@36', 'tcp://192.168.1.50:5555', or 'fifo:///tmp/radair.pcap'."
                        .into(),
                can_fallback_to_offline: true,
        requires_elevation: false,
            });
        }

        if let Some(rest_raw) = trimmed.strip_prefix("tcp://") {
            let (rest, _, reconnect_on_eof) = parse_remote_query(rest_raw, false)?;
            let Some((host, port_str)) = rest.rsplit_once(':') else {
                return Err(ActionableCaptureError {
                    what_happened: format!("Invalid TCP sensor URI: {trimmed}"),
                    why_it_happened: "Expected host:port after 'tcp://'.".into(),
                    what_to_do_next: "Use format 'tcp://192.168.1.50:5555'.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            };
            let Ok(port) = port_str.parse::<u16>() else {
                return Err(ActionableCaptureError {
                    what_happened: format!("Invalid TCP port in sensor URI: {trimmed}"),
                    why_it_happened: format!("'{port_str}' is not a valid 1..65535 TCP port."),
                    what_to_do_next: "Specify a numeric port such as ':5555'.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            };
            if host.trim().is_empty() || port == 0 {
                return Err(ActionableCaptureError {
                    what_happened: format!("Invalid TCP sensor URI: {trimmed}"),
                    why_it_happened: "Host must be non-empty and port must be > 0.".into(),
                    what_to_do_next: "Use format 'tcp://192.168.1.50:5555'.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
            return Ok(RemoteSensorSpec::Tcp {
                host_port: rest.trim().to_owned(),
                reconnect_on_eof,
            });
        }

        if let Some(rest) = trimmed.strip_prefix("fifo://") {
            let path = rest.trim();
            if path.is_empty() {
                return Err(ActionableCaptureError {
                    what_happened: "Invalid FIFO pipe URI: empty path.".into(),
                    why_it_happened: "No filesystem path followed 'fifo://'.".into(),
                    what_to_do_next: "Use format 'fifo:///tmp/radair.pcap'.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
            return Ok(RemoteSensorSpec::Fifo {
                path: PathBuf::from(path),
            });
        }

        if trimmed.starts_with('/') {
            return Ok(RemoteSensorSpec::Fifo {
                path: PathBuf::from(trimmed),
            });
        }

        if let Some(rest_raw) = trimmed.strip_prefix("ssh://") {
            let (rest, identity_file, reconnect_on_eof) = parse_remote_query(rest_raw, true)?;
            let Some((authority, iface_part)) = rest.split_once('/') else {
                return Err(ActionableCaptureError {
                    what_happened: format!("Invalid SSH sensor URI: {trimmed}"),
                    why_it_happened: "Expected '/<iface>' after '[user@]host[:port]'.".into(),
                    what_to_do_next: "Use format 'ssh://root@192.168.1.50/wlan0', 'ssh://root@192.168.1.50/wlan0@36/80', or '@hop:all'.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            };

            let (user_prefix, host_port_part) = match authority.rsplit_once('@') {
                Some((u, hp)) => (Some(u), hp),
                None => (None, authority),
            };
            let (host, port) = if let Some((h, p_str)) = host_port_part.rsplit_once(':') {
                let Ok(p) = p_str.parse::<u16>() else {
                    return Err(ActionableCaptureError {
                        what_happened: format!("Invalid SSH port in sensor URI: {trimmed}"),
                        why_it_happened: format!("'{p_str}' is not a valid SSH port."),
                        what_to_do_next: "Omit ':port' for default port 22 or specify 1..65535."
                            .into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                };
                if p == 0 {
                    return Err(ActionableCaptureError {
                        what_happened: format!("Invalid SSH port 0 in sensor URI: {trimmed}"),
                        why_it_happened: "TCP port 0 is invalid for SSH.".into(),
                        what_to_do_next: "Specify a valid SSH port (e.g. 22 or 2222).".into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                }
                (h, Some(p))
            } else {
                (host_port_part, None)
            };

            let user_host = match user_prefix {
                Some("") => String::new(),
                Some(u) => format!("{u}@{host}"),
                None => host.to_owned(),
            };

            let (iface, channel, width_mhz, hop_band) = if let Some((iface_raw, target_str)) =
                iface_part.split_once('@')
            {
                if target_str.to_ascii_lowercase().starts_with("hop:") {
                    let band_str = &target_str[4..];
                    let band = match band_str.to_ascii_lowercase().as_str() {
                        "2.4g" | "24g" => RemoteHopBand::Band24,
                        "5g" => RemoteHopBand::Band5,
                        "all" => RemoteHopBand::All,
                        _ => {
                            return Err(ActionableCaptureError {
                                what_happened: format!(
                                    "Invalid remote hop band '@hop:{band_str}' in URI: {trimmed}"
                                ),
                                why_it_happened: "Expected '@hop:2.4g', '@hop:5g', or '@hop:all'."
                                    .into(),
                                what_to_do_next: "Use '/wlan0@hop:all' or '/wlan0@36/80'.".into(),
                                can_fallback_to_offline: true,
                                requires_elevation: false,
                            });
                        }
                    };
                    (iface_raw, None, None, Some(band))
                } else {
                    let (ch_str, bw_opt) = match target_str.split_once('/') {
                        Some((c, b)) => (c, Some(b)),
                        None => (target_str, None),
                    };
                    let Ok(ch) = ch_str.parse::<u32>() else {
                        return Err(ActionableCaptureError {
                            what_happened: format!("Invalid remote channel in URI: {trimmed}"),
                            why_it_happened: format!(
                                "'{ch_str}' is not a positive channel number."
                            ),
                            what_to_do_next:
                                "Specify e.g. '/wlan0@36', '/wlan0@36/80', or '@hop:all'.".into(),
                            can_fallback_to_offline: true,
                            requires_elevation: false,
                        });
                    };
                    if ch == 0 {
                        return Err(ActionableCaptureError {
                            what_happened: "Remote channel cannot be 0.".into(),
                            why_it_happened: "Channel must be >= 1.".into(),
                            what_to_do_next: "Use e.g. '@1', '@6', '@36/80'.".into(),
                            can_fallback_to_offline: true,
                            requires_elevation: false,
                        });
                    }
                    let width_mhz = if let Some(bw_str) = bw_opt {
                        let Ok(bw) = bw_str.parse::<u16>() else {
                            return Err(ActionableCaptureError {
                                what_happened: format!(
                                    "Invalid channel width '/{bw_str}' in URI: {trimmed}"
                                ),
                                why_it_happened:
                                    "Valid channel widths are 20, 40, 80, 160, or 320 MHz.".into(),
                                what_to_do_next: "Use e.g. '@36/80' or omit '/width'.".into(),
                                can_fallback_to_offline: true,
                                requires_elevation: false,
                            });
                        };
                        if !matches!(bw, 20 | 40 | 80 | 160 | 320) {
                            return Err(ActionableCaptureError {
                                what_happened: format!(
                                    "Unsupported channel width '{bw}' MHz in URI: {trimmed}"
                                ),
                                why_it_happened:
                                    "Supported channel widths are 20, 40, 80, 160, and 320 MHz."
                                        .into(),
                                what_to_do_next: "Use e.g. '@36/80' or '@36/20'.".into(),
                                can_fallback_to_offline: true,
                                requires_elevation: false,
                            });
                        }
                        Some(bw)
                    } else {
                        None
                    };
                    (iface_raw, Some(ch), width_mhz, None)
                }
            } else {
                (iface_part, None, None, None)
            };

            if !is_safe_ssh_target(&user_host) || !is_safe_remote_iface(iface) {
                return Err(ActionableCaptureError {
                    what_happened: format!("Rejected unsafe SSH sensor specification: {trimmed}"),
                    why_it_happened: "Host and interface names may only contain safe ASCII characters without shell metacharacters.".into(),
                    what_to_do_next: "Use alphanumeric hostnames/IPs and interface names like 'ssh://pi@192.168.1.50/wlan0@36/80'.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }

            return Ok(RemoteSensorSpec::Ssh {
                user_host,
                port,
                iface: iface.to_owned(),
                channel,
                width_mhz,
                hop_band,
                identity_file,
                reconnect_on_eof,
            });
        }

        Err(ActionableCaptureError {
            what_happened: format!("Unsupported remote sensor scheme: {trimmed}"),
            why_it_happened: "URI must start with 'ssh://', 'tcp://', or 'fifo://'.".into(),
            what_to_do_next:
                "Enter e.g. 'ssh://root@192.168.1.50/wlan0@36', 'tcp://127.0.0.1:5555', or 'fifo:///tmp/radair.pcap'."
                    .into(),
            can_fallback_to_offline: true,
        requires_elevation: false,
        })
    }
}

/// Wraps a timeout-enabled stream so `WouldBlock` / `TimedOut` returns cleanly when `stop_flag` turns true.
struct StopAwareReader<R> {
    inner: R,
    stop_flag: Arc<AtomicBool>,
}

impl<R: Read> Read for StopAwareReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.stop_flag.load(Ordering::Relaxed) {
                return Ok(0);
            }
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;

#[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
const UNIX_O_NONBLOCK: i32 = 0x0080;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "sparc", target_arch = "sparc64")
))]
const UNIX_O_NONBLOCK: i32 = 0x4000;

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            target_os = "linux",
            any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        )
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0o4000;

/// Non-blocking Unix FIFO reader that polls `stop_flag` even before any writer attaches.
#[cfg(unix)]
struct NonBlockingFifoReader {
    file: File,
    stop_flag: Arc<AtomicBool>,
    saw_any_byte: bool,
    is_fifo: bool,
}

#[cfg(unix)]
impl Read for NonBlockingFifoReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.stop_flag.load(Ordering::Relaxed) {
                return Ok(0);
            }
            match self.file.read(buf) {
                Ok(n) if n > 0 => {
                    self.saw_any_byte = true;
                    return Ok(n);
                }
                Ok(_) => {
                    if self.saw_any_byte || !self.is_fifo {
                        return Ok(0);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn validate_radiotap_link(link: DataLink) -> Result<(), ActionableCaptureError> {
    if wifi_core::is_supported_80211_datalink(link) {
        Ok(())
    } else {
        Err(ActionableCaptureError {
            what_happened: format!("Remote stream is not a supported 802.11 format ({link:?})."),
            why_it_happened: "Live RF telemetry requires 802.11 Radiotap (DLT 127), raw 802.11 (DLT 105), or PPI (DLT 192)."
                .into(),
            what_to_do_next:
                "Ensure the remote tcpdump/sensor uses '-y IEEE802_11_RADIO' on a Monitor-mode interface."
                    .into(),
            can_fallback_to_offline: true,
        requires_elevation: false,
        })
    }
}

fn stream_live_pcap_reader_tracked<R: Read>(
    reader: R,
    stop_flag: &AtomicBool,
    tx: &Sender<CaptureEvent>,
    packet_counter: &AtomicU64,
    pending_reconnected: &AtomicBool,
) -> Result<u64, ActionableCaptureError> {
    struct RemoteVisitor<'a> {
        stop_flag: &'a AtomicBool,
        tx: &'a Sender<CaptureEvent>,
        packet_counter: &'a AtomicU64,
        pending_reconnected: &'a AtomicBool,
        total: u64,
    }
    impl wifi_core::CaptureVisitor for RemoteVisitor<'_> {
        fn should_stop(&self) -> bool {
            self.stop_flag.load(Ordering::Relaxed)
        }

        fn on_frame(&mut self, ts_us: u64, data: &[u8]) -> std::ops::ControlFlow<()> {
            self.on_frame_with_len(ts_us, data, data.len() as u32)
        }

        fn on_frame_with_len(
            &mut self,
            ts_us: u64,
            data: &[u8],
            original_len: u32,
        ) -> std::ops::ControlFlow<()> {
            if self.pending_reconnected.swap(false, Ordering::Relaxed) {
                let _ = self
                    .tx
                    .send(CaptureEvent::Notice("Remote sensor reconnected.".into()));
            }
            let ts_us = if ts_us > 0 { ts_us } else { crate::now_us() };
            self.total += 1;
            self.packet_counter.fetch_add(1, Ordering::Relaxed);
            if self
                .tx
                .send(CaptureEvent::Packet {
                    ts_us,
                    data: crate::offline::bounded_packet_vec(data),
                    original_len,
                })
                .is_err()
            {
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        }
    }

    let mut visitor = RemoteVisitor {
        stop_flag,
        tx,
        packet_counter,
        pending_reconnected,
        total: 0,
    };
    match wifi_core::visit_capture_reader_controlled(BufReader::new(reader), &mut visitor) {
        Ok(_) => Ok(visitor.total),
        Err(wifi_core::CoreError::UnsupportedDatalink(link)) => {
            Err(validate_radiotap_link(link).unwrap_err())
        }
        Err(err) => Err(ActionableCaptureError {
            what_happened: "Remote PCAP/PCAPNG stream interrupted or malformed.".into(),
            why_it_happened: err.to_string(),
            what_to_do_next:
                "Verify the remote sensor outputs uncompressed '-y IEEE802_11_RADIO -w -' PCAP/PCAPNG data."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        }),
    }
}

fn iw_channel_width_token(ch: u32, width_mhz: Option<u16>) -> &'static str {
    match width_mhz {
        Some(20) => " HT20",
        Some(40)
            if crate::live::ChannelWidth::default_ht40(ch)
                == crate::live::ChannelWidth::Ht40Plus =>
        {
            " HT40+"
        }
        Some(40) => " HT40-",
        Some(80) => " 80MHz",
        Some(160) => " 160MHz",
        Some(320) => " 320MHz",
        _ => "",
    }
}

pub(crate) fn build_ssh_remote_cmd(
    iface: &str,
    channel: Option<u32>,
    width_mhz: Option<u16>,
    hop_band: Option<RemoteHopBand>,
) -> String {
    let tune_cmd = match channel {
        Some(ch) => {
            let mode = if ch >= 5955 { "freq" } else { "channel" };
            let bw = iw_channel_width_token(ch, width_mhz);
            if bw.is_empty() {
                format!("iw dev {iface} set {mode} {ch} 2>/dev/null || true; ")
            } else {
                format!(
                    "(iw dev {iface} set {mode} {ch}{bw} 2>/dev/null || iw dev {iface} set {mode} {ch} 2>/dev/null || true); "
                )
            }
        }
        None => String::new(),
    };
    let hop_setup = match hop_band {
        Some(band) => {
            let list = match band {
                RemoteHopBand::Band24 => "1 6 11 2 7 3 8 4 9 5 10",
                RemoteHopBand::Band5 => {
                    "36 40 44 48 149 153 157 161 52 56 60 64 100 104 108 112 116 120 124 128 132 136 140"
                }
                RemoteHopBand::All => {
                    "1 6 11 36 40 44 48 149 153 157 161 2 7 3 8 4 9 5 10 52 56 60 64 100 104 108 112 116 120 124 128 132 136 140"
                }
            };
            format!(
                "(while kill -0 \"$PID\" 2>/dev/null; do for ch in {list}; do iw dev {iface} set channel \"$ch\" 2>/dev/null || iw dev {iface} set freq \"$ch\" 2>/dev/null || true; sleep 0.25; done; done) >/dev/null 2>&1 3<&- & HOP_PID=$!; "
            )
        }
        None => String::new(),
    };
    format!(
        "cleanup() {{ trap - EXIT INT TERM HUP; if [ -n \"${{WATCHDOG_PID:-}}\" ]; then kill \"$WATCHDOG_PID\" 2>/dev/null || true; fi; if [ -n \"${{HOP_PID:-}}\" ]; then kill \"$HOP_PID\" 2>/dev/null || true; fi; if [ -n \"${{PID:-}}\" ]; then kill \"$PID\" 2>/dev/null || true; wait \"$PID\" 2>/dev/null || true; fi; ip link set {iface} down 2>/dev/null || true; iw dev {iface} set type managed 2>/dev/null || true; ip link set {iface} up 2>/dev/null || true; }}; trap cleanup EXIT INT TERM HUP; exec 3<&0; ip link set {iface} down 2>/dev/null || true; iw dev {iface} set type monitor 2>/dev/null || true; ip link set {iface} up 2>/dev/null || true; {tune_cmd}tcpdump -i {iface} -U -s 65535 -y IEEE802_11_RADIO -w - 3<&- & PID=$!; (while IFS= read -r line <&3; do :; done; kill -TERM \"$$\" 2>/dev/null || true) & WATCHDOG_PID=$!; {hop_setup}wait \"$PID\""
    )
}

fn run_single_remote_session(
    spec: &RemoteSensorSpec,
    stop_flag: &Arc<AtomicBool>,
    tx: &Sender<CaptureEvent>,
    packet_counter: &AtomicU64,
    pending_reconnected: &AtomicBool,
) -> Result<u64, ActionableCaptureError> {
    match spec {
        RemoteSensorSpec::Tcp { host_port, .. } => {
            let addrs: Vec<_> = host_port
                .to_socket_addrs()
                .map_err(|e| ActionableCaptureError {
                    what_happened: format!("Could not resolve remote TCP sensor '{host_port}'."),
                    why_it_happened: e.to_string(),
                    what_to_do_next: "Verify hostname/IP and port, then retry.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                })?
                .collect();
            if addrs.is_empty() {
                return Err(ActionableCaptureError {
                    what_happened: format!("No socket address resolved for '{host_port}'."),
                    why_it_happened: "DNS/address resolution returned zero endpoints.".into(),
                    what_to_do_next: "Use an explicit IPv4/IPv6 address and port.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
            let mut connected = None;
            let mut last_err = None;
            let mut last_addr = addrs[0];
            for addr in addrs {
                last_addr = addr;
                match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                    Ok(s) => {
                        connected = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let Some(stream) = connected else {
                let err_msg = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "connection failed".to_owned());
                return Err(ActionableCaptureError {
                    what_happened: format!("Failed to connect to TCP sensor {last_addr}."),
                    why_it_happened: err_msg,
                    what_to_do_next: format!(
                        "Start the remote sender (e.g. 'tcpdump -i wlan0 -U -y IEEE802_11_RADIO -w - | nc -l -p {}') and verify firewall rules.",
                        last_addr.port()
                    ),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
            let wrapped = StopAwareReader {
                inner: stream,
                stop_flag: Arc::clone(stop_flag),
            };
            stream_live_pcap_reader_tracked(
                wrapped,
                stop_flag,
                tx,
                packet_counter,
                pending_reconnected,
            )
        }
        RemoteSensorSpec::Fifo { path } => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(UNIX_O_NONBLOCK)
                    .open(path)
                    .map_err(|e| ActionableCaptureError {
                        what_happened: format!("Failed to open FIFO / pipe '{}'.", path.display()),
                        why_it_happened: e.to_string(),
                        what_to_do_next:
                            "Create the named pipe ('mkfifo /tmp/radair.pcap') and ensure permissions match."
                                .into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    })?;
                let is_fifo = file
                    .metadata()
                    .map(|m| m.file_type().is_fifo())
                    .unwrap_or(false);
                let fifo_reader = NonBlockingFifoReader {
                    file,
                    stop_flag: Arc::clone(stop_flag),
                    saw_any_byte: false,
                    is_fifo,
                };
                stream_live_pcap_reader_tracked(
                    fifo_reader,
                    stop_flag,
                    tx,
                    packet_counter,
                    pending_reconnected,
                )
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(ActionableCaptureError {
                    what_happened: "FIFO ('fifo://') sensor streams are only supported on Unix/Linux/macOS."
                        .into(),
                    why_it_happened:
                        "Windows does not support POSIX non-blocking named FIFOs via filesystem paths."
                            .into(),
                    what_to_do_next:
                        "Use a 'tcp://host:port' or 'ssh://user@host/iface' remote sensor endpoint instead."
                            .into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                })
            }
        }
        RemoteSensorSpec::Ssh {
            user_host,
            port,
            iface,
            channel,
            width_mhz,
            hop_band,
            identity_file,
            ..
        } => {
            let remote_cmd = build_ssh_remote_cmd(iface, *channel, *width_mhz, *hop_band);
            let mut cmd = Command::new("ssh");
            cmd.args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]);
            if let Some(p) = port {
                cmd.args(["-p", &p.to_string()]);
            }
            if let Some(key_path) = identity_file {
                cmd.arg("-i").arg(key_path);
            }
            cmd.arg("--")
                .arg(user_host)
                .arg(&remote_cmd)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|e| ActionableCaptureError {
                what_happened: format!("Failed to launch SSH remote sensor ({user_host})."),
                why_it_happened: e.to_string(),
                what_to_do_next:
                    "Verify OpenSSH ('ssh') is installed in PATH with key-based login configured."
                        .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            })?;

            let child_stdin = child.stdin.take();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let done = Arc::new(AtomicBool::new(false));
            let watcher_done = Arc::clone(&done);
            let watcher_stop = Arc::clone(stop_flag);
            let watcher = std::thread::spawn(move || {
                while !watcher_done.load(Ordering::Relaxed) && !watcher_stop.load(Ordering::Relaxed)
                {
                    std::thread::sleep(Duration::from_millis(25));
                }
                drop(child_stdin);
                let deadline = Instant::now() + Duration::from_millis(1200);
                while Instant::now() < deadline {
                    if child.try_wait().ok().flatten().is_some() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                let _ = child.kill();
                let _ = child.wait();
            });

            let stderr_handle = crate::spawn_bounded_stderr_reader(stderr);

            let stream_res = if let Some(out) = stdout {
                stream_live_pcap_reader_tracked(
                    out,
                    stop_flag,
                    tx,
                    packet_counter,
                    pending_reconnected,
                )
            } else {
                Err(ActionableCaptureError {
                    what_happened: "SSH remote sensor opened without stdout pipe.".into(),
                    why_it_happened: "Could not read packet stream from SSH process.".into(),
                    what_to_do_next: "Verify OpenSSH permissions and retry.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                })
            };

            done.store(true, Ordering::Relaxed);
            let _ = watcher.join();
            let stderr_text = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default()
                .trim()
                .to_owned();

            stream_res.map_err(|mut err| {
                if !stderr_text.is_empty() {
                    err.why_it_happened =
                        format!("{} (ssh stderr: {stderr_text})", err.why_it_happened);
                }
                err
            })
        }
    }
}

fn sleep_stop_aware(duration: Duration, stop_flag: &AtomicBool) -> bool {
    let deadline = std::time::Instant::now() + duration;
    while !stop_flag.load(Ordering::Relaxed) {
        let now = std::time::Instant::now();
        if now >= deadline {
            return true;
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
    false
}

/// Runs a blocking remote sensor capture (`tcp://`, `ssh://`, or `fifo://`) until `stop_flag` or EOF.
///
/// For `tcp://` and `ssh://`, mid-stream disconnects after at least one received packet trigger
/// automatic exponential backoff reconnect (`1s -> 2s -> 4s -> 8s`, up to 4 attempts).
pub fn run_remote_sensor_capture(
    spec_str: &str,
    stop_flag: &Arc<AtomicBool>,
    tx: &Sender<CaptureEvent>,
) {
    let spec = match RemoteSensorSpec::parse(spec_str) {
        Ok(s) => s,
        Err(err) => {
            let _ = tx.send(CaptureEvent::Error(err));
            return;
        }
    };

    const MAX_RECONNECT_ATTEMPTS: usize = 4;
    let started = std::time::Instant::now();
    let packet_counter = AtomicU64::new(0);
    let pending_reconnected = AtomicBool::new(false);
    let can_reconnect = !matches!(spec, RemoteSensorSpec::Fifo { .. });
    let reconnect_on_eof = match &spec {
        RemoteSensorSpec::Tcp {
            reconnect_on_eof, ..
        }
        | RemoteSensorSpec::Ssh {
            reconnect_on_eof, ..
        } => *reconnect_on_eof,
        RemoteSensorSpec::Fifo { .. } => false,
    };

    let mut reconnect_attempts = 0usize;
    let mut is_retry = false;

    let result = loop {
        if stop_flag.load(Ordering::Relaxed) {
            break Ok(packet_counter.load(Ordering::Relaxed));
        }
        if is_retry {
            let delay_s = 1u64 << (reconnect_attempts.saturating_sub(1)).min(3);
            let _ = tx.send(CaptureEvent::Notice(format!(
                "Remote sensor disconnected; reconnecting in {delay_s}s (attempt {reconnect_attempts}/{MAX_RECONNECT_ATTEMPTS})..."
            )));
            if !sleep_stop_aware(Duration::from_secs(delay_s), stop_flag) {
                break Ok(packet_counter.load(Ordering::Relaxed));
            }
            pending_reconnected.store(true, Ordering::Relaxed);
        }

        let before = packet_counter.load(Ordering::Relaxed);
        let session_res =
            run_single_remote_session(&spec, stop_flag, tx, &packet_counter, &pending_reconnected);
        let after = packet_counter.load(Ordering::Relaxed);
        let delivered_this_session = after.saturating_sub(before);
        if delivered_this_session > 0 {
            reconnect_attempts = 0;
        }

        match session_res {
            Ok(_) => {
                if stop_flag.load(Ordering::Relaxed)
                    || !can_reconnect
                    || !reconnect_on_eof
                    || after == 0
                {
                    break Ok(after);
                }
                reconnect_attempts += 1;
                if reconnect_attempts > MAX_RECONNECT_ATTEMPTS {
                    break Ok(after);
                }
                is_retry = true;
            }
            Err(err) => {
                if stop_flag.load(Ordering::Relaxed) || !can_reconnect || after == 0 {
                    break Err(err);
                }
                reconnect_attempts += 1;
                if reconnect_attempts > MAX_RECONNECT_ATTEMPTS {
                    break Err(err);
                }
                is_retry = true;
            }
        }
    };

    match result {
        Ok(total_packets) => {
            let _ = tx.send(CaptureEvent::Completed {
                total_packets,
                duration_ms: started.elapsed().as_millis() as u64,
            });
        }
        Err(err) => {
            let _ = tx.send(CaptureEvent::Error(err));
        }
    }
}

/// Splits semicolon- or newline-separated remote sensor endpoints and validates every URI.
pub fn parse_multi_sensor_specs(raw: &str) -> Result<Vec<String>, ActionableCaptureError> {
    let entries: Vec<String> = raw
        .split([';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if entries.is_empty() {
        return Err(ActionableCaptureError {
            what_happened: "No remote sensor URI specified.".into(),
            why_it_happened: "Expected tcp://, ssh://, or fifo:// endpoint.".into(),
            what_to_do_next:
                "Provide one or more endpoints (e.g. 'ssh://pi@192.168.1.50/wlan0@36' or 'tcp://127.0.0.1:5555')."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }
    for spec in &entries {
        let _ = RemoteSensorSpec::parse(spec)?;
    }
    Ok(entries)
}

/// Streams live Radiotap packets concurrently from one or more remote sensors (`ssh://`, `tcp://`,
/// `fifo://`) into a single unified `CaptureEvent` channel with shared stop cancellation.
pub fn run_multi_remote_sensor_capture(
    specs: &[String],
    stop_flag: &Arc<AtomicBool>,
    tx: &Sender<CaptureEvent>,
) {
    if specs.len() <= 1 {
        let single = specs.first().map(String::as_str).unwrap_or("");
        run_remote_sensor_capture(single, stop_flag, tx);
        return;
    }

    let started = std::time::Instant::now();
    let (inner_tx, inner_rx) = crossbeam_channel::bounded::<CaptureEvent>(4_096);
    let mut handles = Vec::with_capacity(specs.len());

    for spec in specs {
        let spec_owned = spec.clone();
        let stop_c = Arc::clone(stop_flag);
        let tx_c = inner_tx.clone();
        handles.push(std::thread::spawn(move || {
            run_remote_sensor_capture(&spec_owned, &stop_c, &tx_c);
        }));
    }
    drop(inner_tx);

    let mut total_packets = 0u64;
    let mut last_err: Option<ActionableCaptureError> = None;

    for ev in inner_rx {
        match ev {
            CaptureEvent::Packet {
                ts_us,
                data,
                original_len,
            } => {
                total_packets = total_packets.saturating_add(1);
                if tx
                    .send(CaptureEvent::Packet {
                        ts_us,
                        data,
                        original_len,
                    })
                    .is_err()
                {
                    stop_flag.store(true, Ordering::Relaxed);
                    break;
                }
            }
            CaptureEvent::Error(err) => {
                let _ = tx.send(CaptureEvent::Notice(format!(
                    "Remote sensor stopped: {} {}",
                    err.what_happened, err.why_it_happened
                )));
                last_err = Some(err);
            }
            CaptureEvent::Notice(msg) => {
                let _ = tx.send(CaptureEvent::Notice(msg));
            }
            CaptureEvent::Progress(_)
            | CaptureEvent::Completed { .. }
            | CaptureEvent::ChannelSwitch { .. }
            | CaptureEvent::FileMetadata(_) => {}
        }
    }

    for h in handles {
        let _ = h.join();
    }

    if total_packets > 0 || last_err.is_none() {
        let _ = tx.send(CaptureEvent::Completed {
            total_packets,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    } else if let Some(err) = last_err {
        let _ = tx.send(CaptureEvent::Error(err));
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::io::Write;
    use std::net::TcpListener;

    use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
    use pcap_file::pcapng::blocks::interface_description::{
        InterfaceDescriptionBlock, InterfaceDescriptionOption,
    };
    use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};

    use super::*;

    #[test]
    fn remote_sensor_spec_parses_valid_and_rejects_unsafe_inputs() {
        assert_eq!(
            RemoteSensorSpec::parse("tcp://192.168.1.50:5555").unwrap(),
            RemoteSensorSpec::Tcp {
                host_port: "192.168.1.50:5555".into(),
                reconnect_on_eof: false,
            }
        );
        assert_eq!(
            RemoteSensorSpec::parse("tcp://192.168.1.50:5555?reconnect=1").unwrap(),
            RemoteSensorSpec::Tcp {
                host_port: "192.168.1.50:5555".into(),
                reconnect_on_eof: true,
            }
        );
        assert_eq!(
            RemoteSensorSpec::parse("ssh://pi@10.0.0.5:2222/wlan0@36").unwrap(),
            RemoteSensorSpec::Ssh {
                user_host: "pi@10.0.0.5".into(),
                port: Some(2222),
                iface: "wlan0".into(),
                channel: Some(36),
                width_mhz: None,
                hop_band: None,
                identity_file: None,
                reconnect_on_eof: false,
            }
        );
        assert_eq!(
            RemoteSensorSpec::parse(
                "ssh://pi@10.0.0.5/wlan1@36/80?key=/home/pi/.ssh/id_ed25519&reconnect=1"
            )
            .unwrap(),
            RemoteSensorSpec::Ssh {
                user_host: "pi@10.0.0.5".into(),
                port: None,
                iface: "wlan1".into(),
                channel: Some(36),
                width_mhz: Some(80),
                hop_band: None,
                identity_file: Some(PathBuf::from("/home/pi/.ssh/id_ed25519")),
                reconnect_on_eof: true,
            }
        );
        assert_eq!(
            RemoteSensorSpec::parse("ssh://pi@10.0.0.5/wlan0@hop:2.4g").unwrap(),
            RemoteSensorSpec::Ssh {
                user_host: "pi@10.0.0.5".into(),
                port: None,
                iface: "wlan0".into(),
                channel: None,
                width_mhz: None,
                hop_band: Some(RemoteHopBand::Band24),
                identity_file: None,
                reconnect_on_eof: false,
            }
        );
        assert_eq!(
            RemoteSensorSpec::parse("fifo:///tmp/radair.pcap").unwrap(),
            RemoteSensorSpec::Fifo {
                path: PathBuf::from("/tmp/radair.pcap")
            }
        );

        assert!(RemoteSensorSpec::parse("").is_err());
        assert!(RemoteSensorSpec::parse("tcp://127.0.0.1:0").is_err());
        assert!(RemoteSensorSpec::parse("ssh://root@10.0.0.5/wlan0;rm -rf /").is_err());
        assert!(RemoteSensorSpec::parse("ssh://-oProxyCommand=bad/wlan0").is_err());
        assert!(RemoteSensorSpec::parse("ssh://@10.0.0.5/wlan0").is_err());
        assert!(RemoteSensorSpec::parse("ssh://root@-badhost/wlan0").is_err());
        assert!(RemoteSensorSpec::parse("ssh://pi@10.0.0.5/wlan0@36/60").is_err());
        assert!(RemoteSensorSpec::parse("ssh://pi@10.0.0.5/wlan0@hop:invalid").is_err());
        assert!(RemoteSensorSpec::parse("ssh://pi@10.0.0.5/wlan0?key=-oProxyCommand=bad").is_err());
        assert!(RemoteSensorSpec::parse("http://example.com").is_err());

        let cmd_bw = build_ssh_remote_cmd("wlan0", Some(36), Some(80), None);
        assert!(cmd_bw.contains("iw dev wlan0 set channel 36 80MHz"));
        assert!(cmd_bw.contains("iw dev wlan0 set channel 36 2>/dev/null"));
        let down_idx = cmd_bw.find("ip link set wlan0 down").unwrap();
        let managed_idx = cmd_bw.find("iw dev wlan0 set type managed").unwrap();
        assert!(
            down_idx < managed_idx,
            "cleanup must bring interface down before restoring managed mode"
        );
        assert!(cmd_bw.contains("WATCHDOG_PID=$!"));
        assert!(cmd_bw.contains("exec 3<&0;"));
        assert!(cmd_bw.contains("(while IFS= read -r line <&3; do :; done;"));
        assert!(cmd_bw.contains("-w - 3<&- & PID=$!"));
        assert!(cmd_bw.contains("trap - EXIT INT TERM HUP;"));
        let cmd_6g = build_ssh_remote_cmd("wlan0", Some(6115), Some(80), None);
        assert!(cmd_6g.contains("iw dev wlan0 set freq 6115 80MHz"));
        let cmd_hop = build_ssh_remote_cmd("wlan1", None, None, Some(RemoteHopBand::All));
        assert!(cmd_hop.contains("HOP_PID=$!"));
        assert!(cmd_hop.contains(") >/dev/null 2>&1 3<&- & HOP_PID=$!;"));
        assert!(cmd_hop.contains("kill \"$HOP_PID\""));
        assert!(cmd_hop.contains("trap cleanup EXIT INT TERM HUP"));
    }

    #[cfg(unix)]
    #[test]
    fn ssh_stdin_eof_watchdog_survives_open_pipe_and_cleans_up_once() {
        let script = concat!(
            "cleanup() { trap - EXIT INT TERM HUP; ",
            "if [ -n \"${WATCHDOG_PID:-}\" ]; then kill \"$WATCHDOG_PID\" 2>/dev/null || true; fi; ",
            "if [ -n \"${PID:-}\" ]; then kill \"$PID\" 2>/dev/null || true; wait \"$PID\" 2>/dev/null || true; fi; ",
            "echo CLEANUP_RUN; }; ",
            "trap cleanup EXIT INT TERM HUP; exec 3<&0; ",
            "sleep 5 3<&- & PID=$!; ",
            "(while IFS= read -r line <&3; do :; done; kill -TERM \"$$\" 2>/dev/null || true) & WATCHDOG_PID=$!; ",
            "wait \"$PID\""
        );
        let mut child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh watchdog test");
        let stdin = child.stdin.take().expect("piped stdin");
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            child.try_wait().expect("try_wait open").is_none(),
            "watchdog must keep process alive while stdin pipe stays open"
        );
        drop(stdin);
        let output = child.wait_with_output().expect("wait after stdin EOF");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            stdout.matches("CLEANUP_RUN").count(),
            1,
            "cleanup must execute exactly once on EOF teardown, stdout={stdout:?}"
        );
    }

    #[test]
    fn tcp_remote_sensor_streams_live_radiotap_pcapng_and_stops_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral TCP port");
        let port = listener.local_addr().unwrap().port();

        let mut rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt_ack.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6]);
        let mut pcapng_bytes = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut pcapng_bytes).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![InterfaceDescriptionOption::IfTsResol(9)],
            };
            w.write_block(&idb.into_block()).unwrap();
            for ts in [1_000u64, 2_000, 3_000] {
                let epb = EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_micros(ts),
                    original_len: rt_ack.len() as u32,
                    data: Cow::Borrowed(&rt_ack),
                    options: vec![],
                };
                w.write_block(&epb.into_block()).unwrap();
            }
        }

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept client");
            sock.write_all(&pcapng_bytes).unwrap();
            sock.flush().unwrap();
        });

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = crossbeam_channel::unbounded();
        run_remote_sensor_capture(&format!("tcp://127.0.0.1:{port}"), &stop, &tx);
        let _ = server.join();

        let events: Vec<CaptureEvent> = rx.try_iter().collect();
        let pkt_count = events
            .iter()
            .filter(|e| matches!(e, CaptureEvent::Packet { .. }))
            .count();
        assert_eq!(pkt_count, 3);
        assert!(matches!(
            events.last(),
            Some(CaptureEvent::Completed {
                total_packets: 3,
                ..
            })
        ));
    }

    #[test]
    fn multi_remote_tcp_sensors_merge_concurrent_streams_cleanly() {
        let mut rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt_ack.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6]);
        let make_stream = |base_ts: u64| -> Vec<u8> {
            let mut bytes = Vec::new();
            let mut w = PcapNgWriter::new(&mut bytes).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![InterfaceDescriptionOption::IfTsResol(9)],
            };
            w.write_block(&idb.into_block()).unwrap();
            for i in 0..2u64 {
                let epb = EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_micros(base_ts + i * 1_000),
                    original_len: rt_ack.len() as u32,
                    data: Cow::Borrowed(&rt_ack),
                    options: vec![],
                };
                w.write_block(&epb.into_block()).unwrap();
            }
            drop(w);
            bytes
        };

        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p1 = l1.local_addr().unwrap().port();
        let p2 = l2.local_addr().unwrap().port();
        let b1 = make_stream(10_000);
        let b2 = make_stream(20_000);

        let s1 = std::thread::spawn(move || {
            let (mut sock, _) = l1.accept().unwrap();
            sock.write_all(&b1).unwrap();
        });
        let s2 = std::thread::spawn(move || {
            let (mut sock, _) = l2.accept().unwrap();
            sock.write_all(&b2).unwrap();
        });

        let specs =
            parse_multi_sensor_specs(&format!("tcp://127.0.0.1:{p1}; tcp://127.0.0.1:{p2}"))
                .unwrap();
        assert_eq!(specs.len(), 2);

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = crossbeam_channel::unbounded();
        run_multi_remote_sensor_capture(&specs, &stop, &tx);
        let _ = s1.join();
        let _ = s2.join();

        let events: Vec<CaptureEvent> = rx.try_iter().collect();
        let pkt_count = events
            .iter()
            .filter(|e| matches!(e, CaptureEvent::Packet { .. }))
            .count();
        assert_eq!(pkt_count, 4);
        assert!(matches!(
            events.last(),
            Some(CaptureEvent::Completed {
                total_packets: 4,
                ..
            })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_remote_sensor_without_writer_stops_promptly_without_deadlock() {
        let mut fifo_path = std::env::temp_dir();
        fifo_path.push(format!(
            "radair-fifo-test-{}-{}.pcap",
            std::process::id(),
            crate::now_us()
        ));
        let _ = std::fs::remove_file(&fifo_path);
        let mk = Command::new("mkfifo").arg(&fifo_path).status();
        let Ok(st) = mk else {
            return;
        };
        if !st.success() {
            return;
        }

        let spec = format!("fifo://{}", fifo_path.display());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let (tx, rx) = crossbeam_channel::unbounded();
        let join = std::thread::spawn(move || {
            run_remote_sensor_capture(&spec, &stop_bg, &tx);
        });

        std::thread::sleep(Duration::from_millis(60));
        stop.store(true, Ordering::Relaxed);
        join.join().expect("fifo capture thread exits cleanly");
        let events: Vec<CaptureEvent> = rx.try_iter().collect();
        let _ = std::fs::remove_file(&fifo_path);
        assert!(matches!(
            events.last(),
            Some(CaptureEvent::Completed {
                total_packets: 0,
                ..
            })
        ));
    }

    #[test]
    fn tcp_remote_sensor_reconnects_after_midstream_drop_and_surfaces_notices() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral TCP port");
        let port = listener.local_addr().unwrap().port();

        let mut rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt_ack.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6]);
        let make_stream = |timestamps: &[u64]| -> Vec<u8> {
            let mut bytes = Vec::new();
            let mut w = PcapNgWriter::new(&mut bytes).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![InterfaceDescriptionOption::IfTsResol(9)],
            };
            w.write_block(&idb.into_block()).unwrap();
            for &ts in timestamps {
                let epb = EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_micros(ts),
                    original_len: rt_ack.len() as u32,
                    data: Cow::Borrowed(&rt_ack),
                    options: vec![],
                };
                w.write_block(&epb.into_block()).unwrap();
            }
            drop(w);
            bytes
        };

        // Connection 1 delivers 2 valid packets followed by a truncated EPB header (mid-stream drop -> Err)
        let mut drop_stream = make_stream(&[1_000, 2_000]);
        drop_stream.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00]);
        let clean_stream = make_stream(&[3_000, 4_000]);

        let server = std::thread::spawn(move || {
            let (mut sock1, _) = listener.accept().expect("accept first tcp client");
            sock1.write_all(&drop_stream).unwrap();
            sock1.flush().unwrap();
            drop(sock1);

            let (mut sock2, _) = listener.accept().expect("accept reconnected tcp client");
            sock2.write_all(&clean_stream).unwrap();
            sock2.flush().unwrap();
        });

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = crossbeam_channel::unbounded();
        run_remote_sensor_capture(&format!("tcp://127.0.0.1:{port}"), &stop, &tx);
        let _ = server.join();

        let events: Vec<CaptureEvent> = rx.try_iter().collect();
        let pkt_count = events
            .iter()
            .filter(|e| matches!(e, CaptureEvent::Packet { .. }))
            .count();
        assert_eq!(pkt_count, 4);
        assert!(
            events.iter().any(
                |e| matches!(e, CaptureEvent::Notice(msg) if msg.contains("reconnecting in 1s"))
            ),
            "expected backoff Notice in {events:?}"
        );
        assert!(
            events.iter().any(
                |e| matches!(e, CaptureEvent::Notice(msg) if msg == "Remote sensor reconnected.")
            ),
            "expected reconnected Notice in {events:?}"
        );
        assert!(matches!(
            events.last(),
            Some(CaptureEvent::Completed {
                total_packets: 4,
                ..
            })
        ));
    }

    #[test]
    fn parse_multi_sensor_specs_rejects_empty_without_panic() {
        assert!(parse_multi_sensor_specs("").is_err());
        assert!(parse_multi_sensor_specs("  \n ;  ").is_err());
    }

    #[test]
    fn multi_remote_sensor_reports_partial_failure_while_keeping_live_stream() {
        use pcap_file::DataLink;
        use pcap_file::pcapng::PcapNgWriter;
        use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
        use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
        use std::borrow::Cow;
        use std::io::Write;
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback tcp");
        let port = listener.local_addr().expect("local addr").port();
        let rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0, 0xD4, 0, 0, 0, 1, 2, 3, 4, 5, 6];
        let mut bytes = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut bytes).expect("pcapng writer");
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![],
            };
            w.write_block(&idb.into_block()).expect("idb");
            for ts in [1_000u64, 2_000] {
                let epb = EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_micros(ts),
                    original_len: rt_ack.len() as u32,
                    data: Cow::Borrowed(&rt_ack),
                    options: vec![],
                };
                w.write_block(&epb.into_block()).expect("epb");
            }
        }

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept tcp client");
            sock.write_all(&bytes).unwrap();
            sock.flush().unwrap();
        });

        let missing = std::env::temp_dir().join(format!(
            "radair_missing_sensor_fifo_{}.pcapng",
            std::process::id()
        ));
        let specs = vec![
            format!("tcp://127.0.0.1:{port}"),
            format!("fifo://{}", missing.display()),
        ];
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = crossbeam_channel::unbounded();
        run_multi_remote_sensor_capture(&specs, &stop, &tx);
        let _ = server.join();

        let events: Vec<CaptureEvent> = rx.try_iter().collect();
        let pkt_count = events
            .iter()
            .filter(|e| matches!(e, CaptureEvent::Packet { .. }))
            .count();
        assert_eq!(pkt_count, 2);
        assert!(
            events.iter().any(
                |e| matches!(e, CaptureEvent::Notice(msg) if msg.contains("Remote sensor stopped:"))
            ),
            "expected partial failure Notice in {events:?}"
        );
        assert!(matches!(
            events.last(),
            Some(CaptureEvent::Completed {
                total_packets: 2,
                ..
            })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn non_blocking_fifo_reader_returns_eof_immediately_on_empty_regular_file() {
        let path =
            std::env::temp_dir().join(format!("radair_empty_reg_{}.pcap", std::process::id()));
        std::fs::write(&path, []).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut reader = NonBlockingFifoReader {
            file,
            stop_flag: stop,
            saw_any_byte: false,
            is_fifo: false,
        };
        let mut buf = [0u8; 16];
        let n = reader.read(&mut buf).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(n, 0);
    }
}
