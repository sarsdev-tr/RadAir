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
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_channel::Sender;
use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};

use crate::{ActionableCaptureError, CaptureEvent};

/// Parsed remote 802.11 sensor URI / pipe specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteSensorSpec {
    /// Streams raw `.pcap` / `.pcapng` over TCP (`tcp://host:port`).
    Tcp { host_port: String },
    /// Launches `ssh` to run `tcpdump -y IEEE802_11_RADIO -w -` on a remote host (`ssh://[user@]host[:port]/iface[@channel]`).
    Ssh {
        user_host: String,
        port: Option<u16>,
        iface: String,
        channel: Option<u32>,
    },
    /// Streams from a local FIFO named pipe or capture file (`fifo:///path/to/pipe.pcap`).
    Fifo { path: PathBuf },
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

        if let Some(rest) = trimmed.strip_prefix("tcp://") {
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

        if let Some(rest) = trimmed.strip_prefix("ssh://") {
            let Some((authority, iface_part)) = rest.split_once('/') else {
                return Err(ActionableCaptureError {
                    what_happened: format!("Invalid SSH sensor URI: {trimmed}"),
                    why_it_happened: "Expected '/<iface>' after '[user@]host[:port]'.".into(),
                    what_to_do_next: "Use format 'ssh://root@192.168.1.50/wlan0' or 'ssh://root@192.168.1.50/wlan0@36'.".into(),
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

            let (iface, channel) = if let Some((iface_raw, ch_str)) = iface_part.split_once('@') {
                let Ok(ch) = ch_str.parse::<u32>() else {
                    return Err(ActionableCaptureError {
                        what_happened: format!("Invalid remote channel in URI: {trimmed}"),
                        why_it_happened: format!("'{ch_str}' is not a positive channel number."),
                        what_to_do_next: "Specify e.g. '/wlan0@36' or omit '@channel'.".into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                };
                if ch == 0 {
                    return Err(ActionableCaptureError {
                        what_happened: "Remote channel cannot be 0.".into(),
                        why_it_happened: "Channel must be >= 1.".into(),
                        what_to_do_next: "Use e.g. '@1', '@6', '@36'.".into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                }
                (iface_raw, Some(ch))
            } else {
                (iface_part, None)
            };

            if !is_safe_ssh_target(&user_host) || !is_safe_remote_iface(iface) {
                return Err(ActionableCaptureError {
                    what_happened: format!("Rejected unsafe SSH sensor specification: {trimmed}"),
                    why_it_happened: "Host and interface names may only contain safe ASCII characters without shell metacharacters.".into(),
                    what_to_do_next: "Use alphanumeric hostnames/IPs and interface names like 'ssh://pi@192.168.1.50/wlan0@36'.".into(),
                    can_fallback_to_offline: true,
        requires_elevation: false,
                });
            }

            return Ok(RemoteSensorSpec::Ssh {
                user_host,
                port,
                iface: iface.to_owned(),
                channel,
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

fn fallback_now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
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
                    if self.saw_any_byte {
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
    if link == DataLink::IEEE802_11_RADIOTAP {
        Ok(())
    } else {
        Err(ActionableCaptureError {
            what_happened: format!("Remote stream is not 802.11 Radiotap ({link:?})."),
            why_it_happened: "Live RF telemetry requires DLT_IEEE802_11_RADIO (127) headers."
                .into(),
            what_to_do_next:
                "Ensure the remote tcpdump/sensor uses '-y IEEE802_11_RADIO' on a Monitor-mode interface."
                    .into(),
            can_fallback_to_offline: true,
        requires_elevation: false,
        })
    }
}

/// Streams live Radiotap `.pcap` or `.pcapng` bytes from any [`Read`] source into `tx`.
pub fn stream_live_pcap_reader<R: Read>(
    mut reader: R,
    stop_flag: &AtomicBool,
    tx: &Sender<CaptureEvent>,
) -> Result<u64, ActionableCaptureError> {
    let mut magic = [0u8; 4];
    if let Err(e) = reader.read_exact(&mut magic) {
        if stop_flag.load(Ordering::Relaxed) {
            return Ok(0);
        }
        return Err(ActionableCaptureError {
            what_happened: "Remote sensor stream ended before sending a PCAP/PCAPNG header.".into(),
            why_it_happened: e.to_string(),
            what_to_do_next:
                "Verify the remote sensor command outputs uncompressed '-w -' PCAP/PCAPNG data."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    let is_pcapng = magic == [0x0A, 0x0D, 0x0D, 0x0A];
    let chained = BufReader::new(std::io::Cursor::new(magic).chain(reader));
    let mut total = 0u64;

    if is_pcapng {
        let mut ng = match PcapNgReader::new(chained) {
            Ok(r) => r,
            Err(e) => {
                if stop_flag.load(Ordering::Relaxed) {
                    return Ok(0);
                }
                return Err(ActionableCaptureError {
                    what_happened: "Failed to initialize remote PCAPNG stream.".into(),
                    why_it_happened: e.to_string(),
                    what_to_do_next: "Verify the remote sensor outputs valid PCAPNG blocks.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
        };
        let mut interfaces: Vec<wifi_core::PcapNgIfaceMeta> = Vec::new();
        while !stop_flag.load(Ordering::Relaxed) {
            let Some(block_res) = ng.next_block() else {
                break;
            };
            let block = match block_res {
                Ok(b) => b,
                Err(_) if stop_flag.load(Ordering::Relaxed) => break,
                Err(e) => {
                    return Err(ActionableCaptureError {
                        what_happened: "Remote PCAPNG stream interrupted.".into(),
                        why_it_happened: e.to_string(),
                        what_to_do_next: "Check network connectivity and restart Remote Sensor."
                            .into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                }
            };
            match block {
                Block::SectionHeader(_) => {
                    interfaces.clear();
                }
                Block::InterfaceDescription(idb) => {
                    if interfaces.len() >= crate::offline::MAX_PCAPNG_INTERFACES {
                        return Err(ActionableCaptureError {
                            what_happened: format!(
                                "Remote PCAPNG exceeds maximum supported interfaces ({}).",
                                crate::offline::MAX_PCAPNG_INTERFACES
                            ),
                            why_it_happened:
                                "Too many InterfaceDescriptionBlocks in a single PCAPNG section."
                                    .into(),
                            what_to_do_next: "Restart the remote tcpdump/sensor stream.".into(),
                            can_fallback_to_offline: true,
                            requires_elevation: false,
                        });
                    }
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
                        *interfaces.get(epb.interface_id as usize).ok_or_else(|| {
                            ActionableCaptureError {
                                what_happened: format!(
                                    "Remote PCAPNG unknown interface_id {}.",
                                    epb.interface_id
                                ),
                                why_it_happened:
                                    "EnhancedPacketBlock interface_id exceeds declared interfaces."
                                        .into(),
                                what_to_do_next: "Restart the remote tcpdump/sensor stream.".into(),
                                can_fallback_to_offline: true,
                                requires_elevation: false,
                            }
                        })?
                    };
                    validate_radiotap_link(iface.linktype)?;
                    let raw_ticks = epb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                    let ts_us = iface.epb_ts_us(raw_ticks);
                    let ts_us = if ts_us > 0 { ts_us } else { fallback_now_us() };
                    total += 1;
                    if tx
                        .send(CaptureEvent::Packet {
                            ts_us,
                            data: crate::offline::bounded_packet_vec(epb.data.as_ref()),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                Block::SimplePacket(spb) => {
                    let link = interfaces
                        .first()
                        .map(|m| m.linktype)
                        .unwrap_or(DataLink::IEEE802_11_RADIOTAP);
                    validate_radiotap_link(link)?;
                    total += 1;
                    if tx
                        .send(CaptureEvent::Packet {
                            ts_us: fallback_now_us(),
                            data: crate::offline::bounded_packet_vec(spb.data.as_ref()),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                _ => {}
            }
        }
    } else {
        let mut pcap = match PcapReader::new(chained) {
            Ok(r) => r,
            Err(e) => {
                if stop_flag.load(Ordering::Relaxed) {
                    return Ok(0);
                }
                return Err(ActionableCaptureError {
                    what_happened: "Failed to initialize remote PCAP stream.".into(),
                    why_it_happened: e.to_string(),
                    what_to_do_next:
                        "Verify the remote sensor outputs standard libpcap format ('-w -').".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
        };
        validate_radiotap_link(pcap.header().datalink)?;
        while !stop_flag.load(Ordering::Relaxed) {
            let Some(pkt_res) = pcap.next_packet() else {
                break;
            };
            let pkt = match pkt_res {
                Ok(p) => p,
                Err(_) if stop_flag.load(Ordering::Relaxed) => break,
                Err(e) => {
                    return Err(ActionableCaptureError {
                        what_happened: "Remote PCAP stream interrupted.".into(),
                        why_it_happened: e.to_string(),
                        what_to_do_next: "Check sensor connectivity and restart Remote Sensor."
                            .into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    });
                }
            };
            let ts_us = pkt.timestamp.as_micros().min((u64::MAX / 2) as u128) as u64;
            let ts_us = if ts_us > 0 { ts_us } else { fallback_now_us() };
            total += 1;
            if tx
                .send(CaptureEvent::Packet {
                    ts_us,
                    data: crate::offline::bounded_packet_vec(pkt.data.as_ref()),
                })
                .is_err()
            {
                break;
            }
        }
    }

    Ok(total)
}

/// Runs a blocking remote sensor capture (`tcp://`, `ssh://`, or `fifo://`) until `stop_flag` or EOF.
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

    let started = std::time::Instant::now();
    let result = match spec {
        RemoteSensorSpec::Tcp { host_port } => {
            let addrs: Vec<_> = match host_port.to_socket_addrs() {
                Ok(it) => it.collect(),
                Err(e) => {
                    let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                        what_happened: format!(
                            "Could not resolve remote TCP sensor '{host_port}'."
                        ),
                        why_it_happened: e.to_string(),
                        what_to_do_next: "Verify hostname/IP and port, then retry.".into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    }));
                    return;
                }
            };
            if addrs.is_empty() {
                let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                    what_happened: format!("No socket address resolved for '{host_port}'."),
                    why_it_happened: "DNS/address resolution returned zero endpoints.".into(),
                    what_to_do_next: "Use an explicit IPv4/IPv6 address and port.".into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                }));
                return;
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
                let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                    what_happened: format!("Failed to connect to TCP sensor {last_addr}."),
                    why_it_happened: err_msg,
                    what_to_do_next: format!(
                        "Start the remote sender (e.g. 'tcpdump -i wlan0 -U -y IEEE802_11_RADIO -w - | nc -l -p {}') and verify firewall rules.",
                        last_addr.port()
                    ),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                }));
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
            let wrapped = StopAwareReader {
                inner: stream,
                stop_flag: Arc::clone(stop_flag),
            };
            stream_live_pcap_reader(wrapped, stop_flag, tx)
        }
        RemoteSensorSpec::Fifo { path } => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let file = match std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(UNIX_O_NONBLOCK)
                    .open(&path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                            what_happened: format!(
                                "Failed to open FIFO / pipe '{}'.",
                                path.display()
                            ),
                            why_it_happened: e.to_string(),
                            what_to_do_next:
                                "Create the named pipe ('mkfifo /tmp/radair.pcap') and ensure permissions match."
                                    .into(),
                            can_fallback_to_offline: true,
                            requires_elevation: false,
                        }));
                        return;
                    }
                };
                let fifo_reader = NonBlockingFifoReader {
                    file,
                    stop_flag: Arc::clone(stop_flag),
                    saw_any_byte: false,
                };
                stream_live_pcap_reader(fifo_reader, stop_flag, tx)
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
        } => {
            let tune_cmd = match channel {
                Some(ch) if ch >= 5955 => {
                    format!("iw dev {iface} set freq {ch} 2>/dev/null || true; ")
                }
                Some(ch) => format!("iw dev {iface} set channel {ch} 2>/dev/null || true; "),
                None => String::new(),
            };
            let remote_cmd = format!(
                "cleanup() {{ if [ -n \"${{PID:-}}\" ]; then kill \"$PID\" 2>/dev/null || true; fi; iw dev {iface} set type managed 2>/dev/null || true; ip link set {iface} up 2>/dev/null || true; }}; trap cleanup EXIT INT TERM HUP; ip link set {iface} down 2>/dev/null || true; iw dev {iface} set type monitor 2>/dev/null || true; ip link set {iface} up 2>/dev/null || true; {tune_cmd}tcpdump -i {iface} -U -s 65535 -y IEEE802_11_RADIO -w - & PID=$!; wait \"$PID\""
            );
            let mut cmd = Command::new("ssh");
            cmd.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]);
            if let Some(p) = port {
                cmd.args(["-p", &p.to_string()]);
            }
            cmd.arg("--")
                .arg(&user_host)
                .arg(&remote_cmd)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                        what_happened: format!("Failed to launch SSH remote sensor ({user_host})."),
                        why_it_happened: e.to_string(),
                        what_to_do_next:
                            "Verify OpenSSH ('ssh') is installed in PATH with key-based login configured."
                                .into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    }));
                    return;
                }
            };

            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(Some(child)));
            let done = Arc::new(AtomicBool::new(false));

            let watcher_child = Arc::clone(&child_slot);
            let watcher_stop = Arc::clone(stop_flag);
            let watcher_done = Arc::clone(&done);
            let watcher = std::thread::spawn(move || {
                while !watcher_done.load(Ordering::Relaxed) {
                    if watcher_stop.load(Ordering::Relaxed) {
                        if let Some(ref mut c) =
                            *watcher_child.lock().unwrap_or_else(|e| e.into_inner())
                        {
                            let _ = c.kill();
                        }
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });

            let stderr_handle = stderr.map(|mut s| {
                std::thread::spawn(move || {
                    const MAX_STDERR: usize = 65_536;
                    let mut buf = Vec::new();
                    let _ = s.by_ref().take(MAX_STDERR as u64).read_to_end(&mut buf);
                    let _ = std::io::copy(&mut s, &mut std::io::sink());
                    String::from_utf8_lossy(&buf).into_owned()
                })
            });

            let stream_res = if let Some(out) = stdout {
                stream_live_pcap_reader(out, stop_flag, tx)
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
            if let Some(ref mut c) = *child_slot.lock().unwrap_or_else(|e| e.into_inner()) {
                let _ = c.kill();
                let _ = c.wait();
            }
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
            CaptureEvent::Packet { ts_us, data } => {
                total_packets = total_packets.saturating_add(1);
                if tx.send(CaptureEvent::Packet { ts_us, data }).is_err() {
                    stop_flag.store(true, Ordering::Relaxed);
                    break;
                }
            }
            CaptureEvent::Error(err) => {
                last_err = Some(err);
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
                host_port: "192.168.1.50:5555".into()
            }
        );
        assert_eq!(
            RemoteSensorSpec::parse("ssh://pi@10.0.0.5:2222/wlan0@36").unwrap(),
            RemoteSensorSpec::Ssh {
                user_host: "pi@10.0.0.5".into(),
                port: Some(2222),
                iface: "wlan0".into(),
                channel: Some(36),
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
        assert!(RemoteSensorSpec::parse("http://example.com").is_err());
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
            fallback_now_us()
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
    fn parse_multi_sensor_specs_rejects_empty_without_panic() {
        assert!(parse_multi_sensor_specs("").is_err());
        assert!(parse_multi_sensor_specs("  \n ;  ").is_err());
    }
}
