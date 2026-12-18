// SPDX-License-Identifier: GPL-3.0-or-later
//! Dynamic `libloading`-backed `wpcap.dll` / `libpcap` live 802.11 capture loop.
//!
//! Avoids compile-time dependency on Npcap Developer SDK `.lib` files on Windows
//! while loading `wpcap.dll` dynamically when Npcap Runtime is installed.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
#[cfg(target_os = "linux")]
use std::io::BufReader;
use std::io::{BufWriter, Read, Write};
use std::ptr::null;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crossbeam_channel::Sender;
#[cfg(not(windows))]
use libloading::Library;
#[cfg(windows)]
use libloading::{
    Library,
    os::windows::{
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library as WinLibrary,
    },
};

#[cfg(any(target_os = "linux", test))]
use crate::CaptureProgress;
use crate::{
    ActionableCaptureError, CaptureEvent, CaptureMode, set_adapter_channel,
    set_adapter_monitor_mode,
};

/// Monitor-mode channel bandwidth for wide 802.11n/ac/ax/be captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelWidth {
    Ht20,
    Ht40Plus,
    Ht40Minus,
    Width80,
    Width160,
}

impl ChannelWidth {
    pub(crate) fn default_ht40(ch: u32) -> Self {
        if (ch >= 5955 && (ch - 5955).is_multiple_of(40))
            || ch <= 7
            || matches!(
                ch,
                36 | 44 | 52 | 60 | 100 | 108 | 116 | 124 | 132 | 140 | 149 | 157
            )
        {
            Self::Ht40Plus
        } else {
            Self::Ht40Minus
        }
    }

    pub fn mhz(self) -> u16 {
        match self {
            Self::Ht20 => 20,
            Self::Ht40Plus | Self::Ht40Minus => 40,
            Self::Width80 => 80,
            Self::Width160 => 160,
        }
    }

    pub fn iw_token(self) -> &'static str {
        match self {
            Self::Ht20 => "HT20",
            Self::Ht40Plus => "HT40+",
            Self::Ht40Minus => "HT40-",
            Self::Width80 => "80MHz",
            Self::Width160 => "160MHz",
        }
    }

    pub fn from_token(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "20" | "ht20" | "20mhz" => Some(Self::Ht20),
            "40+" | "ht40+" => Some(Self::Ht40Plus),
            "40-" | "ht40-" => Some(Self::Ht40Minus),
            "80" | "80mhz" | "vht80" => Some(Self::Width80),
            "160" | "160mhz" | "he160" => Some(Self::Width160),
            _ => None,
        }
    }
}

/// Channel control mode during live capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveChannelPlan {
    /// Automatically hops across 2.4 GHz, 5 GHz (+DFS), and 6 GHz PSC channels every 250 ms.
    Hopper,
    /// Hops across 2.4 GHz channels only.
    Hopper24Ghz,
    /// Hops across 5 GHz (UNII-1/2/3 + DFS) channels only.
    Hopper5Ghz,
    /// Hops across 6 GHz Preferred Scanning Channels (PSC, MHz).
    Hopper6Ghz,
    /// Locks capture to a specific IEEE 802.11 channel number (or 6 GHz MHz) at default 20 MHz.
    Fixed(u32),
    /// Locks capture to a specific channel/MHz with explicit wide bandwidth (`40/80/160 MHz`).
    FixedWithWidth(u32, ChannelWidth),
}

impl LiveChannelPlan {
    pub fn is_hopper(self) -> bool {
        matches!(
            self,
            Self::Hopper | Self::Hopper24Ghz | Self::Hopper5Ghz | Self::Hopper6Ghz
        )
    }

    pub fn hopper_channels(self) -> &'static [u32] {
        match self {
            Self::Hopper => &HOP_CHANNELS,
            Self::Hopper24Ghz => &HOP_CHANNELS_24G,
            Self::Hopper5Ghz => &HOP_CHANNELS_5G,
            Self::Hopper6Ghz => &HOP_CHANNELS_6G,
            Self::Fixed(_) | Self::FixedWithWidth(_, _) => &HOP_CHANNELS,
        }
    }

    /// Serializes the channel plan for `--capture-worker` subprocess arguments.
    pub fn to_cli_arg(self) -> String {
        match self {
            LiveChannelPlan::Hopper => "hopper".to_owned(),
            LiveChannelPlan::Hopper24Ghz => "hopper:2.4".to_owned(),
            LiveChannelPlan::Hopper5Ghz => "hopper:5".to_owned(),
            LiveChannelPlan::Hopper6Ghz => "hopper:6".to_owned(),
            LiveChannelPlan::Fixed(ch) => format!("fixed:{ch}"),
            LiveChannelPlan::FixedWithWidth(ch, bw) => format!("fixed:{ch}:{}", bw.iw_token()),
        }
    }

    /// Parses a `--capture-worker` channel plan argument (defaults to [`LiveChannelPlan::Hopper`]).
    pub fn from_cli_arg(arg: &str) -> Self {
        match arg.trim() {
            "hopper:2.4" => return LiveChannelPlan::Hopper24Ghz,
            "hopper:5" => return LiveChannelPlan::Hopper5Ghz,
            "hopper:6" => return LiveChannelPlan::Hopper6Ghz,
            _ => {}
        }
        if let Some(rest) = arg.strip_prefix("fixed:") {
            if let Some((ch_s, bw_s)) = rest.split_once(':')
                && let Ok(ch) = ch_s.parse::<u32>()
                && ch > 0
                && let Some(bw) = ChannelWidth::from_token(bw_s)
            {
                return LiveChannelPlan::FixedWithWidth(ch, bw);
            }
            if let Ok(ch) = rest.parse::<u32>()
                && ch > 0
            {
                return LiveChannelPlan::Fixed(ch);
            }
        }
        LiveChannelPlan::Hopper
    }

    /// Parses user-facing channel/hop CLI flags such as `all`, `2.4g`, `5g`, `6g`, `ch6`, `6`, `36/80`, or `36/80MHz`.
    pub fn parse_user_arg(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "all" | "hopper" => return Ok(LiveChannelPlan::Hopper),
            "2.4" | "2.4g" | "2.4ghz" | "hopper:2.4" => return Ok(LiveChannelPlan::Hopper24Ghz),
            "5g" | "5ghz" | "hopper:5" => return Ok(LiveChannelPlan::Hopper5Ghz),
            "6g" | "6ghz" | "hopper:6" => return Ok(LiveChannelPlan::Hopper6Ghz),
            _ => {}
        }
        let fixed_pair = lower.strip_prefix("fixed:");
        if let Some(rest) = fixed_pair {
            let (ch_s, bw_opt) = match rest.split_once(':') {
                Some((c, b)) => (c, Some(b)),
                None => (rest, None),
            };
            let ch = ch_s
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("Invalid channel number in '{raw}'."))?;
            if ch == 0 {
                return Err(format!("Channel must be > 0 in '{raw}'."));
            }
            if let Some(bw_s) = bw_opt {
                let bw = ChannelWidth::from_token(bw_s)
                    .or_else(|| (bw_s.trim() == "40").then(|| ChannelWidth::default_ht40(ch)))
                    .ok_or_else(|| {
                        format!(
                            "Unsupported width '{bw_s}' in '{raw}'. Expected 20, 40+, 40-, 80, or 160."
                        )
                    })?;
                return Ok(LiveChannelPlan::FixedWithWidth(ch, bw));
            }
            return Ok(LiveChannelPlan::Fixed(ch));
        }
        let ch_spec = lower.strip_prefix("ch").unwrap_or(&lower);
        if let Some((ch_s, bw_s)) = ch_spec.split_once('/') {
            let ch = ch_s
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("Invalid channel number in '{raw}'."))?;
            if ch == 0 {
                return Err(format!("Channel must be > 0 in '{raw}'."));
            }
            let bw = ChannelWidth::from_token(bw_s)
                .or_else(|| (bw_s.trim() == "40").then(|| ChannelWidth::default_ht40(ch)))
                .ok_or_else(|| {
                    format!(
                        "Unsupported width '{bw_s}' in '{raw}'. Expected 20, 40+, 40-, 80, or 160."
                    )
                })?;
            return Ok(LiveChannelPlan::FixedWithWidth(ch, bw));
        }
        if let Ok(ch) = ch_spec.trim().parse::<u32>()
            && ch > 0
        {
            return Ok(LiveChannelPlan::Fixed(ch));
        }
        Err(format!(
            "Invalid channel plan '{raw}'. Expected all|2.4g|5g|6g or N[/WIDTH] (e.g. 6, 36/80)."
        ))
    }
}

const HOP_CHANNELS: [u32; 24] = [
    1, 6, 11, 36, 40, 44, 48, 149, 52, 56, 60, 64, 100, 153, 157, 161, 5975, 6055, 6135, 6215, 2,
    3, 7, 9,
];
const HOP_CHANNELS_24G: [u32; 8] = [1, 6, 11, 2, 3, 7, 9, 13];
const HOP_CHANNELS_5G: [u32; 13] = [36, 40, 44, 48, 52, 56, 60, 64, 100, 149, 153, 157, 161];
const HOP_CHANNELS_6G: [u32; 6] = [5975, 6055, 6135, 6215, 6295, 6375];

const DLT_IEEE802_11_RADIO: c_int = 127;

#[cfg(windows)]
#[repr(C)]
struct PcapTimeval {
    tv_sec: i32,
    tv_usec: i32,
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
#[repr(C)]
struct PcapTimeval {
    tv_sec: std::ffi::c_long,
    tv_usec: std::ffi::c_int,
}

#[cfg(target_os = "netbsd")]
#[repr(C)]
struct PcapTimeval {
    tv_sec: i64,
    tv_usec: std::ffi::c_int,
}

#[cfg(any(
    target_os = "openbsd",
    all(target_os = "freebsd", not(target_arch = "x86"))
))]
#[repr(C)]
struct PcapTimeval {
    tv_sec: i64,
    tv_usec: std::ffi::c_long,
}

#[cfg(any(
    all(unix, target_env = "musl"),
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "32"
    )
))]
#[repr(C)]
struct PcapTimeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[cfg(all(
    not(windows),
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    )),
    not(target_os = "netbsd"),
    not(any(
        target_os = "openbsd",
        all(target_os = "freebsd", not(target_arch = "x86"))
    )),
    not(any(
        all(unix, target_env = "musl"),
        all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "32"
        )
    ))
))]
#[repr(C)]
struct PcapTimeval {
    tv_sec: std::ffi::c_long,
    tv_usec: std::ffi::c_long,
}

#[repr(C)]
struct PcapPkthdr {
    ts: PcapTimeval,
    caplen: u32,
    len: u32,
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "32",
    target_env = "gnu",
    not(target_arch = "x86_64")
))]
#[repr(C)]
struct PcapPkthdrT64 {
    tv_sec: i64,
    tv_usec: i64,
    caplen: u32,
    len: u32,
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "32",
    target_env = "gnu",
    not(target_arch = "x86_64")
))]
type FnPcapOpenOffline = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
type FnPcapCreate = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
type FnPcapSetInt = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnPcapActivate = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnPcapDatalink = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnPcapNextEx =
    unsafe extern "C" fn(*mut c_void, *mut *const PcapPkthdr, *mut *const u8) -> c_int;
type FnPcapClose = unsafe extern "C" fn(*mut c_void);
type FnPcapGetErr = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FnPcapStatusToStr = unsafe extern "C" fn(c_int) -> *const c_char;
type FnPcapBreakloop = unsafe extern "C" fn(*mut c_void);
#[cfg(unix)]
type FnPcapSetNonblock = unsafe extern "C" fn(*mut c_void, c_int, *mut c_char) -> c_int;
#[cfg(unix)]
type FnPcapGetSelectableFd = unsafe extern "C" fn(*mut c_void) -> c_int;

struct DynPcap {
    _lib: Library,
    create: FnPcapCreate,
    set_snaplen: FnPcapSetInt,
    set_promisc: FnPcapSetInt,
    #[cfg(not(target_os = "linux"))]
    set_rfmon: FnPcapSetInt,
    set_timeout: FnPcapSetInt,
    set_immediate_mode: Option<FnPcapSetInt>,
    activate: FnPcapActivate,
    datalink: FnPcapDatalink,
    next_ex: FnPcapNextEx,
    close: FnPcapClose,
    geterr: Option<FnPcapGetErr>,
    statustostr: Option<FnPcapStatusToStr>,
    breakloop: Option<FnPcapBreakloop>,
    #[cfg(unix)]
    set_nonblock: Option<FnPcapSetNonblock>,
    #[cfg(unix)]
    get_selectable_fd: Option<FnPcapGetSelectableFd>,
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "32",
        target_env = "gnu",
        not(target_arch = "x86_64")
    ))]
    use_t64: bool,
}

impl DynPcap {
    fn load() -> Result<Self, ActionableCaptureError> {
        #[cfg(windows)]
        let candidates: Vec<(String, u32)> = {
            let sys32 = crate::win_helpers::windows_system32_dir();
            vec![
                (
                    format!(r"{sys32}\Npcap\wpcap.dll"),
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                ),
                ("wpcap.dll".to_owned(), LOAD_LIBRARY_SEARCH_SYSTEM32),
            ]
        };
        #[cfg(target_os = "linux")]
        let candidates = ["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"];
        #[cfg(not(any(windows, target_os = "linux")))]
        let candidates = ["/usr/lib/libpcap.A.dylib", "libpcap.dylib"];

        let mut loaded = None;
        let mut last_err = String::new();
        for cand in candidates {
            #[cfg(windows)]
            // SAFETY: Loads wpcap.dll from System32/Npcap or System32 using explicit safe search flags.
            let res = unsafe { WinLibrary::load_with_flags(&cand.0, cand.1).map(Library::from) };
            #[cfg(not(windows))]
            // SAFETY: Loads system libpcap shared library using standard OS loader resolution.
            let res = unsafe { Library::new(cand) };
            match res {
                Ok(l) => {
                    loaded = Some(l);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }

        #[cfg(windows)]
        let why_load = format!("Could not load wpcap.dll / Packet.dll on this host: {last_err}");
        #[cfg(not(windows))]
        let why_load = format!("Could not load libpcap on this host: {last_err}");

        let lib = loaded.ok_or_else(|| ActionableCaptureError {
            what_happened: "Live packet capture library (Npcap / libpcap) not found.".into(),
            why_it_happened: why_load,
            what_to_do_next: "On Windows, install Npcap with 'Raw 802.11 traffic' enabled, or open an offline .pcapng trace.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })?;

        // SAFETY: Symbol signatures match the C ABI of libpcap/Npcap; `_lib` keeps the library alive for `Self`.
        unsafe {
            let next_ex = *lib
                .get::<FnPcapNextEx>(b"pcap_next_ex\0")
                .map_err(|e| sym_err(&e))?;
            let close = *lib
                .get::<FnPcapClose>(b"pcap_close\0")
                .map_err(|e| sym_err(&e))?;
            #[cfg(all(
                target_os = "linux",
                target_pointer_width = "32",
                target_env = "gnu",
                not(target_arch = "x86_64")
            ))]
            let use_t64 = {
                let open_offline = lib
                    .get::<FnPcapOpenOffline>(b"pcap_open_offline\0")
                    .ok()
                    .map(|sym| *sym);
                probe_linux32_libpcap_t64(open_offline, next_ex, close)
            };
            Ok(Self {
                create: *lib
                    .get::<FnPcapCreate>(b"pcap_create\0")
                    .map_err(|e| sym_err(&e))?,
                set_snaplen: *lib
                    .get::<FnPcapSetInt>(b"pcap_set_snaplen\0")
                    .map_err(|e| sym_err(&e))?,
                set_promisc: *lib
                    .get::<FnPcapSetInt>(b"pcap_set_promisc\0")
                    .map_err(|e| sym_err(&e))?,
                #[cfg(not(target_os = "linux"))]
                set_rfmon: *lib
                    .get::<FnPcapSetInt>(b"pcap_set_rfmon\0")
                    .map_err(|e| sym_err(&e))?,
                set_timeout: *lib
                    .get::<FnPcapSetInt>(b"pcap_set_timeout\0")
                    .map_err(|e| sym_err(&e))?,
                set_immediate_mode: lib
                    .get::<FnPcapSetInt>(b"pcap_set_immediate_mode\0")
                    .ok()
                    .map(|sym| *sym),
                activate: *lib
                    .get::<FnPcapActivate>(b"pcap_activate\0")
                    .map_err(|e| sym_err(&e))?,
                datalink: *lib
                    .get::<FnPcapDatalink>(b"pcap_datalink\0")
                    .map_err(|e| sym_err(&e))?,
                next_ex,
                close,
                geterr: lib
                    .get::<FnPcapGetErr>(b"pcap_geterr\0")
                    .ok()
                    .map(|sym| *sym),
                statustostr: lib
                    .get::<FnPcapStatusToStr>(b"pcap_statustostr\0")
                    .ok()
                    .map(|sym| *sym),
                breakloop: lib
                    .get::<FnPcapBreakloop>(b"pcap_breakloop\0")
                    .ok()
                    .map(|sym| *sym),
                #[cfg(unix)]
                set_nonblock: lib
                    .get::<FnPcapSetNonblock>(b"pcap_setnonblock\0")
                    .ok()
                    .map(|sym| *sym),
                #[cfg(unix)]
                get_selectable_fd: lib
                    .get::<FnPcapGetSelectableFd>(b"pcap_get_selectable_fd\0")
                    .ok()
                    .map(|sym| *sym),
                #[cfg(all(
                    target_os = "linux",
                    target_pointer_width = "32",
                    target_env = "gnu",
                    not(target_arch = "x86_64")
                ))]
                use_t64,
                _lib: lib,
            })
        }
    }
}

/// Formats libpcap/Npcap diagnostics using `pcap_statustostr` and `pcap_geterr`.
///
/// # Safety
/// `handle` must be either null or an open, unclosed `pcap_t` handle from `pcap.create`.
unsafe fn format_pcap_error(pcap: &DynPcap, handle: *mut c_void, code: c_int) -> String {
    let mut parts = vec![format!("code {code}")];
    if let Some(status_fn) = pcap.statustostr {
        // SAFETY: pcap_statustostr accepts any c_int and returns a static NUL-terminated string or null.
        let ptr = unsafe { status_fn(code) };
        if !ptr.is_null() {
            // SAFETY: `ptr` was verified non-null and points to a static NUL-terminated C string.
            let text = unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .trim()
                .to_owned();
            if !text.is_empty() {
                parts.push(text);
            }
        }
    }
    if !handle.is_null()
        && let Some(geterr_fn) = pcap.geterr
    {
        // SAFETY: Caller guarantees `handle` is an open, unclosed `pcap_t`.
        let ptr = unsafe { geterr_fn(handle) };
        if !ptr.is_null() {
            // SAFETY: `ptr` was verified non-null and points to `handle`'s NUL-terminated error buffer.
            let text = unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .trim()
                .to_owned();
            if !text.is_empty() && !parts.iter().any(|p| p == &text) {
                parts.push(text);
            }
        }
    }
    parts.join(": ")
}

/// Combines an earlier Windows `set_adapter_monitor_mode` failure with a subsequent
/// Npcap `pcap_set_rfmon` / `pcap_activate` / `datalink` failure while preserving
/// `"Administrator"` in `why_it_happened` only when elevation was genuinely implicated.
pub(crate) fn combine_windows_monitor_and_npcap_error(
    win_monitor_err: Option<ActionableCaptureError>,
    npcap_err: ActionableCaptureError,
) -> ActionableCaptureError {
    let Some(os_err) = win_monitor_err else {
        return npcap_err;
    };

    let needs_admin = os_err.requires_elevation || npcap_err.requires_elevation;

    let mut why_it_happened = format!(
        "Windows OS monitor mode failed ({}) and Npcap pcap_set_rfmon fallback failed ({}).",
        os_err.why_it_happened.trim_end_matches('.'),
        npcap_err.why_it_happened.trim_end_matches('.'),
    );
    if needs_admin && !why_it_happened.contains("Administrator") {
        why_it_happened.push_str(" Administrator privileges may be required.");
    }

    let what_to_do_next = if needs_admin {
        format!(
            "Use 'Relaunch as Admin (UAC)' / 'Run as Administrator', and verify Npcap 'Support raw 802.11 traffic' is enabled. {}",
            npcap_err.what_to_do_next
        )
    } else {
        format!("{} {}", npcap_err.what_to_do_next, os_err.what_to_do_next)
    };

    ActionableCaptureError {
        what_happened: format!(
            "Windows Monitor Mode & Npcap fallback failed: {}",
            npcap_err.what_happened
        ),
        why_it_happened,
        what_to_do_next,
        can_fallback_to_offline: os_err.can_fallback_to_offline
            || npcap_err.can_fallback_to_offline,
        requires_elevation: needs_admin,
    }
}

fn sym_err(e: &libloading::Error) -> ActionableCaptureError {
    ActionableCaptureError {
        what_happened: "Missing Npcap/libpcap symbol.".into(),
        why_it_happened: e.to_string(),
        what_to_do_next:
            "Install an up-to-date Npcap/libpcap version or open an offline .pcapng trace.".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    }
}

/// Runs a blocking live capture loop on `npf_device` with the specified [`LiveChannelPlan`]
/// until `stop_flag` turns `true`.
///
/// On Linux, if the process is not running as root, automatically elevates a `--capture-worker`
/// helper via `sudo -n` or PolKit (`pkexec`) so desktop users only authenticate once.
pub fn run_live_capture_loop_with_channel(
    adapter_guid: &str,
    npf_device: &str,
    channel_plan: LiveChannelPlan,
    stop_flag: &Arc<AtomicBool>,
    tx: &Sender<CaptureEvent>,
) {
    #[cfg(target_os = "linux")]
    if !crate::radio_linux::has_capture_privileges()
        || (adapter_guid.starts_with("usb-recover:") && !crate::radio_linux::is_effective_root())
    {
        run_elevated_worker_linux(adapter_guid, npf_device, channel_plan, stop_flag, tx);
        return;
    }

    run_live_capture_loop_direct(adapter_guid, npf_device, channel_plan, stop_flag, tx);
}

fn prepare_live_adapter(
    adapter_guid: &str,
    npf_device: &str,
    stop_flag: &AtomicBool,
) -> Result<Option<(String, String)>, ActionableCaptureError> {
    if stop_flag.load(Ordering::Relaxed) {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    {
        if !crate::radio_linux::is_safe_adapter_ident(adapter_guid)
            || !crate::radio_linux::is_safe_adapter_ident(npf_device)
        {
            return Err(ActionableCaptureError {
                what_happened: "Rejected unsafe adapter identifier.".into(),
                why_it_happened: "Adapter identifier contains disallowed characters.".into(),
                what_to_do_next: "Refresh detected interfaces and select a valid adapter.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        }
        let iface = crate::radio_linux::ensure_usb_driver_ready(adapter_guid)?;
        if stop_flag.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let dev = if npf_device.starts_with("usb-recover:") {
            iface.clone()
        } else {
            npf_device.to_owned()
        };
        Ok(Some((iface, dev)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Some((adapter_guid.to_owned(), npf_device.to_owned())))
    }
}

fn open_activated_radiotap_handle(
    pcap: &DynPcap,
    npf_device: &str,
    win_monitor_err: Option<ActionableCaptureError>,
) -> Result<*mut c_void, ActionableCaptureError> {
    let c_dev = CString::new(npf_device).map_err(|e| {
        combine_windows_monitor_and_npcap_error(
            win_monitor_err.clone(),
            ActionableCaptureError {
                what_happened: "Invalid adapter device name.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Select another wireless adapter.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            },
        )
    })?;

    let mut errbuf = [0u8; 256];
    // SAFETY: `c_dev` is a valid NUL-terminated CString and `errbuf` is a 256-byte writable buffer.
    let handle = unsafe { (pcap.create)(c_dev.as_ptr(), errbuf.as_mut_ptr() as *mut c_char) };
    if handle.is_null() {
        errbuf[255] = 0;
        // SAFETY: `errbuf` is forced NUL-terminated on byte 255 and populated by `pcap_create`.
        let msg = unsafe { CStr::from_ptr(errbuf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned();
        return Err(combine_windows_monitor_and_npcap_error(
            win_monitor_err,
            ActionableCaptureError {
                what_happened: format!("Failed to open Npcap/libpcap device ({npf_device})."),
                why_it_happened: msg,
                what_to_do_next:
                    "Run with Administrator/root privileges and verify the capture service is active."
                        .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            },
        ));
    }

    // SAFETY: `handle` is non-null and open; configuration/activation/datalink calls match libpcap ABI.
    unsafe {
        let _ = (pcap.set_snaplen)(handle, 65535);
        let _ = (pcap.set_promisc)(handle, 1);
        #[cfg(not(target_os = "linux"))]
        {
            let rfmon_rc = (pcap.set_rfmon)(handle, 1);
            if rfmon_rc != 0 {
                let detail = format_pcap_error(pcap, handle, rfmon_rc);
                (pcap.close)(handle);
                #[cfg(windows)]
                let err = combine_windows_monitor_and_npcap_error(
                    win_monitor_err,
                    ActionableCaptureError {
                        what_happened: "Failed to enable Npcap Monitor Mode (pcap_set_rfmon)."
                            .into(),
                        why_it_happened: format!("Npcap pcap_set_rfmon(1) failed ({detail})."),
                        what_to_do_next:
                            "Run with Administrator privileges, verify Npcap 'Support raw 802.11 traffic' is enabled, and confirm adapter Monitor Mode support."
                                .into(),
                        can_fallback_to_offline: true,
                        requires_elevation: false,
                    },
                );
                #[cfg(not(windows))]
                let err = ActionableCaptureError {
                    what_happened: format!(
                        "Failed to enable macOS Monitor Mode (pcap_set_rfmon on {npf_device})."
                    ),
                    why_it_happened: format!("libpcap pcap_set_rfmon(1) failed ({detail})."),
                    what_to_do_next:
                        "Install ChmodBPF or launch with sudo so /dev/bpf* is readable, or connect a Remote Sensor ('ssh://' / 'tcp://')."
                            .into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                };
                return Err(err);
            }
        }
        let _ = (pcap.set_timeout)(handle, 50);
        if let Some(set_imm) = pcap.set_immediate_mode {
            let _ = set_imm(handle, 1);
        }
        let act = (pcap.activate)(handle);
        if act < 0 {
            let detail = format_pcap_error(pcap, handle, act);
            (pcap.close)(handle);
            return Err(combine_windows_monitor_and_npcap_error(
                win_monitor_err,
                ActionableCaptureError {
                    what_happened: "Failed to activate live capture (pcap_activate error).".into(),
                    why_it_happened: format!("libpcap/Npcap pcap_activate failed ({detail})."),
                    what_to_do_next:
                        "Run with Administrator/root privileges and verify your adapter supports Monitor Mode."
                            .into(),
                    can_fallback_to_offline: true,
                    requires_elevation: act == -8,
                },
            ));
        }

        let dlt = (pcap.datalink)(handle);
        if dlt != DLT_IEEE802_11_RADIO {
            (pcap.close)(handle);
            return Err(combine_windows_monitor_and_npcap_error(
                win_monitor_err,
                ActionableCaptureError {
                    what_happened: "Adapter did not provide Radiotap (DLT 127) raw 802.11 frames."
                        .into(),
                    why_it_happened: format!(
                        "Received datalink DLT={dlt}. The driver may be translating Monitor Mode frames to Ethernet."
                    ),
                    what_to_do_next:
                        "Enable 'Support raw 802.11 traffic' in Npcap on Windows, or use a Monitor-capable USB adapter on Linux."
                            .into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                },
            ));
        }
    }

    Ok(handle)
}

fn resolve_effective_hopper_channels(
    adapter_guid: &str,
    channel_plan: LiveChannelPlan,
) -> Result<Vec<u32>, ActionableCaptureError> {
    if !channel_plan.is_hopper() {
        return Ok(Vec::new());
    }
    let base = channel_plan.hopper_channels();
    #[cfg(target_os = "linux")]
    {
        if let Some(supported) = crate::radio_linux::query_supported_channels(adapter_guid) {
            let filtered = crate::radio_linux::filter_hopper_channels(base, &supported);
            if filtered.is_empty() {
                return Err(ActionableCaptureError {
                    what_happened: format!(
                        "Adapter {adapter_guid} does not support any channels in the selected band plan."
                    ),
                    why_it_happened:
                        "None of the requested channels are enabled in this hardware wiphy capability list ('iw phy info')."
                            .into(),
                    what_to_do_next:
                        "Select a band supported by your adapter (e.g. 2.4 GHz or 5 GHz for dual-band hardware like MT7612U)."
                            .into(),
                    can_fallback_to_offline: true,
                    requires_elevation: false,
                });
            }
            return Ok(filtered);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = adapter_guid;
        let filtered: Vec<u32> = base.iter().copied().filter(|&ch| ch <= 255).collect();
        if filtered.is_empty() {
            return Err(ActionableCaptureError {
                what_happened:
                    "Selected channel plan has no channels supported on this platform.".into(),
                why_it_happened:
                    "6 GHz MHz channel tuning (frequencies > 255) is only supported on Linux nl80211/iw."
                        .into(),
                what_to_do_next:
                    "Select 'Hop All', '2.4 GHz', or '5 GHz', or connect a Remote Linux Sensor ('ssh://' / 'tcp://')."
                        .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        }
        Ok(filtered)
    }
    #[cfg(target_os = "linux")]
    Ok(base.to_vec())
}

fn should_fallback_on_channel_tune_error(is_windows: bool, err: &ActionableCaptureError) -> bool {
    is_windows
        && (err.why_it_happened.contains("error code 50")
            || err.why_it_happened.contains("ERROR_NOT_SUPPORTED"))
}

fn should_suppress_error_50_switch(
    is_windows: bool,
    res: &Result<(), ActionableCaptureError>,
) -> bool {
    res.as_ref()
        .err()
        .is_some_and(|e| should_fallback_on_channel_tune_error(is_windows, e))
}

fn apply_initial_channel_plan(
    adapter_guid: &str,
    channel_plan: LiveChannelPlan,
    initial_hop_channel: Option<u32>,
    fail_on_fixed_err: bool,
    retry_once_on_windows: bool,
    passive_fallback_ok: bool,
    tx: Option<&Sender<CaptureEvent>>,
) -> Result<(), ActionableCaptureError> {
    let (target_ch, width) = match channel_plan {
        LiveChannelPlan::Fixed(ch) => (ch, None),
        LiveChannelPlan::FixedWithWidth(ch, bw) => (ch, Some(bw)),
        other => (
            initial_hop_channel.unwrap_or_else(|| other.hopper_channels()[0]),
            None,
        ),
    };
    #[cfg(target_os = "linux")]
    let (res, width_mhz) = {
        let result = crate::radio_linux::tune_channel(
            adapter_guid,
            target_ch,
            width.map(ChannelWidth::iw_token),
        );
        let width_mhz = if matches!(result, Ok(false)) {
            20
        } else {
            width.map_or(20, ChannelWidth::mhz)
        };
        (result.map(|_| ()), width_mhz)
    };
    #[cfg(target_os = "linux")]
    let _ = retry_once_on_windows;
    #[cfg(not(target_os = "linux"))]
    let (res, width_mhz) = {
        let mut res = crate::set_adapter_channel_with_width(adapter_guid, target_ch, width);
        if retry_once_on_windows
            && cfg!(windows)
            && res.is_err()
            && !should_suppress_error_50_switch(true, &res)
        {
            std::thread::sleep(Duration::from_millis(50));
            res = crate::set_adapter_channel_with_width(adapter_guid, target_ch, width);
        }
        (res, 0)
    };
    if !should_suppress_error_50_switch(cfg!(windows), &res)
        && let Some(sender) = tx
    {
        let _ = sender.send(CaptureEvent::ChannelSwitch {
            ts_us: crate::now_us(),
            channel: target_ch,
            width_mhz,
            ok: res.is_ok(),
        });
    }
    if !channel_plan.is_hopper() && fail_on_fixed_err {
        match res {
            Ok(()) => Ok(()),
            Err(ref err) if should_fallback_on_channel_tune_error(cfg!(windows), err) => {
                let msg = format!(
                    "Channel {target_ch} lock not supported by adapter driver (ERROR_NOT_SUPPORTED / 50); continuing passive capture on current channel."
                );
                eprintln!("[radair capture] Warning: {msg}");
                if let Some(sender) = tx {
                    let _ = sender.send(CaptureEvent::Notice(msg));
                }
                Ok(())
            }
            Err(ref err) if passive_fallback_ok && cfg!(windows) => {
                let msg = format!(
                    "Could not lock channel {target_ch} ({}); continuing passive capture on current channel.",
                    err.why_it_happened
                );
                eprintln!("[radair capture] Warning: {msg}");
                if let Some(sender) = tx {
                    let _ = sender.send(CaptureEvent::Notice(msg));
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    } else {
        Ok(())
    }
}

fn spawn_channel_hopper(
    adapter_guid: &str,
    channels: Vec<u32>,
    stop_flag: Arc<AtomicBool>,
    tx: Sender<CaptureEvent>,
) -> std::thread::JoinHandle<()> {
    let guid_hop = adapter_guid.to_owned();
    std::thread::spawn(move || {
        if channels.is_empty() {
            return;
        }
        let mut hop_idx = 0usize;
        let mut consecutive_failures = 0usize;
        let mut any_succeeded = false;
        let mut dwell = true;
        let mut skipped_error_50 = vec![false; channels.len()];
        let mut skipped_count = 0usize;

        while !stop_flag.load(Ordering::Relaxed) {
            if dwell {
                std::thread::sleep(Duration::from_millis(250));
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
            }

            let mut found_next = false;
            for _ in 0..channels.len() {
                hop_idx = (hop_idx + 1) % channels.len();
                if !skipped_error_50[hop_idx] {
                    found_next = true;
                    break;
                }
            }
            if !found_next {
                break;
            }

            let ch = channels[hop_idx];
            match set_adapter_channel(&guid_hop, ch) {
                Ok(()) => {
                    consecutive_failures = 0;
                    any_succeeded = true;
                    dwell = true;
                    let _ = tx.send(CaptureEvent::ChannelSwitch {
                        ts_us: crate::now_us(),
                        channel: ch,
                        width_mhz: if cfg!(target_os = "linux") { 20 } else { 0 },
                        ok: true,
                    });
                }
                Err(err) => {
                    if should_fallback_on_channel_tune_error(cfg!(windows), &err) {
                        if !skipped_error_50[hop_idx] {
                            skipped_error_50[hop_idx] = true;
                            skipped_count += 1;
                        }
                        if skipped_count >= channels.len() {
                            let msg = "Driver rejected channel hopping across all channels (ERROR_NOT_SUPPORTED / 50); continuing passive capture on current channel.".to_owned();
                            eprintln!("[radair capture] Warning: {msg}");
                            let _ = tx.send(CaptureEvent::Notice(msg));
                            break;
                        }
                        dwell = false;
                        continue;
                    }
                    consecutive_failures += 1;
                    let _ = tx.send(CaptureEvent::ChannelSwitch {
                        ts_us: crate::now_us(),
                        channel: ch,
                        width_mhz: 0,
                        ok: false,
                    });
                    if !any_succeeded && consecutive_failures >= channels.len() * 2 {
                        let _ = tx.send(CaptureEvent::Notice(
                            "Channel hopping paused after repeated tuning errors; continuing passive capture on current channel."
                                .into(),
                        ));
                        break;
                    }
                    dwell = consecutive_failures.is_multiple_of(channels.len());
                }
            }
        }
    })
}

#[cfg(unix)]
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[cfg(all(unix, target_os = "linux"))]
type PollNfdsT = std::ffi::c_ulong;
#[cfg(all(unix, not(target_os = "linux")))]
type PollNfdsT = std::ffi::c_uint;

#[cfg(unix)]
unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: PollNfdsT, timeout: c_int) -> c_int;
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "32",
    target_env = "gnu",
    not(target_arch = "x86_64")
))]
/// Probes once whether the loaded 32-bit Linux libpcap uses 64-bit `time_t` in `pcap_pkthdr`
/// by reading only the first 16 in-bounds bytes of a 1-packet offline PCAP header.
unsafe fn probe_linux32_libpcap_t64(
    open_offline: Option<FnPcapOpenOffline>,
    next_ex: FnPcapNextEx,
    close: FnPcapClose,
) -> bool {
    let Some(open_fn) = open_offline else {
        return false;
    };
    const PROBE_PCAP: [u8; 44] = [
        0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xFF, 0xFF, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD,
    ];
    let probe_path = std::env::temp_dir().join(format!(
        "radair_pcap_abi_{}_{}.pcap",
        std::process::id(),
        crate::now_us()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    let Ok(mut f) = opts.open(&probe_path) else {
        return false;
    };
    use std::io::Write;
    let wrote = f.write_all(&PROBE_PCAP).is_ok() && f.flush().is_ok();
    drop(f);
    let mut detected_t64 = false;
    if wrote && let Ok(c_path) = CString::new(probe_path.to_string_lossy().as_bytes()) {
        let mut errbuf = [0 as c_char; 256];
        // SAFETY: `c_path` and `errbuf` are valid NUL-terminated/mutable C buffers.
        let handle = unsafe { open_fn(c_path.as_ptr(), errbuf.as_mut_ptr()) };
        if !handle.is_null() {
            let mut hdr_ptr: *const PcapPkthdr = null();
            let mut data_ptr: *const u8 = null();
            // SAFETY: `handle` is open; on `rc == 1`, `hdr_ptr` has at least 16 valid bytes.
            let rc = unsafe { next_ex(handle, &mut hdr_ptr, &mut data_ptr) };
            if rc == 1 && !hdr_ptr.is_null() {
                // SAFETY: Reading the first 16 bytes is valid for both 16B and 24B `pcap_pkthdr` layouts.
                let first16 = unsafe { std::ptr::read_unaligned(hdr_ptr.cast::<[u8; 16]>()) };
                let sec64 = i64::from_ne_bytes(first16[0..8].try_into().unwrap_or([0; 8]));
                let usec64 = i64::from_ne_bytes(first16[8..16].try_into().unwrap_or([0; 8]));
                detected_t64 = sec64 == 1 && usec64 == 2;
            }
            // SAFETY: `handle` was opened by `pcap_open_offline`.
            unsafe { close(handle) };
        }
    }
    let _ = std::fs::remove_file(&probe_path);
    detected_t64
}

/// # Safety
/// `hdr_ptr` and `data_ptr` must be valid pointers produced by `pcap_next_ex` with `rc == 1`.
#[cfg(test)]
unsafe fn extract_pcap_packet(
    hdr_ptr: *const PcapPkthdr,
    data_ptr: *const u8,
) -> Option<(u64, Vec<u8>, u32)> {
    // SAFETY: Caller guarantees `hdr_ptr` points to `PcapPkthdr` and `data_ptr` has `caplen` bytes.
    unsafe { extract_pcap_packet_with_abi(hdr_ptr, data_ptr, false) }
}

/// # Safety
/// `hdr_ptr` and `data_ptr` must be valid pointers produced by `pcap_next_ex` with `rc == 1`,
/// and `use_t64` must match the loaded libpcap's `pcap_pkthdr` ABI.
unsafe fn extract_pcap_packet_with_abi(
    hdr_ptr: *const PcapPkthdr,
    data_ptr: *const u8,
    use_t64: bool,
) -> Option<(u64, Vec<u8>, u32)> {
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "32",
        target_env = "gnu",
        not(target_arch = "x86_64")
    ))]
    if use_t64 {
        let raw_ptr = hdr_ptr.cast::<PcapPkthdrT64>();
        if (raw_ptr as usize).is_multiple_of(std::mem::align_of::<PcapPkthdrT64>()) {
            // SAFETY: `use_t64` was verified at load time and `raw_ptr` alignment was checked.
            let t64 = unsafe { &*raw_ptr };
            if t64.tv_sec >= 0
                && (0..1_000_000).contains(&t64.tv_usec)
                && t64.caplen > 0
                && t64.caplen <= t64.len
                && t64.caplen <= 65_535
            {
                let us = (t64.tv_sec as u64)
                    .saturating_mul(1_000_000)
                    .saturating_add(t64.tv_usec as u64);
                // SAFETY: `caplen` passed t64 bounds validation (`1..=65_535`, `<= len`).
                let bytes =
                    unsafe { std::slice::from_raw_parts(data_ptr, t64.caplen as usize) }.to_vec();
                return Some((us, bytes, t64.len));
            }
        }
        return None;
    }

    let _ = use_t64;
    if (hdr_ptr as usize).is_multiple_of(std::mem::align_of::<PcapPkthdr>()) {
        // SAFETY: `hdr_ptr` alignment was verified and libpcap guarantees valid `PcapPkthdr` when `rc == 1`.
        let hdr = unsafe { &*hdr_ptr };
        #[allow(clippy::useless_conversion)]
        let sec = i64::from(hdr.ts.tv_sec);
        #[allow(clippy::useless_conversion)]
        let usec = i64::from(hdr.ts.tv_usec);
        if sec >= 0
            && (0..1_000_000).contains(&usec)
            && hdr.caplen > 0
            && hdr.caplen <= hdr.len
            && hdr.caplen <= 65_535
        {
            let us = (sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add(usec as u64);
            // SAFETY: `caplen` passed bounds validation (`1..=65_535`, `<= len`).
            let bytes =
                unsafe { std::slice::from_raw_parts(data_ptr, hdr.caplen as usize) }.to_vec();
            return Some((us, bytes, hdr.len));
        }
    }

    None
}

fn pump_live_packets(
    pcap: &DynPcap,
    handle: *mut c_void,
    stop_flag: &Arc<AtomicBool>,
    tx: &Sender<CaptureEvent>,
) -> (u64, Option<ActionableCaptureError>) {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    #[cfg(unix)]
    let poll_fd: Option<c_int> = if pcap.set_immediate_mode.is_some()
        && let Some(get_fd) = pcap.get_selectable_fd
    {
        // SAFETY: `handle` is activated and open.
        let fd = unsafe { get_fd(handle) };
        (fd >= 0).then_some(fd)
    } else {
        None
    };
    #[cfg(not(unix))]
    let poll_fd: Option<c_int> = None;

    #[cfg(unix)]
    let nonblocking = poll_fd.is_some()
        && pcap.set_nonblock.is_some_and(|set| {
            let mut errbuf = [0; 256];
            // SAFETY: the active handle and PCAP_ERRBUF_SIZE buffer are valid for this call.
            unsafe { set(handle, 1, errbuf.as_mut_ptr()) == 0 }
        });
    #[cfg(unix)]
    let mut needs_poll = !nonblocking;

    struct ActiveSlot {
        handle_addr: AtomicUsize,
        lock: Mutex<()>,
    }

    let slot = Arc::new(ActiveSlot {
        handle_addr: AtomicUsize::new(handle as usize),
        lock: Mutex::new(()),
    });
    let pump_done = Arc::new(AtomicBool::new(false));
    let breaker_handle = if poll_fd.is_none()
        && let Some(break_fn) = pcap.breakloop
    {
        let stop_b = Arc::clone(stop_flag);
        let done_b = Arc::clone(&pump_done);
        let slot_b = Arc::clone(&slot);
        Some(std::thread::spawn(move || {
            while !done_b.load(Ordering::Relaxed) {
                if stop_b.load(Ordering::Relaxed) {
                    let _g = slot_b.lock.lock().unwrap_or_else(|e| e.into_inner());
                    let addr = slot_b.handle_addr.load(Ordering::SeqCst);
                    if addr != 0 && !done_b.load(Ordering::Relaxed) {
                        // SAFETY: `slot_b.lock` prevents `pcap_close` until `breakloop` returns.
                        unsafe { break_fn(addr as *mut c_void) };
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }))
    } else {
        None
    };

    let mut total = 0u64;
    let mut disconnect_err = None;
    while !stop_flag.load(Ordering::Relaxed) {
        #[cfg(unix)]
        if needs_poll && let Some(fd) = poll_fd {
            let mut pfd = PollFd {
                fd,
                events: 1, // POLLIN
                revents: 0,
            };
            // SAFETY: stack `PollFd` is valid for 1 descriptor with 50ms timeout.
            let ready = unsafe { poll(&mut pfd, 1, 50) };
            if ready == 0 && !nonblocking {
                continue;
            }
            if ready < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
        }

        let mut hdr_ptr: *const PcapPkthdr = null();
        let mut data_ptr: *const u8 = null();
        // SAFETY: `handle` is active and `hdr_ptr`/`data_ptr` are valid stack out-pointers.
        let rc = unsafe { (pcap.next_ex)(handle, &mut hdr_ptr, &mut data_ptr) };
        #[cfg(unix)]
        {
            needs_poll = !nonblocking || rc == 0;
        }
        if rc == 1 && !hdr_ptr.is_null() && !data_ptr.is_null() {
            #[cfg(all(
                target_os = "linux",
                target_pointer_width = "32",
                target_env = "gnu",
                not(target_arch = "x86_64")
            ))]
            let use_t64 = pcap.use_t64;
            #[cfg(not(all(
                target_os = "linux",
                target_pointer_width = "32",
                target_env = "gnu",
                not(target_arch = "x86_64")
            )))]
            let use_t64 = false;
            // SAFETY: `rc == 1` guarantees non-null `hdr_ptr` and `data_ptr` valid until the next pcap call.
            let Some((ts_us, slice, original_len)) =
                (unsafe { extract_pcap_packet_with_abi(hdr_ptr, data_ptr, use_t64) })
            else {
                continue;
            };
            total += 1;
            if tx
                .send(CaptureEvent::Packet {
                    ts_us,
                    data: slice,
                    original_len,
                })
                .is_err()
            {
                stop_flag.store(true, Ordering::Relaxed);
                break;
            }
        } else if rc == -2 {
            // PCAP_ERROR_BREAK triggered via pcap_breakloop or shutdown signal.
            break;
        } else if rc < 0 {
            stop_flag.store(true, Ordering::Relaxed);
            disconnect_err = Some(ActionableCaptureError {
                what_happened: "Live capture stream interrupted (adapter disconnected or driver error)."
                    .into(),
                why_it_happened: format!("pcap_next_ex returned status code {rc}."),
                what_to_do_next:
                    "Verify adapter USB/driver connection and restart Live Capture, or inspect collected packets.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
            break;
        }
    }

    pump_done.store(true, Ordering::Relaxed);
    {
        let _g = slot.lock.lock().unwrap_or_else(|e| e.into_inner());
        slot.handle_addr.store(0, Ordering::SeqCst);
    }
    if let Some(h) = breaker_handle {
        let _ = h.join();
    }
    (total, disconnect_err)
}

struct HopperGuard {
    stop_flag: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl HopperGuard {
    fn stop_and_join(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for HopperGuard {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// Runs the live capture worker directly inside the current process (used when already privileged
/// or inside `--capture-worker`). Never spawns another subprocess.
pub fn run_live_capture_loop_direct(
    adapter_guid: &str,
    npf_device: &str,
    channel_plan: LiveChannelPlan,
    stop_flag: &Arc<AtomicBool>,
    tx: &Sender<CaptureEvent>,
) {
    if stop_flag.load(Ordering::Relaxed) {
        let _ = tx.send(CaptureEvent::Completed {
            total_packets: 0,
            duration_ms: 0,
        });
        return;
    }

    let (effective_guid_owned, effective_dev_owned) =
        match prepare_live_adapter(adapter_guid, npf_device, stop_flag) {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                let _ = tx.send(CaptureEvent::Completed {
                    total_packets: 0,
                    duration_ms: 0,
                });
                return;
            }
            Err(err) => {
                let _ = tx.send(CaptureEvent::Error(err));
                return;
            }
        };

    if stop_flag.load(Ordering::Relaxed) {
        let _ = tx.send(CaptureEvent::Completed {
            total_packets: 0,
            duration_ms: 0,
        });
        return;
    }

    let adapter_guid = effective_guid_owned.as_str();
    let npf_device = effective_dev_owned.as_str();

    let pcap = match DynPcap::load() {
        Ok(p) => p,
        Err(err) => {
            let _ = tx.send(CaptureEvent::Error(err));
            return;
        }
    };

    let effective_hop_channels = match resolve_effective_hopper_channels(adapter_guid, channel_plan)
    {
        Ok(list) => list,
        Err(err) => {
            let _ = tx.send(CaptureEvent::Error(err));
            return;
        }
    };
    let initial_hop_channel = effective_hop_channels.first().copied();

    #[cfg(windows)]
    let (entered_monitor, win_monitor_err): (bool, Option<ActionableCaptureError>) =
        match set_adapter_monitor_mode(adapter_guid, CaptureMode::Monitor) {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };
    #[cfg(not(windows))]
    let (entered_monitor, win_monitor_err): (bool, Option<ActionableCaptureError>) =
        match set_adapter_monitor_mode(adapter_guid, CaptureMode::Monitor) {
            Ok(()) => (true, None),
            Err(err) => {
                let _ = tx.send(CaptureEvent::Error(err));
                return;
            }
        };

    let mut cleanup_guard = MonitorRestoreOnDrop {
        adapter_guid: adapter_guid.to_owned(),
        restore: entered_monitor,
    };

    #[cfg(not(windows))]
    if entered_monitor
        && let Err(err) = apply_initial_channel_plan(
            adapter_guid,
            channel_plan,
            initial_hop_channel,
            cfg!(target_os = "linux"),
            false,
            false,
            Some(tx),
        )
    {
        cleanup_guard.restore_now();
        let _ = tx.send(CaptureEvent::Error(err));
        return;
    }

    let handle = match open_activated_radiotap_handle(&pcap, npf_device, win_monitor_err) {
        Ok(h) => {
            cleanup_guard.restore = true;
            h
        }
        Err(err) => {
            cleanup_guard.restore_now();
            let _ = tx.send(CaptureEvent::Error(err));
            return;
        }
    };
    let mut pcap_guard = PcapHandleGuard {
        pcap: &pcap,
        handle,
    };

    let passive_fallback_ok = cfg!(windows) && !entered_monitor;
    if (cfg!(windows) || !entered_monitor)
        && let Err(err) = apply_initial_channel_plan(
            adapter_guid,
            channel_plan,
            initial_hop_channel,
            true,
            true,
            passive_fallback_ok,
            Some(tx),
        )
    {
        pcap_guard.close_now();
        cleanup_guard.restore_now();
        let _ = tx.send(CaptureEvent::Error(err));
        return;
    }

    let capture_started = Instant::now();
    let mut hopper_guard = HopperGuard {
        stop_flag: Arc::clone(stop_flag),
        handle: (channel_plan.is_hopper() && effective_hop_channels.len() > 1).then(|| {
            spawn_channel_hopper(
                adapter_guid,
                effective_hop_channels,
                Arc::clone(stop_flag),
                tx.clone(),
            )
        }),
    };

    let (total, disconnect_err) = pump_live_packets(&pcap, pcap_guard.handle, stop_flag, tx);

    hopper_guard.stop_and_join();
    pcap_guard.close_now();
    cleanup_guard.restore_now();
    if let Some(err) = disconnect_err {
        let _ = tx.send(CaptureEvent::Error(err));
    } else {
        let _ = tx.send(CaptureEvent::Completed {
            total_packets: total,
            duration_ms: capture_started.elapsed().as_millis() as u64,
        });
    }
}

#[cfg(any(unix, windows))]
static WORKER_SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(any(unix, windows))]
static SIGNAL_WATCHER_INIT: std::sync::Once = std::sync::Once::new();

#[cfg(unix)]
extern "C" fn handle_worker_signal(_sig: c_int) {
    WORKER_SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
}

#[cfg(windows)]
extern "system" fn handle_win_console_ctrl(_ctrl_type: u32) -> i32 {
    WORKER_SIGNAL_STOP.store(true, Ordering::SeqCst);
    1
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

/// Explicitly clears any previously latched OS termination signal before starting a fresh session.
pub fn reset_signal_stop() {
    #[cfg(any(unix, windows))]
    WORKER_SIGNAL_STOP.store(false, Ordering::SeqCst);
}

/// Installs a one-time `SIGINT`/`SIGTERM` (Unix) or Console Ctrl (Windows) watcher that flips
/// `stop_flag` without clearing a signal that arrived before installation.
pub fn install_signal_stop_watcher(
    stop_flag: &Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    #[cfg(any(unix, windows))]
    {
        SIGNAL_WATCHER_INIT.call_once(|| {
            #[cfg(unix)]
            // SAFETY: `handle_worker_signal` is async-signal-safe and only writes an `AtomicBool`.
            unsafe {
                let _ = signal(2, handle_worker_signal); // SIGINT
                let _ = signal(15, handle_worker_signal); // SIGTERM
            }
            #[cfg(windows)]
            // SAFETY: `handle_win_console_ctrl` only writes an `AtomicBool` and returns TRUE (1).
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(handle_win_console_ctrl), 1);
            }
        });
        if WORKER_SIGNAL_STOP.load(Ordering::SeqCst) {
            stop_flag.store(true, Ordering::Relaxed);
            return None;
        }
        let sig_stop = Arc::clone(stop_flag);
        Some(std::thread::spawn(move || {
            while !sig_stop.load(Ordering::Relaxed) {
                if WORKER_SIGNAL_STOP.load(Ordering::Relaxed) {
                    sig_stop.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = stop_flag;
        None
    }
}

/// Returns `true` if a process termination signal (`SIGINT`/`SIGTERM`/Console Ctrl) was observed.
pub fn signal_stop_requested() -> bool {
    #[cfg(any(unix, windows))]
    {
        WORKER_SIGNAL_STOP.load(Ordering::Relaxed)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Entrypoint for `--capture-worker <adapter_guid> <npf_device> <plan>`:
/// streams framed [`CaptureEvent`] messages over `stdout` until `stdin` closes.
pub fn run_privileged_worker_stdio(
    adapter_guid: &str,
    npf_device: &str,
    channel_plan: LiveChannelPlan,
) -> i32 {
    #[cfg(target_os = "linux")]
    if !crate::radio_linux::is_safe_adapter_ident(adapter_guid)
        || !crate::radio_linux::is_safe_adapter_ident(npf_device)
    {
        return 1;
    }

    reset_signal_stop();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sig_handle = install_signal_stop_watcher(&stop_flag);
    let stop_for_stdin = Arc::clone(&stop_flag);
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    stop_for_stdin.store(true, Ordering::Relaxed);
                    break;
                }
                Ok(n) => {
                    if buf[..n].contains(&b'q') || buf[..n].contains(&b'S') {
                        stop_for_stdin.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        }
    });

    let (tx, rx) = crossbeam_channel::bounded::<CaptureEvent>(4_096);
    let guid = adapter_guid.to_owned();
    let dev = npf_device.to_owned();
    let stop_for_cap = Arc::clone(&stop_flag);
    let worker = std::thread::spawn(move || {
        run_live_capture_loop_direct(&guid, &dev, channel_plan, &stop_for_cap, &tx);
    });

    let stdout = std::io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    let mut saw_error = false;
    while let Ok(ev) = rx.recv() {
        if matches!(ev, CaptureEvent::Error(_)) {
            saw_error = true;
        }
        if write_capture_event(&mut writer, &ev).is_err() {
            stop_flag.store(true, Ordering::Relaxed);
            break;
        }
        if writer.flush().is_err() {
            stop_flag.store(true, Ordering::Relaxed);
            break;
        }
    }
    let _ = writer.flush();
    stop_flag.store(true, Ordering::Relaxed);
    // Drop receiver before joining worker so bounded `tx.send()` unblocks if stdout pipe broke.
    drop(rx);
    let _ = worker.join();
    if let Some(h) = sig_handle {
        let _ = h.join();
    }
    if saw_error { 1 } else { 0 }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KillDisposition {
    ReapAndJoin,
    NonBlockingEperm,
    NonBlockingOtherError,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_kill_result(
    kill_result: &std::io::Result<()>,
    child_already_exited: bool,
) -> KillDisposition {
    match kill_result {
        Ok(()) => KillDisposition::ReapAndJoin,
        Err(_) if child_already_exited => KillDisposition::ReapAndJoin,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            KillDisposition::NonBlockingEperm
        }
        Err(_) => KillDisposition::NonBlockingOtherError,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn elevated_stop_timeout_error(
    disposition: KillDisposition,
    stderr_text: &str,
    kill_error: Option<&str>,
) -> ActionableCaptureError {
    let stderr_trimmed = stderr_text.trim();
    match disposition {
        KillDisposition::ReapAndJoin => ActionableCaptureError {
            what_happened: "Live capture worker timed out during stop and was terminated.".into(),
            why_it_happened: if stderr_trimmed.is_empty() {
                "The privileged worker did not finish shutting down within 5s after stop was requested."
                    .into()
            } else {
                stderr_trimmed.to_owned()
            },
            what_to_do_next:
                "Refresh detected adapters to verify your interface returned to Normal mode.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        },
        KillDisposition::NonBlockingEperm => ActionableCaptureError {
            what_happened:
                "Privileged live capture shutdown could not terminate the elevated helper.".into(),
            why_it_happened:
                "OS denied signal permission (EPERM) to terminate the setuid pkexec/sudo process (an authentication dialog or elevated helper may still be open)."
                    .into(),
            what_to_do_next:
                "Cancel any open authentication dialog, wait for the helper to exit, and refresh adapters."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        },
        KillDisposition::NonBlockingOtherError => ActionableCaptureError {
            what_happened:
                "Live capture worker timed out during stop and could not be terminated cleanly."
                    .into(),
            why_it_happened: match (kill_error, stderr_trimmed.is_empty()) {
                (Some(kerr), false) => format!("kill error: {kerr}; {stderr_trimmed}"),
                (Some(kerr), true) => format!("kill error: {kerr}"),
                (None, false) => stderr_trimmed.to_owned(),
                (None, true) => {
                    "The privileged worker did not exit within the 5s shutdown grace period."
                        .into()
                }
            },
            what_to_do_next: "Refresh detected adapters or inspect an offline .pcapng trace.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        },
    }
}

#[cfg(target_os = "linux")]
fn spawn_stop_watcher(
    child_stdin: Option<std::process::ChildStdin>,
    stop_flag: Arc<AtomicBool>,
    stop_done: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut stdin_guard = child_stdin;
        while !stop_done.load(Ordering::Relaxed) {
            if stop_flag.load(Ordering::Relaxed) {
                if let Some(mut s) = stdin_guard.take() {
                    let _ = s.write_all(b"q\n");
                    let _ = s.flush();
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    })
}

#[cfg(target_os = "linux")]
enum ElevatedWaitOutcome {
    FinishedNormally {
        saw_terminal: bool,
        status: Option<std::process::ExitStatus>,
        stderr_text: String,
    },
    TimedOutHandled,
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn wait_or_kill_elevated_child(
    mut child: std::process::Child,
    stop_flag: &AtomicBool,
    stop_done: &AtomicBool,
    stop_watcher: std::thread::JoinHandle<()>,
    stdout_done: &AtomicBool,
    saw_terminal_flag: &AtomicBool,
    stdout_handle: Option<std::thread::JoinHandle<bool>>,
    stderr_handle: Option<std::thread::JoinHandle<String>>,
    tx: &Sender<CaptureEvent>,
    grace: Duration,
) -> ElevatedWaitOutcome {
    let mut stop_deadline: Option<Instant> = None;
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if stop_flag.load(Ordering::Relaxed) || stdout_done.load(Ordering::Relaxed) {
            let deadline = *stop_deadline.get_or_insert_with(|| Instant::now() + grace);
            if Instant::now() >= deadline {
                stop_done.store(true, Ordering::Relaxed);
                let _ = stop_watcher.join();

                let kill_res = child.kill();
                let already_exited = if kill_res.is_err() {
                    matches!(child.try_wait(), Ok(Some(_)))
                } else {
                    false
                };
                let disposition = classify_kill_result(&kill_res, already_exited);
                let kill_err_str = kill_res.as_ref().err().map(ToString::to_string);

                match disposition {
                    KillDisposition::ReapAndJoin => {
                        let _ = child.wait();
                        let saw_terminal_stdout =
                            stdout_handle.and_then(|h| h.join().ok()).unwrap_or(false);
                        let stderr_text = stderr_handle
                            .and_then(|h| h.join().ok())
                            .unwrap_or_default()
                            .trim()
                            .to_owned();
                        if !saw_terminal_stdout && !saw_terminal_flag.load(Ordering::Relaxed) {
                            let _ = tx.send_timeout(
                                CaptureEvent::Error(elevated_stop_timeout_error(
                                    disposition,
                                    &stderr_text,
                                    kill_err_str.as_deref(),
                                )),
                                Duration::from_millis(200),
                            );
                        }
                    }
                    KillDisposition::NonBlockingEperm | KillDisposition::NonBlockingOtherError => {
                        if !saw_terminal_flag.load(Ordering::Relaxed) {
                            let _ = tx.send_timeout(
                                CaptureEvent::Error(elevated_stop_timeout_error(
                                    disposition,
                                    "",
                                    kill_err_str.as_deref(),
                                )),
                                Duration::from_millis(200),
                            );
                        }
                        let _ = std::thread::Builder::new()
                            .name("radair-pkexec-reaper".into())
                            .spawn(move || {
                                let _ = child.wait();
                                if let Some(h) = stdout_handle {
                                    let _ = h.join();
                                }
                                if let Some(h) = stderr_handle {
                                    let _ = h.join();
                                }
                            });
                    }
                }
                return ElevatedWaitOutcome::TimedOutHandled;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let saw_terminal = stdout_handle.and_then(|h| h.join().ok()).unwrap_or(false);
    stop_done.store(true, Ordering::Relaxed);
    let _ = stop_watcher.join();
    let status = child
        .try_wait()
        .ok()
        .flatten()
        .or_else(|| child.wait().ok());
    let stderr_text = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default()
        .trim()
        .to_owned();

    ElevatedWaitOutcome::FinishedNormally {
        saw_terminal,
        status,
        stderr_text,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn sudo_list_grants_nopass_for_exe(list_stdout: &str, exe: &std::path::Path) -> bool {
    const SUDO_TAGS: &[&str] = &[
        "NOPASSWD:",
        "PASSWD:",
        "SETENV:",
        "NOSETENV:",
        "EXEC:",
        "NOEXEC:",
        "LOG_INPUT:",
        "NOLOG_INPUT:",
        "LOG_OUTPUT:",
        "NOLOG_OUTPUT:",
        "MAIL:",
        "NOMAIL:",
        "FOLLOW:",
        "NOFOLLOW:",
    ];
    let exe_str = exe.to_string_lossy();
    let mut granted = false;
    for raw_line in list_stdout.lines() {
        let trimmed = raw_line.trim();
        let Some((runas, after_runas)) = trimmed.split_once(')') else {
            continue;
        };
        let user = runas.split(':').next().unwrap_or("").trim();
        if !matches!(user, "(ALL" | "(root") {
            continue;
        }
        let mut nopass_active = false;
        for mut spec in after_runas.split(',') {
            spec = spec.trim();
            while let Some(tag) = SUDO_TAGS.iter().copied().find(|t| spec.starts_with(t)) {
                if tag == "NOPASSWD:" {
                    nopass_active = true;
                } else if tag == "PASSWD:" {
                    nopass_active = false;
                }
                spec = spec[tag.len()..].trim_start();
            }
            let (negated, cmd_spec) = match spec.strip_prefix('!') {
                Some(rest) => (true, rest.trim_start()),
                None => (false, spec),
            };
            let mut toks = cmd_spec.split_whitespace();
            let cmd_tok = toks.next().unwrap_or("");
            let matches_exe = cmd_tok == "ALL"
                || (cmd_tok == exe_str.as_ref() && {
                    let trailing: Vec<&str> = toks.collect();
                    trailing.is_empty()
                        || trailing == ["*"]
                        || trailing == ["--capture-worker", "*"]
                });
            if matches_exe {
                // sudoers evaluates matching rules in order (last match wins).
                granted = nopass_active && !negated;
            }
        }
    }
    granted
}

#[cfg(target_os = "linux")]
fn can_run_sudo_nopass(sudo_bin: &std::path::Path, exe: &std::path::Path) -> bool {
    use std::process::{Command, Stdio};

    let Ok(out) = Command::new(sudo_bin)
        .args(["-n", "-l"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    out.status.success()
        && sudo_list_grants_nopass_for_exe(&String::from_utf8_lossy(&out.stdout), exe)
}

#[cfg(target_os = "linux")]
fn run_elevated_worker_linux(
    adapter_guid: &str,
    npf_device: &str,
    channel_plan: LiveChannelPlan,
    stop_flag: &Arc<AtomicBool>,
    tx: &Sender<CaptureEvent>,
) {
    use std::process::{Command, Stdio};

    if stop_flag.load(Ordering::Relaxed) {
        return;
    }

    if !crate::radio_linux::is_safe_adapter_ident(adapter_guid)
        || !crate::radio_linux::is_safe_adapter_ident(npf_device)
    {
        let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
            what_happened: "Rejected unsafe adapter identifier before elevation.".into(),
            why_it_happened: "Adapter identifier contains disallowed characters.".into(),
            what_to_do_next: "Refresh detected interfaces and select a valid adapter.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        }));
        return;
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                what_happened: "Application binary path not found.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Launch RadAir with 'sudo -E' or open an offline .pcapng trace."
                    .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            }));
            return;
        }
    };

    let plan_arg = channel_plan.to_cli_arg();
    let sudo_bin = crate::radio_linux::resolve_tool("sudo");
    let pkexec_bin = crate::radio_linux::resolve_tool("pkexec");
    let can_sudo_nopass = sudo_bin
        .as_deref()
        .is_some_and(|bin| can_run_sudo_nopass(bin, &exe));

    let mut cmd = if can_sudo_nopass && let Some(ref s_bin) = sudo_bin {
        let mut c = Command::new(s_bin);
        c.arg("-n").arg(&exe);
        c
    } else if let Some(ref p_bin) = pkexec_bin {
        let mut c = Command::new(p_bin);
        c.arg(&exe);
        c
    } else {
        let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
            what_happened: "Privilege elevation helper (pkexec / sudo) not found in system paths.".into(),
            why_it_happened: "Neither /usr/bin/pkexec nor /usr/bin/sudo is installed.".into(),
            what_to_do_next: "Install PolKit (pkexec), run RadAir with 'sudo -E', or open an offline .pcapng trace.".into(),
            can_fallback_to_offline: true,
            requires_elevation: true,
        }));
        return;
    };

    cmd.args(["--capture-worker", adapter_guid, npf_device, &plan_arg])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                what_happened: "Failed to launch privilege elevation helper (pkexec / sudo)."
                    .into(),
                why_it_happened: e.to_string(),
                what_to_do_next:
                    "Install PolKit (pkexec), run RadAir with 'sudo -E', or open an offline .pcapng trace."
                        .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            }));
            return;
        }
    };

    let child_stdin = child.stdin.take();
    let stop_done = Arc::new(AtomicBool::new(false));
    let stop_watcher =
        spawn_stop_watcher(child_stdin, Arc::clone(stop_flag), Arc::clone(&stop_done));

    let stderr_handle = crate::spawn_bounded_stderr_reader(child.stderr.take());

    let saw_terminal_flag = Arc::new(AtomicBool::new(false));
    let saw_terminal_reader = Arc::clone(&saw_terminal_flag);
    let stdout_done = Arc::new(AtomicBool::new(false));
    let stdout_done_reader = Arc::clone(&stdout_done);
    let tx_stdout = tx.clone();
    let stop_for_stdout = Arc::clone(stop_flag);
    let stdout_handle = child.stdout.take().map(|stdout_pipe| {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout_pipe);
            let mut terminal = false;
            let mut tx_stdout_opt = Some(tx_stdout);
            loop {
                match read_capture_event(&mut reader) {
                    Ok(Some(ev)) => {
                        if matches!(ev, CaptureEvent::Completed { .. } | CaptureEvent::Error(_)) {
                            terminal = true;
                            saw_terminal_reader.store(true, Ordering::Relaxed);
                        }
                        if let Some(ref sender) = tx_stdout_opt
                            && sender.send(ev).is_err()
                        {
                            tx_stdout_opt = None;
                            stop_for_stdout.store(true, Ordering::Relaxed);
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        stop_for_stdout.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            stdout_done_reader.store(true, Ordering::Relaxed);
            terminal
        })
    });

    // Wait while running; once stopped, give worker/MonitorRestore up to 5s to finish cleanly
    // without deadlocking GUI shutdown if a PolKit password dialog is still waiting.
    let outcome = wait_or_kill_elevated_child(
        child,
        stop_flag,
        &stop_done,
        stop_watcher,
        &stdout_done,
        &saw_terminal_flag,
        stdout_handle,
        stderr_handle,
        tx,
        Duration::from_secs(5),
    );

    let ElevatedWaitOutcome::FinishedNormally {
        saw_terminal,
        status,
        stderr_text,
    } = outcome
    else {
        return;
    };

    if !saw_terminal {
        let code = status.and_then(|s| s.code());
        if matches!(code, Some(126) | Some(127)) && !can_sudo_nopass {
            let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                what_happened: "Administrator permission for live capture was not granted.".into(),
                why_it_happened: if stderr_text.is_empty() {
                    format!("PolKit (pkexec) authorization was cancelled or denied (code: {code:?}).")
                } else {
                    stderr_text
                },
                what_to_do_next:
                    "Restart live capture and enter your system password, or open an offline .pcapng trace."
                        .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            }));
        } else {
            let _ = tx.send(CaptureEvent::Error(ActionableCaptureError {
                what_happened: "Privileged live capture worker exited unexpectedly.".into(),
                why_it_happened: if stderr_text.is_empty() {
                    format!("Worker subprocess exit code: {code:?}")
                } else {
                    stderr_text
                },
                what_to_do_next: "Check your adapter connection or open an offline .pcapng trace."
                    .into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            }));
        }
    }
}

#[cfg(any(target_os = "linux", test))]
const MAX_STDIO_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

fn write_len_bytes<W: Write>(w: &mut W, bytes: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&bytes[..len as usize])
}

#[cfg(any(target_os = "linux", test))]
fn read_len_bytes<R: Read>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_STDIO_PAYLOAD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "capture worker frame exceeds size limit",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_opt_str<W: Write>(w: &mut W, s: Option<&str>) -> std::io::Result<()> {
    match s {
        Some(text) => {
            w.write_all(&[1u8])?;
            write_len_bytes(w, text.as_bytes())
        }
        None => w.write_all(&[0u8]),
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_opt_str<R: Read>(r: &mut R) -> std::io::Result<Option<String>> {
    let mut present = [0u8; 1];
    r.read_exact(&mut present)?;
    match present[0] {
        0 => Ok(None),
        1 => Ok(Some(
            String::from_utf8_lossy(&read_len_bytes(r)?).into_owned(),
        )),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid option tag in capture event: {other}"),
        )),
    }
}

pub(crate) fn write_capture_event<W: Write>(w: &mut W, ev: &CaptureEvent) -> std::io::Result<()> {
    match ev {
        CaptureEvent::Packet {
            ts_us,
            data,
            original_len,
        } => {
            let truncated = *original_len != data.len() as u32;
            w.write_all(&[if truncated { 8 } else { 1 }])?;
            w.write_all(&ts_us.to_le_bytes())?;
            if truncated {
                w.write_all(&original_len.to_le_bytes())?;
            }
            write_len_bytes(w, data)
        }
        CaptureEvent::Completed {
            total_packets,
            duration_ms,
        } => {
            w.write_all(&[2u8])?;
            w.write_all(&total_packets.to_le_bytes())?;
            w.write_all(&duration_ms.to_le_bytes())
        }
        CaptureEvent::Error(err) => {
            let flags =
                u8::from(err.can_fallback_to_offline) | (u8::from(err.requires_elevation) << 1);
            w.write_all(&[3u8, flags])?;
            write_len_bytes(w, err.what_happened.as_bytes())?;
            write_len_bytes(w, err.why_it_happened.as_bytes())?;
            write_len_bytes(w, err.what_to_do_next.as_bytes())
        }
        CaptureEvent::Progress(p) => {
            w.write_all(&[4u8])?;
            w.write_all(&p.bytes_read.to_le_bytes())?;
            w.write_all(&p.total_bytes.to_le_bytes())?;
            w.write_all(&p.packets_read.to_le_bytes())
        }
        CaptureEvent::ChannelSwitch {
            ts_us,
            channel,
            width_mhz,
            ok,
        } => {
            w.write_all(&[5u8])?;
            w.write_all(&ts_us.to_le_bytes())?;
            w.write_all(&channel.to_le_bytes())?;
            w.write_all(&width_mhz.to_le_bytes())?;
            w.write_all(&[u8::from(*ok)])
        }
        CaptureEvent::FileMetadata(meta) => {
            w.write_all(&[6u8])?;
            w.write_all(&meta.file_bytes.to_le_bytes())?;
            write_len_bytes(w, meta.file_sha256.as_bytes())?;
            write_opt_str(w, meta.shb_hardware.as_deref())?;
            write_opt_str(w, meta.shb_os.as_deref())?;
            write_opt_str(w, meta.shb_userappl.as_deref())?;
            write_opt_str(w, meta.if_name.as_deref())?;
            write_opt_str(w, meta.if_description.as_deref())
        }
        CaptureEvent::Notice(msg) => {
            w.write_all(&[7u8])?;
            write_len_bytes(w, msg.as_bytes())
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_capture_event<R: Read>(r: &mut R) -> std::io::Result<Option<CaptureEvent>> {
    let mut tag = [0u8; 1];
    match r.read_exact(&mut tag) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    match tag[0] {
        1 | 8 => {
            let mut ts_buf = [0u8; 8];
            r.read_exact(&mut ts_buf)?;
            let original_len = if tag[0] == 8 {
                let mut len = [0u8; 4];
                r.read_exact(&mut len)?;
                Some(u32::from_le_bytes(len))
            } else {
                None
            };
            let data = read_len_bytes(r)?;
            Ok(Some(CaptureEvent::Packet {
                original_len: original_len.unwrap_or(data.len() as u32),
                ts_us: u64::from_le_bytes(ts_buf),
                data,
            }))
        }
        2 => {
            let mut b1 = [0u8; 8];
            let mut b2 = [0u8; 8];
            r.read_exact(&mut b1)?;
            r.read_exact(&mut b2)?;
            Ok(Some(CaptureEvent::Completed {
                total_packets: u64::from_le_bytes(b1),
                duration_ms: u64::from_le_bytes(b2),
            }))
        }
        3 => {
            let mut flag = [0u8; 1];
            r.read_exact(&mut flag)?;
            let what = String::from_utf8_lossy(&read_len_bytes(r)?).into_owned();
            let why = String::from_utf8_lossy(&read_len_bytes(r)?).into_owned();
            let next = String::from_utf8_lossy(&read_len_bytes(r)?).into_owned();
            Ok(Some(CaptureEvent::Error(ActionableCaptureError {
                what_happened: what,
                why_it_happened: why,
                what_to_do_next: next,
                can_fallback_to_offline: (flag[0] & 0x01) != 0,
                requires_elevation: (flag[0] & 0x02) != 0,
            })))
        }
        4 => {
            let mut b1 = [0u8; 8];
            let mut b2 = [0u8; 8];
            let mut b3 = [0u8; 8];
            r.read_exact(&mut b1)?;
            r.read_exact(&mut b2)?;
            r.read_exact(&mut b3)?;
            Ok(Some(CaptureEvent::Progress(CaptureProgress {
                bytes_read: u64::from_le_bytes(b1),
                total_bytes: u64::from_le_bytes(b2),
                packets_read: u64::from_le_bytes(b3),
            })))
        }
        5 => {
            let mut ts = [0u8; 8];
            let mut ch = [0u8; 4];
            let mut bw = [0u8; 2];
            let mut ok = [0u8; 1];
            r.read_exact(&mut ts)?;
            r.read_exact(&mut ch)?;
            r.read_exact(&mut bw)?;
            r.read_exact(&mut ok)?;
            Ok(Some(CaptureEvent::ChannelSwitch {
                ts_us: u64::from_le_bytes(ts),
                channel: u32::from_le_bytes(ch),
                width_mhz: u16::from_le_bytes(bw),
                ok: ok[0] != 0,
            }))
        }
        6 => {
            let mut bytes_buf = [0u8; 8];
            r.read_exact(&mut bytes_buf)?;
            let sha = String::from_utf8_lossy(&read_len_bytes(r)?).into_owned();
            let shb_hardware = read_opt_str(r)?;
            let shb_os = read_opt_str(r)?;
            let shb_userappl = read_opt_str(r)?;
            let if_name = read_opt_str(r)?;
            let if_description = read_opt_str(r)?;
            Ok(Some(CaptureEvent::FileMetadata(
                crate::CaptureFileMetadata {
                    file_bytes: u64::from_le_bytes(bytes_buf),
                    file_sha256: sha,
                    shb_hardware,
                    shb_os,
                    shb_userappl,
                    if_name,
                    if_description,
                },
            )))
        }
        7 => {
            let msg = String::from_utf8_lossy(&read_len_bytes(r)?).into_owned();
            Ok(Some(CaptureEvent::Notice(msg)))
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown capture worker event tag: {other}"),
        )),
    }
}

struct PcapHandleGuard<'a> {
    pcap: &'a DynPcap,
    handle: *mut c_void,
}

impl PcapHandleGuard<'_> {
    fn close_now(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `handle` is open and non-null, and cleared to null to guarantee single close.
            unsafe {
                (self.pcap.close)(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

impl Drop for PcapHandleGuard<'_> {
    fn drop(&mut self) {
        self.close_now();
    }
}

struct MonitorRestoreOnDrop {
    adapter_guid: String,
    restore: bool,
}

impl MonitorRestoreOnDrop {
    fn restore_now(&mut self) {
        if self.restore {
            let _ = set_adapter_monitor_mode(&self.adapter_guid, CaptureMode::Normal);
            self.restore = false;
        }
    }
}

impl Drop for MonitorRestoreOnDrop {
    fn drop(&mut self) {
        self.restore_now();
    }
}

#[cfg(test)]
#[path = "live_tests.rs"]
mod tests;
