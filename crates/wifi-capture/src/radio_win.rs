// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows Native Wi-Fi (`wlanapi.dll`) interface enumeration, Monitor Mode & channel control.
//!
//! Calls `wlanapi.dll` directly via `libloading` using exact Windows Native Wifi / `windot11.h`
//! constants (`WlanOpenHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`, `WlanSetInterface`)
//! without shelling out to `WlanHelper.exe`.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;

use libloading::{
    Library,
    os::windows::{LOAD_LIBRARY_SEARCH_SYSTEM32, Library as WinLibrary},
};

use crate::{ActionableCaptureError, CaptureMode, WirelessAdapter};

const WLAN_CLIENT_VERSION_VISTA: u32 = 2;
const WLAN_INTF_OPCODE_CHANNEL_NUMBER: u32 = 8;
const WLAN_INTF_OPCODE_CURRENT_OPERATION_MODE: u32 = 12;

const DOT11_OPERATION_MODE_EXTENSIBLE_STATION: u32 = 0x0000_0004;
const DOT11_OPERATION_MODE_NETWORK_MONITOR: u32 = 0x8000_0000;

const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NOT_SUPPORTED: u32 = 50;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

impl Guid {
    fn format_braced(&self) -> String {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }
}

#[repr(C)]
struct WlanInterfaceInfo {
    interface_guid: Guid,
    interface_description: [u16; 256],
    is_state: u32,
}

#[repr(C)]
struct WlanInterfaceInfoListHeader {
    dw_number_of_items: u32,
    dw_index: u32,
}

type FnWlanOpenHandle = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut isize) -> u32;
type FnWlanCloseHandle = unsafe extern "system" fn(isize, *mut c_void) -> u32;
type FnWlanEnumInterfaces = unsafe extern "system" fn(isize, *mut c_void, *mut *mut c_void) -> u32;
type FnWlanFreeMemory = unsafe extern "system" fn(*mut c_void);
type FnWlanQueryInterface = unsafe extern "system" fn(
    isize,
    *const Guid,
    u32,
    *mut c_void,
    *mut u32,
    *mut *mut c_void,
    *mut u32,
) -> u32;
type FnWlanSetInterface =
    unsafe extern "system" fn(isize, *const Guid, u32, u32, *const c_void, *mut c_void) -> u32;

struct WlanApi {
    _lib: Library,
    open_handle: FnWlanOpenHandle,
    close_handle: FnWlanCloseHandle,
    enum_interfaces: FnWlanEnumInterfaces,
    free_memory: FnWlanFreeMemory,
    query_interface: FnWlanQueryInterface,
    set_interface: FnWlanSetInterface,
}

impl WlanApi {
    fn load() -> Result<Self, ActionableCaptureError> {
        // SAFETY: Loads system wlanapi.dll strictly from System32 using LOAD_LIBRARY_SEARCH_SYSTEM32.
        let lib = unsafe {
            WinLibrary::load_with_flags("wlanapi.dll", LOAD_LIBRARY_SEARCH_SYSTEM32)
                .map(Library::from)
        }
        .map_err(|e| ActionableCaptureError {
            what_happened: "Failed to load Windows WLAN API (wlanapi.dll).".into(),
            why_it_happened: format!("WLAN AutoConfig service/DLL is unavailable: {e}"),
            what_to_do_next: "Verify that the Windows 'WLAN AutoConfig' service is running or open an offline .pcapng trace.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })?;

        // SAFETY: Resolved symbol types match Windows Native Wi-Fi ABI; `_lib` keeps wlanapi.dll loaded for `Self`.
        unsafe {
            let open_handle = *lib
                .get::<FnWlanOpenHandle>(b"WlanOpenHandle\0")
                .map_err(|e| sym_err(&e))?;
            let close_handle = *lib
                .get::<FnWlanCloseHandle>(b"WlanCloseHandle\0")
                .map_err(|e| sym_err(&e))?;
            let enum_interfaces = *lib
                .get::<FnWlanEnumInterfaces>(b"WlanEnumInterfaces\0")
                .map_err(|e| sym_err(&e))?;
            let free_memory = *lib
                .get::<FnWlanFreeMemory>(b"WlanFreeMemory\0")
                .map_err(|e| sym_err(&e))?;
            let query_interface = *lib
                .get::<FnWlanQueryInterface>(b"WlanQueryInterface\0")
                .map_err(|e| sym_err(&e))?;
            let set_interface = *lib
                .get::<FnWlanSetInterface>(b"WlanSetInterface\0")
                .map_err(|e| sym_err(&e))?;
            Ok(Self {
                _lib: lib,
                open_handle,
                close_handle,
                enum_interfaces,
                free_memory,
                query_interface,
                set_interface,
            })
        }
    }
}

fn sym_err(e: &libloading::Error) -> ActionableCaptureError {
    ActionableCaptureError {
        what_happened: "Failed to resolve wlanapi.dll function symbol.".into(),
        why_it_happened: e.to_string(),
        what_to_do_next: "Continue by opening an offline .pcapng trace.".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    }
}

fn decode_utf16_z(buf: &[u16; 256]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_owned()
}

pub fn npcap_dll_present() -> bool {
    let sys32 = crate::win_helpers::windows_system32_dir();
    crate::win_helpers::npcap_dll_present_in_sys32(Path::new(&sys32))
}

/// Attempts an on-demand Windows UAC elevation prompt (`ShellExecuteW("runas")`) for current executable.
pub fn relaunch_as_administrator() -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;

    type FnCoInitializeEx = unsafe extern "system" fn(*mut c_void, u32) -> i32;
    type FnCoUninitialize = unsafe extern "system" fn();
    type FnShellExecuteW = unsafe extern "system" fn(
        isize,
        *const u16,
        *const u16,
        *const u16,
        *const u16,
        i32,
    ) -> isize;

    struct ComAptGuard {
        _lib: Option<Library>,
        uninit: Option<FnCoUninitialize>,
    }
    impl Drop for ComAptGuard {
        fn drop(&mut self) {
            if let Some(co_uninit) = self.uninit {
                // SAFETY: `CoInitializeEx` succeeded with S_OK/S_FALSE on this thread and `_lib` keeps ole32.dll mapped.
                unsafe { co_uninit() };
            }
        }
    }

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
    const S_OK: i32 = 0;
    const S_FALSE: i32 = 1;

    // SAFETY: Loads system ole32.dll strictly from System32 to initialize STA COM for `ShellExecuteW`.
    let ole_lib = unsafe {
        WinLibrary::load_with_flags("ole32.dll", LOAD_LIBRARY_SEARCH_SYSTEM32).map(Library::from)
    }
    .ok();
    let _com_guard = if let Some(lib) = ole_lib {
        // SAFETY: Signatures match Windows `objbase.h` / `combaseapi.h`.
        let co_init = unsafe {
            lib.get::<FnCoInitializeEx>(b"CoInitializeEx\0")
                .ok()
                .map(|s| *s)
        };
        // SAFETY: Signature matches Windows `combaseapi.h`.
        let co_uninit = unsafe {
            lib.get::<FnCoUninitialize>(b"CoUninitialize\0")
                .ok()
                .map(|s| *s)
        };
        let should_uninit = if let Some(init_fn) = co_init {
            // SAFETY: Null reserved pointer and COINIT flags follow `CoInitializeEx` contract.
            let hr = unsafe {
                init_fn(
                    null_mut(),
                    COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
                )
            };
            hr == S_OK || hr == S_FALSE
        } else {
            false
        };
        ComAptGuard {
            _lib: Some(lib),
            uninit: should_uninit.then_some(co_uninit).flatten(),
        }
    } else {
        ComAptGuard {
            _lib: None,
            uninit: None,
        }
    };

    let exe = std::env::current_exe().map_err(|e| format!("Failed to locate RadAir.exe: {e}"))?;
    // SAFETY: Loads system shell32.dll strictly from System32 using LOAD_LIBRARY_SEARCH_SYSTEM32.
    let lib = unsafe {
        WinLibrary::load_with_flags("shell32.dll", LOAD_LIBRARY_SEARCH_SYSTEM32).map(Library::from)
    }
    .map_err(|e| format!("Failed to load shell32.dll: {e}"))?;
    // SAFETY: `ShellExecuteW` signature matches `FnShellExecuteW` in Windows `shellapi.h`.
    let shell_exec = unsafe {
        *lib.get::<FnShellExecuteW>(b"ShellExecuteW\0")
            .map_err(|e| format!("Missing ShellExecuteW symbol: {e}"))?
    };
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let cli_args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().replace('\0', ""))
        .collect();
    let joined_params = crate::win_helpers::join_windows_cli_args(&cli_args);
    let params_w: Option<Vec<u16>> = if joined_params.is_empty() {
        None
    } else {
        Some(joined_params.encode_utf16().chain(Some(0)).collect())
    };
    let dir_w: Option<Vec<u16>> = std::env::current_dir()
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|dir| dir.as_os_str().encode_wide().chain(Some(0)).collect());
    let params_ptr = params_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    let dir_ptr = dir_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    // SAFETY: All wide pointers are NUL-terminated UTF-16 slices (or null) valid for the duration of `ShellExecuteW`.
    let rc = unsafe { shell_exec(0, verb.as_ptr(), file_w.as_ptr(), params_ptr, dir_ptr, 1) };
    if rc > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation request failed or was cancelled (ShellExecuteW code {rc})."
        ))
    }
}

/// Enumerates Windows WLAN interfaces using `WlanOpenHandle` + `WlanEnumInterfaces`.
pub fn enumerate_adapters() -> Vec<WirelessAdapter> {
    let Ok(api) = WlanApi::load() else {
        return Vec::new();
    };

    let mut negotiated = 0u32;
    let mut client: isize = 0;
    // SAFETY: `negotiated` and `client` are valid stack out-pointers for `WlanOpenHandle`.
    let rc = unsafe {
        (api.open_handle)(
            WLAN_CLIENT_VERSION_VISTA,
            null_mut(),
            &mut negotiated,
            &mut client,
        )
    };
    if rc != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut list_ptr: *mut c_void = null_mut();
    // SAFETY: `client` is an open handle from `WlanOpenHandle` and `list_ptr` is a valid out-pointer.
    let enum_rc = unsafe { (api.enum_interfaces)(client, null_mut(), &mut list_ptr) };
    let mut adapters = Vec::new();

    if enum_rc == ERROR_SUCCESS && !list_ptr.is_null() {
        // SAFETY: `list_ptr` points to a valid `WLAN_INTERFACE_INFO_LIST` allocated by `wlanapi.dll`, freed via `WlanFreeMemory`.
        unsafe {
            let header = &*(list_ptr as *const WlanInterfaceInfoListHeader);
            let first_item_ptr = (list_ptr as *const u8).add(8) as *const WlanInterfaceInfo;
            let count = header.dw_number_of_items as usize;
            let has_npcap = npcap_dll_present();

            for idx in 0..count {
                let info = &*first_item_ptr.add(idx);
                let guid_str = info.interface_guid.format_braced();
                let desc = decode_utf16_z(&info.interface_description);

                // Query current operation mode
                let mut mode_val = DOT11_OPERATION_MODE_EXTENSIBLE_STATION;
                let mut data_size = 0u32;
                let mut data_ptr: *mut c_void = null_mut();
                let mut val_type = 0u32;
                if (api.query_interface)(
                    client,
                    &info.interface_guid,
                    WLAN_INTF_OPCODE_CURRENT_OPERATION_MODE,
                    null_mut(),
                    &mut data_size,
                    &mut data_ptr,
                    &mut val_type,
                ) == ERROR_SUCCESS
                    && !data_ptr.is_null()
                {
                    if data_size >= 4 {
                        mode_val = *(data_ptr as *const u32);
                    }
                    (api.free_memory)(data_ptr);
                }

                // Query current channel
                let mut ch_opt = None;
                data_size = 0;
                data_ptr = null_mut();
                if (api.query_interface)(
                    client,
                    &info.interface_guid,
                    WLAN_INTF_OPCODE_CHANNEL_NUMBER,
                    null_mut(),
                    &mut data_size,
                    &mut data_ptr,
                    &mut val_type,
                ) == ERROR_SUCCESS
                    && !data_ptr.is_null()
                {
                    if data_size >= 4 {
                        let ch = *(data_ptr as *const u32);
                        if ch > 0 {
                            ch_opt = Some(ch);
                        }
                    }
                    (api.free_memory)(data_ptr);
                }

                let current_mode = if mode_val == DOT11_OPERATION_MODE_NETWORK_MONITOR {
                    CaptureMode::Monitor
                } else {
                    CaptureMode::Normal
                };

                let status_note = if !has_npcap {
                    "Npcap (wpcap.dll / Packet.dll) not found — install Npcap with Raw 802.11 support for live capture".into()
                } else {
                    "Npcap ready (Experimental Windows Monitor Mode — requires Npcap Raw 802.11 & Admin)"
                        .into()
                };

                adapters.push(WirelessAdapter {
                    id_guid: guid_str.clone(),
                    name: desc.clone(),
                    description: desc,
                    npf_device_name: format!(r"\Device\NPF_{guid_str}"),
                    current_mode,
                    current_channel: ch_opt,
                    monitor_supported: has_npcap,
                    status_note,
                });
            }
            (api.free_memory)(list_ptr);
        }
    }

    // SAFETY: `client` is an open WLAN handle from `WlanOpenHandle`.
    unsafe {
        let _ = (api.close_handle)(client, null_mut());
    }
    adapters
}

fn find_guid(
    api: &WlanApi,
    client: isize,
    adapter_guid: &str,
) -> Result<Guid, ActionableCaptureError> {
    let mut list_ptr: *mut c_void = null_mut();
    // SAFETY: `client` is an open WLAN handle and `list_ptr` is a valid out-pointer.
    let rc = unsafe { (api.enum_interfaces)(client, null_mut(), &mut list_ptr) };
    if rc != ERROR_SUCCESS || list_ptr.is_null() {
        return Err(ActionableCaptureError {
            what_happened: "Failed to enumerate WLAN adapters.".into(),
            why_it_happened: format!("WlanEnumInterfaces Win32 error code: {rc}"),
            what_to_do_next: "Verify that your wireless adapter is connected and enabled.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    let mut matched = None;
    // SAFETY: `list_ptr` points to a valid `WLAN_INTERFACE_INFO_LIST` allocated by `wlanapi.dll`, freed via `WlanFreeMemory`.
    unsafe {
        let header = &*(list_ptr as *const WlanInterfaceInfoListHeader);
        let first_item_ptr = (list_ptr as *const u8).add(8) as *const WlanInterfaceInfo;
        for idx in 0..header.dw_number_of_items as usize {
            let info = &*first_item_ptr.add(idx);
            if info
                .interface_guid
                .format_braced()
                .eq_ignore_ascii_case(adapter_guid)
            {
                matched = Some(info.interface_guid);
                break;
            }
        }
        (api.free_memory)(list_ptr);
    }

    matched.ok_or_else(|| ActionableCaptureError {
        what_happened: format!("Adapter not found: {adapter_guid}"),
        why_it_happened: "The USB Wi-Fi adapter may have been unplugged or renamed.".into(),
        what_to_do_next: "Refresh the adapter list or open a .pcapng trace.".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    })
}

/// Switches the selected Windows Wi-Fi interface between Normal and Monitor modes.
pub fn set_monitor_mode(
    adapter_guid: &str,
    mode: CaptureMode,
) -> Result<(), ActionableCaptureError> {
    let api = WlanApi::load()?;
    let mut negotiated = 0u32;
    let mut client: isize = 0;
    // SAFETY: `negotiated` and `client` are valid stack out-pointers for `WlanOpenHandle`.
    let open_rc = unsafe {
        (api.open_handle)(
            WLAN_CLIENT_VERSION_VISTA,
            null_mut(),
            &mut negotiated,
            &mut client,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return Err(ActionableCaptureError {
            what_happened: "Failed to open WLAN control session.".into(),
            why_it_happened: format!("WlanOpenHandle error code: {open_rc}"),
            what_to_do_next: "Check the WLAN AutoConfig service.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    let guid_res = find_guid(&api, client, adapter_guid);
    let guid = match guid_res {
        Ok(g) => g,
        Err(e) => {
            // SAFETY: `client` is an open WLAN handle from `WlanOpenHandle`.
            unsafe {
                let _ = (api.close_handle)(client, null_mut());
            }
            return Err(e);
        }
    };

    let op_mode: u32 = match mode {
        CaptureMode::Monitor => DOT11_OPERATION_MODE_NETWORK_MONITOR,
        CaptureMode::Normal => DOT11_OPERATION_MODE_EXTENSIBLE_STATION,
    };

    // SAFETY: `client` is open, `&guid` is a valid `Guid`, and `&op_mode` points to a 4-byte `u32`.
    let set_rc = unsafe {
        (api.set_interface)(
            client,
            &guid,
            WLAN_INTF_OPCODE_CURRENT_OPERATION_MODE,
            std::mem::size_of::<u32>() as u32,
            &op_mode as *const u32 as *const c_void,
            null_mut(),
        )
    };
    // SAFETY: `client` is an open WLAN handle from `WlanOpenHandle`.
    unsafe {
        let _ = (api.close_handle)(client, null_mut());
    }

    if set_rc == ERROR_SUCCESS {
        Ok(())
    } else if set_rc == ERROR_ACCESS_DENIED {
        Err(ActionableCaptureError {
            what_happened: format!("Failed to change Monitor Mode ({adapter_guid})."),
            why_it_happened: "Windows NDIS/wlanapi requires Administrator privileges.".into(),
            what_to_do_next:
                "Launch RadAir via 'Run as Administrator' or inspect an offline .pcapng trace."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: true,
        })
    } else {
        Err(ActionableCaptureError {
            what_happened: "Adapter rejected Monitor Mode.".into(),
            why_it_happened: format!(
                "Windows driver returned error code {set_rc} for WlanSetInterface (Native 802.11 NetMon may be unsupported)."
            ),
            what_to_do_next: "Use a Monitor-capable USB adapter (e.g. MediaTek MT7612U on Linux) or open a .pcapng trace.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        })
    }
}

/// Tunes the adapter channel via `wlan_intf_opcode_channel_number` (requires Monitor Mode).
pub fn set_channel(adapter_guid: &str, channel: u32) -> Result<(), ActionableCaptureError> {
    if channel == 0 || channel > 255 {
        return Err(ActionableCaptureError {
            what_happened: format!("Unsupported Windows channel number {channel}."),
            why_it_happened:
                "Windows WlanSetInterface accepts IEEE 802.11 channel numbers (1..=255), not MHz frequencies."
                    .into(),
            what_to_do_next: "Select a valid 2.4 GHz or 5 GHz channel or use 'Ch: Hopper'.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    let api = WlanApi::load()?;
    let mut negotiated = 0u32;
    let mut client: isize = 0;
    // SAFETY: `negotiated` and `client` are valid stack out-pointers for `WlanOpenHandle`.
    let open_rc = unsafe {
        (api.open_handle)(
            WLAN_CLIENT_VERSION_VISTA,
            null_mut(),
            &mut negotiated,
            &mut client,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return Err(ActionableCaptureError {
            what_happened: "Failed to open channel control session.".into(),
            why_it_happened: format!("WlanOpenHandle error code: {open_rc}"),
            what_to_do_next: "Check the WLAN AutoConfig service.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    let guid = match find_guid(&api, client, adapter_guid) {
        Ok(g) => g,
        Err(e) => {
            // SAFETY: `client` is an open WLAN handle from `WlanOpenHandle`.
            unsafe {
                let _ = (api.close_handle)(client, null_mut());
            }
            return Err(e);
        }
    };

    // SAFETY: `client` is open, `&guid` is a valid `Guid`, and `&channel` points to a 4-byte `u32`.
    let set_rc = unsafe {
        (api.set_interface)(
            client,
            &guid,
            WLAN_INTF_OPCODE_CHANNEL_NUMBER,
            std::mem::size_of::<u32>() as u32,
            &channel as *const u32 as *const c_void,
            null_mut(),
        )
    };
    // SAFETY: `client` is an open WLAN handle from `WlanOpenHandle`.
    unsafe {
        let _ = (api.close_handle)(client, null_mut());
    }

    if set_rc == ERROR_SUCCESS {
        Ok(())
    } else {
        let detail = if set_rc == ERROR_ACCESS_DENIED {
            "WlanSetInterface error code 5 (Access Denied or adapter not in Native Monitor Mode)"
                .to_owned()
        } else if set_rc == ERROR_NOT_SUPPORTED {
            "WlanSetInterface error code 50 (ERROR_NOT_SUPPORTED: Windows driver does not support programmatic channel tuning)"
                .to_owned()
        } else {
            format!("WlanSetInterface error code {set_rc}")
        };
        let next_step = if set_rc == ERROR_ACCESS_DENIED {
            "Run RadAir as Administrator, or switch the channel selector to 'Ch: Hopper' if your Windows driver does not support fixed-channel tuning."
        } else {
            "Switch the channel selector to 'Ch: Hopper' for passive capture, or use an adapter/driver that supports Windows Monitor Mode channel tuning."
        };
        Err(ActionableCaptureError {
            what_happened: format!("Failed to set channel {channel}."),
            why_it_happened: detail,
            what_to_do_next: next_step.into(),
            can_fallback_to_offline: true,
            requires_elevation: set_rc == ERROR_ACCESS_DENIED,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_wlan_abi_layouts_and_guid_formatting_match_spec() {
        assert_eq!(std::mem::size_of::<Guid>(), 16);
        assert_eq!(std::mem::size_of::<WlanInterfaceInfo>(), 532);
        assert_eq!(std::mem::size_of::<WlanInterfaceInfoListHeader>(), 8);
        let guid = Guid {
            data1: 0x12345678,
            data2: 0x9ABC,
            data3: 0xDEF0,
            data4: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        };
        assert_eq!(
            guid.format_braced(),
            "{12345678-9ABC-DEF0-1122-334455667788}"
        );
    }

    #[test]
    fn set_channel_rejects_zero_and_6ghz_frequency_values() {
        let dummy = "{00000000-0000-0000-0000-000000000000}";
        let err_zero = set_channel(dummy, 0).expect_err("channel 0 must be rejected");
        assert!(err_zero.why_it_happened.contains("1..=255"));
        let err_mhz = set_channel(dummy, 5975).expect_err("6 GHz MHz value must be rejected");
        assert!(err_mhz.why_it_happened.contains("1..=255"));
    }
}
