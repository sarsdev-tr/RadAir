// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Cursor;

use super::*;

#[test]
fn channel_plan_cli_arg_roundtrips() {
    assert_eq!(LiveChannelPlan::Hopper.to_cli_arg(), "hopper");
    assert_eq!(LiveChannelPlan::Hopper24Ghz.to_cli_arg(), "hopper:2.4");
    assert_eq!(LiveChannelPlan::Hopper5Ghz.to_cli_arg(), "hopper:5");
    assert_eq!(LiveChannelPlan::Hopper6Ghz.to_cli_arg(), "hopper:6");
    assert_eq!(LiveChannelPlan::Fixed(36).to_cli_arg(), "fixed:36");
    assert_eq!(
        LiveChannelPlan::FixedWithWidth(36, ChannelWidth::Width80).to_cli_arg(),
        "fixed:36:80MHz"
    );
    assert_eq!(
        LiveChannelPlan::from_cli_arg("hopper:5"),
        LiveChannelPlan::Hopper5Ghz
    );
    assert_eq!(
        LiveChannelPlan::from_cli_arg("fixed:36:80MHz"),
        LiveChannelPlan::FixedWithWidth(36, ChannelWidth::Width80)
    );
    assert_eq!(
        LiveChannelPlan::from_cli_arg("hopper"),
        LiveChannelPlan::Hopper
    );
    assert_eq!(
        LiveChannelPlan::from_cli_arg("fixed:36"),
        LiveChannelPlan::Fixed(36)
    );
    assert_eq!(
        LiveChannelPlan::from_cli_arg("invalid"),
        LiveChannelPlan::Hopper
    );
}

#[test]
fn stdio_capture_event_framing_roundtrips_all_variants() {
    let events = vec![
        CaptureEvent::Progress(CaptureProgress {
            bytes_read: 1024,
            total_bytes: 4096,
            packets_read: 12,
        }),
        CaptureEvent::Packet {
            ts_us: 1_700_000_000_123_456,
            original_len: 1024,
            data: vec![0x00, 0x00, 0x18, 0x00, 0x80, 0x00, 0xff],
        },
        CaptureEvent::Error(ActionableCaptureError {
            what_happened: "Test error".into(),
            why_it_happened: "Reason".into(),
            what_to_do_next: "Action".into(),
            can_fallback_to_offline: true,
            requires_elevation: true,
        }),
        CaptureEvent::Completed {
            total_packets: 42,
            duration_ms: 2500,
        },
        CaptureEvent::ChannelSwitch {
            ts_us: 1_700_000_000_500_000,
            channel: 36,
            width_mhz: 80,
            ok: true,
        },
        CaptureEvent::FileMetadata(crate::CaptureFileMetadata {
            file_bytes: 4096,
            file_sha256: "ab".repeat(32),
            shb_hardware: Some("MT7612U".into()),
            shb_os: Some("Linux".into()),
            shb_userappl: Some("RadAir 0.2.0".into()),
            if_name: Some("wlan1".into()),
            if_description: None,
        }),
        CaptureEvent::Notice("Channel hop fallback notice".into()),
    ];

    let mut buf = Vec::new();
    for ev in &events {
        write_capture_event(&mut buf, ev).expect("write framed event");
    }

    let mut cursor = Cursor::new(buf);
    let mut decoded = Vec::new();
    while let Some(ev) = read_capture_event(&mut cursor).expect("read framed event") {
        decoded.push(ev);
    }

    assert_eq!(decoded.len(), events.len());
    match (
        &decoded[0],
        &decoded[1],
        &decoded[2],
        &decoded[3],
        &decoded[4],
        &decoded[5],
        &decoded[6],
    ) {
        (
            CaptureEvent::Progress(p),
            CaptureEvent::Packet {
                ts_us,
                data,
                original_len,
            },
            CaptureEvent::Error(err),
            CaptureEvent::Completed {
                total_packets,
                duration_ms,
            },
            CaptureEvent::ChannelSwitch {
                ts_us: sw_ts,
                channel,
                width_mhz,
                ok,
            },
            CaptureEvent::FileMetadata(meta),
            CaptureEvent::Notice(notice),
        ) => {
            assert_eq!(p.bytes_read, 1024);
            assert_eq!(p.total_bytes, 4096);
            assert_eq!(p.packets_read, 12);
            assert_eq!(*ts_us, 1_700_000_000_123_456);
            assert_eq!(*original_len, 1024);
            assert_eq!(data, &[0x00, 0x00, 0x18, 0x00, 0x80, 0x00, 0xff]);
            assert_eq!(err.what_happened, "Test error");
            assert!(err.can_fallback_to_offline);
            assert!(err.requires_elevation);
            assert_eq!(*total_packets, 42);
            assert_eq!(*duration_ms, 2500);
            assert_eq!(*sw_ts, 1_700_000_000_500_000);
            assert_eq!(*channel, 36);
            assert_eq!(*width_mhz, 80);
            assert!(*ok);
            assert_eq!(meta.file_bytes, 4096);
            assert_eq!(meta.shb_hardware.as_deref(), Some("MT7612U"));
            assert_eq!(meta.if_name.as_deref(), Some("wlan1"));
            assert_eq!(notice, "Channel hop fallback notice");
        }
        other => panic!("unexpected decoded variants: {other:?}"),
    }
}

#[test]
fn signal_watcher_preserves_preexisting_signal_and_resets_cleanly() {
    reset_signal_stop();
    assert!(!signal_stop_requested());

    #[cfg(any(unix, windows))]
    {
        WORKER_SIGNAL_STOP.store(true, Ordering::SeqCst);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let handle = install_signal_stop_watcher(&stop_flag);
        assert!(stop_flag.load(Ordering::Relaxed));
        assert!(signal_stop_requested());
        if let Some(h) = handle {
            let _ = h.join();
        }
    }

    reset_signal_stop();
    assert!(!signal_stop_requested());
}

#[test]
fn combine_windows_monitor_and_npcap_error_passthrough_when_os_err_none() {
    let npcap_err = ActionableCaptureError {
        what_happened: "Failed to activate live capture (pcap_activate error).".into(),
        why_it_happened: "libpcap/Npcap pcap_activate failed (code -1).".into(),
        what_to_do_next:
            "Run with Administrator/root privileges and verify your adapter supports Monitor Mode."
                .into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    };
    let combined = combine_windows_monitor_and_npcap_error(None, npcap_err.clone());
    assert_eq!(combined, npcap_err);
}

#[test]
fn combine_windows_monitor_and_npcap_error_preserves_administrator_for_uac() {
    let os_err = ActionableCaptureError {
        what_happened: "Failed to change Monitor Mode ({GUID}).".into(),
        why_it_happened: "Windows NDIS/wlanapi requires Administrator privileges.".into(),
        what_to_do_next:
            "Launch RadAir via 'Run as Administrator' or inspect an offline .pcapng trace.".into(),
        can_fallback_to_offline: true,
        requires_elevation: true,
    };
    let npcap_err = ActionableCaptureError {
        what_happened: "Failed to activate live capture (pcap_activate error).".into(),
        why_it_happened: "libpcap/Npcap pcap_activate failed (code -8: permission denied).".into(),
        what_to_do_next:
            "Run with Administrator/root privileges and verify your adapter supports Monitor Mode."
                .into(),
        can_fallback_to_offline: false,
        requires_elevation: true,
    };

    let combined = combine_windows_monitor_and_npcap_error(Some(os_err), npcap_err);
    assert!(combined.requires_elevation);
    assert!(
        combined.why_it_happened.contains("Administrator"),
        "why_it_happened must preserve 'Administrator': {}",
        combined.why_it_happened
    );
    assert!(
        combined
            .why_it_happened
            .contains("Windows NDIS/wlanapi requires Administrator privileges")
    );
    assert!(
        combined
            .why_it_happened
            .contains("pcap_activate failed (code -8: permission denied)")
    );
    assert!(combined.what_to_do_next.contains("Relaunch as Admin (UAC)"));
    assert!(combined.can_fallback_to_offline);
}

#[test]
fn combine_windows_monitor_and_npcap_error_does_not_inject_admin_from_npcap_boilerplate() {
    let os_err = ActionableCaptureError {
        what_happened: "Adapter rejected Monitor Mode.".into(),
        why_it_happened:
            "Windows driver returned error code 50 for WlanSetInterface (Native 802.11 NetMon may be unsupported)."
                .into(),
        what_to_do_next: "Use a Monitor-capable USB adapter or open a .pcapng trace.".into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    };
    let npcap_err = ActionableCaptureError {
        what_happened: "Failed to activate live capture (pcap_activate error).".into(),
        why_it_happened: "libpcap/Npcap pcap_activate failed (code -6: interface not up).".into(),
        // Generic boilerplate contains "Administrator" — must NOT trigger UAC
        what_to_do_next:
            "Run with Administrator/root privileges and verify your adapter supports Monitor Mode."
                .into(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    };

    let combined = combine_windows_monitor_and_npcap_error(Some(os_err), npcap_err);
    assert!(!combined.requires_elevation);
    assert!(
        !combined.why_it_happened.contains("Administrator"),
        "non-admin driver failure must not inject 'Administrator' into why_it_happened: {}",
        combined.why_it_happened
    );
    assert!(
        combined
            .why_it_happened
            .contains("Windows driver returned error code 50")
    );
    assert!(
        combined
            .why_it_happened
            .contains("pcap_activate failed (code -6: interface not up)")
    );
}

#[test]
fn elevated_kill_classification_handles_ok_eperm_and_other() {
    assert_eq!(
        classify_kill_result(&Ok(()), false),
        KillDisposition::ReapAndJoin
    );
    assert_eq!(
        classify_kill_result(
            &Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "already exited"
            )),
            true
        ),
        KillDisposition::ReapAndJoin
    );
    assert_eq!(
        classify_kill_result(
            &Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "EPERM"
            )),
            false
        ),
        KillDisposition::NonBlockingEperm
    );
    assert_eq!(
        classify_kill_result(&Err(std::io::Error::other("unexpected kill error")), false),
        KillDisposition::NonBlockingOtherError
    );
}

#[test]
fn elevated_stop_timeout_error_messages_are_actionable() {
    let reap_err = elevated_stop_timeout_error(KillDisposition::ReapAndJoin, "", None);
    assert!(reap_err.what_happened.contains("timed out"));
    assert!(reap_err.why_it_happened.contains("5s"));
    assert!(reap_err.can_fallback_to_offline);

    let eperm_err = elevated_stop_timeout_error(KillDisposition::NonBlockingEperm, "", None);
    assert!(eperm_err.why_it_happened.contains("EPERM"));
    assert!(eperm_err.what_to_do_next.contains("authentication dialog"));
    assert!(eperm_err.can_fallback_to_offline);

    let other_err = elevated_stop_timeout_error(
        KillDisposition::NonBlockingOtherError,
        "stderr detail",
        Some("ESRCH"),
    );
    assert!(other_err.why_it_happened.contains("ESRCH"));
    assert!(other_err.why_it_happened.contains("stderr detail"));
    assert!(other_err.can_fallback_to_offline);
}

#[cfg(target_os = "linux")]
#[test]
fn elevated_child_timeout_kills_reaps_joins_and_emits_error() {
    use std::process::{Command, Stdio};

    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sleep child");

    let stop_flag = Arc::new(AtomicBool::new(true));
    let stop_done = Arc::new(AtomicBool::new(false));
    let stop_watcher = spawn_stop_watcher(
        child.stdin.take(),
        Arc::clone(&stop_flag),
        Arc::clone(&stop_done),
    );

    let saw_terminal_flag = Arc::new(AtomicBool::new(false));
    let stdout_done = Arc::new(AtomicBool::new(false));
    let stdout_done_reader = Arc::clone(&stdout_done);
    let stdout_handle = child.stdout.take().map(|stdout_pipe| {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout_pipe);
            while let Ok(Some(_)) = read_capture_event(&mut reader) {}
            stdout_done_reader.store(true, Ordering::Relaxed);
            false
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err_pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = err_pipe.read_to_string(&mut text);
            text
        })
    });

    let (tx, rx) = crossbeam_channel::bounded(8);
    let outcome = wait_or_kill_elevated_child(
        child,
        &stop_flag,
        &stop_done,
        stop_watcher,
        &stdout_done,
        &saw_terminal_flag,
        stdout_handle,
        stderr_handle,
        &tx,
        Duration::from_millis(50),
    );

    assert!(matches!(outcome, ElevatedWaitOutcome::TimedOutHandled));
    assert!(stdout_done.load(Ordering::Relaxed));
    match rx.try_recv() {
        Ok(CaptureEvent::Error(err)) => {
            assert!(err.what_happened.contains("timed out"));
            assert!(err.can_fallback_to_offline);
        }
        other => panic!("expected CaptureEvent::Error on forced kill timeout, got {other:?}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn stop_watcher_handles_missing_and_closed_stdin_cleanly() {
    use std::process::{Command, Stdio};

    // Case 1: missing stdin (None)
    let stop_flag = Arc::new(AtomicBool::new(true));
    let stop_done = Arc::new(AtomicBool::new(false));
    let handle = spawn_stop_watcher(None, Arc::clone(&stop_flag), Arc::clone(&stop_done));
    handle
        .join()
        .expect("stop_watcher with None stdin must join cleanly");

    // Case 2: child exits immediately so write_all hits broken pipe (EPIPE)
    let mut child = Command::new("true")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn true");
    let child_stdin = child.stdin.take();
    let _ = child.wait();

    let stop_flag2 = Arc::new(AtomicBool::new(true));
    let stop_done2 = Arc::new(AtomicBool::new(false));
    let handle2 = spawn_stop_watcher(
        child_stdin,
        Arc::clone(&stop_flag2),
        Arc::clone(&stop_done2),
    );
    handle2
        .join()
        .expect("stop_watcher with closed stdin (EPIPE) must join cleanly");
}

#[test]
fn windows_error_50_channel_tune_falls_back_without_aborting() {
    let err_50 = ActionableCaptureError {
        what_happened: "Failed to set channel 6.".into(),
        why_it_happened:
            "WlanSetInterface error code 50 (ERROR_NOT_SUPPORTED: Windows driver does not support programmatic channel tuning)"
                .into(),
        what_to_do_next: String::new(),
        can_fallback_to_offline: true,
        requires_elevation: false,
    };
    let err_5 = ActionableCaptureError {
        what_happened: "Failed to set channel 6.".into(),
        why_it_happened: "WlanSetInterface error code 5 (Access Denied)".into(),
        what_to_do_next: String::new(),
        can_fallback_to_offline: true,
        requires_elevation: true,
    };

    assert!(should_fallback_on_channel_tune_error(true, &err_50));
    assert!(!should_fallback_on_channel_tune_error(true, &err_5));
    assert!(!should_fallback_on_channel_tune_error(false, &err_50));
    assert!(should_suppress_error_50_switch(true, &Err(err_50.clone())));
    assert!(!should_suppress_error_50_switch(true, &Ok(())));
    assert!(!should_suppress_error_50_switch(true, &Err(err_5)));
    assert!(!should_suppress_error_50_switch(false, &Err(err_50)));
}

#[test]
fn sudo_nopass_parser_rejects_unrelated_nopasswd_entries() {
    let pop_os_sudo_l = "\
User alice may run the following commands on pop-os:
    (ALL : ALL) ALL
    (root) NOPASSWD: /usr/bin/system76-power
";
    let radair_exe = std::path::Path::new("/usr/local/bin/radair");
    assert!(!sudo_list_grants_nopass_for_exe(pop_os_sudo_l, radair_exe));

    let radair_nopass = "\
    (root) NOPASSWD: /usr/bin/other, /usr/local/bin/radair --capture-worker *
";
    assert!(sudo_list_grants_nopass_for_exe(radair_nopass, radair_exe));

    for rule in [
        "(rootless) NOPASSWD: ALL",
        "(root) NOPASSWD: /usr/local/bin/radair --capture-worker",
    ] {
        assert!(!sudo_list_grants_nopass_for_exe(rule, radair_exe));
    }
    let all_nopass = "    (ALL) NOPASSWD: ALL\n";
    assert!(sudo_list_grants_nopass_for_exe(all_nopass, radair_exe));

    // PASSWD: resets NOPASSWD: for subsequent rules on the same line, and arg-restricted rules must match
    let reset_line = "    (ALL) NOPASSWD: /usr/bin/ip, PASSWD: /usr/local/bin/radair\n";
    assert!(!sudo_list_grants_nopass_for_exe(reset_line, radair_exe));

    let wrong_arg = "    (root) NOPASSWD: /usr/local/bin/radair --version\n";
    assert!(!sudo_list_grants_nopass_for_exe(wrong_arg, radair_exe));

    let negated = "    (root) NOPASSWD: !/usr/local/bin/radair\n";
    assert!(!sudo_list_grants_nopass_for_exe(negated, radair_exe));

    let all_with_trailing_negation = "    (ALL) NOPASSWD: ALL, !/usr/local/bin/radair\n";
    assert!(!sudo_list_grants_nopass_for_exe(
        all_with_trailing_negation,
        radair_exe
    ));

    let all_then_passwd_override = "\
    (ALL) NOPASSWD: ALL
    (ALL) PASSWD: /usr/local/bin/radair
";
    assert!(!sudo_list_grants_nopass_for_exe(
        all_then_passwd_override,
        radair_exe
    ));

    let all_then_unrelated_passwd = "\
    (ALL) NOPASSWD: ALL
    (ALL) PASSWD: /usr/bin/other
";
    assert!(sudo_list_grants_nopass_for_exe(
        all_then_unrelated_passwd,
        radair_exe
    ));

    let passwd_all_then_radair_nopass = "\
    (ALL) PASSWD: ALL
    (root) NOPASSWD: /usr/local/bin/radair --capture-worker *
";
    assert!(sudo_list_grants_nopass_for_exe(
        passwd_all_then_radair_nopass,
        radair_exe
    ));
}

#[test]
fn channel_plan_user_arg_strictly_validates_fixed_prefixes() {
    assert_eq!(
        LiveChannelPlan::parse_user_arg("40/40"),
        Ok(LiveChannelPlan::FixedWithWidth(40, ChannelWidth::Ht40Minus))
    );
    assert_eq!(
        LiveChannelPlan::parse_user_arg("fixed:36:40"),
        Ok(LiveChannelPlan::FixedWithWidth(36, ChannelWidth::Ht40Plus))
    );
    assert_eq!(
        LiveChannelPlan::parse_user_arg("FIXED:36"),
        Ok(LiveChannelPlan::Fixed(36))
    );
    assert_eq!(
        LiveChannelPlan::parse_user_arg("fixed:36:80MHz"),
        Ok(LiveChannelPlan::FixedWithWidth(36, ChannelWidth::Width80))
    );
    assert!(LiveChannelPlan::parse_user_arg("fixed:0").is_err());
    assert!(LiveChannelPlan::parse_user_arg("fixed:abc").is_err());
    assert!(LiveChannelPlan::parse_user_arg("fixed:36:999MHz").is_err());
}

#[test]
fn extract_pcap_packet_validates_bounds_and_timestamps() {
    let payload = [0xD4u8, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6];
    let valid_hdr = PcapPkthdr {
        ts: libc_timeval(10, 250),
        caplen: payload.len() as u32,
        len: payload.len() as u32,
    };
    let parsed = unsafe { extract_pcap_packet(&valid_hdr, payload.as_ptr()) };
    assert_eq!(
        parsed,
        Some((10_000_250, payload.to_vec(), payload.len() as u32))
    );

    let bad_zero = PcapPkthdr {
        ts: libc_timeval(10, 250),
        caplen: 0,
        len: payload.len() as u32,
    };
    assert_eq!(
        unsafe { extract_pcap_packet(&bad_zero, payload.as_ptr()) },
        None
    );

    let bad_trunc = PcapPkthdr {
        ts: libc_timeval(10, 250),
        caplen: 20,
        len: 10,
    };
    assert_eq!(
        unsafe { extract_pcap_packet(&bad_trunc, payload.as_ptr()) },
        None
    );

    let bad_oversize = PcapPkthdr {
        ts: libc_timeval(10, 250),
        caplen: 65_536,
        len: 65_536,
    };
    assert_eq!(
        unsafe { extract_pcap_packet(&bad_oversize, payload.as_ptr()) },
        None
    );

    let bad_neg_sec = PcapPkthdr {
        ts: libc_timeval(-1, 0),
        caplen: payload.len() as u32,
        len: payload.len() as u32,
    };
    assert_eq!(
        unsafe { extract_pcap_packet(&bad_neg_sec, payload.as_ptr()) },
        None
    );

    let bad_usec = PcapPkthdr {
        ts: libc_timeval(1, 1_000_000),
        caplen: payload.len() as u32,
        len: payload.len() as u32,
    };
    assert_eq!(
        unsafe { extract_pcap_packet(&bad_usec, payload.as_ptr()) },
        None
    );
}

fn libc_timeval(sec: i64, usec: i64) -> PcapTimeval {
    PcapTimeval {
        tv_sec: sec as _,
        tv_usec: usec as _,
    }
}
