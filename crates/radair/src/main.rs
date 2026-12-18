// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! RadAir desktop application for 802.11 airtime, treemap, and Vendor-IE analysis.

mod config;
mod headless;
mod sensor;
mod state;
mod theme;
mod ui;

use std::path::PathBuf;

use eframe::egui;

pub(crate) const APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/radair_icon.png");
use state::{ProductState, RadAirState, ViewMode};
use theme::{ThemeTokens, apply_industrial_theme};
use ui::widgets::ErrorBannerAction;
use wifi_capture::ActionableCaptureError;

#[derive(Debug, Clone, PartialEq)]
enum CliCommand {
    Help,
    SubcommandHelp(String),
    Version,
    Analyze(Result<headless::AnalyzeCliArgs, String>),
    Diff(Result<headless::DiffCliArgs, String>),
    Frames(Result<headless::FramesCliArgs, String>),
    Qbss(Result<headless::QbssCliArgs, String>),
    Timeline(Result<headless::TimelineCliArgs, String>),
    Unexplained(Result<headless::UnexplainedCliArgs, String>),
    WhatIf(Result<headless::WhatIfCliArgs, String>),
    Validate(Result<headless::ValidateCliArgs, String>),
    VendorIe(Result<headless::VendorIeCliArgs, String>),
    Capture(Result<sensor::CaptureCliArgs, String>),
    CaptureMulti(Result<sensor::CaptureMultiCliArgs, String>),
    Merge(Result<sensor::MergeCliArgs, String>),
    BenchGen(Result<sensor::BenchGenCliArgs, String>),
    Sensor(Result<sensor::SensorCliArgs, String>),
    Trend(Result<sensor::TrendCliArgs, String>),
    CaptureWorker {
        guid: String,
        dev: String,
        plan_arg: String,
    },
    UnknownFlag(String),
    Gui(CliLaunchConfig),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CliLaunchConfig {
    load_sample: bool,
    initial_file: Option<PathBuf>,
    startup_error: Option<ActionableCaptureError>,
}

fn validate_cli_file_path(raw: &str) -> Result<PathBuf, ActionableCaptureError> {
    if raw.is_empty() {
        return Err(ActionableCaptureError {
            what_happened: "Cannot open capture file: empty path argument provided.".into(),
            why_it_happened: "An empty file path (\"\") was passed on the command line.".into(),
            what_to_do_next:
                "Pass a valid .pcap, .pcapng, or .cap file path, or click Open .pcapng File below."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    let path = PathBuf::from(raw);
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_dir() => {
            return Err(ActionableCaptureError {
                what_happened: format!("Cannot open directory as a capture file: {}", path.display()),
                why_it_happened: format!(
                    "'{}' is a directory, not a .pcap or .pcapng capture file.",
                    path.display()
                ),
                what_to_do_next:
                    "Pass a valid .pcap, .pcapng, or .cap file path, or click Open .pcapng File below."
                        .into(),
                can_fallback_to_offline: true,
        requires_elevation: false,
            });
        }
        Ok(meta) if !meta.is_file() => {
            return Err(ActionableCaptureError {
                what_happened: format!("Cannot open non-regular file: {}", path.display()),
                why_it_happened: format!("'{}' is not a regular file on disk.", path.display()),
                what_to_do_next:
                    "Provide a regular .pcap, .pcapng, or .cap file, or click Open .pcapng File below."
                        .into(),
                can_fallback_to_offline: true,
        requires_elevation: false,
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ActionableCaptureError {
                what_happened: format!("Capture file not found: {}", path.display()),
                why_it_happened: format!(
                    "No file exists at '{}' (OS error: {err}).",
                    path.display()
                ),
                what_to_do_next:
                    "Verify the file path and filename, or click Open .pcapng File below.".into(),
                can_fallback_to_offline: true,
                requires_elevation: false,
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(ActionableCaptureError {
                what_happened: format!("Cannot read capture file: {}", path.display()),
                why_it_happened: format!(
                    "Permission denied accessing '{}' (OS error: {err}).",
                    path.display()
                ),
                what_to_do_next:
                    "Check file and folder permissions, or click Open .pcapng File to select a readable trace."
                        .into(),
                can_fallback_to_offline: true,
        requires_elevation: false,
            });
        }
        Err(err) => {
            return Err(ActionableCaptureError {
                what_happened: format!("Failed to access capture file: {}", path.display()),
                why_it_happened: format!("OS file error: {err}"),
                what_to_do_next:
                    "Verify the file path and read permissions, or choose another .pcap/.pcapng file."
                        .into(),
                can_fallback_to_offline: true,
        requires_elevation: false,
            });
        }
    }

    if let Err(err) = std::fs::File::open(&path) {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(ActionableCaptureError {
                what_happened: format!("Cannot read capture file: {}", path.display()),
                why_it_happened: format!(
                    "Permission denied while opening '{}' (OS error: {err}).",
                    path.display()
                ),
                what_to_do_next:
                    "Check file read permissions or copy the trace to a readable directory, or click Open .pcapng File below."
                        .into(),
                can_fallback_to_offline: true,
        requires_elevation: false,
            });
        }
        return Err(ActionableCaptureError {
            what_happened: format!("Failed to open capture file: {}", path.display()),
            why_it_happened: format!("OS file error: {err}"),
            what_to_do_next:
                "Verify the file path and read permissions, or choose another .pcap/.pcapng file."
                    .into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        });
    }

    Ok(path)
}

fn parse_cli_args(args: &[String]) -> CliCommand {
    if let Some(sub) = args.get(1).map(String::as_str) {
        if args[2..].iter().any(|a| a == "-h" || a == "--help")
            && let Some(help) =
                headless::subcommand_help(sub).or_else(|| sensor::subcommand_help("radair", sub))
        {
            return CliCommand::SubcommandHelp(help);
        }
        match sub {
            "analyze" => return CliCommand::Analyze(headless::parse_analyze_args(&args[2..])),
            "diff" => return CliCommand::Diff(headless::parse_diff_args(&args[2..])),
            "frames" => return CliCommand::Frames(headless::parse_frames_args(&args[2..])),
            "qbss" => return CliCommand::Qbss(headless::parse_qbss_args(&args[2..])),
            "timeline" => return CliCommand::Timeline(headless::parse_timeline_args(&args[2..])),
            "unexplained" => {
                return CliCommand::Unexplained(headless::parse_unexplained_args(&args[2..]));
            }
            "whatif" => return CliCommand::WhatIf(headless::parse_whatif_args(&args[2..])),
            "validate" => return CliCommand::Validate(headless::parse_validate_args(&args[2..])),
            "vendor-ie" => return CliCommand::VendorIe(headless::parse_vendor_ie_args(&args[2..])),
            "capture" => return CliCommand::Capture(sensor::parse_capture_args(&args[2..])),
            "capture-multi" => {
                return CliCommand::CaptureMulti(sensor::parse_capture_multi_args(&args[2..]));
            }
            "merge" => return CliCommand::Merge(sensor::parse_merge_args(&args[2..])),
            "bench-gen" => return CliCommand::BenchGen(sensor::parse_bench_gen_args(&args[2..])),
            "sensor" => return CliCommand::Sensor(sensor::parse_sensor_args(&args[2..])),
            "trend" => return CliCommand::Trend(sensor::parse_trend_args(&args[2..])),
            _ => {}
        }
    }
    if args.get(1).map(String::as_str) == Some("--capture-worker") {
        let guid = args.get(2).cloned().unwrap_or_default();
        let dev = args.get(3).cloned().unwrap_or_else(|| guid.clone());
        let plan_arg = args
            .get(4)
            .cloned()
            .unwrap_or_else(|| String::from("hopper"));
        return CliCommand::CaptureWorker {
            guid,
            dev,
            plan_arg,
        };
    }

    let mut after_double_dash = false;
    let mut load_sample = false;
    let mut first_file_arg: Option<&str> = None;

    for arg in args.iter().skip(1) {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && matches!(arg.as_str(), "-h" | "--help") {
            return CliCommand::Help;
        }
        if !after_double_dash && matches!(arg.as_str(), "-V" | "--version") {
            return CliCommand::Version;
        }
        if !after_double_dash && arg == "--sample" {
            load_sample = true;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            if arg.starts_with("-psn_") {
                continue;
            }
            return CliCommand::UnknownFlag(arg.clone());
        }
        if first_file_arg.is_none() {
            first_file_arg = Some(arg.as_str());
        }
    }

    if let Some(raw) = first_file_arg {
        match validate_cli_file_path(raw) {
            Ok(path) => CliCommand::Gui(CliLaunchConfig {
                load_sample,
                initial_file: Some(path),
                startup_error: None,
            }),
            Err(err) => CliCommand::Gui(CliLaunchConfig {
                load_sample,
                initial_file: None,
                startup_error: Some(err),
            }),
        }
    } else {
        CliCommand::Gui(CliLaunchConfig {
            load_sample,
            initial_file: None,
            startup_error: None,
        })
    }
}

struct RadAirApp {
    state: RadAirState,
    theme_initialized: bool,
}

impl RadAirApp {
    fn new(config: CliLaunchConfig) -> Self {
        let mut state = RadAirState::new();
        if let Some(err) = config.startup_error {
            state.product_state = ProductState::Error(err);
        } else if let Some(path) = config.initial_file {
            state.start_loading_file(path);
        } else if config.load_sample {
            state.load_sample_capture();
        }
        Self {
            state,
            theme_initialized: false,
        }
    }
}

impl eframe::App for RadAirApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.theme_initialized {
            apply_industrial_theme(ctx);
            self.theme_initialized = true;
            ctx.request_repaint();
            return;
        }

        self.state.poll_worker(ctx);
        self.state.flush_debounced_filter(ctx);
        self.state.handle_keyboard_shortcuts(ctx);

        // Support drag-and-drop opening of .pcap/.pcapng/.cap files across Windows/Linux/macOS.
        let dropped_trace = ctx.input(|i| {
            i.raw.dropped_files.iter().find_map(|f| {
                let p = f.path.as_ref()?;
                let ext = p.extension()?.to_str()?;
                if matches!(ext.to_ascii_lowercase().as_str(), "pcapng" | "pcap" | "cap") {
                    Some(p.clone())
                } else {
                    None
                }
            })
        });
        if let Some(path) = dropped_trace {
            self.state.start_loading_file(path);
        }

        // Zone 1: 40px Top Command Bar (tonal panel + single subtle bottom divider)
        let top_resp = egui::TopBottomPanel::top("top_command_bar")
            .exact_height(40.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(ThemeTokens::BG_PANEL)
                    .stroke(egui::Stroke::NONE)
                    .inner_margin(egui::Margin::symmetric(10, 4)),
            )
            .show(ctx, |ui| {
                ui::top_bar::show(ui, &mut self.state);
            });
        ctx.layer_painter(top_resp.response.layer_id).line_segment(
            [
                egui::pos2(
                    top_resp.response.rect.left(),
                    top_resp.response.rect.bottom(),
                ),
                egui::pos2(
                    top_resp.response.rect.right(),
                    top_resp.response.rect.bottom(),
                ),
            ],
            egui::Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
        );

        // Zone 4: 26px Status Footer (tonal panel + single subtle top divider)
        let bot_resp = egui::TopBottomPanel::bottom("status_footer")
            .exact_height(26.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(ThemeTokens::BG_PANEL)
                    .stroke(egui::Stroke::NONE)
                    .inner_margin(egui::Margin::symmetric(10, 3)),
            )
            .show(ctx, |ui| {
                ui::status_footer::show(ui, &mut self.state);
            });
        ctx.layer_painter(bot_resp.response.layer_id).line_segment(
            [
                egui::pos2(bot_resp.response.rect.left(), bot_resp.response.rect.top()),
                egui::pos2(bot_resp.response.rect.right(), bot_resp.response.rect.top()),
            ],
            egui::Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
        );

        // Zone 2: 66px Time-Bucket Scrubber (visible when data is loaded)
        if self.state.analyzer.store.bucket_count() > 0 {
            let tl_resp = egui::TopBottomPanel::top("timeline_scrubber")
                .exact_height(66.0)
                .show_separator_line(false)
                .frame(
                    egui::Frame::new()
                        .fill(ThemeTokens::BG_CANVAS)
                        .stroke(egui::Stroke::NONE)
                        .inner_margin(egui::Margin::symmetric(10, 4)),
                )
                .show(ctx, |ui| {
                    ui::timeline::show(ui, &mut self.state);
                });
            ctx.layer_painter(tl_resp.response.layer_id).line_segment(
                [
                    egui::pos2(tl_resp.response.rect.left(), tl_resp.response.rect.bottom()),
                    egui::pos2(
                        tl_resp.response.rect.right(),
                        tl_resp.response.rect.bottom(),
                    ),
                ],
                egui::Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE.gamma_multiply(0.75)),
            );
        }

        // 360px right-hand context inspector drawer (hidden when nothing is selected)
        if self.state.selected != state::SelectedEntity::None {
            let side_resp = egui::SidePanel::right("context_inspector")
                .default_width(360.0)
                .min_width(320.0)
                .resizable(true)
                .show_separator_line(false)
                .frame(
                    egui::Frame::new()
                        .fill(ThemeTokens::BG_PANEL)
                        .stroke(egui::Stroke::NONE)
                        .inner_margin(egui::Margin::same(12)),
                )
                .show(ctx, |ui| {
                    ui::inspector::show(ui, &mut self.state);
                });
            ctx.layer_painter(side_resp.response.layer_id).line_segment(
                [
                    egui::pos2(
                        side_resp.response.rect.left(),
                        side_resp.response.rect.top(),
                    ),
                    egui::pos2(
                        side_resp.response.rect.left(),
                        side_resp.response.rect.bottom(),
                    ),
                ],
                egui::Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
            );
        }

        // Zone 3: Center Workspace (shows only active ViewMode + inline Error Banner if present)
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(ThemeTokens::BG_CANVAS)
                    .inner_margin(egui::Margin::same(8)),
            )
            .show(ctx, |ui| {
                let pending_err = if let ProductState::Error(ref err) = self.state.product_state {
                    Some(err.clone())
                } else {
                    None
                };

                if let Some(err) = pending_err {
                    match ui::widgets::actionable_error_banner(ui, &err) {
                        ErrorBannerAction::None => {}
                        ErrorBannerAction::OpenOfflineFile => {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("802.11 Capture", &["pcapng", "pcap", "cap"])
                                .pick_file()
                            {
                                self.state.start_loading_file(path);
                            }
                        }
                        ErrorBannerAction::LoadSample => {
                            self.state.load_sample_capture();
                        }
                        #[cfg(windows)]
                        ErrorBannerAction::RelaunchAdmin => {
                            match wifi_capture::request_windows_uac_relaunch() {
                                Ok(()) => {
                                    self.state.shutdown_worker();
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                Err(msg) => {
                                    self.state.status_notice = Some(msg);
                                }
                            }
                        }
                        ErrorBannerAction::Dismiss => {
                            self.state.product_state =
                                if self.state.analyzer.store.total_seen_packets > 0 {
                                    ProductState::Active
                                } else {
                                    ProductState::Empty
                                };
                        }
                    }
                    ui.add_space(6.0);
                }

                if self.state.view_mode != ViewMode::Treemap {
                    ui.ctx().data_mut(|d| {
                        d.remove::<(std::time::Instant, u64, state::SelectedEntity)>(egui::Id::new(
                            "treemap_pending_click",
                        ))
                    });
                }
                match &self.state.product_state {
                    ProductState::Loading(prog) => {
                        let p = *prog;
                        let lbl = self.state.source_label.clone();
                        ui::widgets::loading_progress_panel(ui, &p, &lbl);
                    }
                    ProductState::Empty => {
                        ui::empty_state::show(ui, &mut self.state);
                    }
                    ProductState::Error(_) if self.state.analyzer.store.total_seen_packets == 0 => {
                        ui::empty_state::show(ui, &mut self.state);
                    }
                    ProductState::Active | ProductState::Error(_) => match self.state.view_mode {
                        ViewMode::Treemap => ui::treemap_view::show(ui, &mut self.state),
                        ViewMode::Networks => ui::networks_view::show(ui, &mut self.state),
                        ViewMode::VendorIeDetective => {
                            ui::vendor_ie_view::show(ui, &mut self.state)
                        }
                        ViewMode::Packets => ui::packets_view::show(ui, &mut self.state),
                        ViewMode::Spectrum => ui::spectrum_view::show(ui, &mut self.state),
                    },
                }
            });
        self.state.record_focus_state(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.state.shutdown_worker();
    }
}

fn run_text_cli<T>(
    label: &str,
    parsed: Result<T, String>,
    exec: impl FnOnce(T) -> Result<(String, bool), String>,
) -> ! {
    match parsed.and_then(exec) {
        Ok((text, has_out)) => {
            if !has_out {
                sensor::write_stdout_graceful("RadAir", &text);
            }
            std::process::exit(0);
        }
        Err(msg) => {
            eprintln!("RadAir {label} error: {msg}");
            std::process::exit(1);
        }
    }
}

#[cfg(windows)]
fn attach_parent_console_for_cli() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    // SAFETY: AttachConsole(ATTACH_PARENT_PROCESS) is a side-effect-safe Win32 call that
    // returns 0 if already attached or launched without a parent console.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn build_viewport_builder() -> egui::ViewportBuilder {
    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("radair")
        .with_inner_size([1440.0, 860.0])
        .with_min_inner_size([1024.0, 640.0])
        .with_drag_and_drop(true)
        .with_title("RadAir - 802.11 Airtime, Treemap & Vendor-IE Analyzer");
    if let Ok(icon) = eframe::icon_data::from_png_bytes(APP_ICON_PNG) {
        viewport = viewport.with_icon(icon);
    }
    viewport
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = match std::env::args_os()
        .map(|os| os.into_string())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(v) => v,
        Err(bad) => {
            eprintln!(
                "radair error: non-UTF-8 command-line argument '{}'",
                bad.to_string_lossy()
            );
            std::process::exit(2);
        }
    };
    let parsed_cmd = parse_cli_args(&args);
    #[cfg(windows)]
    if !matches!(parsed_cmd, CliCommand::Gui(_)) {
        attach_parent_console_for_cli();
    }
    let config = match parsed_cmd {
        CliCommand::Help => {
            let help_text = format!(
                "RadAir {} -- 802.11 Airtime, Spectrum, Treemap & Vendor-IE Studio\n\n\
                 USAGE:\n  radair [OPTIONS] [TRACE_FILE]\n{}{}\n\
                 ARGS:\n  [TRACE_FILE]           Optional .pcap, .pcapng, or .cap capture to open in GUI\n\n\
                 OPTIONS:\n  --sample               Load built-in synthetic RF sample capture\n  -h, --help             Print help information\n  -V, --version          Print version information\n",
                env!("CARGO_PKG_VERSION"),
                headless::usage_lines(),
                sensor::usage_lines("radair"),
            );
            sensor::write_stdout_graceful("RadAir", &help_text);
            return Ok(());
        }
        CliCommand::SubcommandHelp(text) => {
            sensor::write_stdout_graceful("RadAir", &text);
            return Ok(());
        }
        CliCommand::Version => {
            let ver = format!(
                "RadAir {}\nCopyright (C) 2026 Mustafa Semih Arslan\nLicense GPL-3.0-or-later: GNU GPL version 3 or later.\nThis program comes with ABSOLUTELY NO WARRANTY.\n",
                env!("CARGO_PKG_VERSION")
            );
            sensor::write_stdout_graceful("RadAir", &ver);
            return Ok(());
        }
        CliCommand::Analyze(res) => match res.and_then(|a| {
            let has_out = a.out_path.is_some();
            headless::execute_analyze(&a).map(|(code, report)| (code, report, has_out))
        }) {
            Ok((code, report, has_out)) => {
                if !has_out {
                    sensor::write_stdout_graceful("RadAir", &report);
                }
                std::process::exit(code);
            }
            Err(msg) => {
                eprintln!("RadAir analyze error: {msg}");
                std::process::exit(1);
            }
        },
        CliCommand::Diff(res) => match res.and_then(|a| {
            let has_out = a.out_path.is_some();
            headless::execute_diff(&a).map(|(code, report)| (code, report, has_out))
        }) {
            Ok((code, report, has_out)) => {
                if !has_out {
                    sensor::write_stdout_graceful("RadAir", &report);
                }
                std::process::exit(code);
            }
            Err(msg) => {
                eprintln!("RadAir diff error: {msg}");
                std::process::exit(1);
            }
        },
        CliCommand::Frames(res) => match res.and_then(|a| headless::execute_frames_cli(&a)) {
            Ok(()) => std::process::exit(0),
            Err(msg) => {
                eprintln!("RadAir frames error: {msg}");
                std::process::exit(1);
            }
        },
        CliCommand::Qbss(res) => run_text_cli("qbss", res, |a| {
            let has_out = a.out_path.is_some();
            headless::execute_qbss(&a).map(|s| (s, has_out))
        }),
        CliCommand::Timeline(res) => run_text_cli("timeline", res, |a| {
            let has_out = a.out_path.is_some();
            headless::execute_timeline(&a).map(|s| (s, has_out))
        }),
        CliCommand::Unexplained(res) => run_text_cli("unexplained", res, |a| {
            let has_out = a.out_path.is_some();
            headless::execute_unexplained(&a).map(|s| (s, has_out))
        }),
        CliCommand::WhatIf(res) => run_text_cli("whatif", res, |a| {
            let has_out = a.out_path.is_some();
            headless::execute_whatif(&a).map(|s| (s, has_out))
        }),
        CliCommand::Validate(res) => run_text_cli("validate", res, |a| {
            let has_out = a.out_path.is_some();
            headless::execute_validate(&a).map(|s| (s, has_out))
        }),
        CliCommand::VendorIe(res) => run_text_cli("vendor-ie", res, |a| {
            let has_out = a.out_path.is_some();
            headless::execute_vendor_ie(&a).map(|s| (s, has_out))
        }),
        CliCommand::Capture(res) => run_text_cli("capture", res, |a| {
            sensor::execute_capture(&a).map(|s| (s, false))
        }),
        CliCommand::CaptureMulti(res) => run_text_cli("capture-multi", res, |a| {
            sensor::execute_capture_multi(&a).map(|s| (s, false))
        }),
        CliCommand::Merge(res) => run_text_cli("merge", res, |a| {
            sensor::execute_merge(&a).map(|s| (s, false))
        }),
        CliCommand::BenchGen(res) => run_text_cli("bench-gen", res, |a| {
            sensor::execute_bench_gen(&a).map(|s| (s, false))
        }),
        CliCommand::Sensor(res) => run_text_cli("sensor", res, |a| {
            sensor::execute_sensor(&a).map(|s| (s, false))
        }),
        CliCommand::Trend(res) => run_text_cli("trend", res, |a| {
            let has_out = a.out_path.is_some();
            sensor::execute_trend(&a).map(|s| (s, has_out))
        }),
        CliCommand::CaptureWorker {
            guid,
            dev,
            plan_arg,
        } => {
            let plan = wifi_capture::LiveChannelPlan::from_cli_arg(&plan_arg);
            let code = wifi_capture::live::run_privileged_worker_stdio(&guid, &dev, plan);
            std::process::exit(code);
        }
        CliCommand::UnknownFlag(flag) => {
            eprintln!("RadAir error: unknown flag '{flag}'. Run 'radair --help' for usage.");
            std::process::exit(2);
        }
        CliCommand::Gui(cfg) => cfg,
    };

    let viewport = build_viewport_builder();

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "RadAir",
        native_options,
        Box::new(move |cc| {
            apply_industrial_theme(&cc.egui_ctx);
            let mut app = RadAirApp::new(config);
            app.theme_initialized = true;
            Ok(Box::new(app))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "radair_cli_test_{}_{}_{}",
            std::process::id(),
            nanos,
            name
        ))
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn cli_no_args_starts_in_empty_state() {
        let cmd = parse_cli_args(&args(&["radair"]));
        let CliCommand::Gui(cfg) = cmd else {
            panic!("expected Gui launch config");
        };
        assert_eq!(cfg, CliLaunchConfig::default());
        let app = RadAirApp::new(cfg);
        assert!(matches!(app.state.product_state, ProductState::Empty));
    }

    #[test]
    fn cli_sample_flag_loads_sample_capture() {
        let cmd = parse_cli_args(&args(&["radair", "--sample"]));
        let CliCommand::Gui(cfg) = cmd else {
            panic!("expected Gui launch config");
        };
        assert!(cfg.load_sample);
        assert!(cfg.initial_file.is_none());
        assert!(cfg.startup_error.is_none());

        let app = RadAirApp::new(cfg);
        assert!(matches!(app.state.product_state, ProductState::Active));
        assert_eq!(
            app.state.raw_packets.len(),
            wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
        );
    }

    #[test]
    fn cli_missing_file_produces_actionable_error_without_sample_fallback() {
        let missing = unique_temp_path("missing_trace.pcapng");
        let missing_str = missing.to_string_lossy().into_owned();
        let cmd = parse_cli_args(&args(&["radair", "--sample", &missing_str]));
        let CliCommand::Gui(cfg) = cmd else {
            panic!("expected Gui launch config");
        };
        assert!(cfg.initial_file.is_none());
        let err = cfg
            .startup_error
            .as_ref()
            .expect("missing file must produce startup_error")
            .clone();
        assert!(err.what_happened.contains("Capture file not found"));
        assert!(!err.why_it_happened.is_empty());
        assert!(!err.what_to_do_next.is_empty());
        assert!(!err.why_it_happened.contains("Administrator"));
        assert!(err.can_fallback_to_offline);

        let app = RadAirApp::new(cfg);
        match &app.state.product_state {
            ProductState::Error(app_err) => {
                assert_eq!(app_err, &err);
            }
            other => panic!("expected ProductState::Error, got {other:?}"),
        }
    }

    #[test]
    fn cli_directory_path_produces_actionable_error() {
        let dir = unique_temp_path("dir_arg");
        fs::create_dir_all(&dir).expect("create temp dir");
        let dir_str = dir.to_string_lossy().into_owned();

        let cmd = parse_cli_args(&args(&["radair", &dir_str]));
        let _ = fs::remove_dir(&dir);

        let CliCommand::Gui(cfg) = cmd else {
            panic!("expected Gui launch config");
        };
        assert!(cfg.initial_file.is_none());
        let err = cfg
            .startup_error
            .as_ref()
            .expect("directory path must fail validation")
            .clone();
        assert!(err.what_happened.contains("directory"));
        assert!(!err.why_it_happened.contains("Administrator"));
        assert!(err.can_fallback_to_offline);

        let app = RadAirApp::new(cfg);
        assert!(matches!(app.state.product_state, ProductState::Error(_)));
    }

    #[test]
    fn cli_empty_string_arg_produces_actionable_error() {
        let cmd = parse_cli_args(&args(&["radair", ""]));
        let CliCommand::Gui(cfg) = cmd else {
            panic!("expected Gui launch config");
        };
        assert!(cfg.initial_file.is_none());
        let err = cfg
            .startup_error
            .as_ref()
            .expect("empty string arg must fail validation")
            .clone();
        assert!(err.what_happened.contains("empty"));
        assert!(!err.why_it_happened.contains("Administrator"));
        assert!(err.can_fallback_to_offline);

        let app = RadAirApp::new(cfg);
        assert!(matches!(app.state.product_state, ProductState::Error(_)));
    }

    #[test]
    fn cli_existing_file_and_relative_path_and_multiple_args() {
        let file1 = unique_temp_path("valid1.pcapng");
        let file2 = unique_temp_path("valid2.pcapng");
        let missing = unique_temp_path("invalid_first.pcapng");
        fs::write(&file1, b"stub1").expect("write valid1");
        fs::write(&file2, b"stub2").expect("write valid2");

        let file1_str = file1.to_string_lossy().into_owned();
        let file2_str = file2.to_string_lossy().into_owned();
        let missing_str = missing.to_string_lossy().into_owned();

        // Single existing file
        let CliCommand::Gui(cfg_valid) = parse_cli_args(&args(&["radair", &file1_str])) else {
            panic!("expected Gui launch config");
        };
        assert_eq!(cfg_valid.initial_file.as_ref(), Some(&file1));
        assert!(cfg_valid.startup_error.is_none());

        // Relative path (Cargo.toml exists in both crate and workspace CWD)
        let CliCommand::Gui(cfg_rel) = parse_cli_args(&args(&["radair", "Cargo.toml"])) else {
            panic!("expected Gui launch config");
        };
        assert_eq!(cfg_rel.initial_file, Some(PathBuf::from("Cargo.toml")));
        assert!(cfg_rel.startup_error.is_none());

        // Invalid first arg followed by valid second arg MUST fail on the first arg
        let CliCommand::Gui(cfg_bad_first) =
            parse_cli_args(&args(&["radair", &missing_str, &file1_str]))
        else {
            panic!("expected Gui launch config");
        };
        assert!(cfg_bad_first.initial_file.is_none());
        let err = cfg_bad_first
            .startup_error
            .expect("first invalid arg must not be skipped");
        assert!(err.what_happened.contains("invalid_first.pcapng"));

        // Two valid args selects the first valid arg
        let CliCommand::Gui(cfg_two_valid) =
            parse_cli_args(&args(&["radair", &file1_str, &file2_str]))
        else {
            panic!("expected Gui launch config");
        };
        assert_eq!(cfg_two_valid.initial_file.as_ref(), Some(&file1));
        assert!(cfg_two_valid.startup_error.is_none());

        let _ = fs::remove_file(&file1);
        let _ = fs::remove_file(&file2);
    }

    #[test]
    fn cli_capture_worker_and_unknown_flags_and_double_dash() {
        let cmd = parse_cli_args(&args(&[
            "radair",
            "--capture-worker",
            "wlan0",
            "wlan0",
            "fixed:6",
        ]));
        assert_eq!(
            cmd,
            CliCommand::CaptureWorker {
                guid: "wlan0".into(),
                dev: "wlan0".into(),
                plan_arg: "fixed:6".into(),
            }
        );

        // macOS LaunchServices -psn_* flag must be ignored and yield Empty config
        let CliCommand::Gui(cfg_psn) = parse_cli_args(&args(&["radair", "-psn_0_12345"])) else {
            panic!("expected Gui launch config");
        };
        assert_eq!(cfg_psn, CliLaunchConfig::default());

        // Leading-dash filename after `--` is treated as a positional file path
        let CliCommand::Gui(cfg_dash_file) =
            parse_cli_args(&args(&["radair", "--", "-leading-dash-missing.pcapng"]))
        else {
            panic!("expected Gui launch config");
        };
        assert!(cfg_dash_file.initial_file.is_none());
        let err = cfg_dash_file
            .startup_error
            .expect("positional arg after -- must be validated");
        assert!(err.what_happened.contains("-leading-dash-missing.pcapng"));
    }

    #[cfg(unix)]
    #[test]
    fn cli_unreadable_file_produces_actionable_error() {
        use std::os::unix::fs::PermissionsExt;

        struct CleanupGuard(PathBuf);
        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
                let _ = fs::remove_file(&self.0);
            }
        }

        let path = unique_temp_path("unreadable.pcapng");
        fs::write(&path, b"secret").expect("write temp file");
        let _guard = CleanupGuard(path.clone());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        // Skip permission-denied assertion when running as root (UID 0 can still open 000 files).
        if fs::File::open(&path).is_ok() {
            return;
        }

        let path_str = path.to_string_lossy().into_owned();
        let CliCommand::Gui(cfg) = parse_cli_args(&args(&["radair", &path_str])) else {
            panic!("expected Gui launch config");
        };
        assert!(cfg.initial_file.is_none());
        let err = cfg
            .startup_error
            .as_ref()
            .expect("unreadable file must produce startup_error")
            .clone();
        assert!(err.what_happened.contains("Cannot read capture file"));
        assert!(!err.why_it_happened.contains("Administrator"));
        assert!(err.can_fallback_to_offline);
    }

    #[test]
    fn cli_help_and_version_flags_return_dedicated_commands() {
        assert_eq!(parse_cli_args(&args(&["radair", "-h"])), CliCommand::Help);
        assert_eq!(
            parse_cli_args(&args(&["radair", "--help"])),
            CliCommand::Help
        );
        assert_eq!(
            parse_cli_args(&args(&["radair", "-V"])),
            CliCommand::Version
        );
        assert_eq!(
            parse_cli_args(&args(&["radair", "--version"])),
            CliCommand::Version
        );
        assert_eq!(
            parse_cli_args(&args(&["radair", "--unknown-flag"])),
            CliCommand::UnknownFlag("--unknown-flag".into())
        );
    }

    #[test]
    fn viewport_builder_sets_wayland_app_id_and_icon() {
        let viewport = build_viewport_builder();
        assert_eq!(viewport.app_id.as_deref(), Some("radair"));
        assert!(viewport.icon.is_some());
    }

    #[test]
    fn double_dash_capture_worker_stays_positional_file_not_worker_mode() {
        let CliCommand::Gui(cfg) = parse_cli_args(&args(&["radair", "--", "--capture-worker"]))
        else {
            panic!("expected Gui launch config after --");
        };
        assert!(cfg.startup_error.is_some());
    }
}
