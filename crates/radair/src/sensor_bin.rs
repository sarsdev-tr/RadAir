// SPDX-License-Identifier: GPL-3.0-or-later
//! GUI-free RadAir headless sensor binary (`radair-sensor`) suitable for Raspberry Pi / Linux NOC.

mod sensor;

fn write_stdout_graceful(text: &str) {
    use std::io::Write;
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    if let Err(e) = lock.write_all(text.as_bytes()).and_then(|()| lock.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("radair-sensor stdout write error: {e}");
        std::process::exit(1);
    }
}

fn print_help() {
    let help = format!(
        "RadAir Sensor {} -- Unattended GUI-free 802.11 RF Telemetry Sensor\n\n\
         USAGE:\n  radair-sensor sensor --iface IFACE [--channel N[/WIDTH] | --hop all|2.4g|5g|6g] [--interval SECS] [--max-intervals N] [--max-days DAYS] --out DIR [--deterministic]\n  radair-sensor sensor --replay <TRACE|--sample> [--interval SECS] [--max-intervals N] [--max-days DAYS] --out DIR [--deterministic]\n  radair-sensor trend <DIR> [--period daily|weekly] [--format md|csv|json] [--out PATH] [--deterministic]\n  radair-sensor capture --iface IFACE [--channel N[/WIDTH] | --hop all|2.4g|5g|6g] [--duration SECS] --out PATH\n  radair-sensor capture-multi --spec IFACE:PLAN [--spec IFACE2:PLAN2 ...] [--duration SECS] --out PATH [--dedup-window-us US]\n  radair-sensor merge <IN1> <IN2> [...] --out PATH [--dedup-window-us US] [--format md|json]\n  radair-sensor bench-gen [--frames N --out PATH] [--sample-out PATH] [--multi-phy-out PATH] [--vendor-ie-pair STATIC MUTATING] [--whatif-pair BEFORE AFTER]\n\n\
         OPTIONS:\n  -h, --help      Print help information\n  -V, --version   Print version and GPL-3.0-or-later notice\n",
        env!("CARGO_PKG_VERSION")
    );
    write_stdout_graceful(&help);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            print_help();
        }
        Some("-V" | "--version") => {
            let ver = format!(
                "radair-sensor {}\nCopyright (C) 2026 Mustafa Semih Arslan\nLicense GPL-3.0-or-later: GNU GPL version 3 or later.\nThis program comes with ABSOLUTELY NO WARRANTY.\n",
                env!("CARGO_PKG_VERSION")
            );
            write_stdout_graceful(&ver);
        }
        Some("sensor") => {
            match sensor::parse_sensor_args(&args[2..]).and_then(|a| sensor::execute_sensor(&a)) {
                Ok(out) => write_stdout_graceful(&out),
                Err(e) => {
                    eprintln!("radair-sensor error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("trend") => {
            match sensor::parse_trend_args(&args[2..]).and_then(|a| {
                let has_out = a.out_path.is_some();
                sensor::execute_trend(&a).map(|out| (out, has_out))
            }) {
                Ok((out, has_out)) => {
                    if !has_out {
                        write_stdout_graceful(&out);
                    }
                }
                Err(e) => {
                    eprintln!("radair-sensor trend error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("capture") => {
            match sensor::parse_capture_args(&args[2..]).and_then(|a| sensor::execute_capture(&a)) {
                Ok(out) => write_stdout_graceful(&out),
                Err(e) => {
                    eprintln!("radair-sensor capture error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("capture-multi") => match sensor::parse_capture_multi_args(&args[2..])
            .and_then(|a| sensor::execute_capture_multi(&a))
        {
            Ok(out) => write_stdout_graceful(&out),
            Err(e) => {
                eprintln!("radair-sensor capture-multi error: {e}");
                std::process::exit(1);
            }
        },
        Some("merge") => {
            match sensor::parse_merge_args(&args[2..]).and_then(|a| sensor::execute_merge(&a)) {
                Ok(out) => write_stdout_graceful(&out),
                Err(e) => {
                    eprintln!("radair-sensor merge error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("bench-gen") => match sensor::parse_bench_gen_args(&args[2..])
            .and_then(|a| sensor::execute_bench_gen(&a))
        {
            Ok(out) => write_stdout_graceful(&out),
            Err(e) => {
                eprintln!("radair-sensor bench-gen error: {e}");
                std::process::exit(1);
            }
        },
        Some("--capture-worker") => {
            if args.len() >= 5 {
                let plan = wifi_capture::LiveChannelPlan::from_cli_arg(&args[4]);
                let code =
                    wifi_capture::live::run_privileged_worker_stdio(&args[2], &args[3], plan);
                std::process::exit(code);
            } else {
                eprintln!("radair-sensor --capture-worker requires <guid> <dev> <plan>");
                std::process::exit(2);
            }
        }
        Some(other) => {
            eprintln!("Unknown subcommand '{other}'. Run 'radair-sensor --help'.");
            std::process::exit(2);
        }
    }
}
