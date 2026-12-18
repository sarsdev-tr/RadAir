// SPDX-License-Identifier: GPL-3.0-or-later
//! GUI-free RadAir headless sensor binary (`radair-sensor`) suitable for Raspberry Pi / Linux NOC.

mod sensor;

fn print_help() {
    let help = format!(
        "RadAir Sensor {} -- Unattended GUI-free 802.11 RF Telemetry Sensor\n\n\
         USAGE:\n{}\n\
         OPTIONS:\n  -h, --help      Print help information\n  -V, --version   Print version and GPL-3.0-or-later notice\n",
        env!("CARGO_PKG_VERSION"),
        sensor::usage_lines("radair-sensor"),
    );
    sensor::write_stdout_graceful("radair-sensor", &help);
}

fn main() {
    let args: Vec<String> = match std::env::args_os()
        .map(|os| os.into_string())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(v) => v,
        Err(bad) => {
            eprintln!(
                "radair-sensor error: non-UTF-8 command-line argument '{}'",
                bad.to_string_lossy()
            );
            std::process::exit(2);
        }
    };
    if let Some(sub) = args.get(1).map(String::as_str)
        && args[2..].iter().any(|a| a == "-h" || a == "--help")
        && let Some(help) = sensor::subcommand_help("radair-sensor", sub)
    {
        sensor::write_stdout_graceful("radair-sensor", &help);
        return;
    }
    match args.get(1).map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            print_help();
        }
        Some("-V" | "--version") => {
            let ver = format!(
                "radair-sensor {}\nCopyright (C) 2026 Mustafa Semih Arslan\nLicense GPL-3.0-or-later: GNU GPL version 3 or later.\nThis program comes with ABSOLUTELY NO WARRANTY.\n",
                env!("CARGO_PKG_VERSION")
            );
            sensor::write_stdout_graceful("radair-sensor", &ver);
        }
        Some("sensor") => {
            match sensor::parse_sensor_args(&args[2..]).and_then(|a| sensor::execute_sensor(&a)) {
                Ok(out) => sensor::write_stdout_graceful("radair-sensor", &out),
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
                        sensor::write_stdout_graceful("radair-sensor", &out);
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
                Ok(out) => sensor::write_stdout_graceful("radair-sensor", &out),
                Err(e) => {
                    eprintln!("radair-sensor capture error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("capture-multi") => match sensor::parse_capture_multi_args(&args[2..])
            .and_then(|a| sensor::execute_capture_multi(&a))
        {
            Ok(out) => sensor::write_stdout_graceful("radair-sensor", &out),
            Err(e) => {
                eprintln!("radair-sensor capture-multi error: {e}");
                std::process::exit(1);
            }
        },
        Some("merge") => {
            match sensor::parse_merge_args(&args[2..]).and_then(|a| sensor::execute_merge(&a)) {
                Ok(out) => sensor::write_stdout_graceful("radair-sensor", &out),
                Err(e) => {
                    eprintln!("radair-sensor merge error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("bench-gen") => match sensor::parse_bench_gen_args(&args[2..])
            .and_then(|a| sensor::execute_bench_gen(&a))
        {
            Ok(out) => sensor::write_stdout_graceful("radair-sensor", &out),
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
