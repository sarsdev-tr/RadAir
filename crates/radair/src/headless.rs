// SPDX-License-Identifier: GPL-3.0-or-later
//! Headless CLI automation (`analyze`, `diff`, `frames`, `qbss`, `timeline`, `unexplained`,
//! `whatif`, `validate`, `vendor-ie`) without spawning a GUI window.

use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use wifi_core::output::write_capture_output;

use wifi_core::filter::FilterPredicate;
use wifi_core::{
    CaptureAnalyzer, FRAME_EXPORT_CSV_HEADER, FcsFilterMode, FilterQuery, FrameExportRow,
    MacPseudonymizer, ObservationSeverity, ProvenanceMetadata, RfPolicyProfile,
    UnexplainedOccupancyReport, WhatIfConfig, WhatIfScenarioReport, anonymize_macs_in_text,
    diff_snapshots, synth_pcap, validate_what_if_before_after, write_frame_csv_row,
    write_frame_jsonl_row,
};

use crate::state::{RadAirState, ReportExportOptions};

fn write_output_file(path: &Path, body: &str, inputs: &[&Path]) -> Result<(), String> {
    let sidecars: Vec<_> = inputs
        .iter()
        .map(|p| wifi_capture::offline::dwell_sidecar_path(p))
        .collect();
    let sources: Vec<_> = inputs
        .iter()
        .copied()
        .chain(sidecars.iter().map(|p| p.as_path()))
        .collect();
    wifi_core::output::write_output_file(path, body, &sources)
}

/// Formats all headless analysis CLI usage lines for `--help`.
pub fn usage_lines() -> &'static str {
    "  radair analyze <TRACE|--sample> [--format json|md|html|csv|prescription-md|prescription-html|prescription-json] [--out PATH] [--filter DSL] [--policy default|enterprise|campus|wids_strict] [--psk SSID:PASS] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments] [--fail-on-wids] [--fail-on-critical]\n\
     \x20 radair diff <BEFORE|--sample> <AFTER|--sample> [--format md|json] [--out PATH] [--filter DSL] [--anonymize-macs KEY] [--keep-oui] [--deterministic]\n\
     \x20 radair frames <TRACE|--sample> [--format csv|jsonl] [--out PATH] [--filter DSL] [--psk KEY] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n\
     \x20 radair qbss <TRACE|--sample> [--format csv|jsonl] [--out PATH] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n\
     \x20 radair timeline <TRACE|--sample> [--per-second] [--format csv|jsonl] [--out PATH] [--filter DSL] [--deterministic] [--no-header-comments]\n\
     \x20 radair unexplained <TRACE|--sample> [--format csv|json|md] [--out PATH] [--filter DSL] [--deterministic] [--no-header-comments]\n\
     \x20 radair whatif <TRACE|--sample> [--disable-11b] [--retry-cap PCT] [--beacon-mult N] [--filter DSL] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--out PATH]\n\
     \x20 radair validate --scenario SCENARIO.json --before A --after B [--format md|json|csv] [--out PATH] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n\
     \x20 radair vendor-ie <TRACE|--sample> [--format csv|jsonl] [--out PATH] [--filter DSL] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n"
}

/// Returns per-subcommand `--help` text when `cmd` is a headless analysis subcommand.
pub fn subcommand_help(cmd: &str) -> Option<String> {
    let usage = match cmd {
        "analyze" => {
            "USAGE:\n  radair analyze <TRACE|--sample> [--format json|md|html|csv|prescription-md|prescription-html|prescription-json] [--out PATH] [--filter DSL] [--policy default|enterprise|campus|wids_strict] [--psk SSID:PASS] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments] [--fail-on-wids] [--fail-on-critical]\n"
        }
        "diff" => {
            "USAGE:\n  radair diff <BEFORE|--sample> <AFTER|--sample> [--format md|json] [--out PATH] [--filter DSL] [--anonymize-macs KEY] [--keep-oui] [--deterministic]\n"
        }
        "frames" => {
            "USAGE:\n  radair frames <TRACE|--sample> [--format csv|jsonl] [--out PATH] [--filter DSL] [--psk KEY] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n"
        }
        "qbss" => {
            "USAGE:\n  radair qbss <TRACE|--sample> [--format csv|jsonl] [--out PATH] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n"
        }
        "timeline" => {
            "USAGE:\n  radair timeline <TRACE|--sample> [--per-second] [--format csv|jsonl] [--out PATH] [--filter DSL] [--deterministic] [--no-header-comments]\n\nNOTES:\n  Timeline rows are always exported at 1-second bucket granularity; --per-second is accepted as an explicit clarity flag.\n"
        }
        "unexplained" => {
            "USAGE:\n  radair unexplained <TRACE|--sample> [--format csv|json|md] [--out PATH] [--filter DSL] [--deterministic] [--no-header-comments]\n"
        }
        "whatif" => {
            "USAGE:\n  radair whatif <TRACE|--sample> [--disable-11b] [--retry-cap PCT] [--beacon-mult N] [--filter DSL] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--out PATH]\n"
        }
        "validate" => {
            "USAGE:\n  radair validate --scenario SCENARIO.json --before A --after B [--format md|json|csv] [--out PATH] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n"
        }
        "vendor-ie" => {
            "USAGE:\n  radair vendor-ie <TRACE|--sample> [--format csv|jsonl] [--out PATH] [--filter DSL] [--anonymize-macs KEY] [--keep-oui] [--deterministic] [--no-header-comments]\n"
        }
        _ => return None,
    };
    Some(format!(
        "{usage}\nOPTIONS:\n  -h, --help      Print help information\n"
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadlessFormat {
    Json,
    Markdown,
    Html,
    Csv,
    PrescriptionMd,
    PrescriptionHtml,
    PrescriptionJson,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzeCliArgs {
    pub input: String,
    pub format: HeadlessFormat,
    pub out_path: Option<PathBuf>,
    pub filter: Option<String>,
    pub policy: RfPolicyProfile,
    pub psk: Option<String>,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
    pub no_header_comments: bool,
    pub fail_on_wids: bool,
    pub fail_on_critical: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffCliArgs {
    pub before: String,
    pub after: String,
    pub format: HeadlessFormat,
    pub out_path: Option<PathBuf>,
    pub filter: Option<String>,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramesCliArgs {
    pub input: String,
    pub jsonl: bool,
    pub out_path: Option<PathBuf>,
    pub filter: Option<String>,
    pub psk: Option<String>,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
    pub no_header_comments: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QbssCliArgs {
    pub input: String,
    pub jsonl: bool,
    pub out_path: Option<PathBuf>,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
    pub no_header_comments: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineCliArgs {
    pub input: String,
    pub jsonl: bool,
    pub out_path: Option<PathBuf>,
    pub filter: Option<String>,
    pub deterministic: bool,
    pub no_header_comments: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnexplainedCliArgs {
    pub input: String,
    pub format: HeadlessFormat,
    pub out_path: Option<PathBuf>,
    pub filter: Option<String>,
    pub deterministic: bool,
    pub no_header_comments: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WhatIfCliArgs {
    pub input: String,
    pub disable_11b: bool,
    pub retry_cap_pct: Option<f32>,
    pub beacon_mult: u8,
    pub filter: Option<String>,
    pub out_path: Option<PathBuf>,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateCliArgs {
    pub scenario_path: PathBuf,
    pub before: String,
    pub after: String,
    pub format: HeadlessFormat,
    pub out_path: Option<PathBuf>,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
    pub no_header_comments: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorIeCliArgs {
    pub input: String,
    pub jsonl: bool,
    pub out_path: Option<PathBuf>,
    pub filter: Option<String>,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
    pub no_header_comments: bool,
}

fn take_opt_val<'a>(args: &'a [String], i: &mut usize, err: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| err.to_owned())
}

fn parse_csv_or_jsonl_format(raw: &str, cmd_name: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "csv" => Ok(false),
        "jsonl" => Ok(true),
        other => Err(format!(
            "Unsupported --format '{other}' for '{cmd_name}'. Expected csv or jsonl."
        )),
    }
}

#[derive(Default)]
struct CommonCliFlags {
    out_path: Option<PathBuf>,
    filter: Option<String>,
    anonymize_key: Option<String>,
    keep_oui: bool,
    deterministic: bool,
    no_header_comments: bool,
}

impl CommonCliFlags {
    fn try_consume(
        &mut self,
        args: &[String],
        i: &mut usize,
        allow_filter: bool,
        allow_anon: bool,
        allow_no_hdr: bool,
    ) -> Result<bool, String> {
        match args[*i].as_str() {
            "--out" | "-o" => {
                self.out_path = Some(PathBuf::from(take_opt_val(args, i, "--out requires path")?));
                Ok(true)
            }
            "--filter" if allow_filter => {
                self.filter = Some(take_opt_val(args, i, "--filter requires DSL")?.to_owned());
                Ok(true)
            }
            "--anonymize-macs" if allow_anon => {
                let key = take_opt_val(args, i, "--anonymize-macs requires KEY")?;
                if key.trim().is_empty() {
                    return Err("--anonymize-macs KEY must not be empty".into());
                }
                self.anonymize_key = Some(key.to_owned());
                Ok(true)
            }
            "--keep-oui" if allow_anon => {
                self.keep_oui = true;
                Ok(true)
            }
            "--deterministic" => {
                self.deterministic = true;
                Ok(true)
            }
            "--no-header-comments" if allow_no_hdr => {
                self.no_header_comments = true;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

fn push_single_positional(
    slot: &mut Option<String>,
    val: &str,
    cmd_name: &str,
) -> Result<(), String> {
    if val.starts_with('-') {
        return Err(format!("Unknown option for '{cmd_name}': {val}"));
    }
    if slot.is_none() {
        *slot = Some(val.to_owned());
        Ok(())
    } else {
        Err(format!("Unexpected extra argument: {val}"))
    }
}

fn parse_analyze_format(raw: &str) -> Result<HeadlessFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "json" => Ok(HeadlessFormat::Json),
        "md" | "markdown" => Ok(HeadlessFormat::Markdown),
        "html" | "htm" => Ok(HeadlessFormat::Html),
        "csv" => Ok(HeadlessFormat::Csv),
        "prescription-md" => Ok(HeadlessFormat::PrescriptionMd),
        "prescription-html" => Ok(HeadlessFormat::PrescriptionHtml),
        "prescription-json" => Ok(HeadlessFormat::PrescriptionJson),
        other => Err(format!(
            "Unsupported --format '{other}' for 'analyze'. Expected json, md, html, csv, prescription-md, prescription-html, or prescription-json."
        )),
    }
}

fn parse_diff_format(raw: &str) -> Result<HeadlessFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "md" | "markdown" => Ok(HeadlessFormat::Markdown),
        "json" => Ok(HeadlessFormat::Json),
        other => Err(format!(
            "Unsupported --format '{other}' for 'diff'. Expected md or json."
        )),
    }
}

fn parse_csv_json_md_format(raw: &str, cmd_name: &str) -> Result<HeadlessFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "csv" => Ok(HeadlessFormat::Csv),
        "json" => Ok(HeadlessFormat::Json),
        "md" | "markdown" => Ok(HeadlessFormat::Markdown),
        other => Err(format!(
            "Unsupported --format '{other}' for '{cmd_name}'. Expected csv, json, or md."
        )),
    }
}

/// Parses arguments following `radair analyze ...`.
pub fn parse_analyze_args(args: &[String]) -> Result<AnalyzeCliArgs, String> {
    let mut input: Option<String> = None;
    let mut format = HeadlessFormat::Json;
    let mut common = CommonCliFlags::default();
    let mut policy = RfPolicyProfile::Default;
    let mut psk = None;
    let mut fail_on_wids = false;
    let mut fail_on_critical = false;

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, true, true, true)? {
            match args[i].as_str() {
                "--sample" => input = Some("--sample".to_owned()),
                "--format" | "-f" => {
                    format = parse_analyze_format(take_opt_val(
                        args,
                        &mut i,
                        "--format requires a value",
                    )?)?;
                }
                "--policy" => {
                    policy = RfPolicyProfile::try_from_slug(take_opt_val(
                        args,
                        &mut i,
                        "--policy requires a profile name",
                    )?)?;
                }
                "--psk" => {
                    psk = Some(
                        take_opt_val(
                            args,
                            &mut i,
                            "--psk requires 'SSID:passphrase' or 'PMK:<hex>'",
                        )?
                        .to_owned(),
                    );
                }
                "--fail-on-wids" => fail_on_wids = true,
                "--fail-on-critical" => fail_on_critical = true,
                other => push_single_positional(&mut input, other, "analyze")?,
            }
        }
        i += 1;
    }

    let input = input.ok_or("Missing input trace path (or '--sample') for 'analyze'.")?;
    Ok(AnalyzeCliArgs {
        input,
        format,
        out_path: common.out_path,
        filter: common.filter,
        policy,
        psk,
        anonymize_key: common.anonymize_key,
        keep_oui: common.keep_oui,
        deterministic: common.deterministic,
        no_header_comments: common.no_header_comments,
        fail_on_wids,
        fail_on_critical,
    })
}

/// Parses arguments following `radair diff <BEFORE> <AFTER> ...`.
pub fn parse_diff_args(args: &[String]) -> Result<DiffCliArgs, String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut format = HeadlessFormat::Markdown;
    let mut common = CommonCliFlags::default();

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, true, true, false)? {
            match args[i].as_str() {
                "--sample" => positionals.push("--sample".to_owned()),
                "--format" | "-f" => {
                    format = parse_diff_format(take_opt_val(
                        args,
                        &mut i,
                        "--format requires md or json",
                    )?)?;
                }
                other if other.starts_with('-') => {
                    return Err(format!("Unknown option for 'diff': {other}"));
                }
                positional => positionals.push(positional.to_owned()),
            }
        }
        i += 1;
    }

    if positionals.len() != 2 {
        return Err(
            "Expected exactly 2 trace inputs for 'diff': radair diff <BEFORE> <AFTER>".into(),
        );
    }

    Ok(DiffCliArgs {
        before: positionals[0].clone(),
        after: positionals[1].clone(),
        format,
        out_path: common.out_path,
        filter: common.filter,
        anonymize_key: common.anonymize_key,
        keep_oui: common.keep_oui,
        deterministic: common.deterministic,
    })
}

/// Parses arguments following `radair frames ...`.
pub fn parse_frames_args(args: &[String]) -> Result<FramesCliArgs, String> {
    let mut input: Option<String> = None;
    let mut jsonl = false;
    let mut common = CommonCliFlags::default();
    let mut psk = None;

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, true, true, true)? {
            match args[i].as_str() {
                "--sample" => input = Some("--sample".to_owned()),
                "--format" | "-f" => {
                    jsonl = parse_csv_or_jsonl_format(
                        take_opt_val(args, &mut i, "--format requires csv or jsonl")?,
                        "frames",
                    )?;
                }
                "--psk" => {
                    psk = Some(take_opt_val(args, &mut i, "--psk requires key spec")?.to_owned());
                }
                other => push_single_positional(&mut input, other, "frames")?,
            }
        }
        i += 1;
    }

    Ok(FramesCliArgs {
        input: input.ok_or("Missing trace path or '--sample' for 'frames'.")?,
        jsonl,
        out_path: common.out_path,
        filter: common.filter,
        psk,
        anonymize_key: common.anonymize_key,
        keep_oui: common.keep_oui,
        deterministic: common.deterministic,
        no_header_comments: common.no_header_comments,
    })
}

/// Parses arguments following `radair qbss ...`.
pub fn parse_qbss_args(args: &[String]) -> Result<QbssCliArgs, String> {
    let mut input: Option<String> = None;
    let mut jsonl = false;
    let mut common = CommonCliFlags::default();

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, false, true, true)? {
            match args[i].as_str() {
                "--sample" => input = Some("--sample".to_owned()),
                "--format" | "-f" => {
                    jsonl = parse_csv_or_jsonl_format(
                        take_opt_val(args, &mut i, "--format requires csv or jsonl")?,
                        "qbss",
                    )?;
                }
                other => push_single_positional(&mut input, other, "qbss")?,
            }
        }
        i += 1;
    }

    Ok(QbssCliArgs {
        input: input.ok_or("Missing trace path or '--sample' for 'qbss'.")?,
        jsonl,
        out_path: common.out_path,
        anonymize_key: common.anonymize_key,
        keep_oui: common.keep_oui,
        deterministic: common.deterministic,
        no_header_comments: common.no_header_comments,
    })
}

/// Parses arguments following `radair timeline ...`.
pub fn parse_timeline_args(args: &[String]) -> Result<TimelineCliArgs, String> {
    let mut input: Option<String> = None;
    let mut jsonl = false;
    let mut common = CommonCliFlags::default();

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, true, false, true)? {
            match args[i].as_str() {
                "--sample" => input = Some("--sample".to_owned()),
                // Timeline exports always emit 1-second buckets; --per-second is an explicit clarity alias.
                "--per-second" => {}
                "--format" | "-f" => {
                    jsonl = parse_csv_or_jsonl_format(
                        take_opt_val(args, &mut i, "--format requires csv or jsonl")?,
                        "timeline",
                    )?;
                }
                other => push_single_positional(&mut input, other, "timeline")?,
            }
        }
        i += 1;
    }

    Ok(TimelineCliArgs {
        input: input.ok_or("Missing trace path or '--sample' for 'timeline'.")?,
        jsonl,
        out_path: common.out_path,
        filter: common.filter,
        deterministic: common.deterministic,
        no_header_comments: common.no_header_comments,
    })
}

/// Parses arguments following `radair unexplained ...`.
pub fn parse_unexplained_args(args: &[String]) -> Result<UnexplainedCliArgs, String> {
    let mut input: Option<String> = None;
    let mut format = HeadlessFormat::Csv;
    let mut common = CommonCliFlags::default();

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, true, false, true)? {
            match args[i].as_str() {
                "--sample" => input = Some("--sample".to_owned()),
                "--format" | "-f" => {
                    format = parse_csv_json_md_format(
                        take_opt_val(args, &mut i, "--format requires csv, json, or md")?,
                        "unexplained",
                    )?;
                }
                other => push_single_positional(&mut input, other, "unexplained")?,
            }
        }
        i += 1;
    }

    Ok(UnexplainedCliArgs {
        input: input.ok_or("Missing trace path or '--sample' for 'unexplained'.")?,
        format,
        out_path: common.out_path,
        filter: common.filter,
        deterministic: common.deterministic,
        no_header_comments: common.no_header_comments,
    })
}

/// Parses arguments following `radair whatif ...`.
pub fn parse_whatif_args(args: &[String]) -> Result<WhatIfCliArgs, String> {
    let mut input: Option<String> = None;
    let mut disable_11b = false;
    let mut retry_cap_pct = None;
    let mut beacon_mult = 1u8;
    let mut common = CommonCliFlags::default();

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, true, true, false)? {
            match args[i].as_str() {
                "--sample" => input = Some("--sample".to_owned()),
                "--disable-11b" => disable_11b = true,
                "--retry-cap" => {
                    let v = take_opt_val(args, &mut i, "--retry-cap requires percentage")?;
                    let parsed = v
                        .parse::<f32>()
                        .map_err(|_| format!("Invalid --retry-cap '{v}'"))?;
                    if !parsed.is_finite() {
                        return Err(format!("Invalid --retry-cap '{v}'"));
                    }
                    retry_cap_pct = Some(parsed.clamp(1.0, 99.0));
                }
                "--beacon-mult" => {
                    let v = take_opt_val(args, &mut i, "--beacon-mult requires 1, 2, or 3")?;
                    beacon_mult = v
                        .parse::<u8>()
                        .map_err(|_| format!("Invalid --beacon-mult '{v}'"))?
                        .clamp(1, 4);
                }
                other => push_single_positional(&mut input, other, "whatif")?,
            }
        }
        i += 1;
    }

    Ok(WhatIfCliArgs {
        input: input.ok_or("Missing trace path or '--sample' for 'whatif'.")?,
        disable_11b,
        retry_cap_pct,
        beacon_mult,
        filter: common.filter,
        out_path: common.out_path,
        anonymize_key: common.anonymize_key,
        keep_oui: common.keep_oui,
        deterministic: common.deterministic,
    })
}

/// Parses arguments following `radair validate ...`.
pub fn parse_validate_args(args: &[String]) -> Result<ValidateCliArgs, String> {
    let mut scenario_path = None;
    let mut before = None;
    let mut after = None;
    let mut format = HeadlessFormat::Markdown;
    let mut common = CommonCliFlags::default();

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, false, true, true)? {
            match args[i].as_str() {
                "--scenario" | "-s" => {
                    scenario_path = Some(PathBuf::from(take_opt_val(
                        args,
                        &mut i,
                        "--scenario requires JSON file path",
                    )?));
                }
                "--before" | "-b" => {
                    before = Some(
                        take_opt_val(args, &mut i, "--before requires trace path")?.to_owned(),
                    );
                }
                "--after" | "-a" => {
                    after =
                        Some(take_opt_val(args, &mut i, "--after requires trace path")?.to_owned());
                }
                "--format" | "-f" => {
                    format = parse_csv_json_md_format(
                        take_opt_val(args, &mut i, "--format requires md, json, or csv")?,
                        "validate",
                    )?;
                }
                other => return Err(format!("Unknown option for 'validate': {other}")),
            }
        }
        i += 1;
    }

    Ok(ValidateCliArgs {
        scenario_path: scenario_path.ok_or("Missing --scenario SCENARIO.json for 'validate'.")?,
        before: before.ok_or("Missing --before A.pcapng for 'validate'.")?,
        after: after.ok_or("Missing --after B.pcapng for 'validate'.")?,
        format,
        out_path: common.out_path,
        anonymize_key: common.anonymize_key,
        keep_oui: common.keep_oui,
        deterministic: common.deterministic,
        no_header_comments: common.no_header_comments,
    })
}

/// Parses arguments following `radair vendor-ie ...`.
pub fn parse_vendor_ie_args(args: &[String]) -> Result<VendorIeCliArgs, String> {
    let mut input: Option<String> = None;
    let mut jsonl = false;
    let mut common = CommonCliFlags::default();

    let mut i = 0usize;
    while i < args.len() {
        if !common.try_consume(args, &mut i, true, true, true)? {
            match args[i].as_str() {
                "--sample" => input = Some("--sample".to_owned()),
                "--format" | "-f" => {
                    jsonl = parse_csv_or_jsonl_format(
                        take_opt_val(args, &mut i, "--format requires csv or jsonl")?,
                        "vendor-ie",
                    )?;
                }
                other => push_single_positional(&mut input, other, "vendor-ie")?,
            }
        }
        i += 1;
    }

    Ok(VendorIeCliArgs {
        input: input.ok_or("Missing trace path or '--sample' for 'vendor-ie'.")?,
        jsonl,
        out_path: common.out_path,
        filter: common.filter,
        anonymize_key: common.anonymize_key,
        keep_oui: common.keep_oui,
        deterministic: common.deterministic,
        no_header_comments: common.no_header_comments,
    })
}

fn parse_valid_filter(filter: Option<&str>) -> Result<FilterQuery, String> {
    let Some(f) = filter else {
        return Ok(FilterQuery::default());
    };
    let query = FilterQuery::parse(f);
    if !query.invalid_tokens.is_empty() {
        return Err(format!(
            "Invalid filter token(s): {}",
            query.invalid_tokens.join(", ")
        ));
    }
    Ok(query)
}

fn load_state_sync(
    source: &str,
    policy: RfPolicyProfile,
    psk: Option<&str>,
    filter: Option<&str>,
) -> Result<RadAirState, String> {
    let query = parse_valid_filter(filter)?;
    if query.has_packet_level_predicates() {
        return Err("This summary does not support frame filters. Use the frames command.".into());
    }
    let mut state = RadAirState::new_headless(policy);

    if source == "--sample" {
        state.load_sample_capture();
        if let Some(p) = psk {
            if p.trim().is_empty() {
                return Err("Invalid or empty --psk specification".into());
            }
            state.wpa_psk_input = p.to_owned();
            state.apply_wpa_psk();
            if let Some(err) = state.wpa_modal_error.clone() {
                return Err(err);
            }
        }
        if let Some(f) = filter {
            state.filter_text = f.to_owned();
            state.rebuild_snapshot();
        }
        return Ok(state);
    }

    if let Some(p) = psk
        && state.stage_wpa_keyring_from_str(p) == 0
    {
        return Err("Invalid or empty --psk specification".into());
    }
    let path = Path::new(source);
    let dwell_path = wifi_capture::offline::dwell_sidecar_path(path);
    if let Ok(segs) = wifi_capture::offline::read_dwell_csv(&dwell_path) {
        state.analyzer.set_dwell_segments(segs);
    }

    let mut loaded = 0usize;
    let (_count, _dur, meta) = wifi_capture::offline::read_file_packets_with_meta(
        path,
        |ts_us, mut data| {
            if data.len() > crate::state::MAX_PACKET_BYTES {
                data.truncate(crate::state::MAX_PACKET_BYTES);
            }
            state.analyzer.ingest_radiotap_packet(&data, ts_us);
            loaded += 1;
            true
        },
        |_| {},
        true,
    )
    .map_err(|e| format!("{}: {}", e.what_happened, e.why_it_happened))?;

    state.source_path = Some(path.to_owned());
    state.last_file_metadata = Some(meta);
    state.source_label = format!("{source} ({loaded} frames)");
    if let Some(f) = filter {
        state.filter_text = f.to_owned();
    }
    state.rebuild_snapshot();
    Ok(state)
}

/// Runs headless `analyze`, returning `(exit_code, report_text)` on success.
pub fn execute_analyze(args: &AnalyzeCliArgs) -> Result<(i32, String), String> {
    let state = load_state_sync(
        &args.input,
        args.policy,
        args.psk.as_deref(),
        args.filter.as_deref(),
    )?;
    let opts = ReportExportOptions {
        cli_args: format!("analyze {}", args.input),
        anonymize_key: args.anonymize_key.clone(),
        keep_oui: args.keep_oui,
        deterministic: args.deterministic,
        include_csv_comments: !args.no_header_comments,
    };
    let report = match args.format {
        HeadlessFormat::Json => state.build_audit_report_json_with_opts(&opts),
        HeadlessFormat::Markdown => state.build_audit_report_markdown_with_opts(&opts),
        HeadlessFormat::Html => state.build_audit_report_html_with_opts(&opts),
        HeadlessFormat::Csv => state.build_audit_report_csv_with_opts(&opts),
        HeadlessFormat::PrescriptionMd => state.build_prescription_report(&opts).to_markdown(),
        HeadlessFormat::PrescriptionHtml => state.build_prescription_report(&opts).to_html(),
        HeadlessFormat::PrescriptionJson => state.build_prescription_report(&opts).to_json(),
    };
    if let Some(ref out_path) = args.out_path {
        write_output_file(out_path, &report, &[Path::new(&args.input)])?;
    }

    let has_wids = state.snapshot.observations.iter().any(|o| o.kind.is_wids());
    let has_crit = state
        .snapshot
        .observations
        .iter()
        .any(|o| o.severity == ObservationSeverity::Critical);
    let code = if (args.fail_on_wids && has_wids) || (args.fail_on_critical && has_crit) {
        2
    } else {
        0
    };
    Ok((code, report))
}

/// Runs headless `diff`, returning `(exit_code, report_text)` on success.
pub fn execute_diff(args: &DiffCliArgs) -> Result<(i32, String), String> {
    let before_state = load_state_sync(
        &args.before,
        RfPolicyProfile::Default,
        None,
        args.filter.as_deref(),
    )?;
    let after_state = load_state_sync(
        &args.after,
        RfPolicyProfile::Default,
        None,
        args.filter.as_deref(),
    )?;
    let opts = ReportExportOptions {
        cli_args: format!("diff {} {}", args.before, args.after),
        anonymize_key: args.anonymize_key.clone(),
        keep_oui: args.keep_oui,
        deterministic: args.deterministic,
        include_csv_comments: true,
    };
    let pseudo = args
        .anonymize_key
        .as_deref()
        .map(|k| MacPseudonymizer::try_new(k, args.keep_oui))
        .transpose()
        .map_err(|e| e.to_owned())?;
    let prov = before_state.build_provenance(&opts);
    let diff = diff_snapshots(&before_state.snapshot, &after_state.snapshot);
    let report = match args.format {
        HeadlessFormat::Json => {
            diff.to_json_with_opts(&args.before, &args.after, Some(&prov), pseudo.as_ref())
        }
        _ => diff.to_markdown_with_opts(&args.before, &args.after, Some(&prov), pseudo.as_ref()),
    };
    if let Some(ref out_path) = args.out_path {
        write_output_file(
            out_path,
            &report,
            &[Path::new(&args.before), Path::new(&args.after)],
        )?;
    }
    Ok((0, report))
}

fn build_streaming_provenance(
    args: &FramesCliArgs,
    pseudo: Option<&MacPseudonymizer>,
) -> ProvenanceMetadata {
    let mut prov = ProvenanceMetadata::new(&args.input, "frames-stream", args.deterministic);
    prov.cli_args = format!("frames {}", args.input);
    prov.filter_dsl = args
        .filter
        .as_deref()
        .map(|f| anonymize_macs_in_text(f, pseudo));
    prov.anonymized_macs = args.anonymize_key.is_some();
    prov.keep_oui = args.keep_oui;
    let input_path = Path::new(&args.input);
    if args.input == "--sample" {
        let b = synth_pcap::generate_sample_pcapng_bytes();
        prov.input_bytes = Some(b.len() as u64);
        prov.input_sha256 = Some(wifi_core::sha256_hex_bytes(&b));
    } else if input_path.metadata().is_ok_and(|m| m.is_file())
        && let Ok(meta) = wifi_capture::offline::read_pcapng_capture_metadata(input_path)
    {
        prov.input_bytes = Some(meta.file_bytes);
        prov.input_sha256 = Some(meta.file_sha256);
        prov.pcapng_shb_hardware = meta.shb_hardware;
        prov.pcapng_shb_os = meta.shb_os;
        prov.pcapng_if_name = meta.if_name;
    }
    prov
}

fn frame_matches_filter(
    query: &FilterQuery,
    frame: &wifi_core::ParsedFrame,
    raw: &[u8],
    analyzer: &CaptureAnalyzer,
) -> bool {
    use std::cell::OnceCell;

    if query.is_empty() {
        return true;
    }
    let meta_opt = frame.bssid.and_then(|b| analyzer.catalog.get(&b));
    let ssid_cell: OnceCell<String> = OnceCell::new();
    let bssid_cell: OnceCell<String> = OnceCell::new();
    let sta_cell: OnceCell<String> = OnceCell::new();
    let subtype_cell: OnceCell<String> = OnceCell::new();
    let phy_cell: OnceCell<String> = OnceCell::new();

    let get_ssid = || -> &str {
        ssid_cell
            .get_or_init(|| {
                meta_opt
                    .map(|m| m.ssid.to_ascii_lowercase())
                    .or_else(|| {
                        frame
                            .ies
                            .as_ref()
                            .and_then(|ies| ies.ssid.as_ref())
                            .map(|s| s.to_ascii_lowercase())
                    })
                    .unwrap_or_default()
            })
            .as_str()
    };
    let get_bssid = || -> &str {
        bssid_cell
            .get_or_init(|| {
                frame
                    .bssid
                    .map(|m| m.to_string().to_ascii_lowercase())
                    .unwrap_or_default()
            })
            .as_str()
    };
    let get_sta = || -> &str {
        sta_cell
            .get_or_init(|| {
                frame
                    .station_mac
                    .map(|m| m.to_string().to_ascii_lowercase())
                    .unwrap_or_default()
            })
            .as_str()
    };
    let get_subtype = || -> &str {
        subtype_cell
            .get_or_init(|| frame.subtype.label().to_ascii_lowercase())
            .as_str()
    };
    let get_phy = || -> &str {
        phy_cell
            .get_or_init(|| frame.airtime.phy.short_label().to_ascii_lowercase())
            .as_str()
    };

    query
        .eval_kleene(|pred| match pred {
            FilterPredicate::Channel(ch) => Some(frame.channel == *ch),
            FilterPredicate::Band(b) => Some(frame.band == *b),
            FilterPredicate::ChannelWidthMhz(w) => Some(frame.airtime.bw_mhz == *w),
            FilterPredicate::PhyContains(q) => Some(get_phy().contains(q)),
            FilterPredicate::FrameKindMatch(k) => Some(frame.kind == *k),
            FilterPredicate::SubtypeContains(q) => Some(get_subtype().contains(q)),
            FilterPredicate::StationContains(q) => Some(get_sta().contains(q)),
            FilterPredicate::BssidContains(q) => Some(get_bssid().contains(q)),
            FilterPredicate::SsidContains(q) => Some(get_ssid().contains(q)),
            FilterPredicate::VendorContains(q) => {
                Some(meta_opt.is_some_and(|m| m.vendor_short.to_ascii_lowercase().contains(q)))
            }
            FilterPredicate::SecurityContains(q) => Some(meta_opt.is_some_and(|m| {
                if q == "weak" {
                    m.security.is_weak()
                } else {
                    m.security.label().to_ascii_lowercase().contains(q)
                }
            })),
            FilterPredicate::MinRssiDbm { dbm, inclusive } => Some(
                frame
                    .rssi_dbm
                    .is_some_and(|r| if *inclusive { r >= *dbm } else { r > *dbm }),
            ),
            FilterPredicate::MaxRssiDbm { dbm, inclusive } => Some(
                frame
                    .rssi_dbm
                    .is_some_and(|r| if *inclusive { r <= *dbm } else { r < *dbm }),
            ),
            FilterPredicate::HasIeTag(tag) => Some(
                frame
                    .ies
                    .as_ref()
                    .is_some_and(|ies| ies.ies.iter().any(|d| d.tag_id == *tag)),
            ),
            FilterPredicate::HasVendorOui(oui) => Some(frame.ies.as_ref().is_some_and(|ies| {
                ies.ies
                    .iter()
                    .any(|d| d.tag_id == 0xDD && d.raw_payload.get(0..3) == Some(&oui[..]))
            })),
            FilterPredicate::DecryptedOnly => {
                Some(frame.protected && analyzer.wpa_decryptor.try_decrypt_frame(raw).is_some())
            }
            FilterPredicate::FreeText(q) => Some(
                get_ssid().contains(q)
                    || get_bssid().contains(q)
                    || get_sta().contains(q)
                    || meta_opt.is_some_and(|m| m.vendor_short.to_ascii_lowercase().contains(q)),
            ),
            FilterPredicate::MinRetryPct(_)
            | FilterPredicate::MinAirtimePct(_)
            | FilterPredicate::HasWarning
            | FilterPredicate::HasWids => None,
        })
        .unwrap_or(true)
}

/// Streams per-frame metrics directly to `writer` in O(1) memory with 1-based `frame_no`.
pub fn execute_frames_to_writer<W: Write>(
    args: &FramesCliArgs,
    writer: &mut W,
) -> Result<u64, String> {
    let mut analyzer = if let Some(ref psk) = args.psk {
        let mut st = RadAirState::new_headless(RfPolicyProfile::Default);
        if st.stage_wpa_keyring_from_str(psk) == 0 {
            return Err("Invalid or empty --psk specification".into());
        }
        std::mem::take(&mut st.analyzer)
    } else {
        CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly)
    };
    let query = parse_valid_filter(args.filter.as_deref())?;
    let unsupported: Vec<&'static str> = query
        .predicates
        .iter()
        .filter_map(|p| match p {
            FilterPredicate::MinRetryPct(_) => Some("retry>"),
            FilterPredicate::MinAirtimePct(_) => Some("airtime>"),
            FilterPredicate::HasWarning => Some("warn:"),
            FilterPredicate::HasWids => Some("wids:"),
            _ => None,
        })
        .collect();
    if !unsupported.is_empty() {
        return Err(format!(
            "Filter predicate(s) [{}] require full-trace aggregation and are not supported in streaming `frames` mode; use `analyze --filter` or frame-level predicates (ch:, band:, bssid:, ssid:, type:, subtype:, rssi>, ie:, oui:, decrypted:true).",
            unsupported.join(", ")
        ));
    }
    let pseudo = args
        .anonymize_key
        .as_deref()
        .map(|k| MacPseudonymizer::try_new(k, args.keep_oui))
        .transpose()
        .map_err(|e| e.to_owned())?;

    if !args.jsonl {
        if !args.no_header_comments {
            let prov = build_streaming_provenance(args, pseudo.as_ref());
            if let Err(e) = writer.write_all(prov.to_csv_comment_header().as_bytes()) {
                if e.kind() == std::io::ErrorKind::BrokenPipe {
                    return Ok(0);
                }
                return Err(format!("Failed writing CSV provenance: {e}"));
            }
        }
        if let Err(e) = write!(writer, "{FRAME_EXPORT_CSV_HEADER}") {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(0);
            }
            return Err(format!("Failed writing frames CSV header: {e}"));
        }
    }

    let mut frame_no = 0u64;
    let mut first_ts: Option<u64> = None;
    let mut write_err: Option<String> = None;
    let mut broken_pipe = false;
    let mut emit_pkt = |ts_us: u64, data: &[u8]| -> bool {
        frame_no += 1;
        let f_start = *first_ts.get_or_insert(ts_us);
        let rel_ts_us = ts_us.saturating_sub(f_start);
        match analyzer.ingest_radiotap_packet(data, ts_us) {
            Some(parsed) => {
                if !frame_matches_filter(&query, &parsed, data, &analyzer) {
                    return true;
                }
                let row =
                    FrameExportRow::from_parsed(frame_no, rel_ts_us, &parsed, pseudo.as_ref());
                let res = if args.jsonl {
                    write_frame_jsonl_row(writer, &row)
                } else {
                    write_frame_csv_row(writer, &row)
                };
                if let Err(e) = res {
                    if e.kind() == std::io::ErrorKind::BrokenPipe {
                        broken_pipe = true;
                    } else {
                        write_err = Some(format!("Failed writing frame row: {e}"));
                    }
                    return false;
                }
            }
            None => {
                if !query.is_empty() {
                    return true;
                }
                let row = FrameExportRow::parse_error(frame_no, ts_us, rel_ts_us);
                let res = if args.jsonl {
                    write_frame_jsonl_row(writer, &row)
                } else {
                    write_frame_csv_row(writer, &row)
                };
                if let Err(e) = res {
                    if e.kind() == std::io::ErrorKind::BrokenPipe {
                        broken_pipe = true;
                    } else {
                        write_err = Some(format!("Failed writing parse_error row: {e}"));
                    }
                    return false;
                }
            }
        }
        true
    };

    if args.input == "--sample" {
        let bytes = synth_pcap::generate_sample_pcapng_bytes();
        let packets = wifi_core::extract_raw_packets_from_bytes(&bytes)
            .map_err(|e| format!("Sample decode failed: {e}"))?;
        for (ts_us, data) in &packets {
            if !emit_pkt(*ts_us, data) {
                break;
            }
        }
    } else {
        wifi_capture::offline::read_file_packets(
            Path::new(&args.input),
            |ts_us, data| emit_pkt(ts_us, &data),
            |_| {},
        )
        .map_err(|e| format!("{}: {}", e.what_happened, e.why_it_happened))?;
    }

    if let Some(err) = write_err {
        return Err(err);
    }
    if !broken_pipe
        && let Err(e) = writer.flush()
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(format!("Failed flushing frames output: {e}"));
    }
    Ok(frame_no)
}

/// Runs headless `frames`, writing directly to `out_path` or stdout in O(1) memory.
pub fn execute_frames_cli(args: &FramesCliArgs) -> Result<(), String> {
    if let Some(ref out_path) = args.out_path {
        write_capture_output(out_path, &[Path::new(&args.input)], |file| {
            execute_frames_to_writer(args, &mut BufWriter::with_capacity(128 * 1024, file))
                .map(|_| ())
        })?;
    } else {
        let stdout = std::io::stdout();
        let mut w = BufWriter::with_capacity(128 * 1024, stdout.lock());
        let _ = execute_frames_to_writer(args, &mut w)?;
    }
    Ok(())
}

/// Runs headless `qbss` export.
pub fn execute_qbss(args: &QbssCliArgs) -> Result<String, String> {
    let state = load_state_sync(&args.input, RfPolicyProfile::Default, None, None)?;
    let opts = ReportExportOptions {
        cli_args: format!("qbss {}", args.input),
        anonymize_key: args.anonymize_key.clone(),
        keep_oui: args.keep_oui,
        deterministic: args.deterministic,
        include_csv_comments: !args.no_header_comments,
    };
    let pseudo = args
        .anonymize_key
        .as_deref()
        .map(|k| MacPseudonymizer::try_new(k, args.keep_oui))
        .transpose()
        .map_err(|e| e.to_owned())?;
    let prov = state.build_provenance(&opts);
    let mut buf = Vec::new();
    if args.jsonl {
        state
            .analyzer
            .qbss_store
            .write_jsonl(&mut buf, pseudo.as_ref())
            .map_err(|e| format!("Failed writing QBSS JSONL: {e}"))?;
    } else {
        let prov_opt = (!args.no_header_comments).then_some(&prov);
        state
            .analyzer
            .qbss_store
            .write_csv(&mut buf, prov_opt, pseudo.as_ref())
            .map_err(|e| format!("Failed writing QBSS CSV: {e}"))?;
    }
    let out_str = String::from_utf8(buf).map_err(|e| e.to_string())?;
    if let Some(ref p) = args.out_path {
        write_output_file(p, &out_str, &[Path::new(&args.input)])?;
    }
    Ok(out_str)
}

fn compute_filtered_unexplained(
    state: &RadAirState,
    has_filter: bool,
) -> UnexplainedOccupancyReport {
    let mut report = state.unexplained.clone();
    if has_filter {
        let allowed_ch: std::collections::BTreeSet<(wifi_core::Band, u8)> = state
            .snapshot
            .tree
            .channels
            .iter()
            .map(|c| (c.band, c.channel))
            .collect();
        report
            .timeline_points
            .retain(|p| allowed_ch.contains(&(p.band, p.channel)));
        report
            .channels
            .retain(|c| allowed_ch.contains(&(c.band, c.channel)));
    }
    report
}

/// Runs headless per-second timeline export (`--per-second` is always active).
pub fn execute_timeline(args: &TimelineCliArgs) -> Result<String, String> {
    let state = load_state_sync(
        &args.input,
        RfPolicyProfile::Default,
        None,
        args.filter.as_deref(),
    )?;
    let opts = ReportExportOptions {
        cli_args: format!("timeline {}", args.input),
        anonymize_key: None,
        keep_oui: false,
        deterministic: args.deterministic,
        include_csv_comments: !args.no_header_comments,
    };
    let prov = state.build_provenance(&opts);
    let report = compute_filtered_unexplained(&state, args.filter.is_some());
    let mut buf = Vec::new();
    if args.jsonl {
        report
            .write_timeline_jsonl(&mut buf)
            .map_err(|e| format!("Failed writing timeline JSONL: {e}"))?;
    } else {
        let prov_opt = (!args.no_header_comments).then_some(&prov);
        report
            .write_timeline_csv(&mut buf, prov_opt)
            .map_err(|e| format!("Failed writing timeline CSV: {e}"))?;
    }
    let out_str = String::from_utf8(buf).map_err(|e| e.to_string())?;
    if let Some(ref p) = args.out_path {
        write_output_file(p, &out_str, &[Path::new(&args.input)])?;
    }
    Ok(out_str)
}

/// Runs headless `unexplained` occupancy report.
pub fn execute_unexplained(args: &UnexplainedCliArgs) -> Result<String, String> {
    let state = load_state_sync(
        &args.input,
        RfPolicyProfile::Default,
        None,
        args.filter.as_deref(),
    )?;
    let opts = ReportExportOptions {
        cli_args: format!("unexplained {}", args.input),
        anonymize_key: None,
        keep_oui: false,
        deterministic: args.deterministic,
        include_csv_comments: !args.no_header_comments,
    };
    let prov = state.build_provenance(&opts);
    let report = compute_filtered_unexplained(&state, args.filter.is_some());
    let out_str = match args.format {
        HeadlessFormat::Json => report.to_json(Some(&prov)),
        HeadlessFormat::Markdown | HeadlessFormat::PrescriptionMd => {
            report.to_markdown(Some(&prov))
        }
        _ => {
            let prov_opt = (!args.no_header_comments).then_some(&prov);
            report.to_csv(prov_opt)
        }
    };
    if let Some(ref p) = args.out_path {
        write_output_file(p, &out_str, &[Path::new(&args.input)])?;
    }
    Ok(out_str)
}

/// Runs headless `whatif` scenario snapshot generator.
pub fn execute_whatif(args: &WhatIfCliArgs) -> Result<String, String> {
    let mut state = load_state_sync(
        &args.input,
        RfPolicyProfile::Default,
        None,
        args.filter.as_deref(),
    )?;
    state.what_if_config = WhatIfConfig {
        disable_11b_rates: args.disable_11b,
        retry_cap_pct: args.retry_cap_pct,
        beacon_interval_multiplier: args.beacon_mult,
    };
    let opts = ReportExportOptions {
        cli_args: format!("whatif {}", args.input),
        anonymize_key: args.anonymize_key.clone(),
        keep_oui: args.keep_oui,
        deterministic: args.deterministic,
        include_csv_comments: false,
    };
    let json = state.build_what_if_scenario_json(&opts);
    if let Some(ref p) = args.out_path {
        write_output_file(p, &json, &[Path::new(&args.input)])?;
    }
    Ok(json)
}

/// Runs headless `validate` Before/After comparison against a saved What-If scenario JSON.
pub fn execute_validate(args: &ValidateCliArgs) -> Result<String, String> {
    let raw_scen = std::fs::read_to_string(&args.scenario_path).map_err(|e| {
        format!(
            "Failed reading scenario '{}': {e}",
            args.scenario_path.display()
        )
    })?;
    let scenario = WhatIfScenarioReport::from_json(&raw_scen)?;
    let policy = RfPolicyProfile::from_slug(&scenario.provenance.policy_profile);
    let filter_opt = scenario.provenance.filter_dsl.as_deref();

    if scenario.provenance.anonymized_macs
        && parse_valid_filter(filter_opt)?.predicates.iter().any(|p| {
            matches!(
                p,
                FilterPredicate::BssidContains(_) | FilterPredicate::StationContains(_)
            ) || matches!(p, FilterPredicate::FreeText(q) if q.parse::<wifi_core::MacAddr>().is_ok())
        })
    {
        return Err("The scenario uses anonymized MAC addresses. Generate it with the original MAC filter before validation.".into());
    }
    let before_state = load_state_sync(&args.before, policy, None, filter_opt)?;
    let after_state = load_state_sync(&args.after, policy, None, filter_opt)?;

    let opts = ReportExportOptions {
        cli_args: format!(
            "validate --scenario {} --before {} --after {}",
            args.scenario_path.display(),
            args.before,
            args.after
        ),
        anonymize_key: args.anonymize_key.clone(),
        keep_oui: args.keep_oui,
        deterministic: args.deterministic,
        include_csv_comments: !args.no_header_comments,
    };
    let pseudo = args
        .anonymize_key
        .as_deref()
        .map(|k| MacPseudonymizer::try_new(k, args.keep_oui))
        .transpose()
        .map_err(|e| e.to_owned())?;
    let prov = after_state.build_provenance(&opts);
    let report = validate_what_if_before_after(
        &scenario,
        &before_state.snapshot,
        &after_state.snapshot,
        prov,
        pseudo.as_ref(),
    )?;
    let out_str = match args.format {
        HeadlessFormat::Json => report.to_json(),
        HeadlessFormat::Csv => report.to_csv_with_comments(!args.no_header_comments),
        _ => report.to_markdown(),
    };
    if let Some(ref p) = args.out_path {
        write_output_file(
            p,
            &out_str,
            &[
                &args.scenario_path,
                Path::new(&args.before),
                Path::new(&args.after),
            ],
        )?;
    }
    Ok(out_str)
}

/// Runs headless `vendor-ie` (`0xDD`) forensics table export.
pub fn execute_vendor_ie(args: &VendorIeCliArgs) -> Result<String, String> {
    let state = load_state_sync(
        &args.input,
        RfPolicyProfile::Default,
        None,
        args.filter.as_deref(),
    )?;
    let opts = ReportExportOptions {
        cli_args: format!("vendor-ie {}", args.input),
        anonymize_key: args.anonymize_key.clone(),
        keep_oui: args.keep_oui,
        deterministic: args.deterministic,
        include_csv_comments: !args.no_header_comments,
    };
    let mut buf = Vec::new();
    if args.jsonl {
        state
            .write_vendor_ie_jsonl(&mut buf, &opts)
            .map_err(|e| format!("Failed writing Vendor-IE JSONL: {e}"))?;
    } else {
        state
            .write_vendor_ie_csv(&mut buf, &opts)
            .map_err(|e| format!("Failed writing Vendor-IE CSV: {e}"))?;
    }
    let out_str = String::from_utf8(buf).map_err(|e| e.to_string())?;
    if let Some(ref p) = args.out_path {
        write_output_file(p, &out_str, &[Path::new(&args.input)])?;
    }
    Ok(out_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_exports_preserve_open_capture_and_comparison_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = synth_pcap::generate_sample_pcapng_bytes();
        let before = dir.path().join("before.pcapng");
        let after = dir.path().join("after.pcapng");
        std::fs::write(&before, &bytes).unwrap();
        std::fs::write(&after, &bytes).unwrap();
        let mut state = load_state_sync(
            before.to_str().unwrap(),
            RfPolicyProfile::Default,
            None,
            None,
        )
        .unwrap();
        state.compare_against_file(&after);
        for source in [&before, &after] {
            let hard = source.with_extension("hard");
            std::fs::hard_link(source, &hard).unwrap();
            let outputs = vec![source.clone(), hard];
            #[cfg(unix)]
            let outputs = {
                let mut outputs = outputs;
                let link = source.with_extension("link");
                std::os::unix::fs::symlink(source, &link).unwrap();
                outputs.push(link);
                outputs
            };
            for path in outputs {
                assert!(
                    state
                        .export_what_if_scenario_to_path(&path, &ReportExportOptions::default())
                        .unwrap_err()
                        .contains("same file")
                );
                assert!(
                    state
                        .export_filtered_pcapng_to_path(&path)
                        .unwrap_err()
                        .why_it_happened
                        .contains("same file")
                );
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
            }
        }
        state
            .export_what_if_scenario_to_path(
                &dir.path().join("scenario.json"),
                &ReportExportOptions::default(),
            )
            .unwrap();
    }

    #[test]
    fn diff_keeps_both_inputs_when_output_is_an_alias() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("capture.pcapng");
        let output = dir.path().join("report.json");
        let bytes = synth_pcap::generate_sample_pcapng_bytes();
        std::fs::write(&capture, &bytes).unwrap();
        std::fs::hard_link(&capture, &output).unwrap();
        for inputs in [
            [capture.to_str().unwrap(), "--sample"],
            ["--sample", capture.to_str().unwrap()],
        ] {
            let args = parse_diff_args(&[
                inputs[0].into(),
                inputs[1].into(),
                "--out".into(),
                output.to_str().unwrap().into(),
            ])
            .unwrap();
            assert!(execute_diff(&args).unwrap_err().contains("same file"));
            assert_eq!(std::fs::read(&capture).unwrap(), bytes);
        }
    }

    #[test]
    fn frames_preserves_capture_aliases_and_existing_output_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("invalid.pcap");
        let alias = dir.path().join("alias.csv");
        std::fs::write(&capture, b"invalid capture").unwrap();
        std::fs::hard_link(&capture, &alias).unwrap();
        let mut args = parse_frames_args(&[capture.to_str().unwrap().into()]).unwrap();
        for path in [&capture, &alias] {
            args.out_path = Some(path.clone());
            assert!(execute_frames_cli(&args).unwrap_err().contains("same file"));
            assert_eq!(std::fs::read(path).unwrap(), b"invalid capture");
        }
        let output = dir.path().join("frames.csv");
        std::fs::write(&output, b"previous export").unwrap();
        args.out_path = Some(output.clone());
        assert!(execute_frames_cli(&args).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"previous export");
        args.input = "--sample".into();
        execute_frames_cli(&args).unwrap();
        assert!(std::fs::metadata(output).unwrap().len() > 1024);
    }

    #[test]
    fn headless_analyze_produces_json_and_triggers_fail_on_wids_exit_code() {
        let args = parse_analyze_args(&[
            "--sample".into(),
            "--format".into(),
            "json".into(),
            "--psk".into(),
            "Corp-Voice:radair2026".into(),
            "--fail-on-wids".into(),
        ])
        .expect("parse analyze args");
        let (code, json) = execute_analyze(&args).expect("run headless analyze");
        assert_eq!(
            code, 2,
            "sample trace includes WIDS alerts so --fail-on-wids exits 2"
        );
        assert!(json.contains("\"eapol_handshakes\": 1"));
        assert!(json.contains("\"observations\": ["));
        assert!(json.contains("\"provenance\":"));
        assert!(json.contains("\"measurement_quality\":"));
        assert!(json.contains("\"prescriptions\": ["));
    }

    #[test]
    fn headless_diff_compares_two_captures_cleanly() {
        let args = parse_diff_args(&[
            "--sample".into(),
            "--sample".into(),
            "--format".into(),
            "md".into(),
        ])
        .expect("parse diff args");
        let (code, md) = execute_diff(&args).expect("run headless diff");
        assert_eq!(code, 0);
        assert!(md.contains("# RadAir RF Trace Diff Report"));
        assert!(md.contains("(+0.0%)"));
    }

    #[test]
    fn headless_frames_qbss_timeline_unexplained_and_vendor_ie_work_on_sample() {
        let f_args = parse_frames_args(&[
            "--sample".into(),
            "--format".into(),
            "csv".into(),
            "--deterministic".into(),
            "--no-header-comments".into(),
        ])
        .expect("parse frames");
        let mut csv_buf = Vec::new();
        let n = execute_frames_to_writer(&f_args, &mut csv_buf).expect("run frames csv");
        assert_eq!(n as usize, synth_pcap::SAMPLE_PACKET_COUNT);
        let csv_str = String::from_utf8(csv_buf).expect("utf8");
        let lines: Vec<&str> = csv_str.lines().collect();
        assert_eq!(lines[0], FRAME_EXPORT_CSV_HEADER.trim_end());
        assert_eq!(lines.len(), 1 + synth_pcap::SAMPLE_PACKET_COUNT);

        let fj_args = parse_frames_args(&[
            "--sample".into(),
            "--format".into(),
            "jsonl".into(),
            "--anonymize-macs".into(),
            "secret-k".into(),
            "--keep-oui".into(),
        ])
        .expect("parse jsonl");
        let mut jsonl_buf = Vec::new();
        let n2 = execute_frames_to_writer(&fj_args, &mut jsonl_buf).expect("run jsonl");
        assert_eq!(n2 as usize, synth_pcap::SAMPLE_PACKET_COUNT);
        let jsonl_str = String::from_utf8(jsonl_buf).expect("utf8");
        assert_eq!(jsonl_str.lines().count(), synth_pcap::SAMPLE_PACKET_COUNT);
        assert!(wifi_core::parse_json(jsonl_str.lines().next().expect("line 1")).is_ok());

        let qbss = execute_qbss(
            &parse_qbss_args(&[
                "--sample".into(),
                "--format".into(),
                "csv".into(),
                "--no-header-comments".into(),
            ])
            .expect("parse qbss"),
        )
        .expect("qbss");
        assert!(qbss.starts_with("ts_us,rel_ts_us,bssid,ssid,band,channel,"));

        let tl = execute_timeline(
            &parse_timeline_args(&[
                "--sample".into(),
                "--per-second".into(),
                "--format".into(),
                "csv".into(),
                "--no-header-comments".into(),
            ])
            .expect("parse tl"),
        )
        .expect("timeline");
        assert!(tl.starts_with("sec_idx,start_ts_us,band,channel,"));

        let unexp = execute_unexplained(
            &parse_unexplained_args(&[
                "--sample".into(),
                "--format".into(),
                "json".into(),
                "--deterministic".into(),
            ])
            .expect("parse unexp"),
        )
        .expect("unexp");
        assert!(unexp.contains("\"unexplained_pct\""));

        let vie = execute_vendor_ie(
            &parse_vendor_ie_args(&[
                "--sample".into(),
                "--format".into(),
                "csv".into(),
                "--no-header-comments".into(),
            ])
            .expect("parse vie"),
        )
        .expect("vie");
        assert!(vie.starts_with("bssid,oui,vendor_name,"));
    }

    #[test]
    fn headless_whatif_and_validate_verify_synthetic_11b_removal_accuracy() {
        let dir = std::env::temp_dir().join(format!("radair_validate_cli_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let bef = dir.join("before.pcapng");
        let aft = dir.join("after.pcapng");
        let scen = dir.join("scenario.json");

        synth_pcap::write_what_if_validation_pair(&bef, &aft).expect("write pair");

        let wif_args = parse_whatif_args(&[
            bef.to_string_lossy().into_owned(),
            "--disable-11b".into(),
            "--deterministic".into(),
            "--out".into(),
            scen.to_string_lossy().into_owned(),
        ])
        .expect("parse whatif");
        let scen_json = execute_whatif(&wif_args).expect("exec whatif");
        let parsed = WhatIfScenarioReport::from_json(&scen_json).expect("valid scenario json");
        assert!(parsed.overall_reduction_pct > 20.0);

        let val_args = parse_validate_args(&[
            "--scenario".into(),
            scen.to_string_lossy().into_owned(),
            "--before".into(),
            bef.to_string_lossy().into_owned(),
            "--after".into(),
            aft.to_string_lossy().into_owned(),
            "--format".into(),
            "json".into(),
            "--deterministic".into(),
        ])
        .expect("parse validate");
        let val_json = execute_validate(&val_args).expect("exec validate");
        let val = wifi_core::parse_json(&val_json).expect("valid validate json");
        let rows = val
            .as_obj()
            .and_then(|o| o.get("rows"))
            .and_then(|c| c.as_arr())
            .expect("rows array");
        assert!(!rows.is_empty());
        let first = rows[0].as_obj().expect("row obj");
        let err_pp = match first.get("error_pp") {
            Some(wifi_core::JsonVal::Num(n)) => n.abs(),
            _ => panic!("missing error_pp"),
        };
        assert!(
            err_pp < 2.0,
            "synthetic 2M CCK -> 12M OFDM validation error_pp should be < 2.0 pp, got {err_pp}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anonymization_preserves_broadcast_is_consistent_and_keeps_oui() {
        for fmt in [
            HeadlessFormat::Json,
            HeadlessFormat::Markdown,
            HeadlessFormat::Html,
            HeadlessFormat::Csv,
        ] {
            let args = AnalyzeCliArgs {
                input: "--sample".into(),
                format: fmt,
                out_path: None,
                filter: None,
                policy: RfPolicyProfile::Default,
                psk: None,
                anonymize_key: Some("key-123".into()),
                keep_oui: false,
                deterministic: true,
                no_header_comments: false,
                fail_on_wids: false,
                fail_on_critical: false,
            };
            let (_, r1) = execute_analyze(&args).expect("exec 1");
            let (_, r2) = execute_analyze(&args).expect("exec 2");
            assert_eq!(r1, r2, "deterministic anonymized {fmt:?} must match");
            for leaked in [
                "DE:AD:BE:00:00:01",
                "AA:BB:CC:DD:EE:01",
                "00:E0:4C:55:66:77",
                "F8:E7:1E:AA:BB:01",
                "66:55:44:33:22:11",
                "BC:D0:74:10:20:30",
            ] {
                assert!(
                    !r1.contains(leaked),
                    "raw MAC {leaked} leaked in anonymized {fmt:?}"
                );
            }
            if fmt != HeadlessFormat::Csv {
                assert!(r1.contains("DE:AD:BE"), "3-octet OUI must remain visible");
            }
        }

        let (_, diff_md) = execute_diff(
            &parse_diff_args(&[
                "--sample".into(),
                "--sample".into(),
                "--anonymize-macs".into(),
                "key-123".into(),
                "--deterministic".into(),
            ])
            .expect("parse diff"),
        )
        .expect("exec diff");
        assert!(!diff_md.contains("F8:E7:1E:AA:BB:01"));
    }

    #[test]
    fn execute_frames_handles_broken_pipe_cleanly_without_error() {
        struct PipeLimitWriter {
            limit: usize,
            written: usize,
        }
        impl Write for PipeLimitWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.written >= self.limit {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "pipe closed",
                    ));
                }
                let take = (self.limit - self.written).min(buf.len());
                self.written += take;
                Ok(take)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let f_args = parse_frames_args(&["--sample".into(), "--no-header-comments".into()])
            .expect("parse frames");
        let mut w = PipeLimitWriter {
            limit: 400,
            written: 0,
        };
        let n = execute_frames_to_writer(&f_args, &mut w).expect("BrokenPipe must stop cleanly");
        assert!(n > 0 && n < synth_pcap::SAMPLE_PACKET_COUNT as u64);
    }

    #[test]
    fn headless_parsers_enforce_strict_policy_formats_and_validate_comments() {
        assert!(
            parse_analyze_args(&["--sample".into(), "--policy".into(), "bogus".into()]).is_err()
        );
        assert!(
            parse_analyze_args(&["--sample".into(), "--format".into(), "jsonl".into()]).is_err()
        );
        assert!(
            parse_diff_args(&[
                "--sample".into(),
                "--sample".into(),
                "--format".into(),
                "csv".into()
            ])
            .is_err()
        );
        assert!(
            parse_unexplained_args(&["--sample".into(), "--format".into(), "html".into()]).is_err()
        );
        assert!(
            parse_validate_args(&[
                "--scenario".into(),
                "s.json".into(),
                "--before".into(),
                "--sample".into(),
                "--after".into(),
                "--sample".into(),
                "--format".into(),
                "html".into()
            ])
            .is_err()
        );

        let dir = std::env::temp_dir().join(format!("radair_validate_hdr_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let scen_path = dir.join("scen.json");
        let w_args = parse_whatif_args(&[
            "--sample".into(),
            "--disable-11b".into(),
            "--deterministic".into(),
            "--out".into(),
            scen_path.to_string_lossy().into_owned(),
        ])
        .unwrap();
        let _ = execute_whatif(&w_args).unwrap();

        let v_no_hdr = parse_validate_args(&[
            "--scenario".into(),
            scen_path.to_string_lossy().into_owned(),
            "--before".into(),
            "--sample".into(),
            "--after".into(),
            "--sample".into(),
            "--format".into(),
            "csv".into(),
            "--deterministic".into(),
            "--no-header-comments".into(),
        ])
        .unwrap();
        let csv_plain = execute_validate(&v_no_hdr).unwrap();
        assert!(!csv_plain.lines().any(|l| l.starts_with('#')));

        let v_hdr = parse_validate_args(&[
            "--scenario".into(),
            scen_path.to_string_lossy().into_owned(),
            "--before".into(),
            "--sample".into(),
            "--after".into(),
            "--sample".into(),
            "--format".into(),
            "csv".into(),
            "--deterministic".into(),
        ])
        .unwrap();
        let csv_with_hdr = execute_validate(&v_hdr).unwrap();
        assert!(csv_with_hdr.lines().any(|l| l.starts_with('#')));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_frames_rejects_aggregate_only_filter_predicates() {
        for expr in ["wids:any", "warn:any", "retry>40", "airtime>50"] {
            let args = FramesCliArgs {
                input: "--sample".into(),
                jsonl: false,
                out_path: None,
                filter: Some(expr.to_owned()),
                psk: None,
                anonymize_key: None,
                keep_oui: false,
                deterministic: true,
                no_header_comments: true,
            };
            let mut buf = Vec::new();
            let err = execute_frames_to_writer(&args, &mut buf)
                .expect_err("expected aggregate filter rejection");
            assert!(err.contains("streaming"));
        }

        let ok_args = FramesCliArgs {
            input: "--sample".into(),
            jsonl: false,
            out_path: None,
            filter: Some("type:mgmt".into()),
            psk: None,
            anonymize_key: None,
            keep_oui: false,
            deterministic: true,
            no_header_comments: true,
        };
        let mut ok_buf = Vec::new();
        let count = execute_frames_to_writer(&ok_args, &mut ok_buf).expect("frame filter succeeds");
        assert!(count > 0);
    }

    #[test]
    fn execute_frames_supports_sec_weak_strict_filter_validation_and_anonymized_filter_provenance()
    {
        let weak_args = FramesCliArgs {
            input: "--sample".into(),
            jsonl: false,
            out_path: None,
            filter: Some("sec:weak".into()),
            psk: None,
            anonymize_key: None,
            keep_oui: false,
            deterministic: true,
            no_header_comments: true,
        };
        let mut weak_buf = Vec::new();
        let weak_count =
            execute_frames_to_writer(&weak_args, &mut weak_buf).expect("sec:weak filter");
        assert!(weak_count > 0, "sample trace should emit sec:weak frames");

        let bad_frames = FramesCliArgs {
            input: "--sample".into(),
            jsonl: false,
            out_path: None,
            filter: Some("ch:bad".into()),
            psk: None,
            anonymize_key: None,
            keep_oui: false,
            deterministic: true,
            no_header_comments: true,
        };
        let mut bad_buf = Vec::new();
        let frames_err =
            execute_frames_to_writer(&bad_frames, &mut bad_buf).expect_err("invalid frames token");
        assert!(frames_err.contains("Invalid filter token(s): ch:bad"));

        let analyze_bad =
            parse_analyze_args(&["--sample".into(), "--filter".into(), "ch:bad".into()])
                .expect("parse analyze");
        let analyze_err = execute_analyze(&analyze_bad).expect_err("invalid analyze token");
        assert!(analyze_err.contains("Invalid filter token(s): ch:bad"));

        let anon_args = FramesCliArgs {
            input: "--sample".into(),
            jsonl: false,
            out_path: None,
            filter: Some("bssid:AA:BB:CC:DD:EE:01".into()),
            psk: None,
            anonymize_key: Some("testkey".into()),
            keep_oui: false,
            deterministic: true,
            no_header_comments: false,
        };
        let mut anon_buf = Vec::new();
        let _ = execute_frames_to_writer(&anon_args, &mut anon_buf).expect("anonymized frames");
        let csv_out = String::from_utf8(anon_buf).expect("utf8 csv");
        assert!(
            !csv_out.contains("AA:BB:CC:DD:EE:01")
                && !csv_out.to_ascii_lowercase().contains("aa:bb:cc:dd:ee:01"),
            "filter_dsl header comment should anonymize MACs"
        );
    }

    #[test]
    fn summary_commands_reject_frame_filters_and_validate_rejects_anonymized_mac_filters() {
        for bad_filter in [
            "subtype:deauth",
            "type:mgmt",
            "decrypted:true",
            "sta:00:11:22:33:44:55",
        ] {
            let args =
                parse_analyze_args(&["--sample".into(), "--filter".into(), bad_filter.into()])
                    .expect("parse analyze args");
            let err = execute_analyze(&args).expect_err("summary must reject frame filter");
            assert!(
                err.contains("frames"),
                "expected frames hint for {bad_filter}, got: {err}"
            );
        }

        let scen_path = std::env::temp_dir().join(format!(
            "radair_anon_validate_test_{}.json",
            std::process::id()
        ));
        let whatif_args = WhatIfCliArgs {
            input: "--sample".into(),
            disable_11b: true,
            retry_cap_pct: None,
            beacon_mult: 1,
            filter: Some("bssid:AA:BB:CC:DD:EE:01".into()),
            out_path: Some(scen_path.clone()),
            anonymize_key: Some("secret-key".into()),
            keep_oui: false,
            deterministic: true,
        };
        let _ = execute_whatif(&whatif_args).expect("write anonymized scenario");

        let validate_args = ValidateCliArgs {
            scenario_path: scen_path.clone(),
            before: "--sample".into(),
            after: "--sample".into(),
            format: HeadlessFormat::Json,
            out_path: None,
            anonymize_key: Some("secret-key".into()),
            keep_oui: false,
            deterministic: true,
            no_header_comments: true,
        };
        let err = execute_validate(&validate_args)
            .expect_err("validate must reject anonymized scenario with MAC filter");
        assert!(err.contains("anonymized MAC"));
        execute_whatif(&WhatIfCliArgs {
            filter: None,
            ..whatif_args
        })
        .unwrap();
        let mut args = validate_args;
        execute_validate(&args).expect("matching key pairs the sample captures");
        args.keep_oui = true;
        assert!(execute_validate(&args).is_err());
        args.keep_oui = false;
        for key in [None, Some("another-key".into())] {
            args.anonymize_key = key;
            assert!(execute_validate(&args).is_err());
        }
        let _ = std::fs::remove_file(&scen_path);

        assert!(
            parse_analyze_args(&["--sample".into(), "--anonymize-macs".into(), "".into()]).is_err()
        );
        assert!(
            parse_analyze_args(&["--sample".into(), "--anonymize-macs".into(), "   ".into()])
                .is_err()
        );
    }
}
