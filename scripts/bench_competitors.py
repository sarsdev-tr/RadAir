#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproducible competitor, accuracy, functional, and resource-footprint benchmark suite for RadAir."""

import argparse
import csv
import glob
import io
import json
import os
import platform
import re
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

CLK = os.sysconf(os.sysconf_names["SC_CLK_TCK"]) if os.name == "posix" else 100


def resolve_radair_bin(explicit: str | None) -> str:
    if explicit:
        return explicit
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    exe = ".exe" if os.name == "nt" else ""
    candidates = [
        os.path.join(repo_root, "target", "release", f"radair{exe}"),
        os.path.join(repo_root, "bin", platform.system().lower(), f"radair{exe}"),
        os.path.join(repo_root, f"radair{exe}"),
        shutil.which(f"radair{exe}") or "",
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    raise FileNotFoundError(
        "Could not locate 'radair' binary. Build with: cargo build --release -p radair --bin radair"
    )


def resolve_sensor_bin(radair_bin: str) -> str | None:
    exe = ".exe" if os.name == "nt" else ""
    sibling = os.path.join(os.path.dirname(radair_bin), f"radair-sensor{exe}")
    if os.path.isfile(sibling):
        return sibling
    return shutil.which(f"radair-sensor{exe}")


def get_first_line(cmd: list[str]) -> str | None:
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=5)
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if lines:
            return lines[0]
    except Exception:
        pass
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=5)
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        return lines[0] if lines else None
    except Exception:
        return None


def collect_host_info() -> dict[str, object]:
    sys_name = platform.system()
    cpu_model = platform.processor() or "unknown"
    ram_gib: float | None = None
    if sys_name == "Linux":
        try:
            with open("/proc/cpuinfo", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("model name"):
                        cpu_model = line.split(":", 1)[1].strip()
                        break
        except OSError:
            pass
        try:
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        kb = int(line.split()[1])
                        ram_gib = round(kb / (1024.0 * 1024.0), 2)
                        break
        except (OSError, ValueError):
            pass
    elif sys_name == "Darwin":
        brand = get_first_line(["sysctl", "-n", "machdep.cpu.brand_string"])
        if brand:
            cpu_model = brand
        mem_s = get_first_line(["sysctl", "-n", "hw.memsize"])
        if mem_s and mem_s.isdigit():
            ram_gib = round(int(mem_s) / (1024.0 * 1024.0 * 1024.0), 2)

    ifaces: list[str] = []
    if sys_name == "Linux" and shutil.which("iw"):
        try:
            out = subprocess.check_output(["iw", "dev"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            for line in out.splitlines():
                s = line.strip()
                if s.startswith("Interface "):
                    ifaces.append(s.split()[1])
        except Exception:
            pass
    elif sys_name == "Darwin" and shutil.which("networksetup"):
        try:
            out = subprocess.check_output(
                ["networksetup", "-listallhardwareports"], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            lines = out.splitlines()
            for idx, ln in enumerate(lines):
                if "Wi-Fi" in ln or "AirPort" in ln:
                    if idx + 1 < len(lines) and "Device:" in lines[idx + 1]:
                        ifaces.append(lines[idx + 1].split(":", 1)[1].strip())
        except Exception:
            pass

    return {
        "os": sys_name,
        "release": platform.release(),
        "version": platform.version(),
        "arch": platform.machine(),
        "hostname": socket.gethostname(),
        "cpu_model": cpu_model,
        "cpu_logical_cores": os.cpu_count() or 0,
        "ram_gib": ram_gib,
        "wireless_interfaces": ifaces,
    }


def count_capture_frames(path: str) -> int | None:
    """Count packets in .pcap or .pcapng using stdlib struct parsing."""
    if not os.path.isfile(path):
        return None
    size = os.path.getsize(path)
    if size < 24:
        return 0
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(4)
            fh.seek(0)
            if hdr == b"\x0a\x0d\x0d\x0a":
                # PCAPNG blocks: determine endianness from SHB byte-order magic at +8
                count = 0
                endian = "<"
                while True:
                    bhead = fh.read(8)
                    if len(bhead) < 8:
                        break
                    if bhead[:4] == b"\x0a\x0d\x0d\x0a":
                        shb_body = fh.read(8)
                        if len(shb_body) < 8:
                            break
                        endian = "<" if shb_body[0:4] == b"\x4d\x3c\x2b\x1a" else ">"
                        btype = 0x0A0D0D0A
                        blen = struct.unpack(endian + "I", bhead[4:8])[0]
                        skip = max(blen - 16, 0)
                    else:
                        btype, blen = struct.unpack(endian + "II", bhead)
                        if btype in (0x00000006, 0x00000003):
                            count += 1
                        skip = max(blen - 8, 0)
                    if blen < 12:
                        break
                    fh.seek(skip, os.SEEK_CUR)
                return count
            if hdr in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
                endian = "<"
            elif hdr in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
                endian = ">"
            else:
                return None
            fh.read(24)
            count = 0
            while True:
                phdr = fh.read(16)
                if len(phdr) < 16:
                    break
                _ts_s, _ts_us, incl_len, _orig_len = struct.unpack(endian + "IIII", phdr)
                fh.seek(incl_len, os.SEEK_CUR)
                count += 1
            return count
    except (OSError, ValueError):
        return None


def sample_proc_tree(root_pid: int) -> tuple[float, float, float, int, dict[int, float]]:
    """Return (priv_mib, pss_mib, rss_mib, proc_count, {pid: cpu_s}) for root_pid and descendants."""
    children: dict[int, list[int]] = {}
    stats: dict[int, float] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return 0.0, 0.0, 0.0, 0, {}

    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
                raw = fh.read()
            rparen = raw.rfind(")")
            fields = raw[rparen + 2 :].split()
            ppid = int(fields[1])
            cpu_s = (int(fields[11]) + int(fields[12])) / CLK
            children.setdefault(ppid, []).append(pid)
            stats[pid] = cpu_s
        except (OSError, ValueError, IndexError):
            continue

    if root_pid not in stats:
        return 0.0, 0.0, 0.0, 0, {}

    tree_pids: list[int] = []
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in stats:
            continue
        seen.add(cur)
        tree_pids.append(cur)
        stack.extend(children.get(cur, ()))

    priv_kb = 0.0
    pss_kb = 0.0
    rss_kb = 0.0
    cpu_map: dict[int, float] = {}
    for pid in tree_pids:
        cpu_map[pid] = stats.get(pid, 0.0)
        try:
            with open(f"/proc/{pid}/smaps_rollup", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("Pss:"):
                        pss_kb += float(line.split(":", 1)[1].split()[0])
                    elif line.startswith("Private_Dirty:"):
                        priv_kb += float(line.split(":", 1)[1].split()[0])
        except (OSError, ValueError, IndexError):
            pass
        try:
            with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        rss_kb += float(line.split(":", 1)[1].split()[0])
                        break
        except (OSError, ValueError, IndexError):
            pass

    return priv_kb / 1024.0, pss_kb / 1024.0, rss_kb / 1024.0, len(tree_pids), cpu_map


def run_monitored_tree(
    tool_name: str,
    cmd: list[str],
    stop_after_s: int | None = None,
    timeout_s: int = 60,
    stop_signal: int = signal.SIGTERM,
) -> dict[str, object]:
    """Run cmd in its own session and sample entire descendant tree via /proc every 0.25s."""
    t0 = time.monotonic()
    with (
        tempfile.TemporaryFile(mode="w+", errors="replace") as stdout,
        tempfile.TemporaryFile(mode="w+", errors="replace") as stderr,
    ):
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            text=True,
            start_new_session=True,
        )
        peak_priv = 0.0
        peak_pss = 0.0
        peak_rss = 0.0
        peak_procs = 1
        cpu_hwm: dict[int, float] = {}
        sent_stop = False

        def _update_tree_peaks() -> None:
            nonlocal peak_priv, peak_pss, peak_rss, peak_procs
            priv, pss, rss, nproc, cpu_map = sample_proc_tree(proc.pid)
            if nproc > 0:
                peak_priv = max(peak_priv, priv)
                peak_pss = max(peak_pss, pss)
                peak_rss = max(peak_rss, rss)
                peak_procs = max(peak_procs, nproc)
                for p_id, c_val in cpu_map.items():
                    cpu_hwm[p_id] = max(cpu_hwm.get(p_id, 0.0), c_val)

        while proc.poll() is None:
            _update_tree_peaks()
            elapsed = time.monotonic() - t0
            if stop_after_s is not None and not sent_stop and elapsed >= stop_after_s:
                sent_stop = True
                try:
                    os.killpg(proc.pid, stop_signal)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + 6.0
                while proc.poll() is None and time.monotonic() < deadline:
                    _update_tree_peaks()
                    time.sleep(0.2)
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                break

            if elapsed >= timeout_s:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                break
            time.sleep(0.25)

        proc.wait(timeout=10)
        stdout.seek(0)
        stderr.seek(0)
        out, err = stdout.read(), stderr.read()
    wall = time.monotonic() - t0
    return {
        "tool": tool_name,
        "returncode": proc.returncode,
        "wall_s": round(wall, 2),
        "peak_priv_mib": round(peak_priv, 1),
        "peak_pss_mib": round(peak_pss, 1),
        "peak_rss_mib": round(peak_rss, 1),
        "peak_procs": peak_procs,
        "tree_cpu_s": round(sum(cpu_hwm.values()), 2),
        "stdout": out,
        "stderr": err,
    }


def measure_cli(cmd: list[str], timeout_s: int = 300) -> tuple[float, float | None, float | None, int, str]:
    """Run CLI command returning (wall_s, max_rss_mib, cpu_s, returncode, stderr)."""
    sys_name = platform.system()
    if sys_name == "Linux" and os.path.exists("/usr/bin/time"):
        wrapped = ["/usr/bin/time", "-v"] + cmd
        t0 = time.monotonic()
        proc = subprocess.run(
            wrapped, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=timeout_s
        )
        wall = time.monotonic() - t0
        rss_mib = None
        cpu_s = 0.0
        saw_cpu = False
        for line in proc.stderr.splitlines():
            if "Maximum resident set size" in line:
                try:
                    rss_mib = int(line.split(":")[-1].strip()) / 1024.0
                except ValueError:
                    pass
            elif "User time (seconds)" in line or "System time (seconds)" in line:
                try:
                    cpu_s += float(line.split(":")[-1].strip())
                    saw_cpu = True
                except ValueError:
                    pass
        return wall, rss_mib, (cpu_s if saw_cpu else None), proc.returncode, proc.stderr.strip()

    if sys_name == "Darwin" and os.path.exists("/usr/bin/time"):
        wrapped = ["/usr/bin/time", "-l"] + cmd
        t0 = time.monotonic()
        proc = subprocess.run(
            wrapped, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=timeout_s
        )
        wall = time.monotonic() - t0
        rss_mib = None
        for line in proc.stderr.splitlines():
            if "maximum resident set size" in line:
                try:
                    bytes_val = int(line.strip().split()[0])
                    rss_mib = bytes_val / (1024.0 * 1024.0)
                except (ValueError, IndexError):
                    pass
        return wall, rss_mib, None, proc.returncode, proc.stderr.strip()

    t0 = time.monotonic()
    proc = subprocess.run(
        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=timeout_s
    )
    wall = time.monotonic() - t0
    return wall, None, None, proc.returncode, proc.stderr.strip()


def read_linux_proc(pid: int) -> dict[str, float]:
    clk = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    res: dict[str, float] = {}
    with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
        for line in fh:
            for key in ("VmRSS", "VmHWM", "RssAnon", "Threads"):
                if line.startswith(key + ":"):
                    val = line.split(":", 1)[1].strip().split()[0]
                    res[key] = float(val)
    with open(f"/proc/{pid}/smaps_rollup", encoding="utf-8") as fh:
        for line in fh:
            for key in ("Pss", "Private_Dirty"):
                if line.startswith(key + ":"):
                    val = line.split(":", 1)[1].strip().split()[0]
                    res[key] = float(val)
    with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
        raw = fh.read()
        fields = raw[raw.rfind(")") + 2 :].split()
        res["cpu_s"] = (int(fields[11]) + int(fields[12])) / clk
    return res


def measure_linux_gui(
    cmd: list[str], min_wait: float = 3.0, max_wait: float = 25.0, idle_s: float = 3.0
) -> dict[str, float] | None:
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.monotonic()
    try:
        time.sleep(min_wait)
        if proc.poll() is not None:
            return None
        prev = read_linux_proc(proc.pid)
        prev_t = time.monotonic()
        while time.monotonic() - t0 < max_wait:
            time.sleep(1.0)
            if proc.poll() is not None:
                return None
            cur = read_linux_proc(proc.pid)
            now = time.monotonic()
            cpu_pct = ((cur["cpu_s"] - prev["cpu_s"]) / max(now - prev_t, 1e-6)) * 100.0
            prev, prev_t = cur, now
            if cpu_pct < 15.0:
                break
        load_snap = read_linux_proc(proc.pid)
        t_idle0 = time.monotonic()
        time.sleep(idle_s)
        if proc.poll() is not None:
            return None
        idle_snap = read_linux_proc(proc.pid)
        idle_pct = ((idle_snap["cpu_s"] - load_snap["cpu_s"]) / max(time.monotonic() - t_idle0, 1e-6)) * 100.0
        return {
            "priv_mib": round(idle_snap.get("Private_Dirty", 0.0) / 1024.0, 2),
            "pss_mib": round(idle_snap.get("Pss", 0.0) / 1024.0, 2),
            "rss_mib": round(idle_snap.get("VmRSS", 0.0) / 1024.0, 2),
            "peak_mib": round(idle_snap.get("VmHWM", 0.0) / 1024.0, 2),
            "cpu_s": round(load_snap.get("cpu_s", 0.0), 2),
            "idle_pct": round(idle_pct, 2),
        }
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def run_functional_suite(radair_bin: str, tools: dict[str, str | None]) -> list[dict[str, object]]:
    """Run offline functional, determinism, What-If validation, and Vendor-IE checks."""
    results: list[dict[str, object]] = []
    tmp_dir = tempfile.mkdtemp(prefix="radair_suite_")
    try:
        def record(name: str, ok: bool, wall_s: float, detail: str) -> None:
            results.append(
                {
                    "name": name,
                    "status": "PASS" if ok else "FAIL",
                    "wall_s": round(wall_s, 3),
                    "detail": detail,
                }
            )

        simple_checks = [
            ("--version", [radair_bin, "--version"], {0}),
            (
                "analyze --sample --psk --fail-on-wids",
                [
                    radair_bin,
                    "analyze",
                    "--sample",
                    "--format",
                    "json",
                    "--psk",
                    "Corp-Voice:radair2026",
                    "--fail-on-wids",
                ],
                {2},
            ),
            ("diff --sample --sample", [radair_bin, "diff", "--sample", "--sample", "--format", "md"], {0}),
            ("frames --sample CSV", [radair_bin, "frames", "--sample", "--format", "csv", "--deterministic"], {0}),
            ("qbss --sample CSV", [radair_bin, "qbss", "--sample", "--format", "csv", "--deterministic"], {0}),
            (
                "timeline --sample CSV",
                [radair_bin, "timeline", "--sample", "--per-second", "--format", "csv", "--deterministic"],
                {0},
            ),
            (
                "unexplained --sample JSON",
                [radair_bin, "unexplained", "--sample", "--format", "json", "--deterministic"],
                {0},
            ),
            (
                "vendor-ie --sample CSV",
                [radair_bin, "vendor-ie", "--sample", "--format", "csv", "--deterministic"],
                {0},
            ),
        ]

        for name, cmd, valid_rcs in simple_checks:
            t0 = time.monotonic()
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            dt = time.monotonic() - t0
            ok = proc.returncode in valid_rcs
            detail = f"rc={proc.returncode}"
            if name.startswith("analyze") and ok:
                try:
                    data = json.loads(proc.stdout)
                    hs = data.get("summary", {}).get("eapol_handshakes")
                    if hs is None:
                        hs = data.get("eapol_handshakes")
                    ok = hs == 1
                    detail = f"rc={proc.returncode}, eapol_handshakes={hs}"
                except Exception as exc:
                    ok = False
                    detail = f"JSON parse error: {exc}"
            elif not ok:
                detail = f"rc={proc.returncode}: {proc.stderr.strip()[:160]}"
            record(name, ok, dt, detail)

        # What-If Before/After prediction validation
        bef = os.path.join(tmp_dir, "whatif_before.pcapng")
        aft = os.path.join(tmp_dir, "whatif_after.pcapng")
        scen = os.path.join(tmp_dir, "whatif_scenario.json")
        t0 = time.monotonic()
        p_gen = subprocess.run(
            [radair_bin, "bench-gen", "--whatif-pair", bef, aft], capture_output=True, text=True, timeout=60
        )
        p_wif = subprocess.run(
            [radair_bin, "whatif", bef, "--disable-11b", "--deterministic", "--out", scen],
            capture_output=True,
            text=True,
            timeout=60,
        )
        p_val = subprocess.run(
            [
                radair_bin,
                "validate",
                "--scenario",
                scen,
                "--before",
                bef,
                "--after",
                aft,
                "--format",
                "json",
                "--deterministic",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        dt = time.monotonic() - t0
        if p_gen.returncode == 0 and p_wif.returncode == 0 and p_val.returncode == 0:
            vjson = json.loads(p_val.stdout)
            rows = vjson.get("rows", [])
            max_err = max((abs(float(r.get("error_pp", 99.0))) for r in rows), default=99.0)
            record("What-If predict+validate", max_err < 2.0, dt, f"rows={len(rows)}, max_error_pp={max_err:.2f}")
        else:
            record("What-If predict+validate", False, dt, f"rcs=({p_gen.returncode},{p_wif.returncode},{p_val.returncode})")

        # Vendor-IE static vs mutating FP baseline
        vst = os.path.join(tmp_dir, "vie_static.pcapng")
        vmt = os.path.join(tmp_dir, "vie_mutating.pcapng")
        t0 = time.monotonic()
        pv_gen = subprocess.run(
            [radair_bin, "bench-gen", "--vendor-ie-pair", vst, vmt], capture_output=True, text=True, timeout=60
        )
        pv_s = subprocess.run(
            [radair_bin, "vendor-ie", vst, "--format", "csv", "--deterministic"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        pv_m = subprocess.run(
            [radair_bin, "vendor-ie", vmt, "--format", "csv", "--deterministic"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        dt = time.monotonic() - t0
        if pv_gen.returncode == 0 and pv_s.returncode == 0 and pv_m.returncode == 0:
            def count_mut(csv_text: str) -> int:
                lines = [ln for ln in csv_text.splitlines() if ln and not ln.startswith("#")]
                reader = csv.DictReader(io.StringIO("\n".join(lines)))
                return sum(1 for row in reader if str(row.get("has_mutation", "")).lower() == "true")

            fp = count_mut(pv_s.stdout)
            tp = count_mut(pv_m.stdout)
            record("Vendor-IE FP/TP baseline", (fp == 0 and tp >= 1), dt, f"static_fp={fp}, mutating_tp={tp}")
        else:
            record("Vendor-IE FP/TP baseline", False, dt, "command error")

        # Optional compare_wireshark.py check if tshark + sibling script + sample_capture.pcapng exist
        root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cmp_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "compare_wireshark.py")
        sample_trace = os.path.join(root_dir, "assets", "sample_capture.pcapng")
        if tools.get("tshark") and os.path.isfile(cmp_script) and os.path.isfile(sample_trace):
            cmp_csv = os.path.join(tmp_dir, "wireshark_mae.csv")
            t0 = time.monotonic()
            pc = subprocess.run(
                [sys.executable, cmp_script, sample_trace, "--radair-bin", radair_bin, "--out", cmp_csv],
                capture_output=True,
                text=True,
                timeout=90,
            )
            dt = time.monotonic() - t0
            detail = f"rc={pc.returncode}"
            if pc.returncode == 0 and os.path.isfile(cmp_csv):
                with open(cmp_csv, encoding="utf-8") as cfh:
                    maes = [float(r["total_mae_us"]) for r in csv.DictReader(cfh) if r.get("total_mae_us")]
                if maes:
                    detail = f"rc=0, max_mae={max(maes):.2f} us ({len(maes)} PHYs)"
            record("tshark sample PHY MAE cross-check", pc.returncode == 0, dt, detail)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return results


def detect_tools(radair_bin: str, sensor_bin: str | None) -> tuple[dict[str, str | None], dict[str, object]]:
    tools = {
        "radair": radair_bin,
        "radair-sensor": sensor_bin,
        "tshark": shutil.which("tshark"),
        "wireshark": shutil.which("wireshark"),
        "tcpdump": shutil.which("tcpdump"),
        "airodump-ng": shutil.which("airodump-ng"),
        "kismet": shutil.which("kismet"),
    }
    meta: dict[str, object] = {
        "radair_version": get_first_line([radair_bin, "--version"]) or "unknown",
        "radair_mib": round(os.path.getsize(radair_bin) / 1048576.0, 2),
        "radair_bytes": os.path.getsize(radair_bin),
    }
    if sensor_bin and os.path.isfile(sensor_bin):
        meta["sensor_version"] = get_first_line([sensor_bin, "--version"]) or "unknown"
        meta["sensor_mib"] = round(os.path.getsize(sensor_bin) / 1048576.0, 2)
        meta["sensor_bytes"] = os.path.getsize(sensor_bin)
    for k in ("tshark", "wireshark", "tcpdump"):
        if tools[k]:
            meta[f"{k}_version"] = get_first_line([tools[k], "--version"]) or "installed"
    if tools["airodump-ng"]:
        meta["airodump_path"] = tools["airodump-ng"]
    if tools["kismet"]:
        meta["kismet_path"] = tools["kismet"]
    return tools, meta


def run_offline(
    radair_bin: str, tools: dict[str, str | None], include_1m: bool
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    sizes = [100_000, 300_000]
    if include_1m:
        sizes.append(1_000_000)

    cli_rows: list[dict[str, object]] = []
    gui_rows: list[dict[str, object]] = []

    tmp_dir = tempfile.mkdtemp(prefix="radair_cmp_")
    try:
        traces: list[tuple[int, str, float]] = []
        for count in sizes:
            path = os.path.join(tmp_dir, f"bench_{count}.pcapng")
            subprocess.run(
                [radair_bin, "bench-gen", "--frames", str(count), "--out", path],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            file_mib = os.path.getsize(path) / (1024.0 * 1024.0)
            traces.append((count, path, file_mib))

        tshark = tools.get("tshark")
        tcpdump = tools.get("tcpdump")

        for count, path, file_mib in traces:
            label = f"{count:,} frames ({file_mib:.1f} MiB)"
            jobs: list[tuple[str, list[str]]] = [
                (
                    "radair analyze (full RF/WIDS/Quality JSON)",
                    [radair_bin, "analyze", path, "--format", "json", "--deterministic"],
                ),
                (
                    "radair frames (802.11 CSV stream)",
                    [radair_bin, "frames", path, "--format", "csv", "--deterministic"],
                ),
            ]
            if tshark:
                jobs.append(
                    (
                        "tshark -T fields (802.11 CSV export)",
                        [
                            tshark,
                            "-r",
                            path,
                            "-T",
                            "fields",
                            "-e",
                            "frame.time_relative",
                            "-e",
                            "radiotap.dbm_antsignal",
                            "-e",
                            "radiotap.channel.freq",
                            "-e",
                            "wlan.fc.type_subtype",
                            "-e",
                            "wlan.bssid",
                            "-e",
                            "wlan.ta",
                            "-e",
                            "wlan.ra",
                            "-e",
                            "wlan.duration",
                            "-E",
                            "header=y",
                            "-E",
                            "separator=,",
                        ],
                    )
                )
            if tcpdump:
                jobs.append(
                    (
                        "tcpdump -n -r (raw packet dump only, zero RF analytics)",
                        [tcpdump, "-n", "-r", path],
                    )
                )

            for role, cmd in jobs:
                wall, rss, cpu_s, rc, err = measure_cli(cmd)
                tput = round(count / max(wall, 1e-6)) if rc == 0 else 0
                cli_rows.append(
                    {
                        "workload": label,
                        "frames": count,
                        "file_mib": round(file_mib, 1),
                        "tool": role,
                        "wall_s": round(wall, 2),
                        "throughput_fps": tput,
                        "max_rss_mib": round(rss, 1) if rss is not None else None,
                        "cpu_s": round(cpu_s, 2) if cpu_s is not None else None,
                        "returncode": rc,
                    }
                )
                if rc != 0 and err:
                    print(f"<!-- {role} stderr: {err[:200]} -->", file=sys.stderr)

        wireshark = tools.get("wireshark")
        has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        if platform.system() == "Linux" and has_display:
            gui_scenarios: list[tuple[str, list[str], float, float]] = [
                ("Idle (empty window)", [], 3.0, 10.0)
            ]
            for count, path, file_mib in traces:
                if count <= 300_000:
                    gui_scenarios.append(
                        (f"{count:,} frames ({file_mib:.1f} MiB)", [path], 3.5, 25.0)
                    )

            for sc_label, extra_args, min_w, max_w in gui_scenarios:
                apps: list[tuple[str, list[str]]] = [("RadAir GUI", [radair_bin] + extra_args)]
                if wireshark:
                    ws_args = [wireshark] + (["-r", extra_args[0]] if extra_args else [])
                    apps.append(("Wireshark GUI", ws_args))
                for app_name, app_cmd in apps:
                    res = measure_linux_gui(app_cmd, min_wait=min_w, max_wait=max_w, idle_s=3.0)
                    if res is None:
                        gui_rows.append({"scenario": sc_label, "app": app_name, "status": "exited"})
                    else:
                        gui_rows.append({"scenario": sc_label, "app": app_name, "status": "OK", **res})
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return cli_rows, gui_rows


def linux_set_interface_mode(iface: str, mode: str, channel: str | None = None) -> tuple[bool, str]:
    """Configure Linux interface to 'monitor' (+ optional channel) or 'managed'."""
    try:
        subprocess.run(["ip", "link", "set", iface, "down"], check=True, capture_output=True, text=True, timeout=10)
        subprocess.run(
            ["iw", "dev", iface, "set", "type", mode], check=True, capture_output=True, text=True, timeout=10
        )
        subprocess.run(["ip", "link", "set", iface, "up"], check=True, capture_output=True, text=True, timeout=10)
        if mode == "monitor" and channel and channel.isdigit():
            subprocess.run(
                ["iw", "dev", iface, "set", "channel", channel],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
        return True, "ok"
    except subprocess.CalledProcessError as exc:
        msg = (exc.stderr or exc.stdout or str(exc)).strip()
        return False, msg
    except Exception as exc:
        return False, str(exc)


def run_live(
    radair_bin: str,
    tools: dict[str, str | None],
    iface: str | None,
    duration: int,
    channel: str,
) -> tuple[int, list[dict[str, object]]]:
    live_rows: list[dict[str, object]] = []
    if platform.system() != "Linux":
        print(
            "Live multi-tool CLI harness targets Linux monitor interfaces. "
            "Run 'radair capture --iface <IFACE> --duration <SECS> --out <PATH>' directly on Windows or macOS."
        )
        return 1, live_rows

    if not iface:
        print("Live benchmark requires --iface <wireless_iface>.", file=sys.stderr)
        if shutil.which("iw"):
            subprocess.run(["iw", "dev"], check=False)
        return 2, live_rows

    if os.geteuid() != 0:
        print(
            "Note: Live capture comparisons require root privileges "
            "(e.g. `sudo python3 scripts/bench_competitors.py --mode live --iface ...`).",
            file=sys.stderr,
        )

    tmp_dir = tempfile.mkdtemp(prefix="radair_live_cmp_")
    try:
        def run_timed(
            tool_name: str,
            cmd: list[str],
            needs_monitor: bool,
            out_file: str | None,
            out_glob: str | None = None,
            ok_codes: tuple[int, ...] = (0,),
            extra_fn=None,
            stop_after_s: int | None = None,
            stop_signal: int = signal.SIGTERM,
        ) -> None:
            if needs_monitor:
                ok_mon, mon_err = linux_set_interface_mode(iface, "monitor", channel)
                if not ok_mon:
                    live_rows.append(
                        {
                            "iface": iface,
                            "channel": channel,
                            "duration_s": duration,
                            "tool": tool_name,
                            "wall_s": 0.0,
                            "max_rss_mib": None,
                            "peak_pss_mib": None,
                            "peak_priv_mib": None,
                            "peak_procs": 0,
                            "cpu_s": 0.0,
                            "frames": None,
                            "output_bytes": 0,
                            "status": f"ERR(monitor setup): {mon_err[:140]}",
                        }
                    )
                    return

            res = run_monitored_tree(
                tool_name,
                cmd,
                stop_after_s=stop_after_s,
                timeout_s=duration + 35,
                stop_signal=stop_signal,
            )
            out = str(res["stdout"])
            err = str(res["stderr"])
            wall = float(res["wall_s"])
            rss_mib = float(res["peak_rss_mib"]) if float(res["peak_rss_mib"]) > 0.0 else None
            cpu_s = float(res["tree_cpu_s"])

            target_path = out_file
            if not target_path and out_glob:
                matches = sorted(glob.glob(out_glob))
                target_path = matches[0] if matches else None

            out_bytes = os.path.getsize(target_path) if (target_path and os.path.isfile(target_path)) else 0
            frames = count_capture_frames(target_path) if target_path else None
            if frames is None:
                m = re.search(r"Captured\s+(\d+)\s+frames", out)
                if m:
                    frames = int(m.group(1))

            extra_info = extra_fn(out, err) if extra_fn else ""
            if isinstance(extra_info, tuple):
                extra, extra_frames = extra_info
                if frames is None and extra_frames is not None:
                    frames = extra_frames
            else:
                extra = extra_info

            rc = int(res["returncode"])
            if rc in ok_codes:
                status = "OK"
            else:
                err_lines = [ln.strip() for ln in err.splitlines() if ln.strip()]
                tail = err_lines[-1] if err_lines else f"exit code {rc}"
                status = f"ERR({rc}): {tail[:140]}"

            live_rows.append(
                {
                    "iface": iface,
                    "channel": channel,
                    "duration_s": duration,
                    "tool": tool_name,
                    "wall_s": round(wall, 2),
                    "max_rss_mib": rss_mib,
                    "peak_pss_mib": res["peak_pss_mib"],
                    "peak_priv_mib": res["peak_priv_mib"],
                    "peak_procs": res["peak_procs"],
                    "cpu_s": round(cpu_s, 2),
                    "frames": frames,
                    "output_bytes": out_bytes,
                    "status": status,
                    "extra": extra,
                }
            )

        # 1. radair capture (manages monitor mode via nl80211/iw and restores via Drop)
        linux_set_interface_mode(iface, "managed")
        radair_out = os.path.join(tmp_dir, "radair_live.pcapng")
        run_timed(
            "radair capture",
            [radair_bin, "capture", "--iface", iface, "--channel", channel, "--duration", str(duration), "--out", radair_out],
            needs_monitor=False,
            out_file=radair_out,
            ok_codes=(0,),
        )

        # 2. radair-sensor (live capture + RF/WIDS aggregation -> JSONL summary)
        if tools.get("radair-sensor"):
            linux_set_interface_mode(iface, "managed")
            sensor_dir = os.path.join(tmp_dir, "sensor_out")

            def _sensor_extra(_out: str, _err: str) -> tuple[str, int | None]:
                files = sorted(glob.glob(os.path.join(sensor_dir, "radair_sensor_*.jsonl")))
                if files and os.path.isfile(files[0]):
                    with open(files[0], encoding="utf-8") as fh:
                        lines = [ln.strip() for ln in fh if ln.strip()]
                    if lines:
                        pkt_count = None
                        try:
                            rec = json.loads(lines[-1])
                            if "total_packets" in rec:
                                pkt_count = int(rec["total_packets"])
                        except Exception:
                            pass
                        return (f"jsonl={len(lines)} rec ({os.path.getsize(files[0])} B)", pkt_count)
                return ("", None)

            run_timed(
                "radair-sensor (live + analyze JSONL)",
                [
                    tools["radair-sensor"],
                    "sensor",
                    "--iface",
                    iface,
                    "--channel",
                    channel,
                    "--interval",
                    str(duration),
                    "--max-intervals",
                    "1",
                    "--out",
                    sensor_dir,
                ],
                needs_monitor=False,
                out_file=None,
                ok_codes=(0,),
                extra_fn=_sensor_extra,
            )

        # 3. tshark (monitor iface configured via iw dev set type monitor)
        if tools.get("tshark"):
            ts_out = os.path.join(tmp_dir, "tshark_live.pcapng")
            run_timed(
                "tshark (monitor iface)",
                [tools["tshark"], "-i", iface, "-a", f"duration:{duration}", "-w", ts_out],
                needs_monitor=True,
                out_file=ts_out,
                ok_codes=(0,),
            )

        # 4. tcpdump (monitor iface configured via iw dev set type monitor)
        if tools.get("tcpdump"):
            td_out = os.path.join(tmp_dir, "tcpdump_live.pcap")
            run_timed(
                "tcpdump (monitor iface)",
                ["timeout", "-s", "INT", f"{duration}s", tools["tcpdump"], "-i", iface, "-w", td_out],
                needs_monitor=True,
                out_file=td_out,
                ok_codes=(0, 124),
            )

        # 5. airodump-ng (if installed and numeric channel)
        if tools.get("airodump-ng"):
            airo_prefix = os.path.join(tmp_dir, "airo_live")
            airo_cmd = [
                "timeout",
                "-s",
                "INT",
                f"{duration}s",
                tools["airodump-ng"],
                "--output-format",
                "pcap",
                "-w",
                airo_prefix,
            ]
            if channel.isdigit():
                airo_cmd.extend(["--channel", channel])
            airo_cmd.append(iface)
            run_timed(
                "airodump-ng",
                airo_cmd,
                needs_monitor=True,
                out_file=None,
                out_glob=f"{airo_prefix}*.cap",
                ok_codes=(0, 124, 130, 143),
            )

        # 6. kismet (if installed; captures on managed interface via kismet_cap_linux_wifi)
        if tools.get("kismet"):
            linux_set_interface_mode(iface, "managed")
            kdir = os.path.join(tmp_dir, "kismet_out")
            kdot = os.path.join(kdir, ".kismet")
            os.makedirs(kdot, exist_ok=True)
            with open(os.path.join(kdot, "kismet_httpd.conf"), "w", encoding="utf-8") as kfh:
                kfh.write("httpd_username=bench\nhttpd_password=bench\n")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1:
                s1.bind(("127.0.0.1", 0))
                http_port = int(s1.getsockname()[1])
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
                s2.bind(("127.0.0.1", 0))
                rem_port = int(s2.getsockname()[1])
            override_conf = os.path.join(kdir, "kismet_bench_override.conf")
            with open(override_conf, "w", encoding="utf-8") as ofh:
                ofh.write(
                    f"httpd_port={http_port}\n"
                    f"remote_capture_port={rem_port}\n"
                    "kis_log_devices=true\n"
                    "kis_log_packets=true\n"
                    "kis_log_device_rate=5\n"
                )
            k_src = f"{iface}:channel={channel},hop=false" if channel.isdigit() else f"{iface}:hop=true"
            k_cmd = [
                tools["kismet"],
                "--no-ncurses",
                "--homedir",
                kdir,
                "--override",
                override_conf,
                "-T",
                "kismet",
                "-p",
                kdir,
                "-t",
                "radair_cmp",
                "-c",
                k_src,
            ]

            def _kismet_extra(_out: str, _err: str) -> tuple[str, int | None]:
                kdbs = sorted(glob.glob(os.path.join(kdir, "*.kismet")))
                if not kdbs:
                    return ("no .kismet db", None)
                try:
                    conn = sqlite3.connect(kdbs[0])
                    cur = conn.cursor()
                    cur.execute("SELECT COUNT(*) FROM packets")
                    pkts = int(cur.fetchone()[0])
                    cur.execute("SELECT COUNT(*) FROM devices")
                    devs = int(cur.fetchone()[0])
                    conn.close()
                    return (f"devices={devs}, SQLite={os.path.getsize(kdbs[0])/1024.0:.1f} KB", pkts)
                except Exception:
                    return (f"SQLite={os.path.getsize(kdbs[0])/1024.0:.1f} KB", None)

            run_timed(
                "kismet (daemon + datasrc tree)",
                k_cmd,
                needs_monitor=False,
                out_file=None,
                out_glob=os.path.join(kdir, "*.kismet"),
                ok_codes=(0, -15, 143),
                extra_fn=_kismet_extra,
                stop_after_s=duration,
                stop_signal=signal.SIGTERM,
            )
    finally:
        # Clean up any leftover Kismet virtual monitor interface (kismon* / <iface>mon) and restore managed mode
        for mon_dev in (f"{iface}mon", "kismon0", "kismon1"):
            try:
                subprocess.run(["iw", "dev", mon_dev, "del"], capture_output=True, timeout=5)
            except Exception:
                pass
        linux_set_interface_mode(iface, "managed")
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return 0, live_rows


def format_markdown_report(payload: dict[str, object]) -> str:
    lines: list[str] = []
    host = payload["host"]
    meta = payload["tool_meta"]

    lines.append("# RadAir Benchmark & Verification Report")
    lines.append("")
    lines.append(f"- **Generated (UTC):** `{payload['timestamp_utc']}`")
    lines.append(f"- **Host:** `{host['hostname']}` (`{host['os']} {host['release']}`, `{host['arch']}`)")
    lines.append(f"- **CPU / RAM:** `{host['cpu_model']}` ({host['cpu_logical_cores']} logical cores), `{host['ram_gib']} GiB` RAM")
    lines.append(f"- **Wireless Interfaces:** `{', '.join(host['wireless_interfaces']) or 'none detected'}`")
    lines.append(f"- **radair:** `{meta.get('radair_version')}` (`{meta.get('radair_mib')} MiB` / `{meta.get('radair_bytes')} bytes`)")
    if "sensor_mib" in meta:
        lines.append(f"- **radair-sensor:** `{meta.get('sensor_version')}` (`{meta.get('sensor_mib')} MiB` / `{meta.get('sensor_bytes')} bytes`)")
    for k in ("tshark", "wireshark", "tcpdump"):
        if f"{k}_version" in meta:
            lines.append(f"- **{k}:** `{meta[f'{k}_version']}`")
    if "airodump_path" in meta:
        lines.append(f"- **airodump-ng:** `{meta['airodump_path']}`")
    lines.append("")

    func = payload.get("functional_suite", [])
    if func:
        lines.append("## Functional & Accuracy Suite")
        lines.append("")
        lines.append("| Check | Status | Time (s) | Detail |")
        lines.append("| :--- | :---: | ---: | :--- |")
        for row in func:
            lines.append(f"| `{row['name']}` | **{row['status']}** | {row['wall_s']:.3f} | {row['detail']} |")
        lines.append("")

    cli_rows = payload.get("offline_cli", [])
    if cli_rows:
        lines.append("## Offline CLI Benchmark (Mixed-PHY .pcapng)")
        lines.append("")
        lines.append("| Workload | Tool / Role | Wall Time (s) | Throughput (frames/s) | Max RSS (MiB) |")
        lines.append("| :--- | :--- | ---: | ---: | ---: |")
        for r in cli_rows:
            rss_s = f"{r['max_rss_mib']:.1f}" if r["max_rss_mib"] is not None else "n/a"
            tput_s = f"{r['throughput_fps']:,}" if r["returncode"] == 0 else f"ERR({r['returncode']})"
            lines.append(f"| {r['workload']} | `{r['tool']}` | {r['wall_s']:.2f} | {tput_s} | {rss_s} |")
        lines.append("")

    gui_rows = payload.get("gui", [])
    if gui_rows:
        lines.append("## Live Desktop GUI Benchmark")
        lines.append("")
        lines.append("| Scenario | App | Private RAM (MiB) | PSS (MiB) | RSS (MiB) | Peak HWM (MiB) | Load CPU (s) | Idle CPU (%) |")
        lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for g in gui_rows:
            if g.get("status") != "OK":
                lines.append(f"| {g['scenario']} | {g['app']} | {g['status']} | n/a | n/a | n/a | n/a | n/a |")
            else:
                lines.append(
                    f"| {g['scenario']} | {g['app']} | {g['priv_mib']:.1f} | {g['pss_mib']:.1f} | "
                    f"{g['rss_mib']:.1f} | {g['peak_mib']:.1f} | {g['cpu_s']:.2f} | {g['idle_pct']:.1f}% |"
                )
        lines.append("")

    live_rows = payload.get("live_capture", [])
    if live_rows:
        first = live_rows[0]
        lines.append(
            f"## Live Monitor Capture Benchmark (`iface={first['iface']}`, `channel={first['channel']}`, `duration={first['duration_s']}s`)"
        )
        lines.append("")
        lines.append("| Tool | Wall Time (s) | Tree RSS (MiB) | Tree PSS (MiB) | Tree Priv (MiB) | Tree CPU (s) | Procs | Frames | Output (KB) | Status / Notes |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |")
        for lr in live_rows:
            rss_s = f"{lr['max_rss_mib']:.1f}" if lr["max_rss_mib"] is not None else "n/a"
            pss_s = f"{lr['peak_pss_mib']:.1f}" if lr.get("peak_pss_mib") is not None else "n/a"
            priv_s = f"{lr['peak_priv_mib']:.1f}" if lr.get("peak_priv_mib") is not None else "n/a"
            procs_s = str(lr.get("peak_procs", 0))
            fr_s = f"{lr['frames']:,}" if lr["frames"] is not None else "n/a"
            kb_s = f"{lr['output_bytes'] / 1024.0:.1f}" if lr["output_bytes"] else "0.0"
            note = lr["status"]
            if lr.get("extra"):
                note = f"{note} ({lr['extra']})"
            lines.append(
                f"| `{lr['tool']}` | {lr['wall_s']:.2f} | {rss_s} | {pss_s} | {priv_s} | {lr['cpu_s']:.2f} | {procs_s} | {fr_s} | {kb_s} | {note} |"
            )
        lines.append("")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark RadAir against installed local competitors.")
    parser.add_argument("--mode", choices=["offline", "live", "all"], default="offline")
    parser.add_argument("--radair", default=None, help="Explicit path to radair binary.")
    parser.add_argument("--include-1m", action="store_true", help="Include 1,000,000-frame CLI test.")
    parser.add_argument("--full-suite", action="store_true", help="Run full functional and accuracy CLI checks.")
    parser.add_argument("--save-dir", default=None, help="Directory to write report.md and report.json.")
    parser.add_argument("--iface", default=None, help="Wireless interface for live capture mode.")
    parser.add_argument("--duration", type=int, default=15, help="Live capture duration in seconds.")
    parser.add_argument("--channel", default="6", help="Channel or band plan for live capture (default: 6).")
    args = parser.parse_args()

    try:
        radair_bin = resolve_radair_bin(args.radair)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    sensor_bin = resolve_sensor_bin(radair_bin)
    tools, tool_meta = detect_tools(radair_bin, sensor_bin)
    host = collect_host_info()

    payload: dict[str, object] = {
        "schema_version": 1,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": args.mode,
        "host": host,
        "tool_meta": tool_meta,
        "functional_suite": [],
        "offline_cli": [],
        "gui": [],
        "live_capture": [],
    }

    rc_out = 0
    if args.full_suite:
        func_rows = run_functional_suite(radair_bin, tools)
        payload["functional_suite"] = func_rows
        if any(r["status"] != "PASS" for r in func_rows):
            rc_out = 1

    if args.mode in ("offline", "all"):
        cli_rows, gui_rows = run_offline(radair_bin, tools, args.include_1m)
        payload["offline_cli"] = cli_rows
        payload["gui"] = gui_rows

    if args.mode in ("live", "all"):
        live_rc, live_rows = run_live(radair_bin, tools, args.iface, args.duration, args.channel)
        payload["live_capture"] = live_rows
        if live_rc != 0 and rc_out == 0:
            rc_out = live_rc

    md_text = format_markdown_report(payload)
    print(md_text)

    if args.save_dir:
        os.makedirs(args.save_dir, exist_ok=True)
        md_path = os.path.join(args.save_dir, "report.md")
        json_path = os.path.join(args.save_dir, "report.json")
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write(md_text)
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"Saved reports: {md_path} and {json_path}")

    return rc_out


if __name__ == "__main__":
    sys.exit(main())
