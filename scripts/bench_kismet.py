#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Head-to-head Linux monitor-mode live benchmark: RadAir vs Kismet (and optional tshark/tcpdump/airodump-ng)."""

import argparse
import glob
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
    candidates = [
        os.path.join(repo_root, "target", "release", "radair"),
        os.path.join(repo_root, "bin", "linux", "radair"),
        os.path.join(repo_root, "radair"),
        shutil.which("radair") or "",
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    raise FileNotFoundError(
        "Could not locate 'radair' binary. Build with: cargo build --release -p wifi-studio --bin radair"
    )


def resolve_sensor_bin(radair_bin: str) -> str | None:
    sibling = os.path.join(os.path.dirname(radair_bin), "radair-sensor")
    if os.path.isfile(sibling):
        return sibling
    return shutil.which("radair-sensor")


def pick_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def cleanup_kismet_mon_vif(iface: str) -> None:
    """Remove leftover <iface>mon or kismon* virtual monitor interfaces created by Kismet."""
    candidates = {f"{iface}mon", "kismon0", "kismon1"}
    if shutil.which("iw"):
        try:
            out = subprocess.check_output(["iw", "dev"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            for ln in out.splitlines():
                s = ln.strip()
                if s.startswith("Interface "):
                    dev = s.split()[1]
                    if dev.startswith("kismon") or (dev.endswith("mon") and dev.startswith(iface[:8])):
                        candidates.add(dev)
        except Exception:
            pass
    for dev in sorted(candidates):
        try:
            subprocess.run(["iw", "dev", dev, "del"], capture_output=True, text=True, timeout=5)
        except Exception:
            pass


def linux_set_interface_mode(iface: str, mode: str, channel: str | None = None) -> tuple[bool, str]:
    try:
        subprocess.run(["ip", "link", "set", iface, "down"], check=True, capture_output=True, text=True, timeout=10)
        subprocess.run(["iw", "dev", iface, "set", "type", mode], check=True, capture_output=True, text=True, timeout=10)
        subprocess.run(["ip", "link", "set", iface, "up"], check=True, capture_output=True, text=True, timeout=10)
        if mode == "monitor" and channel and channel.isdigit():
            subprocess.run(["iw", "dev", iface, "set", "channel", channel], check=True, capture_output=True, text=True, timeout=10)
        return True, "ok"
    except subprocess.CalledProcessError as exc:
        return False, (exc.stderr or exc.stdout or str(exc)).strip()
    except Exception as exc:
        return False, str(exc)


def count_capture_frames(path: str) -> int | None:
    if not path or not os.path.isfile(path) or os.path.getsize(path) < 24:
        return 0 if (path and os.path.isfile(path)) else None
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(4)
            fh.seek(0)
            if hdr == b"\x0a\x0d\x0d\x0a":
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
    except OSError:
        return None


def sample_proc_tree(root_pid: int) -> tuple[float, float, float, int, dict[int, float]]:
    """Return (priv_mib, pss_mib, rss_mib, proc_count, {pid: cpu_s}) for root_pid + descendants."""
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
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    peak_priv = 0.0
    peak_pss = 0.0
    peak_rss = 0.0
    peak_procs = 1
    cpu_hwm: dict[int, float] = {}
    sent_stop = False

    while proc.poll() is None:
        priv, pss, rss, nproc, cpu_map = sample_proc_tree(proc.pid)
        if nproc > 0:
            peak_priv = max(peak_priv, priv)
            peak_pss = max(peak_pss, pss)
            peak_rss = max(peak_rss, rss)
            peak_procs = max(peak_procs, nproc)
            for p_id, c_val in cpu_map.items():
                cpu_hwm[p_id] = max(cpu_hwm.get(p_id, 0.0), c_val)

        elapsed = time.monotonic() - t0
        if stop_after_s is not None and not sent_stop and elapsed >= stop_after_s:
            sent_stop = True
            try:
                os.killpg(proc.pid, stop_signal)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + 6.0
            while proc.poll() is None and time.monotonic() < deadline:
                priv, pss, rss, nproc, cpu_map = sample_proc_tree(proc.pid)
                if nproc > 0:
                    peak_priv = max(peak_priv, priv)
                    peak_pss = max(peak_pss, pss)
                    peak_rss = max(peak_rss, rss)
                    for p_id, c_val in cpu_map.items():
                        cpu_hwm[p_id] = max(cpu_hwm.get(p_id, 0.0), c_val)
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

    out, err = proc.communicate(timeout=10)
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


def query_kismet_db(db_path: str) -> tuple[int | None, int | None, int]:
    if not db_path or not os.path.isfile(db_path):
        return None, None, 0
    size_bytes = os.path.getsize(db_path)
    try:
        conn = sqlite3.connect(db_path)
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM packets")
            pkts = int(cur.fetchone()[0])
            cur.execute("SELECT COUNT(*) FROM devices")
            devs = int(cur.fetchone()[0])
            return pkts, devs, size_bytes
        finally:
            conn.close()
    except sqlite3.Error:
        return None, None, size_bytes


def get_kismet_version(kismet_bin: str) -> str:
    try:
        proc = subprocess.run([kismet_bin, "--version"], capture_output=True, text=True, timeout=5)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        return lines[0] if lines else "kismet"
    except Exception:
        return "kismet"


def print_kismet_install_instructions() -> None:
    print(
        "Error: 'kismet' was not found in PATH.\n"
        "To install official Kismet packages on Ubuntu / Pop!_OS 24.04 (noble):\n"
        "  sudo apt update && sudo apt install -y wget gnupg\n"
        "  wget -O - https://www.kismetwireless.net/repos/kismet-release.gpg.key --quiet | "
        "gpg --dearmor | sudo tee /usr/share/keyrings/kismet-archive-keyring.gpg >/dev/null\n"
        "  echo 'deb [signed-by=/usr/share/keyrings/kismet-archive-keyring.gpg] "
        "https://www.kismetwireless.net/repos/apt/release/noble noble main' | "
        "sudo tee /etc/apt/sources.list.d/kismet.list\n"
        "  sudo apt update && sudo apt install -y kismet\n",
        file=sys.stderr,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Live monitor benchmark: RadAir vs Kismet (and optional tools).")
    parser.add_argument("--iface", required=False, default=None, help="Linux wireless interface (e.g. wlx90de80b6a540).")
    parser.add_argument("--channel", default="6", help="Channel or hopper plan (6, 36, 2.4g, 5g, all). Default: 6.")
    parser.add_argument("--duration", type=int, default=20, help="Live capture seconds per tool. Default: 20.")
    parser.add_argument("--radair", default=None, help="Explicit path to radair binary.")
    parser.add_argument("--include-others", action="store_true", help="Also run tshark, tcpdump, and airodump-ng.")
    parser.add_argument("--save-dir", default=None, help="Directory to write report.md and report.json.")
    args = parser.parse_args()

    if platform.system() != "Linux":
        print("Error: bench_kismet.py targets Linux monitor interfaces.", file=sys.stderr)
        return 1

    kismet_bin = shutil.which("kismet")
    if not kismet_bin:
        print_kismet_install_instructions()
        return 2

    try:
        radair_bin = resolve_radair_bin(args.radair)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    sensor_bin = resolve_sensor_bin(radair_bin)

    iface = args.iface
    if not iface:
        print("Missing --iface <wireless_iface>. Detected interfaces from `iw dev`:", file=sys.stderr)
        if shutil.which("iw"):
            subprocess.run(["iw", "dev"], check=False)
        return 2

    if os.geteuid() != 0:
        print(
            f"Note: Root privileges are usually required for monitor mode on '{iface}' "
            f"(recommended: `sudo python3 {sys.argv[0]} --iface {iface} --channel {args.channel}`).\n",
            file=sys.stderr,
        )

    tmp_dir = tempfile.mkdtemp(prefix="radair_kismet_cmp_")
    rows: list[dict[str, object]] = []

    try:
        # 1. radair capture
        linux_set_interface_mode(iface, "managed")
        rad_out = os.path.join(tmp_dir, "radair_live.pcapng")
        r_cap = run_monitored_tree(
            "radair capture",
            [radair_bin, "capture", "--iface", iface, "--channel", args.channel, "--duration", str(args.duration), "--out", rad_out],
            stop_after_s=None,
            timeout_s=args.duration + 35,
        )
        fr_cap = count_capture_frames(rad_out)
        if fr_cap is None:
            m = re.search(r"Captured\s+(\d+)\s+frames", str(r_cap["stdout"]))
            fr_cap = int(m.group(1)) if m else None
        out_b = os.path.getsize(rad_out) if os.path.isfile(rad_out) else 0
        st_cap = "OK" if r_cap["returncode"] == 0 else f"ERR({r_cap['returncode']}): {str(r_cap['stderr']).strip()[:120]}"
        rows.append({
            "tool": "radair capture",
            "wall_s": r_cap["wall_s"],
            "peak_rss_mib": r_cap["peak_rss_mib"],
            "peak_pss_mib": r_cap["peak_pss_mib"],
            "peak_priv_mib": r_cap["peak_priv_mib"],
            "tree_cpu_s": r_cap["tree_cpu_s"],
            "peak_procs": r_cap["peak_procs"],
            "frames": fr_cap,
            "output_kb": round(out_b / 1024.0, 1),
            "status": st_cap,
        })

        # 2. radair-sensor
        if sensor_bin:
            linux_set_interface_mode(iface, "managed")
            sdir = os.path.join(tmp_dir, "sensor_out")
            os.makedirs(sdir, exist_ok=True)
            r_sen = run_monitored_tree(
                "radair-sensor (live + analyze JSONL)",
                [
                    sensor_bin,
                    "sensor",
                    "--iface",
                    iface,
                    "--channel",
                    args.channel,
                    "--interval",
                    str(args.duration),
                    "--max-intervals",
                    "1",
                    "--out",
                    sdir,
                ],
                stop_after_s=None,
                timeout_s=args.duration + 35,
            )
            jfiles = sorted(glob.glob(os.path.join(sdir, "radair_sensor_*.jsonl")))
            s_frames = None
            s_bytes = 0
            if jfiles and os.path.isfile(jfiles[0]):
                s_bytes = os.path.getsize(jfiles[0])
                with open(jfiles[0], encoding="utf-8") as fh:
                    jlines = [ln.strip() for ln in fh if ln.strip()]
                if jlines:
                    try:
                        s_frames = int(json.loads(jlines[-1]).get("total_packets", 0))
                    except Exception:
                        pass
            st_sen = "OK" if r_sen["returncode"] == 0 else f"ERR({r_sen['returncode']}): {str(r_sen['stderr']).strip()[:120]}"
            rows.append({
                "tool": "radair-sensor (live + analyze JSONL)",
                "wall_s": r_sen["wall_s"],
                "peak_rss_mib": r_sen["peak_rss_mib"],
                "peak_pss_mib": r_sen["peak_pss_mib"],
                "peak_priv_mib": r_sen["peak_priv_mib"],
                "tree_cpu_s": r_sen["tree_cpu_s"],
                "peak_procs": r_sen["peak_procs"],
                "frames": s_frames,
                "output_kb": round(s_bytes / 1024.0, 1),
                "status": st_sen,
            })

        # 3. Kismet (full server + kismet_cap_linux_wifi datasource + SQLite logging)
        linux_set_interface_mode(iface, "managed")
        kdir = os.path.join(tmp_dir, "kismet_out")
        kdot = os.path.join(kdir, ".kismet")
        os.makedirs(kdot, exist_ok=True)
        with open(os.path.join(kdot, "kismet_httpd.conf"), "w", encoding="utf-8") as kfh:
            kfh.write("httpd_username=bench\nhttpd_password=bench\n")
        http_port = pick_free_tcp_port()
        rem_port = pick_free_tcp_port()
        while rem_port == http_port:
            rem_port = pick_free_tcp_port()
        override_conf = os.path.join(kdir, "kismet_bench_override.conf")
        with open(override_conf, "w", encoding="utf-8") as ofh:
            ofh.write(
                f"httpd_port={http_port}\n"
                f"remote_capture_port={rem_port}\n"
                "kis_log_devices=true\n"
                "kis_log_packets=true\n"
                "kis_log_device_rate=5\n"
            )
        k_src = f"{iface}:channel={args.channel},hop=false" if args.channel.isdigit() else f"{iface}:hop=true"
        r_kis = run_monitored_tree(
            "kismet (process tree)",
            [
                kismet_bin,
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
                "radair_bench",
                "-c",
                k_src,
            ],
            stop_after_s=args.duration,
            timeout_s=args.duration + 25,
            stop_signal=signal.SIGTERM,
        )
        cleanup_kismet_mon_vif(iface)
        kdbs = sorted(glob.glob(os.path.join(kdir, "*.kismet")))
        k_pkts, k_devs, k_bytes = query_kismet_db(kdbs[0]) if kdbs else (None, None, 0)
        early_exit = float(r_kis["wall_s"]) < (args.duration * 0.5)
        ok_kis = bool(kdbs) and not early_exit and (k_pkts is not None and k_pkts > 0)
        k_note = "OK" if ok_kis else f"ERR(rc={r_kis['returncode']}, wall={r_kis['wall_s']}s)"
        if k_devs is not None:
            k_note = f"{k_note} (devices={k_devs}, SQLite={k_bytes/1024.0:.1f} KB)"
        if not ok_kis and (r_kis["stderr"] + "\n" + r_kis["stdout"]).strip():
            lines_kis = [ln.strip() for ln in (r_kis["stderr"] + "\n" + r_kis["stdout"]).splitlines() if ln.strip()]
            k_note = f"{k_note}: {lines_kis[-1][:100]}"
        rows.append({
            "tool": "kismet (daemon + datasrc tree)",
            "wall_s": r_kis["wall_s"],
            "peak_rss_mib": r_kis["peak_rss_mib"],
            "peak_pss_mib": r_kis["peak_pss_mib"],
            "peak_priv_mib": r_kis["peak_priv_mib"],
            "tree_cpu_s": r_kis["tree_cpu_s"],
            "peak_procs": r_kis["peak_procs"],
            "frames": k_pkts,
            "output_kb": round(k_bytes / 1024.0, 1),
            "status": k_note,
        })

        # 4. Optional other Linux tools
        if args.include_others:
            tshark_bin = shutil.which("tshark")
            if tshark_bin and linux_set_interface_mode(iface, "monitor", args.channel)[0]:
                ts_out = os.path.join(tmp_dir, "tshark_live.pcapng")
                r_ts = run_monitored_tree(
                    "tshark (monitor tree)",
                    [tshark_bin, "-i", iface, "-a", f"duration:{args.duration}", "-w", ts_out],
                    stop_after_s=None,
                    timeout_s=args.duration + 30,
                )
                rows.append({
                    "tool": "tshark (monitor iface tree)",
                    "wall_s": r_ts["wall_s"],
                    "peak_rss_mib": r_ts["peak_rss_mib"],
                    "peak_pss_mib": r_ts["peak_pss_mib"],
                    "peak_priv_mib": r_ts["peak_priv_mib"],
                    "tree_cpu_s": r_ts["tree_cpu_s"],
                    "peak_procs": r_ts["peak_procs"],
                    "frames": count_capture_frames(ts_out),
                    "output_kb": round(os.path.getsize(ts_out) / 1024.0, 1) if os.path.isfile(ts_out) else 0.0,
                    "status": "OK" if r_ts["returncode"] == 0 else f"ERR({r_ts['returncode']})",
                })

            tcpdump_bin = shutil.which("tcpdump")
            if tcpdump_bin and linux_set_interface_mode(iface, "monitor", args.channel)[0]:
                td_out = os.path.join(tmp_dir, "tcpdump_live.pcap")
                r_td = run_monitored_tree(
                    "tcpdump (monitor iface)",
                    [tcpdump_bin, "-i", iface, "-w", td_out],
                    stop_after_s=args.duration,
                    timeout_s=args.duration + 20,
                    stop_signal=signal.SIGINT,
                )
                rows.append({
                    "tool": "tcpdump (monitor iface)",
                    "wall_s": r_td["wall_s"],
                    "peak_rss_mib": r_td["peak_rss_mib"],
                    "peak_pss_mib": r_td["peak_pss_mib"],
                    "peak_priv_mib": r_td["peak_priv_mib"],
                    "tree_cpu_s": r_td["tree_cpu_s"],
                    "peak_procs": r_td["peak_procs"],
                    "frames": count_capture_frames(td_out),
                    "output_kb": round(os.path.getsize(td_out) / 1024.0, 1) if os.path.isfile(td_out) else 0.0,
                    "status": "OK",
                })

            airo_bin = shutil.which("airodump-ng")
            if airo_bin and linux_set_interface_mode(iface, "monitor", args.channel)[0]:
                aprefix = os.path.join(tmp_dir, "airo_live")
                acmd = [airo_bin, "--output-format", "pcap", "-w", aprefix]
                if args.channel.isdigit():
                    acmd.extend(["--channel", args.channel])
                acmd.append(iface)
                r_ai = run_monitored_tree(
                    "airodump-ng",
                    acmd,
                    stop_after_s=args.duration,
                    timeout_s=args.duration + 20,
                    stop_signal=signal.SIGINT,
                )
                acaps = sorted(glob.glob(f"{aprefix}*.cap"))
                rows.append({
                    "tool": "airodump-ng",
                    "wall_s": r_ai["wall_s"],
                    "peak_rss_mib": r_ai["peak_rss_mib"],
                    "peak_pss_mib": r_ai["peak_pss_mib"],
                    "peak_priv_mib": r_ai["peak_priv_mib"],
                    "tree_cpu_s": r_ai["tree_cpu_s"],
                    "peak_procs": r_ai["peak_procs"],
                    "frames": count_capture_frames(acaps[0]) if acaps else None,
                    "output_kb": round(os.path.getsize(acaps[0]) / 1024.0, 1) if acaps else 0.0,
                    "status": "OK",
                })
    finally:
        cleanup_kismet_mon_vif(iface)
        linux_set_interface_mode(iface, "managed")
        shutil.rmtree(tmp_dir, ignore_errors=True)

    host_short = socket.gethostname()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    save_dir = args.save_dir or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "results",
        f"linux_kismet_{host_short}_ch{args.channel}_{ts}",
    )
    os.makedirs(save_dir, exist_ok=True)

    kis_ver = get_kismet_version(kismet_bin)
    payload = {
        "schema_version": 1,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host_short,
        "kernel": platform.release(),
        "iface": iface,
        "channel": args.channel,
        "duration_s": args.duration,
        "kismet_version": kis_ver,
        "live_kismet_benchmark": rows,
    }

    md_lines = [
        f"# RadAir vs Kismet Live Monitor Benchmark (`iface={iface}`, `ch={args.channel}`, `{args.duration}s`)",
        "",
        f"- **Host:** `{host_short}` (`Linux {platform.release()}`)",
        f"- **Kismet:** `{kis_ver}`",
        "",
        "| Tool | Wall (s) | Tree Peak RSS (MiB) | Tree Peak PSS (MiB) | Tree Peak Priv (MiB) | Tree CPU (s) | Procs | Frames | Output (KB) | Notes |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for r in rows:
        fr_s = f"{r['frames']:,}" if r["frames"] is not None else "n/a"
        md_lines.append(
            f"| `{r['tool']}` | {r['wall_s']:.2f} | {r['peak_rss_mib']:.1f} | {r['peak_pss_mib']:.1f} | "
            f"{r['peak_priv_mib']:.1f} | {r['tree_cpu_s']:.2f} | {r['peak_procs']} | {fr_s} | {r['output_kb']:.1f} | {r['status']} |"
        )
    md_text = "\n".join(md_lines) + "\n"
    print(md_text)

    md_path = os.path.join(save_dir, "report.md")
    json_path = os.path.join(save_dir, "report.json")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md_text)
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"Saved reports: {md_path} and {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
