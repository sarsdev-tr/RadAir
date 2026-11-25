#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Package the cross-platform RadAir Test Kit ZIP for Windows, macOS, and Linux."""

import argparse
import os
import shutil
import stat
import sys
import zipfile

KIT_NAME = "RadAir-TestKit-v0.1.0-beta.1"

README_TEST_KIT_TXT = r"""RadAir v0.1.0-beta.1 -- Cross-Platform Test & Benchmark Kit
============================================================

[TR] HIZLI BASLANGIC REHBERI
----------------------------
Bu klasor Windows, macOS ve Linux bilgisayarlarda hem dosya bazli (offline + GUI)
hem de canli Wi-Fi adaptoruyle (live monitor) test yapip otomatik rapor uretmek
icin hazirlanmistir.

1. WINDOWS (Kurulum gerekmez, PowerShell hazir gelir):
   - Offline + CLI + GUI testleri icin:
       `1_WINDOWS_TESTS\RUN_ALL_OFFLINE_TESTS.bat` dosyasina cift tiklayin.
   - Sadece arayuzu ornek veriyle gormek icin:
       `1_WINDOWS_TESTS\OPEN_RADAIR_SAMPLE_GUI.bat` dosyasina cift tiklayin.
   - Canli Wi-Fi adaptoru (MT7612U vb.) testi icin:
       * Once Npcap kurulu olmali ve kurulumda "Support raw 802.11 traffic
         (and monitor mode)" secenegi isaretli olmalidir.
       * `1_WINDOWS_TESTS\RUN_LIVE_ADAPTER_TEST.bat` dosyasini Yonetici olarak
         (veya acilan UAC onayina Evet diyerek) calistirin.
         Not: Bazi Windows suruculeri sabit kanal degisimine Error 50 donerse
         RadAir artik otomatik uyari verip adaptordeki mevcut kanaldan pasif
         dinlemeye devam eder.
   - SmartScreen uyarisi cikarsa: "Ek bilgi -> Yine de calistir" secin.

2. macOS (Arkadasinizin Mac'i icin):
   - Offline + CLI + GUI testleri icin:
       `2_MACOS_TESTS/RUN_ALL_OFFLINE_TESTS.command` dosyasina cift tiklayin.
       (macOS Mach-O binary Linux'tan uretilemedigi icin ilk calistirmada `cargo`
        varsa `src/` icinden 1 kez yerel release derlemesi otomatik yapilir;
        `cargo` yoksa ekranda tek satirlik Rust kurulum komutu gosterilir.)
   - Gatekeeper uyarisi cikarsa Terminal'de test klasorunde sunu calistirin:
       xattr -cr .
   - Canli Wi-Fi testi icin (Wi-Fi baglantisini gecici keser):
       `2_MACOS_TESTS/RUN_LIVE_ADAPTER_TEST.command` dosyasina cift tiklayin.

3. LINUX:
   - Offline + CLI + GUI:  `./3_LINUX_TESTS/RUN_ALL_OFFLINE_TESTS.sh`
   - Canli adaptor:        `./3_LINUX_TESTS/RUN_LIVE_ADAPTER_TEST.sh`
   - RadAir vs Kismet:     `./3_LINUX_TESTS/RUN_KISMET_VS_RADAIR_TEST.sh`

RAKIP KIYASLAMA (Opsiyonel ama cok faydali):
   Testlerden once bilgisayarda Wireshark/tshark (ve varsa Windows'ta MetaGeek
   App / Eye P.A. deneme surumu, macOS/Windows'ta WiFi Explorer Pro 3 deneme
   surumu) kuruluysa script kurulu olanlari otomatik algilar ve CLI/GUI
   sure + RAM karsilastirmasini rapora ekler.

SONUCLARI GERI GONDERME:
   Tum testler bitince `results\<os>_<bilgisayar>_<tarih>\` altinda iki dosya
   olusur: `report.md` ve `report.json`.
   Bu klasoru (veya zip'leyip) geri gonderirseniz Linux + Windows + macOS
   sonuclarini tek bir karsilastirma raporunda birlestirebiliriz.


[EN] QUICKSTART GUIDE
---------------------
- Windows: Double-click `1_WINDOWS_TESTS\RUN_ALL_OFFLINE_TESTS.bat` (no Python
  or Rust needed). For live capture, install Npcap with "Support raw 802.11
  traffic" and run `1_WINDOWS_TESTS\RUN_LIVE_ADAPTER_TEST.bat`.
- macOS: Double-click `2_MACOS_TESTS/RUN_ALL_OFFLINE_TESTS.command` (builds
  natively once from `src/` if `bin/macos/radair` is absent). Run `xattr -cr .`
  if Gatekeeper blocks unsigned scripts/binaries.
- Linux: Run `./3_LINUX_TESTS/RUN_ALL_OFFLINE_TESTS.sh` or `RUN_LIVE_ADAPTER_TEST.sh`.
- Results are written under `results/<os>_<hostname>_<timestamp>/report.md`
  and `report.json`. Baseline Linux measurements live in `results/linux_host_baseline/`.
"""

README_MACOS_BIN_TXT = r"""No prebuilt Mach-O `radair` binary is shipped here because cross-linking
macOS binaries requires the Apple macOS SDK / Xcode toolchain.

`../2_MACOS_TESTS/RUN_ALL_OFFLINE_TESTS.command` automatically detects
`bin/macos/radair` if present (for example from a GitHub Actions Universal
.dmg artifact), and otherwise builds `target/release/radair` natively from
`../src` using `cargo` and caches it into this folder.
"""

WIN_OFFLINE_BAT = r"""@echo off
setlocal
cd /d "%~dp0"
echo Launching RadAir Windows Offline + CLI + GUI Benchmark Suite...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_windows_suite.ps1" -Mode Offline
set "EC=%ERRORLEVEL%"
echo.
if "%EC%"=="0" (
    echo [DONE] Windows Offline Benchmark finished successfully.
) else (
    echo [WARN] Finished with exit code %EC%. Check output above and report.md.
)
echo.
pause
exit /b %EC%
"""

WIN_LIVE_BAT = r"""@echo off
setlocal
cd /d "%~dp0"
echo Launching RadAir Windows Live Wi-Fi Adapter Test...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_windows_suite.ps1" -Mode Live
set "EC=%ERRORLEVEL%"
echo.
if "%EC%"=="0" (
    echo [DONE] Windows Live Adapter Test finished.
) else (
    echo [WARN] Finished with exit code %EC%. Check output above and report.md.
)
echo.
pause
exit /b %EC%
"""

WIN_GUI_BAT = r"""@echo off
setlocal
set "KIT=%~dp0.."
if exist "%KIT%\bin\windows\radair.exe" (
    start "RadAir" "%KIT%\bin\windows\radair.exe" --sample
    exit /b 0
)
if exist "%KIT%\src\target\release\radair.exe" (
    start "RadAir" "%KIT%\src\target\release\radair.exe" --sample
    exit /b 0
)
echo radair.exe was not found under bin\windows or src\target\release.
pause
exit /b 1
"""

WIN_PS1 = r"""param(
    [ValidateSet("Offline", "Live", "All")]
    [string]$Mode = "Offline",
    [string]$Iface = "",
    [string]$Channel = "6",
    [int]$DurationSec = 15,
    [switch]$Skip1M
)

$ErrorActionPreference = "Continue"

$KitRoot = Split-Path -Parent $PSScriptRoot
$RadairExe = Join-Path $KitRoot "bin\windows\radair.exe"
if (-not (Test-Path $RadairExe)) {
    $FallbackExe = Join-Path $KitRoot "src\target\release\radair.exe"
    if (Test-Path $FallbackExe) {
        $RadairExe = $FallbackExe
    } elseif (Get-Command cargo -ErrorAction SilentlyContinue) {
        $SrcDir = Join-Path $KitRoot "src"
        if (Test-Path (Join-Path $SrcDir "Cargo.toml")) {
            Write-Host "Building radair.exe from src/ using cargo..." -ForegroundColor Yellow
            Push-Location $SrcDir
            & cargo build --release -p wifi-studio --bin radair
            Pop-Location
            if (Test-Path $FallbackExe) { $RadairExe = $FallbackExe }
        }
    }
}

if (-not (Test-Path $RadairExe)) {
    Write-Host "ERROR: radair.exe not found at $RadairExe" -ForegroundColor Red
    exit 1
}

function Find-Tool([string]$Name, [string[]]$ExtraPaths) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in $ExtraPaths) {
        if (Test-Path $p) { return $p }
    }
    return $null
}

$TsharkExe = Find-Tool "tshark.exe" @(
    "C:\Program Files\Wireshark\tshark.exe",
    "C:\Program Files (x86)\Wireshark\tshark.exe"
)
$WiresharkExe = Find-Tool "Wireshark.exe" @(
    "C:\Program Files\Wireshark\Wireshark.exe",
    "C:\Program Files (x86)\Wireshark\Wireshark.exe"
)

# Check optional commercial Wi-Fi tools for inventory
$Competitors = @{}
$Competitors["Wireshark"] = [bool]$WiresharkExe
$Competitors["TShark"] = [bool]$TsharkExe
$Competitors["EyePA_or_MetaGeek"] = (
    (Test-Path "C:\Program Files\MetaGeek") -or
    (Test-Path "C:\Program Files (x86)\MetaGeek") -or
    (Test-Path (Join-Path $env:LOCALAPPDATA "MetaGeek")) -or
    (Test-Path (Join-Path $env:LOCALAPPDATA "Programs\MetaGeek"))
)
$Competitors["WiFiExplorerPro_Win"] = (
    (Test-Path "C:\Program Files\Intuitibits") -or
    (Test-Path (Join-Path $env:LOCALAPPDATA "Programs\WiFi Explorer Pro"))
)
$Competitors["AcrylicWiFi"] = (
    (Test-Path "C:\Program Files\Acrylic Wi-Fi") -or
    (Test-Path "C:\Program Files (x86)\Acrylic Wi-Fi")
)

$SysRoot = $env:SystemRoot
if (-not $SysRoot) { $SysRoot = "C:\Windows" }
$HasNpcap = (
    ((Test-Path "$SysRoot\System32\Npcap\wpcap.dll") -and (Test-Path "$SysRoot\System32\Npcap\Packet.dll")) -or
    ((Test-Path "$SysRoot\System32\wpcap.dll") -and (Test-Path "$SysRoot\System32\Packet.dll"))
)
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Auto-elevate Live mode when double-clicked without Admin rights
if (($Mode -eq "Live" -or $Mode -eq "All") -and (-not $IsAdmin)) {
    Write-Host "Live Wi-Fi capture on Windows requires Administrator privileges (Npcap + wlanapi)." -ForegroundColor Yellow
    $ans = Read-Host "Relaunch this test elevated via UAC right now? [Y/n]"
    if ($ans -eq "" -or $ans -match "^[Yy]") {
        $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Mode $Mode -Channel `"$Channel`" -DurationSec $DurationSec"
        if ($Iface) { $argStr += " -Iface `"$Iface`"" }
        $p = Start-Process powershell.exe -ArgumentList $argStr -Verb RunAs -PassThru -Wait
        exit $p.ExitCode
    }
}

$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cpuInfo = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$gpuInfo = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Select-Object -First 1
$wifiAdapters = @()
try {
    $wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceDescription -match "Wi-?Fi|Wireless|802\.11|WLAN|MediaTek|Intel.*AX|Realtek.*88" -or $_.Name -match "Wi-?Fi|WLAN"
    })
} catch {}

$HostInfo = [ordered]@{
    os = if ($osInfo) { "$($osInfo.Caption) ($($osInfo.Version))" } else { [Environment]::OSVersion.VersionString }
    arch = $env:PROCESSOR_ARCHITECTURE
    hostname = $env:COMPUTERNAME
    cpu_model = if ($cpuInfo) { $cpuInfo.Name.Trim() } else { "unknown" }
    cpu_logical_cores = [int]$env:NUMBER_OF_PROCESSORS
    ram_gib = if ($osInfo) { [Math]::Round($osInfo.TotalVisibleMemorySize / 1MB, 2) } else { $null }
    gpu = if ($gpuInfo) { $gpuInfo.Name } else { "unknown" }
    npcap_raw80211_dlls = $HasNpcap
    is_admin = $IsAdmin
    wireless_adapters = @($wifiAdapters | ForEach-Object { "$($_.Name) [$($_.Status)] $($_.InterfaceDescription) $($_.InterfaceGuid)" })
}

$Timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmssZ")
$Tag = if ($Mode -eq "Live") { "windows_live" } else { "windows" }
$SaveDir = Join-Path $KitRoot "results\${Tag}_$($env:COMPUTERNAME)_$Timestamp"
New-Item -ItemType Directory -Force -Path $SaveDir | Out-Null

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("radair_win_bench_" + [System.Guid]::NewGuid().ToString("N").Substring(0,8))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

function Invoke-TimedProcess {
    param(
        [string]$FilePath,
        [string[]]$ArgList,
        [int]$TimeoutSec = 300,
        [switch]$CaptureOutput
    )
    $outTmp = Join-Path $TmpDir ("out_" + [System.Guid]::NewGuid().ToString("N").Substring(0,8) + ".txt")
    $errTmp = Join-Path $TmpDir ("err_" + [System.Guid]::NewGuid().ToString("N").Substring(0,8) + ".txt")
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = Start-Process -FilePath $FilePath -ArgumentList $ArgList -NoNewWindow -PassThru -RedirectStandardOutput $outTmp -RedirectStandardError $errTmp
    $null = $proc.Handle
    $peakWs = 0L
    $peakPriv = 0L
    $lastCpu = 0.0
    while (-not $proc.HasExited) {
        try {
            $proc.Refresh()
            if ($proc.PeakWorkingSet64 -gt $peakWs) { $peakWs = $proc.PeakWorkingSet64 }
            if ($proc.WorkingSet64 -gt $peakWs) { $peakWs = $proc.WorkingSet64 }
            if ($proc.PrivateMemorySize64 -gt $peakPriv) { $peakPriv = $proc.PrivateMemorySize64 }
            $lastCpu = $proc.TotalProcessorTime.TotalSeconds
        } catch {}
        if ($sw.Elapsed.TotalSeconds -gt $TimeoutSec) {
            try { $proc.Kill() } catch {}
            break
        }
        Start-Sleep -Milliseconds 15
    }
    $proc.WaitForExit()
    $sw.Stop()
    try {
        $proc.Refresh()
        if ($proc.PeakWorkingSet64 -gt $peakWs) { $peakWs = $proc.PeakWorkingSet64 }
        if ($proc.TotalProcessorTime.TotalSeconds -gt $lastCpu) { $lastCpu = $proc.TotalProcessorTime.TotalSeconds }
    } catch {}
    $exitCode = if ($null -ne $proc.ExitCode) { [int]$proc.ExitCode } else { -1 }
    $stdoutText = if ($CaptureOutput -and (Test-Path $outTmp)) { Get-Content $outTmp -Raw -ErrorAction SilentlyContinue } else { "" }
    $stderrText = if (Test-Path $errTmp) { Get-Content $errTmp -Raw -ErrorAction SilentlyContinue } else { "" }
    Remove-Item -Force -ErrorAction SilentlyContinue $outTmp, $errTmp
    return [pscustomobject]@{
        ExitCode = $exitCode
        WallSec = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
        PeakWsMiB = [Math]::Round($peakWs / 1MB, 1)
        PeakPrivMiB = [Math]::Round($peakPriv / 1MB, 1)
        CpuSec = [Math]::Round($lastCpu, 2)
        Stdout = $stdoutText
        Stderr = $stderrText
    }
}

function Measure-GuiApp {
    param(
        [string]$AppName,
        [string]$FilePath,
        [string[]]$ArgList,
        [double]$MinWaitSec = 3.5,
        [double]$MaxWaitSec = 25.0,
        [double]$IdleSec = 3.0
    )
    $proc = if ($ArgList -and $ArgList.Count -gt 0) {
        Start-Process -FilePath $FilePath -ArgumentList $ArgList -PassThru
    } else {
        Start-Process -FilePath $FilePath -PassThru
    }
    $null = $proc.Handle
    try {
        Start-Sleep -Milliseconds ([int]($MinWaitSec * 1000))
        if ($proc.HasExited) { return [ordered]@{ app = $AppName; status = "exited($($proc.ExitCode))" } }
        $proc.Refresh()
        $prevCpu = $proc.TotalProcessorTime.TotalSeconds
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $prevT = 0.0
        while ($sw.Elapsed.TotalSeconds -lt ($MaxWaitSec - $MinWaitSec)) {
            Start-Sleep -Milliseconds 1000
            if ($proc.HasExited) { return [ordered]@{ app = $AppName; status = "exited($($proc.ExitCode))" } }
            $proc.Refresh()
            $curCpu = $proc.TotalProcessorTime.TotalSeconds
            $nowT = $sw.Elapsed.TotalSeconds
            $pct = (($curCpu - $prevCpu) / [Math]::Max($nowT - $prevT, 0.001)) * 100.0
            $prevCpu = $curCpu
            $prevT = $nowT
            if ($pct -lt 15.0) { break }
        }
        $proc.Refresh()
        $loadCpu = $proc.TotalProcessorTime.TotalSeconds
        $swIdle = [System.Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Milliseconds ([int]($IdleSec * 1000))
        if ($proc.HasExited) { return [ordered]@{ app = $AppName; status = "exited" } }
        $proc.Refresh()
        $idleCpuEnd = $proc.TotalProcessorTime.TotalSeconds
        $idlePct = (($idleCpuEnd - $loadCpu) / [Math]::Max($swIdle.Elapsed.TotalSeconds, 0.001)) * 100.0
        return [ordered]@{
            app = $AppName
            status = "OK"
            priv_mib = [Math]::Round($proc.PrivateMemorySize64 / 1MB, 1)
            rss_mib = [Math]::Round($proc.WorkingSet64 / 1MB, 1)
            peak_mib = [Math]::Round($proc.PeakWorkingSet64 / 1MB, 1)
            cpu_s = [Math]::Round($loadCpu, 2)
            idle_pct = [Math]::Round($idlePct, 1)
        }
    } finally {
        if (-not $proc.HasExited) {
            try { $null = $proc.CloseMainWindow() } catch {}
            Start-Sleep -Milliseconds 600
            if (-not $proc.HasExited) {
                try { $proc.Kill() } catch {}
            }
            $proc.WaitForExit()
        }
    }
}

$FunctionalRows = @()
$OfflineCliRows = @()
$GuiRows = @()
$LiveRows = @()
$OverallRc = 0

try {
    if ($Mode -eq "Offline" -or $Mode -eq "All") {
        Write-Host "=== 1. Running Functional & Accuracy Checks ===" -ForegroundColor Cyan

        $simpleChecks = @(
            @{ Name = "--version"; Args = @("--version"); Rc = 0 },
            @{ Name = "analyze --sample --psk --fail-on-wids"; Args = @("analyze", "--sample", "--format", "json", "--psk", "Corp-Voice:radair2026", "--fail-on-wids"); Rc = 2 },
            @{ Name = "diff --sample --sample"; Args = @("diff", "--sample", "--sample", "--format", "md", "--out", (Join-Path $TmpDir "diff.md")); Rc = 0 },
            @{ Name = "frames --sample CSV"; Args = @("frames", "--sample", "--format", "csv", "--deterministic", "--out", (Join-Path $TmpDir "frames.csv")); Rc = 0 },
            @{ Name = "qbss --sample CSV"; Args = @("qbss", "--sample", "--format", "csv", "--deterministic", "--out", (Join-Path $TmpDir "qbss.csv")); Rc = 0 },
            @{ Name = "timeline --sample CSV"; Args = @("timeline", "--sample", "--per-second", "--format", "csv", "--deterministic", "--out", (Join-Path $TmpDir "tl.csv")); Rc = 0 },
            @{ Name = "unexplained --sample JSON"; Args = @("unexplained", "--sample", "--format", "json", "--deterministic", "--out", (Join-Path $TmpDir "unexp.json")); Rc = 0 },
            @{ Name = "vendor-ie --sample CSV"; Args = @("vendor-ie", "--sample", "--format", "csv", "--deterministic", "--out", (Join-Path $TmpDir "vie.csv")); Rc = 0 }
        )

        foreach ($chk in $simpleChecks) {
            $r = Invoke-TimedProcess -FilePath $RadairExe -ArgList $chk.Args -TimeoutSec 60 -CaptureOutput:($chk.Name.StartsWith("analyze") -or $chk.Name -eq "--version")
            $ok = ($r.ExitCode -eq $chk.Rc)
            $detail = "rc=$($r.ExitCode)"
            if ($chk.Name.StartsWith("analyze") -and $ok) {
                try {
                    $j = $r.Stdout | ConvertFrom-Json
                    $hs = if ($null -ne $j.summary.eapol_handshakes) { $j.summary.eapol_handshakes } else { $j.eapol_handshakes }
                    $ok = ($hs -eq 1)
                    $detail = "rc=$($r.ExitCode), eapol_handshakes=$hs"
                } catch {
                    $ok = $false
                    $detail = "JSON parse failed"
                }
            }
            if (-not $ok) { $OverallRc = 1 }
            $st = if ($ok) { "PASS" } else { "FAIL" }
            $FunctionalRows += [ordered]@{ name = $chk.Name; status = $st; wall_s = $r.WallSec; detail = $detail }
            Write-Host ("  [{0}] {1} ({2}s) - {3}" -f $st, $chk.Name, $r.WallSec, $detail)
        }

        # What-If predict + validate pair
        $bef = Join-Path $TmpDir "whatif_before.pcapng"
        $aft = Join-Path $TmpDir "whatif_after.pcapng"
        $scen = Join-Path $TmpDir "whatif_scen.json"
        $valJsonOut = Join-Path $TmpDir "whatif_val.json"
        $rGen = Invoke-TimedProcess -FilePath $RadairExe -ArgList @("bench-gen", "--whatif-pair", $bef, $aft) -TimeoutSec 60
        $rWif = Invoke-TimedProcess -FilePath $RadairExe -ArgList @("whatif", $bef, "--disable-11b", "--deterministic", "--out", $scen) -TimeoutSec 60
        $rVal = Invoke-TimedProcess -FilePath $RadairExe -ArgList @("validate", "--scenario", $scen, "--before", $bef, "--after", $aft, "--format", "json", "--deterministic", "--out", $valJsonOut) -TimeoutSec 60
        $wOk = ($rGen.ExitCode -eq 0 -and $rWif.ExitCode -eq 0 -and $rVal.ExitCode -eq 0 -and (Test-Path $valJsonOut))
        $wDetail = "gen/whatif/validate rc=($($rGen.ExitCode),$($rWif.ExitCode),$($rVal.ExitCode))"
        if ($wOk) {
            try {
                $vj = (Get-Content $valJsonOut -Raw) | ConvertFrom-Json
                $maxErr = 0.0
                foreach ($row in $vj.rows) {
                    $ae = [Math]::Abs([double]$row.error_pp)
                    if ($ae -gt $maxErr) { $maxErr = $ae }
                }
                $wOk = ($maxErr -lt 2.0)
                $wDetail = ("rows={0}, max_error_pp={1:N2}" -f $vj.rows.Count, $maxErr)
            } catch {
                $wOk = $false
                $wDetail = "validate JSON error"
            }
        }
        if (-not $wOk) { $OverallRc = 1 }
        $wSt = if ($wOk) { "PASS" } else { "FAIL" }
        $wWall = [Math]::Round($rGen.WallSec + $rWif.WallSec + $rVal.WallSec, 3)
        $FunctionalRows += [ordered]@{ name = "What-If predict+validate"; status = $wSt; wall_s = $wWall; detail = $wDetail }
        Write-Host ("  [{0}] What-If predict+validate ({1}s) - {2}" -f $wSt, $wWall, $wDetail)

        # CLI Benchmark: 100k, 300k, 1M
        Write-Host "`n=== 2. Running Offline CLI Benchmarks (100k, 300k, 1M) ===" -ForegroundColor Cyan
        $frameCounts = if ($Skip1M) { @(100000, 300000) } else { @(100000, 300000, 1000000) }
        $traceFiles = @()
        foreach ($n in $frameCounts) {
            $tp = Join-Path $TmpDir ("bench_{0}.pcapng" -f $n)
            Write-Host "  Generating $n synthetic frames..."
            $rg = Invoke-TimedProcess -FilePath $RadairExe -ArgList @("bench-gen", "--frames", "$n", "--out", $tp) -TimeoutSec 180
            $mb = [Math]::Round((Get-Item $tp).Length / 1MB, 1)
            $traceFiles += [pscustomobject]@{ Count = $n; Path = $tp; FileMiB = $mb; Label = ("{0:N0} frames ({1:N1} MiB)" -f $n, $mb) }
        }

        foreach ($tf in $traceFiles) {
            $anaOut = Join-Path $TmpDir "ana_out.json"
            $rA = Invoke-TimedProcess -FilePath $RadairExe -ArgList @("analyze", $tf.Path, "--format", "json", "--deterministic", "--out", $anaOut) -TimeoutSec 300
            $tputA = if ($rA.ExitCode -eq 0 -and $rA.WallSec -gt 0) { [Math]::Round($tf.Count / $rA.WallSec) } else { 0 }
            $OfflineCliRows += [ordered]@{ workload = $tf.Label; frames = $tf.Count; file_mib = $tf.FileMiB; tool = "radair analyze (full RF/WIDS/Quality JSON)"; wall_s = $rA.WallSec; throughput_fps = $tputA; max_ws_mib = $rA.PeakWsMiB; cpu_s = $rA.CpuSec; rc = $rA.ExitCode }
            Write-Host ("  {0} | radair analyze -> {1:N2}s ({2:N0} f/s) PeakWS={3:N1} MiB" -f $tf.Label, $rA.WallSec, $tputA, $rA.PeakWsMiB)

            $frmOut = Join-Path $TmpDir "frm_out.csv"
            $rF = Invoke-TimedProcess -FilePath $RadairExe -ArgList @("frames", $tf.Path, "--format", "csv", "--deterministic", "--out", $frmOut) -TimeoutSec 300
            $tputF = if ($rF.ExitCode -eq 0 -and $rF.WallSec -gt 0) { [Math]::Round($tf.Count / $rF.WallSec) } else { 0 }
            $OfflineCliRows += [ordered]@{ workload = $tf.Label; frames = $tf.Count; file_mib = $tf.FileMiB; tool = "radair frames (802.11 CSV stream)"; wall_s = $rF.WallSec; throughput_fps = $tputF; max_ws_mib = $rF.PeakWsMiB; cpu_s = $rF.CpuSec; rc = $rF.ExitCode }
            Write-Host ("  {0} | radair frames  -> {1:N2}s ({2:N0} f/s) PeakWS={3:N1} MiB" -f $tf.Label, $rF.WallSec, $tputF, $rF.PeakWsMiB)

            if ($TsharkExe) {
                $rT = Invoke-TimedProcess -FilePath $TsharkExe -ArgList @(
                    "-r", $tf.Path, "-T", "fields",
                    "-e", "frame.time_relative", "-e", "radiotap.dbm_antsignal",
                    "-e", "radiotap.channel.freq", "-e", "wlan.fc.type_subtype",
                    "-e", "wlan.bssid", "-e", "wlan.ta", "-e", "wlan.ra", "-e", "wlan.duration",
                    "-E", "header=y", "-E", "separator=,"
                ) -TimeoutSec 600
                $tputT = if ($rT.ExitCode -eq 0 -and $rT.WallSec -gt 0) { [Math]::Round($tf.Count / $rT.WallSec) } else { 0 }
                $OfflineCliRows += [ordered]@{ workload = $tf.Label; frames = $tf.Count; file_mib = $tf.FileMiB; tool = "tshark -T fields (802.11 CSV export)"; wall_s = $rT.WallSec; throughput_fps = $tputT; max_ws_mib = $rT.PeakWsMiB; cpu_s = $rT.CpuSec; rc = $rT.ExitCode }
                Write-Host ("  {0} | tshark CSV     -> {1:N2}s ({2:N0} f/s) PeakWS={3:N1} MiB" -f $tf.Label, $rT.WallSec, $tputT, $rT.PeakWsMiB)
            }
            Remove-Item -Force -ErrorAction SilentlyContinue $anaOut, $frmOut
        }

        # GUI Benchmark (Idle, 100k, 300k)
        Write-Host "`n=== 3. Running Windows Desktop GUI Benchmark ===" -ForegroundColor Cyan
        $guiScenarios = @(@{ Label = "Idle (empty window)"; Args = @() })
        foreach ($tf in $traceFiles) {
            if ($tf.Count -le 300000) {
                $guiScenarios += @{ Label = $tf.Label; FilePath = $tf.Path }
            }
        }
        foreach ($sc in $guiScenarios) {
            $radArgs = if ($sc.FilePath) { @($sc.FilePath) } else { @() }
            $gr = Measure-GuiApp -AppName "RadAir GUI" -FilePath $RadairExe -ArgList $radArgs
            $gr["scenario"] = $sc.Label
            $GuiRows += $gr
            Write-Host ("  {0} | RadAir GUI    -> Priv={1} MiB, RSS={2} MiB, Peak={3} MiB, CPU={4}s, Idle={5}%" -f $sc.Label, $gr.priv_mib, $gr.rss_mib, $gr.peak_mib, $gr.cpu_s, $gr.idle_pct)

            if ($WiresharkExe) {
                $wsArgs = if ($sc.FilePath) { @("-r", $sc.FilePath) } else { @() }
                $gw = Measure-GuiApp -AppName "Wireshark GUI" -FilePath $WiresharkExe -ArgList $wsArgs
                $gw["scenario"] = $sc.Label
                $GuiRows += $gw
                Write-Host ("  {0} | Wireshark GUI -> Priv={1} MiB, RSS={2} MiB, Peak={3} MiB, CPU={4}s, Idle={5}%" -f $sc.Label, $gw.priv_mib, $gw.rss_mib, $gw.peak_mib, $gw.cpu_s, $gw.idle_pct)
            }
        }
    }

    if ($Mode -eq "Live" -or $Mode -eq "All") {
        Write-Host "`n=== Live Wi-Fi Monitor Capture Benchmark (Windows) ===" -ForegroundColor Cyan
        Write-Host "Npcap Raw 802.11 DLLs present: $HasNpcap | Running as Admin: $IsAdmin"
        if (-not $HasNpcap) {
            Write-Host "WARNING: wpcap.dll / Packet.dll not found in System32\Npcap. Live capture will fail until Npcap (with Raw 802.11 support) is installed." -ForegroundColor Red
        }

        if (-not $Iface) {
            if ($wifiAdapters.Count -eq 0) {
                Write-Host "No Wi-Fi adapters auto-detected by Get-NetAdapter. Showing all active adapters:" -ForegroundColor Yellow
                $wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
            }
            for ($idx = 0; $idx -lt $wifiAdapters.Count; $idx++) {
                $ad = $wifiAdapters[$idx]
                Write-Host ("  [{0}] {1} | {2} | {3} | {4}" -f $idx, $ad.Name, $ad.Status, $ad.InterfaceDescription, $ad.InterfaceGuid)
            }
            if ($wifiAdapters.Count -gt 0) {
                $pick = Read-Host "Select adapter index [0]"
                if ($pick -eq "") { $pick = "0" }
                $pickedIdx = [int]$pick
                $Iface = $wifiAdapters[$pickedIdx].InterfaceGuid
            }
            $chIn = Read-Host "Channel or band hopper (6, 36, 2.4g, 5g, all) [$Channel]"
            if ($chIn -ne "") { $Channel = $chIn }
            $durIn = Read-Host "Capture duration in seconds [$DurationSec]"
            if ($durIn -ne "") { $DurationSec = [int]$durIn }
        }

        if ($Iface) {
            $radLiveOut = Join-Path $TmpDir "radair_win_live.pcapng"
            Write-Host "  Running radair.exe capture on $Iface (ch=$Channel, ${DurationSec}s)..."
            $rl = Invoke-TimedProcess -FilePath $RadairExe -ArgList @("capture", "--iface", $Iface, "--channel", $Channel, "--duration", "$DurationSec", "--out", $radLiveOut) -TimeoutSec ($DurationSec + 30) -CaptureOutput
            $outSizeKb = if (Test-Path $radLiveOut) { [Math]::Round((Get-Item $radLiveOut).Length / 1KB, 1) } else { 0.0 }
            $frames = $null
            if ($rl.Stdout -match "Captured\s+(\d+)\s+frames") { $frames = [int]$Matches[1] }
            $warnMsg = (($rl.Stderr -split "\r?\n") | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }) -join "; "
            $status = if ($rl.ExitCode -eq 0) {
                if ($warnMsg) { "OK ($warnMsg)" } else { "OK" }
            } else {
                "ERR($($rl.ExitCode)): $warnMsg"
            }
            $LiveRows += [ordered]@{ iface = $Iface; channel = $Channel; duration_s = $DurationSec; tool = "radair capture"; wall_s = $rl.WallSec; peak_ws_mib = $rl.PeakWsMiB; cpu_s = $rl.CpuSec; frames = $frames; output_kb = $outSizeKb; status = $status }
            Write-Host ("  radair capture -> {0}s, PeakWS={1} MiB, CPU={2}s, frames={3}, size={4} KB, status={5}" -f $rl.WallSec, $rl.PeakWsMiB, $rl.CpuSec, $frames, $outSizeKb, $status)

            if ($TsharkExe) {
                $npfDev = if ($Iface -match "^\\Device\\NPF_") { $Iface } else { "\Device\NPF_$Iface" }
                $tsLiveOut = Join-Path $TmpDir "tshark_win_live.pcapng"
                Write-Host "  Running tshark -I on $npfDev (${DurationSec}s)..."
                $rt = Invoke-TimedProcess -FilePath $TsharkExe -ArgList @("-I", "-i", $npfDev, "-a", "duration:$DurationSec", "-w", $tsLiveOut) -TimeoutSec ($DurationSec + 30)
                $tsKb = if (Test-Path $tsLiveOut) { [Math]::Round((Get-Item $tsLiveOut).Length / 1KB, 1) } else { 0.0 }
                $tsStatus = if ($rt.ExitCode -eq 0) { "OK" } else { "ERR($($rt.ExitCode)): $($rt.Stderr.Trim())" }
                $LiveRows += [ordered]@{ iface = $npfDev; channel = $Channel; duration_s = $DurationSec; tool = "tshark -I"; wall_s = $rt.WallSec; peak_ws_mib = $rt.PeakWsMiB; cpu_s = $rt.CpuSec; frames = $null; output_kb = $tsKb; status = $tsStatus }
                Write-Host ("  tshark -I      -> {0}s, PeakWS={1} MiB, CPU={2}s, size={3} KB, status={4}" -f $rt.WallSec, $rt.PeakWsMiB, $rt.CpuSec, $tsKb, $tsStatus)
            }
        }
    }

    # Build Markdown + JSON report
    $md = New-Object System.Collections.Generic.List[string]
    $md.Add("# RadAir Windows Benchmark & Verification Report")
    $md.Add("")
    $md.Add("- **Generated (UTC):** ``$Timestamp``")
    $md.Add("- **Host:** ``$($HostInfo.hostname)`` (``$($HostInfo.os)``, ``$($HostInfo.arch)``)")
    $md.Add("- **CPU / RAM:** ``$($HostInfo.cpu_model)`` ($($HostInfo.cpu_logical_cores) logical cores), ``$($HostInfo.ram_gib) GiB`` RAM")
    $md.Add("- **GPU:** ``$($HostInfo.gpu)``")
    $md.Add("- **Npcap Raw 802.11 DLLs:** ``$($HostInfo.npcap_raw80211_dlls)`` | **Admin:** ``$($HostInfo.is_admin)``")
    $md.Add("- **Detected Competitors:** Wireshark=$($Competitors.Wireshark), TShark=$($Competitors.TShark), EyePA/MetaGeek=$($Competitors.EyePA_or_MetaGeek), WiFiExplorerPro=$($Competitors.WiFiExplorerPro_Win), Acrylic=$($Competitors.AcrylicWiFi)")
    $md.Add("- **radair.exe Size:** ``$([Math]::Round((Get-Item $RadairExe).Length / 1MB, 2)) MiB``")
    $md.Add("")

    if ($FunctionalRows.Count -gt 0) {
        $md.Add("## Functional & Accuracy Suite")
        $md.Add("")
        $md.Add("| Check | Status | Time (s) | Detail |")
        $md.Add("| :--- | :---: | ---: | :--- |")
        foreach ($fr in $FunctionalRows) {
            $md.Add("| ``$($fr.name)`` | **$($fr.status)** | $($fr.wall_s) | $($fr.detail) |")
        }
        $md.Add("")
    }

    if ($OfflineCliRows.Count -gt 0) {
        $md.Add("## Offline CLI Benchmark")
        $md.Add("")
        $md.Add("| Workload | Tool | Wall Time (s) | Throughput (frames/s) | Peak Working Set (MiB) | CPU (s) |")
        $md.Add("| :--- | :--- | ---: | ---: | ---: | ---: |")
        foreach ($cr in $OfflineCliRows) {
            $md.Add("| $($cr.workload) | ``$($cr.tool)`` | $($cr.wall_s) | $($cr.throughput_fps) | $($cr.max_ws_mib) | $($cr.cpu_s) |")
        }
        $md.Add("")
    }

    if ($GuiRows.Count -gt 0) {
        $md.Add("## Windows Desktop GUI Benchmark")
        $md.Add("")
        $md.Add("| Scenario | App | Private RAM (MiB) | Working Set (MiB) | Peak WS (MiB) | Load CPU (s) | Idle CPU (%) |")
        $md.Add("| :--- | :--- | ---: | ---: | ---: | ---: | ---: |")
        foreach ($gr in $GuiRows) {
            if ($gr.status -eq "OK") {
                $md.Add("| $($gr.scenario) | $($gr.app) | $($gr.priv_mib) | $($gr.rss_mib) | $($gr.peak_mib) | $($gr.cpu_s) | $($gr.idle_pct)% |")
            } else {
                $md.Add("| $($gr.scenario) | $($gr.app) | $($gr.status) | n/a | n/a | n/a | n/a |")
            }
        }
        $md.Add("")
    }

    if ($LiveRows.Count -gt 0) {
        $md.Add("## Live Wi-Fi Capture Benchmark (Windows)")
        $md.Add("")
        $md.Add("| Interface | Channel | Tool | Wall (s) | Peak WS (MiB) | CPU (s) | Frames | Output (KB) | Status |")
        $md.Add("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |")
        foreach ($lr in $LiveRows) {
            $frTxt = if ($null -ne $lr.frames) { $lr.frames } else { "n/a" }
            $md.Add("| ``$($lr.iface)`` | $($lr.channel) | ``$($lr.tool)`` | $($lr.wall_s) | $($lr.peak_ws_mib) | $($lr.cpu_s) | $frTxt | $($lr.output_kb) | $($lr.status) |")
        }
        $md.Add("")
    }

    $Payload = [ordered]@{
        schema_version = 1
        timestamp_utc = $Timestamp
        mode = $Mode
        host = $HostInfo
        competitors_detected = $Competitors
        radair_bytes = (Get-Item $RadairExe).Length
        functional_suite = $FunctionalRows
        offline_cli = $OfflineCliRows
        gui = $GuiRows
        live_capture = $LiveRows
    }

    $MdPath = Join-Path $SaveDir "report.md"
    $JsonPath = Join-Path $SaveDir "report.json"
    [System.IO.File]::WriteAllText($MdPath, ($md -join "`r`n") + "`r`n", [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::WriteAllText($JsonPath, ($Payload | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))

    Write-Host "`n=== Saved Windows Reports ===" -ForegroundColor Green
    Write-Host "  Markdown: $MdPath"
    Write-Host "  JSON    : $JsonPath"
    Write-Host "Send this folder back so all OS results can be combined!"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}

exit $OverallRc
"""

MAC_OFFLINE_CMD = r"""#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KIT_ROOT="$(cd "$DIR/.." && pwd)"
BIN_DIR="$KIT_ROOT/bin/macos"
RADAIR_BIN="$BIN_DIR/radair"

echo "=== RadAir macOS Offline + CLI + GUI Benchmark ==="

if [ -d "/Applications/Wireshark.app/Contents/MacOS" ]; then
    export PATH="/Applications/Wireshark.app/Contents/MacOS:$PATH"
fi

if [ ! -x "$RADAIR_BIN" ]; then
    if [ -x "$KIT_ROOT/src/target/release/radair" ]; then
        mkdir -p "$BIN_DIR"
        cp "$KIT_ROOT/src/target/release/radair" "$RADAIR_BIN"
        chmod +x "$RADAIR_BIN"
    elif command -v cargo >/dev/null 2>&1; then
        echo "No prebuilt macOS binary found; building natively from src/..."
        (cd "$KIT_ROOT/src" && cargo build --release -p wifi-studio --bin radair)
        mkdir -p "$BIN_DIR"
        cp "$KIT_ROOT/src/target/release/radair" "$RADAIR_BIN"
        chmod +x "$RADAIR_BIN"
    else
        echo ""
        echo "Rust toolchain (cargo) is required once on macOS to compile bin/macos/radair."
        echo "Install Xcode Command Line Tools + Rust, then double-click this script again:"
        echo "  xcode-select --install"
        echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
        echo ""
        read -r -p "Press Enter to exit..." _
        exit 1
    fi
fi

HOST_SHORT="$(hostname -s 2>/dev/null || hostname)"
TS="$(date -u +%Y%m%d_%H%M%SZ)"
OUT_DIR="$KIT_ROOT/results/macos_${HOST_SHORT}_${TS}"
mkdir -p "$OUT_DIR"

python3 "$KIT_ROOT/scripts/bench_competitors.py" \
    --mode offline \
    --include-1m \
    --full-suite \
    --radair "$RADAIR_BIN" \
    --save-dir "$OUT_DIR"

echo "=== Measuring macOS Desktop GUI (Idle, 100k, 300k) ==="
RADAIR_BIN="$RADAIR_BIN" OUT_DIR="$OUT_DIR" python3 - <<'PY'
import json, os, shutil, signal, subprocess, tempfile, time

radair_bin = os.environ["RADAIR_BIN"]
out_dir = os.environ["OUT_DIR"]
ws_bin = "/Applications/Wireshark.app/Contents/MacOS/Wireshark"
if not os.path.isfile(ws_bin):
    ws_bin = shutil.which("wireshark") or ""

def parse_ps(pid):
    out = subprocess.check_output(["ps", "-p", str(pid), "-o", "rss=,time="], text=True, stderr=subprocess.DEVNULL).strip()
    if not out:
        return None
    parts = out.split()
    rss_mib = round(int(parts[0]) / 1024.0, 1)
    t_parts = parts[1].replace(",", ".").split(":")
    if len(t_parts) == 2:
        cpu_s = int(t_parts[0]) * 60.0 + float(t_parts[1])
    elif len(t_parts) == 3:
        cpu_s = int(t_parts[0]) * 3600.0 + int(t_parts[1]) * 60.0 + float(t_parts[2])
    else:
        cpu_s = 0.0
    return rss_mib, cpu_s

def bench_gui(app_name, cmd, min_w=3.5, max_w=25.0, idle_s=3.0):
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.monotonic()
    peak_rss = 0.0
    try:
        time.sleep(min_w)
        if proc.poll() is not None:
            return {"scenario": "", "app": app_name, "status": f"exited({proc.returncode})"}
        st = parse_ps(proc.pid)
        if not st:
            return {"scenario": "", "app": app_name, "status": "exited"}
        peak_rss = max(peak_rss, st[0])
        prev_cpu, prev_t = st[1], time.monotonic()
        while time.monotonic() - t0 < max_w:
            time.sleep(1.0)
            if proc.poll() is not None:
                return {"scenario": "", "app": app_name, "status": f"exited({proc.returncode})"}
            cur = parse_ps(proc.pid)
            if not cur:
                break
            peak_rss = max(peak_rss, cur[0])
            now = time.monotonic()
            pct = ((cur[1] - prev_cpu) / max(now - prev_t, 1e-6)) * 100.0
            prev_cpu, prev_t = cur[1], now
            if pct < 15.0:
                break
        load_cpu = prev_cpu
        t_i0 = time.monotonic()
        time.sleep(idle_s)
        idle_st = parse_ps(proc.pid)
        if not idle_st:
            return {"scenario": "", "app": app_name, "status": "exited"}
        peak_rss = max(peak_rss, idle_st[0])
        idle_pct = round(((idle_st[1] - load_cpu) / max(time.monotonic() - t_i0, 1e-6)) * 100.0, 1)
        return {
            "app": app_name,
            "status": "OK",
            "rss_mib": idle_st[0],
            "peak_mib": peak_rss,
            "cpu_s": round(load_cpu, 2),
            "idle_pct": idle_pct,
        }
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

tmp_dir = tempfile.mkdtemp(prefix="radair_mac_gui_")
gui_rows = []
try:
    p100 = os.path.join(tmp_dir, "m100.pcapng")
    p300 = os.path.join(tmp_dir, "m300.pcapng")
    subprocess.run([radair_bin, "bench-gen", "--frames", "100000", "--out", p100], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([radair_bin, "bench-gen", "--frames", "300000", "--out", p300], check=True, stdout=subprocess.DEVNULL)
    scenarios = [
        ("Idle (empty window)", None, 3.0, 12.0),
        (f"100,000 frames ({os.path.getsize(p100)/1048576:.1f} MiB)", p100, 3.5, 25.0),
        (f"300,000 frames ({os.path.getsize(p300)/1048576:.1f} MiB)", p300, 4.0, 30.0),
    ]
    for label, fpath, min_w, max_w in scenarios:
        apps = [("RadAir GUI", [radair_bin] + ([fpath] if fpath else []))]
        if ws_bin:
            apps.append(("Wireshark GUI", [ws_bin] + (["-r", fpath] if fpath else [])))
        for app_name, cmd in apps:
            res = bench_gui(app_name, cmd, min_w=min_w, max_w=max_w)
            res["scenario"] = label
            gui_rows.append(res)
finally:
    shutil.rmtree(tmp_dir, ignore_errors=True)

apps_found = {
    "Wireshark.app": os.path.isdir("/Applications/Wireshark.app"),
    "WiFi Explorer Pro 3.app": os.path.isdir("/Applications/WiFi Explorer Pro 3.app"),
    "WiFi Explorer.app": os.path.isdir("/Applications/WiFi Explorer.app"),
    "Airtool 2.app": os.path.isdir("/Applications/Airtool 2.app"),
}

jpath = os.path.join(out_dir, "report.json")
mpath = os.path.join(out_dir, "report.md")
with open(jpath, encoding="utf-8") as fh:
    data = json.load(fh)
data["gui"] = gui_rows
data["macos_apps_detected"] = apps_found
with open(jpath, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)

extra_md = [
    "",
    "## Live Desktop GUI Benchmark (macOS)",
    "",
    f"- **Detected macOS Tools:** `{', '.join(k for k, v in apps_found.items() if v) or 'none'}`",
    "",
    "| Scenario | App | RSS (MiB) | Peak RSS (MiB) | Load CPU (s) | Idle CPU (%) |",
    "| :--- | :--- | ---: | ---: | ---: | ---: |",
]
for g in gui_rows:
    if g.get("status") == "OK":
        extra_md.append(f"| {g['scenario']} | {g['app']} | {g['rss_mib']:.1f} | {g['peak_mib']:.1f} | {g['cpu_s']:.2f} | {g['idle_pct']:.1f}% |")
    else:
        extra_md.append(f"| {g['scenario']} | {g['app']} | {g.get('status')} | n/a | n/a | n/a |")
with open(mpath, "a", encoding="utf-8") as fh:
    fh.write("\n".join(extra_md) + "\n")
print("\n".join(extra_md))
PY

echo ""
echo "[DONE] macOS reports saved under:"
echo "  $OUT_DIR"
read -r -p "Press Enter to exit..." _
"""

MAC_LIVE_CMD = r"""#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KIT_ROOT="$(cd "$DIR/.." && pwd)"
BIN_DIR="$KIT_ROOT/bin/macos"
RADAIR_BIN="$BIN_DIR/radair"

if [ -d "/Applications/Wireshark.app/Contents/MacOS" ]; then
    export PATH="/Applications/Wireshark.app/Contents/MacOS:$PATH"
fi

if [ ! -x "$RADAIR_BIN" ]; then
    echo "Run RUN_ALL_OFFLINE_TESTS.command first (or build radair natively from src/)."
    read -r -p "Press Enter to exit..." _
    exit 1
fi

echo "=== RadAir macOS Live Wi-Fi Capture Test ==="
echo "Note: Monitor mode temporarily disconnects active macOS Wi-Fi and usually requires sudo or ChmodBPF."
echo ""
networksetup -listallhardwareports || true
DEFAULT_IF="$(networksetup -listallhardwareports | awk '/Wi-Fi|AirPort/{f=1} f && /Device:/{print $2; exit}')"
DEFAULT_IF="${DEFAULT_IF:-en0}"

read -r -p "Interface [$DEFAULT_IF]: " IFACE
IFACE="${IFACE:-$DEFAULT_IF}"
read -r -p "Channel or band (6, 36, 2.4g, 5g) [6]: " CH
CH="${CH:-6}"
read -r -p "Duration seconds [15]: " DUR
DUR="${DUR:-15}"

HOST_SHORT="$(hostname -s 2>/dev/null || hostname)"
TS="$(date -u +%Y%m%d_%H%M%SZ)"
OUT_DIR="$KIT_ROOT/results/macos_live_${HOST_SHORT}_${TS}"
mkdir -p "$OUT_DIR"

echo "Administrator password (sudo) may be requested for live rfmon capture on $IFACE..."
RADAIR_BIN="$RADAIR_BIN" IFACE="$IFACE" CH="$CH" DUR="$DUR" OUT_DIR="$OUT_DIR" sudo -E python3 - <<'PY'
import json, os, shutil, socket, subprocess, tempfile, time

radair_bin = os.environ["RADAIR_BIN"]
iface = os.environ["IFACE"]
ch = os.environ["CH"]
dur = int(os.environ["DUR"])
out_dir = os.environ["OUT_DIR"]
tmp_dir = tempfile.mkdtemp(prefix="radair_mac_live_")

def parse_time_l(stderr_text):
    rss_mib = None
    cpu_s = 0.0
    for ln in stderr_text.splitlines():
        if "maximum resident set size" in ln:
            try:
                rss_mib = round(int(ln.strip().split()[0]) / (1024.0 * 1024.0), 1)
            except Exception:
                pass
        else:
            s = ln.strip()
            parts = s.split()
            if len(parts) >= 4 and "real" in parts and "user" in parts and "sys" in parts:
                try:
                    cpu_s = round(float(parts[2]) + float(parts[4]), 2)
                except Exception:
                    pass
    return rss_mib, cpu_s

rows = []
try:
    rad_out = os.path.join(tmp_dir, "radair_live.pcapng")
    t0 = time.monotonic()
    p = subprocess.run(
        ["/usr/bin/time", "-l", radair_bin, "capture", "--iface", iface, "--channel", ch, "--duration", str(dur), "--out", rad_out],
        capture_output=True, text=True, timeout=dur + 30
    )
    wall = round(time.monotonic() - t0, 2)
    rss, cpu = parse_time_l(p.stderr)
    sz = round(os.path.getsize(rad_out) / 1024.0, 1) if os.path.isfile(rad_out) else 0.0
    status = "OK" if p.returncode == 0 else f"ERR({p.returncode}): {(p.stdout + p.stderr).strip().splitlines()[-1][:140]}"
    rows.append({"tool": "radair capture", "wall_s": wall, "max_rss_mib": rss, "cpu_s": cpu, "output_kb": sz, "status": status})

    tshark = shutil.which("tshark")
    if tshark:
        ts_out = os.path.join(tmp_dir, "tshark_live.pcapng")
        t0 = time.monotonic()
        pt = subprocess.run(
            ["/usr/bin/time", "-l", tshark, "-I", "-i", iface, "-a", f"duration:{dur}", "-w", ts_out],
            capture_output=True, text=True, timeout=dur + 30
        )
        wall = round(time.monotonic() - t0, 2)
        rss, cpu = parse_time_l(pt.stderr)
        sz = round(os.path.getsize(ts_out) / 1024.0, 1) if os.path.isfile(ts_out) else 0.0
        st = "OK" if pt.returncode == 0 else f"ERR({pt.returncode})"
        rows.append({"tool": "tshark -I", "wall_s": wall, "max_rss_mib": rss, "cpu_s": cpu, "output_kb": sz, "status": st})
finally:
    shutil.rmtree(tmp_dir, ignore_errors=True)

payload = {
    "schema_version": 1,
    "host": socket.gethostname(),
    "iface": iface,
    "channel": ch,
    "duration_s": dur,
    "live_capture": rows,
}
with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)

md = [
    f"# RadAir macOS Live Capture Report (`iface={iface}`, `ch={ch}`, `{dur}s`)",
    "",
    "| Tool | Wall (s) | Max RSS (MiB) | CPU (s) | Output (KB) | Status |",
    "| :--- | ---: | ---: | ---: | ---: | :--- |",
]
for r in rows:
    md.append(f"| `{r['tool']}` | {r['wall_s']} | {r['max_rss_mib']} | {r['cpu_s']} | {r['output_kb']} | {r['status']} |")
with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(md) + "\n")
print("\n".join(md))
PY

echo "Saved under: $OUT_DIR"
read -r -p "Press Enter to exit..." _
"""

MAC_GUI_CMD = r"""#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
KIT_ROOT="$(cd "$DIR/.." && pwd)"
RADAIR_BIN="$KIT_ROOT/bin/macos/radair"
if [ ! -x "$RADAIR_BIN" ] && [ -x "$KIT_ROOT/src/target/release/radair" ]; then
    RADAIR_BIN="$KIT_ROOT/src/target/release/radair"
fi
if [ ! -x "$RADAIR_BIN" ]; then
    echo "Run RUN_ALL_OFFLINE_TESTS.command first to build macOS radair binary."
    read -r -p "Press Enter to exit..." _
    exit 1
fi
exec "$RADAIR_BIN" --sample
"""

LINUX_OFFLINE_SH = r"""#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KIT_ROOT="$(cd "$DIR/.." && pwd)"
RADAIR_BIN="$KIT_ROOT/bin/linux/radair"
HOST_SHORT="$(hostname -s 2>/dev/null || hostname)"
TS="$(date -u +%Y%m%d_%H%M%SZ)"
OUT_DIR="$KIT_ROOT/results/linux_${HOST_SHORT}_${TS}"
mkdir -p "$OUT_DIR"

python3 "$KIT_ROOT/scripts/bench_competitors.py" \
    --mode offline \
    --include-1m \
    --full-suite \
    --radair "$RADAIR_BIN" \
    --save-dir "$OUT_DIR"
"""

LINUX_LIVE_SH = r"""#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KIT_ROOT="$(cd "$DIR/.." && pwd)"
RADAIR_BIN="$KIT_ROOT/bin/linux/radair"

echo "Detected wireless interfaces:"
iw dev 2>/dev/null || true
DEFAULT_IF="$(iw dev 2>/dev/null | awk '/Interface /{print $2}' | grep -E '^wlx' | head -n1 || true)"
if [ -z "$DEFAULT_IF" ]; then
    DEFAULT_IF="$(iw dev 2>/dev/null | awk '/Interface /{print $2; exit}' || true)"
fi

read -r -p "Wireless interface [${DEFAULT_IF:-wlan0}]: " IFACE
IFACE="${IFACE:-${DEFAULT_IF:-wlan0}}"
read -r -p "Channel or band (6, 36, 2.4g, 5g, all) [6]: " CH
CH="${CH:-6}"
read -r -p "Duration seconds [15]: " DUR
DUR="${DUR:-15}"

HOST_SHORT="$(hostname -s 2>/dev/null || hostname)"
TS="$(date -u +%Y%m%d_%H%M%SZ)"
OUT_DIR="$KIT_ROOT/results/linux_live_${HOST_SHORT}_ch${CH}_${TS}"
mkdir -p "$OUT_DIR"

sudo python3 "$KIT_ROOT/scripts/bench_competitors.py" \
    --mode live \
    --radair "$RADAIR_BIN" \
    --iface "$IFACE" \
    --channel "$CH" \
    --duration "$DUR" \
    --save-dir "$OUT_DIR"
"""

LINUX_GUI_SH = r"""#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
KIT_ROOT="$(cd "$DIR/.." && pwd)"
exec "$KIT_ROOT/bin/linux/radair" --sample
"""

LINUX_KISMET_SH = r"""#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KIT_ROOT="$(cd "$DIR/.." && pwd)"
RADAIR_BIN="$KIT_ROOT/bin/linux/radair"

echo "Detected wireless interfaces:"
iw dev 2>/dev/null || true
DEFAULT_IF="$(iw dev 2>/dev/null | awk '/Interface /{print $2}' | grep -E '^wlx' | head -n1 || true)"
if [ -z "$DEFAULT_IF" ]; then
    DEFAULT_IF="$(iw dev 2>/dev/null | awk '/Interface /{print $2; exit}' || true)"
fi

read -r -p "Wireless interface [${DEFAULT_IF:-wlan0}]: " IFACE
IFACE="${IFACE:-${DEFAULT_IF:-wlan0}}"
read -r -p "Channel or hopper (6, 36, 2.4g, 5g, all) [6]: " CH
CH="${CH:-6}"
read -r -p "Duration seconds [20]: " DUR
DUR="${DUR:-20}"

HOST_SHORT="$(hostname -s 2>/dev/null || hostname)"
TS="$(date -u +%Y%m%d_%H%M%SZ)"
OUT_DIR="$KIT_ROOT/results/linux_kismet_${HOST_SHORT}_ch${CH}_${TS}"
mkdir -p "$OUT_DIR"

sudo python3 "$KIT_ROOT/scripts/bench_kismet.py" \
    --radair "$RADAIR_BIN" \
    --iface "$IFACE" \
    --channel "$CH" \
    --duration "$DUR" \
    --include-others \
    --save-dir "$OUT_DIR"
"""


def write_text_file(path: str, text: str, crlf: bool = False, executable: bool = False) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    normalized = text.replace("\r\n", "\n")
    if crlf:
        normalized = normalized.replace("\n", "\r\n")
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(normalized)
    if executable:
        os.chmod(path, 0o755)
    else:
        os.chmod(path, 0o644)


def copy_clean_src(repo_root: str, dst_src: str) -> None:
    ignore_names = {"target", ".git", "__pycache__", ".DS_Store", ".pytest_cache"}

    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n in ignore_names or n.endswith(".pcapng.tmp")}

    shutil.copytree(repo_root, dst_src, ignore=_ignore, dirs_exist_ok=True)


def add_tree_to_zip(zip_path: str, stage_parent: str, kit_dir_name: str) -> None:
    exec_exts = (".sh", ".command", ".py")
    kit_root = os.path.join(stage_parent, kit_dir_name)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for cur_dir, dirnames, filenames in os.walk(kit_root):
            dirnames.sort()
            filenames.sort()
            for fname in filenames:
                full = os.path.join(cur_dir, fname)
                rel = os.path.relpath(full, stage_parent).replace(os.sep, "/")
                st = os.stat(full)
                is_exec = bool(st.st_mode & stat.S_IXUSR) or fname.endswith(exec_exts) or fname in ("radair", "radair-sensor")
                zinfo = zipfile.ZipInfo(rel)
                zinfo.create_system = 3  # UNIX permissions honored by unzip & macOS/Linux extractors
                zinfo.external_attr = ((0o100755 if is_exec else 0o100644) & 0xFFFF) << 16
                with open(full, "rb") as src_fh:
                    zf.writestr(zinfo, src_fh.read(), compress_type=zipfile.ZIP_DEFLATED)


def main() -> int:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_out = os.path.join(os.path.dirname(repo_root), f"{KIT_NAME}.zip")

    parser = argparse.ArgumentParser(description="Assemble RadAir cross-platform Test Kit ZIP.")
    parser.add_argument("--out", default=default_out, help="Destination ZIP file path.")
    parser.add_argument("--baseline-dir", default=None, help="Optional directory containing offline/, live_ch6/, live_ch36/ baseline results.")
    parser.add_argument("--linux-radair", default=os.path.join(repo_root, "target", "release", "radair"))
    parser.add_argument("--linux-sensor", default=os.path.join(repo_root, "target", "release", "radair-sensor"))
    parser.add_argument(
        "--win-radair",
        default=os.path.join(repo_root, "target", "x86_64-pc-windows-gnu", "release", "radair.exe"),
    )
    args = parser.parse_args()

    for label, p in [("linux radair", args.linux_radair), ("linux radair-sensor", args.linux_sensor), ("windows radair.exe", args.win_radair)]:
        if not os.path.isfile(p):
            print(f"Error: Missing {label} binary at '{p}'.", file=sys.stderr)
            return 1

    stage_parent = os.path.join(os.path.dirname(os.path.abspath(args.out)), f"._{KIT_NAME}_stage")
    if os.path.exists(stage_parent):
        shutil.rmtree(stage_parent)
    kit_dir = os.path.join(stage_parent, KIT_NAME)

    try:
        os.makedirs(kit_dir, exist_ok=True)
        write_text_file(os.path.join(kit_dir, "README_TEST_KIT.txt"), README_TEST_KIT_TXT, crlf=True)

        # 1_WINDOWS_TESTS
        win_dir = os.path.join(kit_dir, "1_WINDOWS_TESTS")
        write_text_file(os.path.join(win_dir, "RUN_ALL_OFFLINE_TESTS.bat"), WIN_OFFLINE_BAT, crlf=True)
        write_text_file(os.path.join(win_dir, "RUN_LIVE_ADAPTER_TEST.bat"), WIN_LIVE_BAT, crlf=True)
        write_text_file(os.path.join(win_dir, "OPEN_RADAIR_SAMPLE_GUI.bat"), WIN_GUI_BAT, crlf=True)
        write_text_file(os.path.join(win_dir, "run_windows_suite.ps1"), WIN_PS1, crlf=True)

        # 2_MACOS_TESTS
        mac_dir = os.path.join(kit_dir, "2_MACOS_TESTS")
        write_text_file(os.path.join(mac_dir, "RUN_ALL_OFFLINE_TESTS.command"), MAC_OFFLINE_CMD, executable=True)
        write_text_file(os.path.join(mac_dir, "RUN_LIVE_ADAPTER_TEST.command"), MAC_LIVE_CMD, executable=True)
        write_text_file(os.path.join(mac_dir, "OPEN_RADAIR_SAMPLE_GUI.command"), MAC_GUI_CMD, executable=True)

        # 3_LINUX_TESTS
        lin_dir = os.path.join(kit_dir, "3_LINUX_TESTS")
        write_text_file(os.path.join(lin_dir, "RUN_ALL_OFFLINE_TESTS.sh"), LINUX_OFFLINE_SH, executable=True)
        write_text_file(os.path.join(lin_dir, "RUN_LIVE_ADAPTER_TEST.sh"), LINUX_LIVE_SH, executable=True)
        write_text_file(os.path.join(lin_dir, "RUN_KISMET_VS_RADAIR_TEST.sh"), LINUX_KISMET_SH, executable=True)
        write_text_file(os.path.join(lin_dir, "OPEN_RADAIR_SAMPLE_GUI.sh"), LINUX_GUI_SH, executable=True)

        # bin/
        os.makedirs(os.path.join(kit_dir, "bin", "linux"), exist_ok=True)
        os.makedirs(os.path.join(kit_dir, "bin", "windows"), exist_ok=True)
        os.makedirs(os.path.join(kit_dir, "bin", "macos"), exist_ok=True)
        shutil.copy2(args.linux_radair, os.path.join(kit_dir, "bin", "linux", "radair"))
        os.chmod(os.path.join(kit_dir, "bin", "linux", "radair"), 0o755)
        shutil.copy2(args.linux_sensor, os.path.join(kit_dir, "bin", "linux", "radair-sensor"))
        os.chmod(os.path.join(kit_dir, "bin", "linux", "radair-sensor"), 0o755)
        shutil.copy2(args.win_radair, os.path.join(kit_dir, "bin", "windows", "radair.exe"))
        write_text_file(os.path.join(kit_dir, "bin", "macos", "README_MACOS_BINARY.txt"), README_MACOS_BIN_TXT)

        # scripts/
        os.makedirs(os.path.join(kit_dir, "scripts"), exist_ok=True)
        for sname in ("bench_competitors.py", "bench_kismet.py", "compare_wireshark.py", "vendor_ie_fp_rate.py", "compare_reference.py"):
            src_s = os.path.join(repo_root, "scripts", sname)
            if os.path.isfile(src_s):
                dst_s = os.path.join(kit_dir, "scripts", sname)
                shutil.copy2(src_s, dst_s)
                os.chmod(dst_s, 0o755)

        # assets/
        os.makedirs(os.path.join(kit_dir, "assets"), exist_ok=True)
        shutil.copy2(
            os.path.join(repo_root, "assets", "sample_capture.pcapng"),
            os.path.join(kit_dir, "assets", "sample_capture.pcapng"),
        )

        # docs/
        os.makedirs(os.path.join(kit_dir, "docs"), exist_ok=True)
        for src_d, dst_name in [
            (os.path.join(repo_root, "docs", "PERFORMANCE.md"), "PERFORMANCE.md"),
            (os.path.join(repo_root, "docs", "ACCURACY.md"), "ACCURACY.md"),
            (os.path.join(repo_root, "docs", "HARDWARE_MATRIX.md"), "HARDWARE_MATRIX.md"),
            (os.path.join(repo_root, "WINDOWS_TEST_PLAN.md"), "WINDOWS_TEST_PLAN.md"),
            (os.path.join(repo_root, "CHANGELOG.md"), "CHANGELOG.md"),
        ]:
            if os.path.isfile(src_d):
                shutil.copy2(src_d, os.path.join(kit_dir, "docs", dst_name))

        # src/
        copy_clean_src(repo_root, os.path.join(kit_dir, "src"))

        # results/linux_host_baseline/
        baseline_dst = os.path.join(kit_dir, "results", "linux_host_baseline")
        os.makedirs(baseline_dst, exist_ok=True)
        if args.baseline_dir and os.path.isdir(args.baseline_dir):
            for sub in ("offline", "live_ch6", "live_ch36", "kismet_ch6", "kismet_ch36", "kismet_hopper"):
                sub_src = os.path.join(args.baseline_dir, sub)
                if os.path.isdir(sub_src):
                    sub_dst = os.path.join(baseline_dst, sub)
                    os.makedirs(sub_dst, exist_ok=True)
                    for fname in ("report.md", "report.json"):
                        fp = os.path.join(sub_src, fname)
                        if os.path.isfile(fp):
                            shutil.copy2(fp, os.path.join(sub_dst, fname))

        add_tree_to_zip(args.out, stage_parent, KIT_NAME)
        print(f"Built Test Kit archive: {args.out} ({os.path.getsize(args.out) / 1048576:.2f} MiB)")
    finally:
        if os.path.exists(stage_parent):
            shutil.rmtree(stage_parent, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
