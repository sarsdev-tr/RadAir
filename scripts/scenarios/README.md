# Controlled RF Validation Scenarios

Reproducible test scripts for comparing RadAir telemetry against known channel traffic:

1. **Constant-rate UDP (`const_rate_udp.sh`):**
   Runs `iperf3 -u -b 10M -t 60 -l 1400` (~893 pkt/s). Check `radair analyze <TRACE>` against `iperf3` bit/s + MAC/PHY overhead.
2. **Multi-SSID Beacon Overhead (`multi_ssid_hostapd.conf` + `calc_beacon_overhead.py`):**
   Compare observed management airtime % against `python3 scripts/scenarios/calc_beacon_overhead.py --vaps 4 --beacon-tu 100 --bytes 260 --rate-mbps 6`. At 6 Mbps, 4 VAPs at 100 TU consume ~1.43% channel time; moving to 1 Mbps basic rate pushes 4 VAPs above ~8.9% overhead.
3. **Slow-client 11b Degradation (`slow_client.sh`):**
   Pins a client interface via `iw dev <if> set bitrates legacy-2.4 1`, captures a baseline trace, generates a scenario (`radair whatif --disable-11b --out s.json`), then clears the rate pin and validates post-remediation utilization via `radair validate --scenario s.json --before A.pcapng --after B.pcapng`.
