# Intrusence — Known Limitations & Honest Operational Caveats

**Last Updated:** 25 Dec 2026

1. **Dataset Era & Domain Shift (CIC-IDS2017 vs Modern Traffic)**:
   - Models (`v3.0-cicids2017`) were trained on 2017 CIC-IDS2017 captures. Modern protocols (HTTP/2 multiplexing, QUIC/UDP 443, long-lived TLS keep-alives, mDNS multicast `224.0.0.251`/`ff02::fb`) differ structurally and can trigger Stage 1 Isolation Forest `anomaly_score` saturation (`95–100`) even when Stage 2 Random Forest predicts high `BENIGN` probability (`88%–100%`).
   - Thresholds (`anomaly_threshold_score = 95.0`) were intentionally **not** artificially lowered.
2. **Low-Support Attack Classes in CIC-IDS2017**:
   - `Heartbleed` (test support `2`), `Web Attack-SQL Injection` (`3`), and `Infiltration` (`5`) have very limited samples, yielding high variance in per-class recall (`0.20–0.50`).
3. **Single-Day Capture Bias in CIC-IDS2017**:
   - Several attack classes occur exclusively on a single capture day; stratified splits measure in-distribution generalization rather than cross-day temporal shift.
4. **No Live Ground-Truth Accuracy Claim**:
   - Live runs on `Ethernet` (`192.168.0.198`) validate genuine packet ingestion, feature extraction, inference, and latency — they do **not** establish a ground-truth live precision/recall/FPR score.
5. **Host Adapter Visibility Scope**:
   - Standard laptop/desktop adapters only observe traffic sent to/from the host and local broadcast/multicast frames. Network-wide visibility requires an authorised gateway, network TAP, or SPAN/mirror port.
6. **13 Excluded CIC-IDS2017 Features**:
   - Zero-variance flags (`Bwd PSH/URG Flags`), duplicate `Fwd Header Length.1`, undocumented bulk-transfer features (6), and non-reproducible subflow features (4) are excluded rather than zero-filled.
7. **Live Traffic Ring Buffer Cap (`maxlen=500`)**:
   - The in-memory packet display ring buffer retains only the latest `500` packets to bound RAM usage. During busy 20s captures (`1,101` packets in Run 2), older 5-tuples rotate out of the display buffer (explaining `35 / 62` overlap against TShark in Run 2) while still being processed into `NetworkFlow` records.
8. **Soak Test & Lab Attack Replay Scope**:
   - Extended 24-hour soak testing and isolated virtual-lab attack replay were **not** executed in this session (61.11s controlled soak executed on `Ethernet`).
9. **TLS Certificate Store in Local Python Validation Client**:
   - During Test A, `urllib.request` hit `[SSL: CERTIFICATE_VERIFY_FAILED]` against `https://example.com` due to Windows Python issuer cert configuration; TLS verification was kept enabled. The underlying TCP handshake + TLS ClientHello packets were still generated and verified against TShark.
10. **Interface Name Change**:
    - Earlier documentation referenced `Ethernet 3`; current host enumeration shows `Ethernet` (`Realtek PCIe GbE Family Controller`, `192.168.0.198`) as the active capture-capable interface.
11. **External Tooling Blocks**:
    - Automated Chrome DevTools MCP verification requires `chrome://inspect/#remote-debugging` (`DevToolsActivePort`).
    - CodeRabbit hosted `start_security_scans` requires billing enablement (`usage_billing_required`).
12. **WSL2 Sensor Visibility Boundary**:
    - Suricata `8.0.3` and Zeek `8.0.12` run inside WSL2 `Ubuntu`, whose `eth0` (`172.20.247.146/20`, route via `172.20.240.1`) is a Hyper-V NAT interface that only sees WSL2 guest traffic — not Windows physical host NIC traffic (`192.168.0.198`). Live Windows physical NIC signature monitoring requires an elevated native `OISF.Suricata` installation.
13. **External Threat Intelligence Free-Tier Limits**:
    - **GreyNoise Anonymous Community API:** Capped by upstream IP window limit (~`25` reqs) and local `GREYNOISE_DAILY_BUDGET=25` (`CACHE_ONLY` when reached, `RATE_LIMITED` pause on HTTP `429`).
    - **VirusTotal v3 Free Tier:** Paced at `4 req/min` (`15s` minimum spacing); burst uncached traffic lookups can queue or defer until the next window.
    - **Shared Feed Lineage:** ThreatFox and URLhaus both originate from `abuse.ch` and are deduplicated as **one** independent lineage during correlation.
14. **In-Memory vs Persistent Observability Counters**:
    - Job counts (`jobs_db`), IOC inventory, cache entries, `eligible_observations`, and `conflicting_evidence` persist in SQLite across restarts. Per-session `skipped_reasons` and live provider latency histograms reset on server restart (a known limitation for multi-day telemetry; DB-backed `EnrichmentJob` metrics remain intact).
15. **Live Benign Soak vs Malicious Lab Validation**:
    - `Session #39` (`Wi-Fi`, `60s`, `21,342` pkts) validated live benign capture and false-positive resistance (`0` false alerts). Live malicious traffic was **not** sent over the Internet; malicious attack detection was evaluated safely using authorized local synthetic PCAPs (`attack_lab.pcap`) and held-out CIC-IDS2017 slices.
16. **Automated Extension Invocation**:
    - GSD, Roo Code, and Ralph Loop were followed manually as structured workflow disciplines because those VS Code extensions cannot be invoked directly as headless plugins in this environment.
17. **Baseline Cold-Start Learning Window**:
    - Adaptive per-asset baselines require `>= 5` admitted benign observations to exit `INSUFFICIENT_HISTORY` and `>= 20` to reach `ESTABLISHED`. New hosts and short offline lab PCAPs (`benign_lab.pcap`: `3` flows, `attack_lab.pcap`: `13` flows) remain `UNCERTAIN_NO_BASELINE` and emit zero fabricated deviations.
18. **Historical Bootstrap Direction Asymmetry (`bwd_bytes=0`)**:
    - `TrafficEvent` stores aggregate `byte_count` rather than directional forward/backward byte counters. During `bootstrap_from_benign_history()`, historical flows therefore pass `fwd_bytes = byte_count, bwd_bytes = 0`, biasing bootstrapped `outbound_ratio` medians toward `1.00`. When true bidirectional live flows arrive (as observed on `192.168.0.138` during `Session #43`), informational `TRAFFIC_DIRECTION_SHIFT` deviations (`8` rows, `0` false alerts) can fire until live bidirectional observations replace or reset the bootstrapped baseline.
19. **Bounded Ratio Display Range in `_robust_z`**:
    - `expected_range` formatting for `outbound_ratio` does not currently clamp the displayed upper bound to `1.00` (e.g., `"0.25 – 1.75 (med 1.00)"` observed in `Session #43`). Statistical deviation checks remain unaffected.
20. **DHCP, NAT & IPv6 Privacy Identity Uncertainty**:
    - Passive identity tracking relies strictly on IP and genuinely visible L2 Ethernet MAC frames — never guessing OS, vendor, or device type. Shared gateway/NAT MACs (`UNCERTAIN_NAT`), DHCP lease changes (`UNCERTAIN_DHCP`), and RFC 4941 temporary IPv6 addresses (`UNCERTAIN_IPV6_PRIVACY`) reduce identity confidence explicitly and can fragment per-host history across rotations.
21. **Live Benign Soak vs No Live Internet Attack Generation**:
    - `Session #43` (`Wi-Fi`, `60s`, `2,611` pkts) verified benign live operation, zero packet drops, and baseline stability. Live attack-behaviour escalation was verified via controlled deterministic ablation (`4/4` matched) and unit tests (`8/8` passed), never by transmitting malicious traffic on live networks.

22. **Antigravity Browser Subagent `DevToolsActivePort` Blocker**:
    - The native `browser` subagent returned `BLOCKED` because `C:\Users\Lenovo\AppData\Local\Google\Chrome\User Data\DevToolsActivePort` was unavailable (remote debugging not enabled). End-to-end verification was executed against real installed Google Chrome (`C:\Program Files\Google\Chrome\Application\chrome.exe`) via Playwright instead.
23. **Extended Soak Testing Scope (`15m` / `30m` / `60m`)**:
    - Controlled 5-minute (`304.93s`) live `Wi-Fi` capture soak (`Session #45`, `61,465` pkts, `0` dropped, `0` unaccounted) completed cleanly. Extended `15m`, `30m`, and `60m` continuous soaks remain **`NOT_TESTED`**.
24. **Live Soak Process-Wrapper RSS Measurement**:
    - `soak_5m.py` attached to WindowsApps Python stub PID `24480` (`48.83 → 48.85 MB`); the actual `uvicorn` worker PID `35940` measured **`309.09 MB` RSS** immediately post-soak (`261.6 MB` pre-soak). Future soak scripts should target the child process holding port `8000`.
25. **Large Outbound HTTPS Uploads to Shared Cloud/CDN (`172.217.x.4:443`)**:
    - During `Session #45`, sustained outbound HTTPS traffic to Google endpoints (`172.217.119.4`, `172.217.113.4`, `172.217.116.4`) triggered `3` alerts (`#509 HIGH 55`, `#510 MEDIUM 40`, `#511 HIGH 55`) despite RF `benign=86.7%–90.7%`. Stage 4 live TI enrichment ran automatically (`COMPLETED` on `#509` & `#511`). Sustained upload volume alone does not confirm malicious exfiltration.
26. **Login Page Local Lab Credentials Card (`DEF-011`)**:
    - `/login` displays a `Local Lab Credentials` helper card for local lab evaluation. Remove it and rotate all default accounts before exposing Intrusence beyond an isolated local machine.
27. **Minor UI Polish Items (`DEF-012`, `DEF-013`)**:
    - Dashboard `Traffic & Anomaly Timeline` repeats the same minute label (`10:49 PM`) when all sampled points cluster in one minute.
    - Cold navigation to `Capture Setup` and `Threat Intelligence` briefly shows a spinner / transient `Backend Offline` pill (~`2–5s`) while Scapy adapter enumeration or TI status initializes, then settles cleanly to `Backend Online`.
28. **Archived Test Suite & Offline Datasets**:
    - Non-runtime `tests/`, `pytest.ini`, and `datasets/` (`1.61 GB`) reside in `D:\intrusence-archive` (`D:\intrusence-main` stays lean at `~382 MB`). Running `pytest` uses `-c D:\intrusence-archive\pytest.ini D:\intrusence-archive\tests` with `PYTHONPATH=d:\intrusence-main`.
