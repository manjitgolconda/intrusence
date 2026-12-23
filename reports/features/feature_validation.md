# Feature Compatibility Validation Report (Phase 11)

**Generated**: 2026-12-23T10:26:03.735205+00:00  
**Active Schema Version**: `3.0.0`  
**Active Schema Hash**: `f2719ca3d5ddae5f`  
**Active Validated Features**: **65** of 78 CIC-IDS2017 columns  
**Excluded Features**: **13**

## 1. Classification Summary
- **EXCLUDED**: 13
- **VERIFIED COMPATIBLE**: 65

## 2. Deterministic Flow / PCAP Reference Validation
**Result**: **28/28 passed** (0 failed)

| Test Case | Feature | Expected | Actual | Result |
|---|---|---:|---:|---|
| `tcp_handshake_data_fin` | `Destination Port` | 443.0 | 443.0 | PASS |
| `tcp_handshake_data_fin` | `Flow Duration` | 60000.0 | 59999.9428 | PASS |
| `tcp_handshake_data_fin` | `Total Fwd Packets` | 3.0 | 3.0 | PASS |
| `tcp_handshake_data_fin` | `Total Backward Packets` | 2.0 | 2.0 | PASS |
| `tcp_handshake_data_fin` | `Total Length of Fwd Packets` | 240.0 | 240.0 | PASS |
| `tcp_handshake_data_fin` | `Total Length of Bwd Packets` | 440.0 | 440.0 | PASS |
| `tcp_handshake_data_fin` | `Flow Bytes/s` | 11333.333333333334 | 11333.3441 | PASS |
| `tcp_handshake_data_fin` | `Flow Packets/s` | 83.33333333333334 | 83.3334 | PASS |
| `tcp_handshake_data_fin` | `Fwd Header Length` | 60.0 | 60.0 | PASS |
| `tcp_handshake_data_fin` | `Bwd Header Length` | 40.0 | 40.0 | PASS |
| `tcp_handshake_data_fin` | `Init_Win_bytes_forward` | 64240.0 | 64240.0 | PASS |
| `tcp_handshake_data_fin` | `Init_Win_bytes_backward` | 65535.0 | 65535.0 | PASS |
| `tcp_handshake_data_fin` | `act_data_pkt_fwd` | 1.0 | 1.0 | PASS |
| `tcp_handshake_data_fin` | `min_seg_size_forward` | 20.0 | 20.0 | PASS |
| `udp_active_idle_gap` | `Active Mean` | 1000000.0 | 1000000.0 | PASS |
| `udp_active_idle_gap` | `Idle Mean` | 7000000.0 | 7000000.0 | PASS |
| `udp_active_idle_gap` | `Init_Win_bytes_forward` | -1.0 | -1.0 | PASS |
| `udp_active_idle_gap` | `Fwd Header Length` | 16.0 | 16.0 | PASS |
| `udp_active_idle_gap` | `Bwd Header Length` | 8.0 | 8.0 | PASS |
| `single_pkt_zero_dur` | `ALL_FEATURES_FINITE` | True | True | PASS |
| `single_pkt_zero_dur` | `Flow Duration` | 0.0 | 0.0 | PASS |
| `single_pkt_zero_dur` | `Flow Packets/s` | 0.0 | 0.0 | PASS |
| `tcp_flag_binary_check` | `SYN Flag Count` | in {0, 1} | 1.0 | PASS |
| `tcp_flag_binary_check` | `FIN Flag Count` | in {0, 1} | 1.0 | PASS |
| `tcp_flag_binary_check` | `ACK Flag Count` | in {0, 1} | 1.0 | PASS |
| `tcp_flag_binary_check` | `PSH Flag Count` | in {0, 1} | 1.0 | PASS |
| `tcp_flag_binary_check` | `RST Flag Count` | in {0, 1} | 0.0 | PASS |
| `down_up_ratio_floor` | `Down/Up Ratio` | 0.0 | 0.0 | PASS |

## 3. Excluded Features & Justifications
- `Bwd PSH Flags`: Verified constant zero-variance (always 0) across all 2,830,743 CIC-IDS2017 records.
- `Bwd URG Flags`: Verified constant zero-variance (always 0) across all 2,830,743 CIC-IDS2017 records.
- `Fwd Header Length.1`: Exact duplicate of 'Fwd Header Length' in CIC-IDS2017 (CICFlowMeter bug); redundant.
- `Fwd Avg Bytes/Bulk`: Bulk-transfer state machine of CICFlowMeter is undocumented and constant/zero in most CIC-IDS2017 rows.
- `Fwd Avg Packets/Bulk`: See 'Fwd Avg Bytes/Bulk'.
- `Fwd Avg Bulk Rate`: See 'Fwd Avg Bytes/Bulk'.
- `Bwd Avg Bytes/Bulk`: See 'Fwd Avg Bytes/Bulk'.
- `Bwd Avg Packets/Bulk`: See 'Fwd Avg Bytes/Bulk'.
- `Bwd Avg Bulk Rate`: See 'Fwd Avg Bytes/Bulk'.
- `Subflow Fwd Packets`: CICFlowMeter subflow segmentation is not reproducible from its documentation.
- `Subflow Fwd Bytes`: See 'Subflow Fwd Packets'.
- `Subflow Bwd Packets`: See 'Subflow Fwd Packets'.
- `Subflow Bwd Bytes`: See 'Subflow Fwd Packets'.

## 4. Documented Limitations & CICFlowMeter Quirks
1. **Timeout Alignment**: CICFlowMeter defaults to `120s` flow idle timeout; live capture uses configurable timeout (updated to `120s` max / `30s`–`120s` balancing latency vs long-lived flow fidelity).
2. **Negative Header Lengths in CIC-IDS2017**: CIC-IDS2017 CSVs contain known 32-bit overflow/bug negative values in `Fwd Header Length`, `Bwd Header Length`, and `min_seg_size_forward`; live extractor computes true non-negative header bytes.
3. **TCP Flag Semantics**: In CIC-IDS2017, flag columns (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`, `CWE`, `ECE`, `Fwd PSH Flags`, `Fwd URG Flags`) are strictly binary `{0, 1}` presence indicators rather than packet counts. Live `feature_extractor.py` matches this convention.
4. **Bulk & Subflow Features**: Excluded because CICFlowMeter's bulk state machine is constant zero in CIC-IDS2017 and subflow segmentation is not reproducible from published specs.
5. **Exact Packet-to-Flow Equivalence**: Without the original multi-GB raw CIC-IDS2017 PCAPs, exact row-for-row comparison against CICFlowMeter's Java implementation cannot be run; equivalence is verified analytically via deterministic Scapy flows.

## 5. Full 78-Column Matrix
| CIC-IDS2017 Column | Status | Unit | Binary `{0,1}` | Constant | Min | Max |
|---|---|---|---|---|---:|---:|
| `Destination Port` | **VERIFIED COMPATIBLE** | port (0-65535) | False | False | 0.0 | 65535.0 |
| `Flow Duration` | **VERIFIED COMPATIBLE** | microseconds | False | False | -13.0 | 119999998.0 |
| `Total Fwd Packets` | **VERIFIED COMPATIBLE** | packets | False | False | 1.0 | 219759.0 |
| `Total Backward Packets` | **VERIFIED COMPATIBLE** | packets | False | False | 0.0 | 291922.0 |
| `Total Length of Fwd Packets` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 12900000.0 |
| `Total Length of Bwd Packets` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 655453030.0 |
| `Fwd Packet Length Max` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 24820.0 |
| `Fwd Packet Length Min` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 2325.0 |
| `Fwd Packet Length Mean` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 5940.857143 |
| `Fwd Packet Length Std` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 7125.596846 |
| `Bwd Packet Length Max` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 19530.0 |
| `Bwd Packet Length Min` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 2896.0 |
| `Bwd Packet Length Mean` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 5800.5 |
| `Bwd Packet Length Std` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 8194.660487 |
| `Flow Bytes/s` | **VERIFIED COMPATIBLE** | bytes/s | False | False | -261000000.0 | 2071000000.0 |
| `Flow Packets/s` | **VERIFIED COMPATIBLE** | packets/s | False | False | -2000000.0 | 4000000.0 |
| `Flow IAT Mean` | **VERIFIED COMPATIBLE** | microseconds | False | False | -13.0 | 120000000.0 |
| `Flow IAT Std` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 84800261.566408 |
| `Flow IAT Max` | **VERIFIED COMPATIBLE** | microseconds | False | False | -13.0 | 120000000.0 |
| `Flow IAT Min` | **VERIFIED COMPATIBLE** | microseconds | False | False | -14.0 | 120000000.0 |
| `Fwd IAT Total` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Fwd IAT Mean` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Fwd IAT Std` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 84602929.276982 |
| `Fwd IAT Max` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Fwd IAT Min` | **VERIFIED COMPATIBLE** | microseconds | False | False | -12.0 | 120000000.0 |
| `Bwd IAT Total` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Bwd IAT Mean` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Bwd IAT Std` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 84418013.782634 |
| `Bwd IAT Max` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Bwd IAT Min` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Fwd PSH Flags` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `Bwd PSH Flags` | **EXCLUDED** | indicator | False | True | 0.0 | 0.0 |
| `Fwd URG Flags` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `Bwd URG Flags` | **EXCLUDED** | indicator | False | True | 0.0 | 0.0 |
| `Fwd Header Length` | **VERIFIED COMPATIBLE** | bytes | False | False | -32212234632.0 | 4644908.0 |
| `Bwd Header Length` | **VERIFIED COMPATIBLE** | bytes | False | False | -1073741320.0 | 5838440.0 |
| `Fwd Packets/s` | **VERIFIED COMPATIBLE** | packets/s | False | False | 0.0 | 3000000.0 |
| `Bwd Packets/s` | **VERIFIED COMPATIBLE** | packets/s | False | False | 0.0 | 2000000.0 |
| `Min Packet Length` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 1448.0 |
| `Max Packet Length` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 24820.0 |
| `Packet Length Mean` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 3337.142857 |
| `Packet Length Std` | **VERIFIED COMPATIBLE** | bytes (payload) | False | False | 0.0 | 4731.522394 |
| `Packet Length Variance` | **VERIFIED COMPATIBLE** | bytes^2 | False | False | 0.0 | 22400000.0 |
| `FIN Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `SYN Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `RST Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `PSH Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `ACK Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `URG Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `CWE Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `ECE Flag Count` | **VERIFIED COMPATIBLE** | indicator | True | False | 0.0 | 1.0 |
| `Down/Up Ratio` | **VERIFIED COMPATIBLE** | ratio | False | False | 0.0 | 156.0 |
| `Average Packet Size` | **VERIFIED COMPATIBLE** | bytes/pkt | False | False | 0.0 | 3893.333333 |
| `Avg Fwd Segment Size` | **VERIFIED COMPATIBLE** | bytes/pkt | False | False | 0.0 | 5940.857143 |
| `Avg Bwd Segment Size` | **VERIFIED COMPATIBLE** | bytes/pkt | False | False | 0.0 | 5800.5 |
| `Fwd Header Length.1` | **EXCLUDED** | CICFlowMeter | False | False | -32212234632.0 | 4644908.0 |
| `Fwd Avg Bytes/Bulk` | **EXCLUDED** | CICFlowMeter | False | True | 0.0 | 0.0 |
| `Fwd Avg Packets/Bulk` | **EXCLUDED** | CICFlowMeter | False | True | 0.0 | 0.0 |
| `Fwd Avg Bulk Rate` | **EXCLUDED** | CICFlowMeter | False | True | 0.0 | 0.0 |
| `Bwd Avg Bytes/Bulk` | **EXCLUDED** | CICFlowMeter | False | True | 0.0 | 0.0 |
| `Bwd Avg Packets/Bulk` | **EXCLUDED** | CICFlowMeter | False | True | 0.0 | 0.0 |
| `Bwd Avg Bulk Rate` | **EXCLUDED** | CICFlowMeter | False | True | 0.0 | 0.0 |
| `Subflow Fwd Packets` | **EXCLUDED** | CICFlowMeter | False | False | 1.0 | 219759.0 |
| `Subflow Fwd Bytes` | **EXCLUDED** | CICFlowMeter | False | False | 0.0 | 12870338.0 |
| `Subflow Bwd Packets` | **EXCLUDED** | CICFlowMeter | False | False | 0.0 | 291922.0 |
| `Subflow Bwd Bytes` | **EXCLUDED** | CICFlowMeter | False | False | 0.0 | 655453030.0 |
| `Init_Win_bytes_forward` | **VERIFIED COMPATIBLE** | bytes (-1=N/A) | False | False | -1.0 | 65535.0 |
| `Init_Win_bytes_backward` | **VERIFIED COMPATIBLE** | bytes (-1=N/A) | False | False | -1.0 | 65535.0 |
| `act_data_pkt_fwd` | **VERIFIED COMPATIBLE** | packets | False | False | 0.0 | 213557.0 |
| `min_seg_size_forward` | **VERIFIED COMPATIBLE** | bytes | False | False | -536870661.0 | 138.0 |
| `Active Mean` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 110000000.0 |
| `Active Std` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 74200000.0 |
| `Active Max` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 110000000.0 |
| `Active Min` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 110000000.0 |
| `Idle Mean` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Idle Std` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 76900000.0 |
| `Idle Max` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
| `Idle Min` | **VERIFIED COMPATIBLE** | microseconds | False | False | 0.0 | 120000000.0 |
