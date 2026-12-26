import { useState, useEffect, useCallback } from 'react';
import {
  Wifi, Network, Play, Pause, Square, RefreshCw, CheckCircle2,
  AlertCircle, Shield, Upload, Sliders, Radio, ChevronDown, HelpCircle
} from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';
import { useToast } from '../../components/ui/ToastContext';
import { Timestamp } from '../../components/ui/DateTimeComponents';

interface InterfaceItem {
  name: string;
  description: string;
  adapter_type: string;
  status: string;
  is_up: boolean;
  ipv4: string[];
  speed_mbps: number;
  bytes_sent: number;
  bytes_recv: number;
  capture_supported: boolean;
  monitoring_scope: string;
  is_selected: boolean;
}

type ModeChoice = 'live' | 'pcap' | 'demo';

export default function CaptureSetupTab() {
  const { notify } = useToast();
  const [selectedMode, setSelectedMode] = useState<ModeChoice>('live');
  const [interfaces, setInterfaces] = useState<InterfaceItem[]>([]);
  const [env, setEnv] = useState<any>(null);
  const [selected, setSelected] = useState<string>('');
  const [monStatus, setMonStatus] = useState<any>(null);
  const [filterCfg, setFilterCfg] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [helpOpen, setHelpOpen] = useState(false);
  const [pcapResult, setPcapResult] = useState<any>(null);
  const [uploadingPcap, setUploadingPcap] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [ifRes, stRes, fRes] = await Promise.all([
        client.get('/interfaces'),
        client.get('/monitoring/status'),
        client.get('/monitoring/filters'),
      ]);
      setInterfaces(ifRes.data.interfaces || []);
      setEnv(ifRes.data.environment);
      setSelected(ifRes.data.selected_interface || '');
      setMonStatus(stRes.data);
      setFilterCfg(fRes.data.config);
      setError(null);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to load network interfaces.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
    const id = window.setInterval(loadAll, 5000);
    return () => window.clearInterval(id);
  }, [loadAll]);

  const handleSelect = async (name: string) => {
    setBusy(true);
    setError(null);
    try {
      await client.post('/interfaces/select', { interface_name: name });
      setSelected(name);
      notify(`Selected interface: ${name}`, 'success');
      await loadAll();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to select interface.');
    } finally {
      setBusy(false);
    }
  };

  const controlMonitoring = async (action: 'start' | 'pause' | 'resume' | 'stop') => {
    setBusy(true);
    setError(null);
    try {
      const res =
        action === 'start'
          ? await client.post('/monitoring/start', { interface_name: selected || undefined })
          : await client.post(`/monitoring/${action}`);
      notify(res.data.message || `Monitoring ${action} completed.`, 'success');
      await loadAll();
    } catch (err: any) {
      setError(err.response?.data?.detail || `Failed to ${action} monitoring.`);
    } finally {
      setBusy(false);
    }
  };

  const toggleDemoSim = async (start: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = start
        ? await client.post('/ml/simulate/start', { events_per_second: 1.0 })
        : await client.post('/ml/simulate/stop');
      notify(res.data.message || (start ? 'Demo started.' : 'Demo stopped.'), 'success');
      await loadAll();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Demonstration control failed.');
    } finally {
      setBusy(false);
    }
  };

  const handlePcapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadingPcap(true);
    setError(null);
    setPcapResult(null);
    try {
      const fd = new FormData();
      fd.append('file', file);
      const res = await client.post('/pcap/analyze', fd, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: 120000,
      });
      setPcapResult(res.data);
      notify(`PCAP analyzed: ${res.data.flows_reconstructed} flows reconstructed.`, 'success');
    } catch (err: any) {
      setError(err.response?.data?.detail || 'PCAP analysis failed.');
    } finally {
      setUploadingPcap(false);
      e.target.value = '';
    }
  };

  const toggleProtocol = async (proto: string) => {
    if (!filterCfg) return;
    const current: string[] = filterCfg.protocols || [];
    const next = current.includes(proto) ? current.filter((p) => p !== proto) : [...current, proto];
    if (next.length === 0) return;
    try {
      const res = await client.put('/monitoring/filters', { protocols: next });
      setFilterCfg(res.data.config);
      notify(`Updated capture protocols: ${next.join(', ')}`, 'info');
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to update protocol filter.');
    }
  };

  const fmtBytes = (b: number) => {
    if (b >= 1e9) return `${(b / 1e9).toFixed(2)} GB`;
    if (b >= 1e6) return `${(b / 1e6).toFixed(1)} MB`;
    if (b >= 1e3) return `${(b / 1e3).toFixed(1)} KB`;
    return `${b} B`;
  };

  const capState: string = monStatus?.live?.capture?.state || 'STOPPED';
  const capError: string | null = monStatus?.live?.capture?.error || null;
  const simRunning = Boolean(monStatus?.simulation?.running);
  const pc = monStatus?.live?.packet_counters || {};
  const lastPacketAt: string | null =
    monStatus?.live?.last_packet_at || monStatus?.live?.capture?.last_packet_at_utc || null;

  const stateBadgeCls =
    capState === 'RUNNING'
      ? 'badge-success'
      : capState === 'PAUSED' || capState === 'STARTING' || capState === 'STOPPING'
      ? 'badge-medium'
      : capState === 'ERROR'
      ? 'badge-critical'
      : 'badge-low';

  const stateLabel =
    capState === 'RUNNING'
      ? 'Running'
      : capState === 'STARTING'
      ? 'Starting'
      : capState === 'STOPPING'
      ? 'Stopping'
      : capState === 'PAUSED'
      ? 'Paused'
      : capState === 'ERROR'
      ? 'Error'
      : 'Stopped';

  if (loading) {
    return <div className="flex justify-center py-20"><Spinner size={28} /></div>;
  }

  return (
    <div className="space-y-5">
      {(error || capError) && (
        <div
          className="flex items-center gap-2 px-4 py-3 rounded-xl text-[13px]"
          style={{ background: 'rgba(255,98,107,0.1)', border: '1px solid rgba(255,98,107,0.35)', color: '#FF858C' }}
        >
          <AlertCircle size={15} />
          <span>{typeof error === 'string' ? error : capError || JSON.stringify(error)}</span>
        </div>
      )}

      {/* Three Compact Selectable Operating Mode Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {[
          {
            id: 'live' as ModeChoice,
            icon: <Radio size={18} />,
            title: 'Live Network Monitoring',
            desc: 'Capture real packets from an authorised local network adapter.',
            status: stateLabel,
            badgeCls: stateBadgeCls,
          },
          {
            id: 'pcap' as ModeChoice,
            icon: <Upload size={18} />,
            title: 'PCAP File Analysis',
            desc: 'Upload a recorded .pcap / .pcapng file for offline flow analysis.',
            status: uploadingPcap ? 'Analyzing' : 'Ready',
            badgeCls: uploadingPcap ? 'badge-info' : 'badge-pcap',
          },
          {
            id: 'demo' as ModeChoice,
            icon: <Shield size={18} />,
            title: 'Demonstration Mode',
            desc: 'Generate isolated synthetic lab events separate from live traffic.',
            status: simRunning ? 'Running' : 'Stopped',
            badgeCls: simRunning ? 'badge-demo' : 'badge-low',
          },
        ].map((card) => {
          const active = selectedMode === card.id;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => setSelectedMode(card.id)}
              className="surface-card p-4 text-left transition-all"
              style={{
                background: active ? 'var(--bg-selected)' : 'var(--bg-card)',
                borderColor: active ? 'var(--brand-wine)' : 'var(--border-default)',
              }}
            >
              <div className="flex items-start justify-between gap-2 mb-2.5">
                <div
                  className="w-9 h-9 rounded-lg flex items-center justify-center"
                  style={{
                    background: active ? 'rgba(255,128,106,0.16)' : 'var(--bg-elevated)',
                    color: active ? 'var(--brand-coral)' : 'var(--text-secondary)',
                  }}
                >
                  {card.icon}
                </div>
                <span className={`badge ${card.badgeCls}`}>{card.status}</span>
              </div>
              <h3 className="text-[14.5px] font-semibold mb-1" style={{ color: 'var(--text-primary)' }}>
                {card.title}
              </h3>
              <p className="text-[12.5px] leading-snug" style={{ color: 'var(--text-muted)' }}>
                {card.desc}
              </p>
            </button>
          );
        })}
      </div>

      {/* Mode-Specific Controls (only selected mode shown) */}
      {selectedMode === 'live' && (
        <div className="space-y-4">
          <div className="surface-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                  Live Capture Controls
                  <span className={`badge ${stateBadgeCls}`}>{stateLabel}</span>
                </h3>
                <p className="text-[12.5px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
                  Selected interface: <span className="font-mono" style={{ color: 'var(--text-primary)' }}>{selected || 'None'}</span>
                  {' · '}Driver: <span style={{ color: 'var(--text-secondary)' }}>{env?.driver_detail || 'Checking…'}</span>
                  {lastPacketAt && (
                    <>
                      {' · '}Last captured:{' '}
                      <Timestamp value={lastPacketAt} withMs className="font-mono text-[12px]" />
                    </>
                  )}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => controlMonitoring('start')}
                  disabled={busy || !selected || capState === 'RUNNING' || capState === 'STARTING' || capState === 'STOPPING'}
                  className="btn btn-primary btn-sm"
                >
                  <Play size={13} /> Start Monitoring
                </button>
                {capState === 'RUNNING' && (
                  <button type="button" onClick={() => controlMonitoring('pause')} disabled={busy} className="btn btn-ghost btn-sm">
                    <Pause size={13} /> Pause
                  </button>
                )}
                {capState === 'PAUSED' && (
                  <button type="button" onClick={() => controlMonitoring('resume')} disabled={busy} className="btn btn-ghost btn-sm">
                    <Play size={13} /> Resume
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => controlMonitoring('stop')}
                  disabled={busy || capState === 'STOPPED' || capState === 'STOPPING'}
                  className="btn btn-ghost btn-sm"
                >
                  <Square size={13} /> Stop
                </button>
                <button type="button" onClick={loadAll} className="btn btn-ghost btn-sm" aria-label="Refresh interfaces">
                  <RefreshCw size={13} />
                </button>
              </div>
            </div>

            {monStatus?.live && (
              <div className="space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-7 gap-3">
                  {[
                    { l: 'Raw Captured', v: pc.raw_captured ?? monStatus.live.capture?.raw_captured ?? 0 },
                    { l: 'Non-IP / ARP', v: pc.non_ip_skipped ?? monStatus.live.capture?.non_ip_skipped ?? 0 },
                    { l: 'Processed', v: pc.processed ?? monStatus.live.filter_stats?.processed ?? 0 },
                    { l: 'Excluded', v: pc.excluded ?? monStatus.live.filter_stats?.excluded ?? 0 },
                    { l: 'Duplicates', v: pc.duplicates ?? monStatus.live.filter_stats?.duplicate ?? 0 },
                    { l: 'Dropped', v: pc.dropped ?? monStatus.live.capture?.dropped_packets ?? 0 },
                    { l: 'Queued', v: pc.queued ?? monStatus.live.capture?.queue_depth ?? 0 },
                  ].map((s) => (
                    <div key={s.l} className="rounded-xl p-3" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
                      <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>{s.l}</div>
                      <div className="text-[17px] font-mono font-semibold tabular-nums mt-0.5" style={{ color: 'var(--text-primary)' }}>
                        {s.v}
                      </div>
                    </div>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-4 text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  <span>
                    Packets / s:{' '}
                    <strong className="font-mono" style={{ color: 'var(--text-primary)' }}>
                      {capState === 'RUNNING' ? (monStatus.live.packets_per_sec ?? 0) : 0}
                    </strong>
                  </span>
                  <span>
                    Active Flows:{' '}
                    <strong className="font-mono" style={{ color: 'var(--text-primary)' }}>
                      {monStatus.live.active_flows ?? 0}
                    </strong>
                  </span>
                  <span>
                    Malformed:{' '}
                    <strong className="font-mono" style={{ color: (pc.malformed_packets ?? 0) > 0 ? 'var(--warning)' : 'var(--text-primary)' }}>
                      {pc.malformed_packets ?? monStatus.live.capture?.malformed_packets ?? 0}
                    </strong>
                  </span>
                  <span>
                    Invalid:{' '}
                    <strong className="font-mono" style={{ color: 'var(--text-primary)' }}>
                      {pc.invalid ?? monStatus.live.filter_stats?.invalid ?? 0}
                    </strong>
                  </span>
                </div>
              </div>
            )}

            {/* Protocol Capture Filter Toggles */}
            <div className="flex flex-wrap items-center gap-2 pt-3" style={{ borderTop: '1px solid var(--border-default)' }}>
              <Sliders size={14} style={{ color: 'var(--brand-peach)' }} />
              <span className="text-[12.5px] mr-1" style={{ color: 'var(--text-secondary)' }}>Capture Protocols:</span>
              {['TCP', 'UDP', 'ICMP', 'ICMPv6'].map((p) => {
                const active = filterCfg?.protocols?.includes(p);
                return (
                  <button
                    key={p}
                    type="button"
                    onClick={() => toggleProtocol(p)}
                    className={`btn btn-xs ${active ? 'btn-primary' : 'btn-ghost'}`}
                  >
                    {p}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Clean Network Interface Table */}
          <div className="surface-card overflow-hidden">
            <div className="px-5 py-3.5 flex items-center justify-between" style={{ borderBottom: '1px solid var(--border-default)' }}>
              <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Available Network Interfaces ({interfaces.length})
              </h3>
              <button
                type="button"
                onClick={() => setHelpOpen((o) => !o)}
                className="btn btn-ghost btn-xs"
              >
                <HelpCircle size={12} /> Capture scope help <ChevronDown size={12} className={`transition-transform ${helpOpen ? 'rotate-180' : ''}`} />
              </button>
            </div>
            {helpOpen && (
              <div className="px-5 py-3 text-[12.5px] space-y-1" style={{ background: 'var(--bg-input)', borderBottom: '1px solid var(--border-default)', color: 'var(--text-secondary)' }}>
                <p>Select an authorised interface connected to your lab or local network. Ordinary laptop adapters only see traffic sent to/from this device and broadcast frames.</p>
                <p style={{ color: 'var(--text-muted)' }}>Loopback service ports excluded from self-monitoring: {(filterCfg?.exclude_loopback_service_ports || []).join(', ') || 'None'}.</p>
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Interface</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>IPv4 Address</th>
                    <th>Speed</th>
                    <th>RX / TX</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {interfaces.map((iface) => (
                    <tr key={iface.name} className={selected === iface.name ? 'row-selected' : ''}>
                      <td>
                        <div className="flex items-center gap-2 font-medium" style={{ color: 'var(--text-primary)' }}>
                          {iface.adapter_type === 'wifi' ? (
                            <Wifi size={14} style={{ color: 'var(--brand-peach)' }} />
                          ) : (
                            <Network size={14} style={{ color: 'var(--text-muted)' }} />
                          )}
                          <span>{iface.name}</span>
                        </div>
                        <div className="text-[11px] truncate max-w-[260px]" style={{ color: 'var(--text-muted)' }}>
                          {iface.description}
                        </div>
                      </td>
                      <td><span className="badge badge-low">{iface.adapter_type}</span></td>
                      <td>
                        <span className={`badge ${iface.is_up ? 'badge-success' : 'badge-low'}`}>
                          {iface.is_up ? 'Up' : iface.status}
                        </span>
                      </td>
                      <td className="font-mono text-[12.5px]">{iface.ipv4[0] || '—'}</td>
                      <td className="font-mono text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
                        {iface.speed_mbps ? `${iface.speed_mbps} Mbps` : '—'}
                      </td>
                      <td className="font-mono text-[12px]" style={{ color: 'var(--text-muted)' }}>
                        {fmtBytes(iface.bytes_recv)} / {fmtBytes(iface.bytes_sent)}
                      </td>
                      <td className="text-right">
                        <button
                          type="button"
                          onClick={() => handleSelect(iface.name)}
                          disabled={busy || !iface.capture_supported || selected === iface.name}
                          className={`btn btn-xs ${selected === iface.name ? 'btn-coral' : 'btn-ghost'}`}
                        >
                          {selected === iface.name ? (
                            <>
                              <CheckCircle2 size={12} /> Selected
                            </>
                          ) : iface.capture_supported ? (
                            'Select'
                          ) : (
                            'Unsupported'
                          )}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {selectedMode === 'pcap' && (
        <div className="surface-card p-6 max-w-2xl space-y-4">
          <h3 className="text-[16px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            PCAP / PCAPNG Offline Analysis
          </h3>
          <p className="text-[13px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
            Upload an authorised packet capture recording. Intrusence reconstructs bidirectional flows using the original timestamps, scores them with the active validated ML models, and tags every resulting record as <span className="badge badge-pcap ml-1">PCAP</span>.
          </p>
          <label className="btn btn-primary cursor-pointer inline-flex">
            {uploadingPcap ? <Spinner size={14} /> : <Upload size={14} />}
            {uploadingPcap ? 'Analyzing PCAP file…' : 'Choose .pcap / .pcapng file'}
            <input
              type="file"
              accept=".pcap,.pcapng,.cap"
              onChange={handlePcapUpload}
              className="hidden"
              disabled={uploadingPcap}
            />
          </label>
          {pcapResult && (
            <div className="p-4 rounded-xl text-[13px] space-y-1.5" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
              <div className="font-semibold" style={{ color: 'var(--success)' }}>Analysis Complete</div>
              <div>File: <span className="font-mono">{pcapResult.filename}</span> ({pcapResult.elapsed_seconds}s)</div>
              <div>
                Flows: <span className="font-mono font-semibold">{pcapResult.flows_reconstructed}</span>
                {' · '}Attacks: <span className="font-mono font-semibold" style={{ color: 'var(--danger)' }}>{pcapResult.attacks_detected}</span>
                {' · '}Unusual: <span className="font-mono font-semibold" style={{ color: 'var(--warning)' }}>{pcapResult.anomalies_detected}</span>
              </div>
            </div>
          )}
        </div>
      )}

      {selectedMode === 'demo' && (
        <div className="surface-card p-6 max-w-2xl space-y-4">
          <h3 className="text-[16px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Isolated Demonstration Mode
          </h3>
          <p className="text-[13px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
            Generates synthetic training/lab flows tagged <span className="badge badge-demo ml-1">Demo</span> so you can demonstrate dashboard workflows without touching live network traffic. Filter to <strong>Live Capture</strong> anytime to exclude demonstration records.
          </p>
          <div className="flex items-center gap-3">
            <button type="button" onClick={() => toggleDemoSim(true)} disabled={busy || simRunning} className="btn btn-primary btn-sm">
              <Play size={13} /> Start Demo Mode
            </button>
            <button type="button" onClick={() => toggleDemoSim(false)} disabled={busy || !simRunning} className="btn btn-ghost btn-sm">
              <Square size={13} /> Stop Demo Mode
            </button>
          </div>
          <p className="text-[12.5px]" style={{ color: 'var(--text-muted)' }}>
            Status:{' '}
            <span className="font-mono" style={{ color: simRunning ? 'var(--warning)' : 'var(--text-primary)' }}>
              {simRunning ? `Running (${monStatus?.simulation?.flows_analyzed || 0} flows analyzed)` : 'Stopped'}
            </span>
          </p>
        </div>
      )}
    </div>
  );
}
