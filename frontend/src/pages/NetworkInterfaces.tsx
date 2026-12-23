import { useState, useEffect, useCallback } from 'react';
import {
  Wifi, Network, Play, Pause, Square, RefreshCw, CheckCircle,
  AlertCircle, Shield, Upload, Sliders, Radio
} from 'lucide-react';
import client from '../api/client';
import { PageHeader, Spinner } from '../components/shared';

interface InterfaceItem {
  name: string;
  description: string;
  adapter_type: string;
  status: string;
  is_up: boolean;
  ipv4: string[];
  ipv6: string[];
  mac: string;
  speed_mbps: number;
  bytes_sent: number;
  bytes_recv: number;
  capture_supported: boolean;
  monitoring_scope: string;
  is_selected: boolean;
}

export default function NetworkInterfacesPage() {
  const [interfaces, setInterfaces] = useState<InterfaceItem[]>([]);
  const [env, setEnv] = useState<any>(null);
  const [selected, setSelected] = useState<string>('');
  const [monStatus, setMonStatus] = useState<any>(null);
  const [filterCfg, setFilterCfg] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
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
    const id = setInterval(loadAll, 5000);
    return () => clearInterval(id);
  }, [loadAll]);

  const handleSelect = async (name: string) => {
    setBusy(true); setError(null); setNotice(null);
    try {
      await client.post('/interfaces/select', { interface_name: name });
      setSelected(name);
      setNotice(`Selected interface: ${name}`);
      await loadAll();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to select interface.');
    } finally { setBusy(false); }
  };

  const controlMonitoring = async (action: 'start' | 'pause' | 'resume' | 'stop') => {
    setBusy(true); setError(null); setNotice(null);
    try {
      const res = action === 'start'
        ? await client.post('/monitoring/start', { interface_name: selected || undefined })
        : await client.post(`/monitoring/${action}`);
      setNotice(res.data.message || `Monitoring ${action} succeeded.`);
      await loadAll();
    } catch (err: any) {
      setError(err.response?.data?.detail || `Failed to ${action} monitoring.`);
    } finally { setBusy(false); }
  };

  const toggleDemoSim = async (start: boolean) => {
    setBusy(true); setError(null); setNotice(null);
    try {
      const res = start
        ? await client.post('/ml/simulate/start', { events_per_second: 1.0 })
        : await client.post('/ml/simulate/stop');
      setNotice(res.data.message);
      await loadAll();
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Simulation control failed.');
    } finally { setBusy(false); }
  };

  const handlePcapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadingPcap(true); setError(null); setPcapResult(null);
    try {
      const fd = new FormData();
      fd.append('file', file);
      const res = await client.post('/pcap/analyze', fd, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: 120000,
      });
      setPcapResult(res.data);
      setNotice(`PCAP '${file.name}' analyzed: ${res.data.flows_reconstructed} flows reconstructed.`);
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
    const next = current.includes(proto) ? current.filter(p => p !== proto) : [...current, proto];
    if (next.length === 0) return;
    try {
      const res = await client.put('/monitoring/filters', { protocols: next });
      setFilterCfg(res.data.config);
      setNotice(`Updated protocol filter: ${next.join(', ')}`);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to update filter.');
    }
  };

  const fmtBytes = (b: number) => {
    if (b >= 1e9) return (b / 1e9).toFixed(2) + ' GB';
    if (b >= 1e6) return (b / 1e6).toFixed(1) + ' MB';
    if (b >= 1e3) return (b / 1e3).toFixed(1) + ' KB';
    return b + ' B';
  };

  const capState = monStatus?.live?.capture?.state || 'STOPPED';
  const simRunning = Boolean(monStatus?.simulation?.running);

  if (loading) {
    return (
      <div className="flex h-full items-center justify-center min-h-[60vh]">
        <Spinner size={32} />
      </div>
    );
  }

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Network Interfaces & Operating Modes" subtitle="Live capture (Mode 1), PCAP analysis (Mode 2), and isolated Demonstration Mode (Mode 3)">
        <button onClick={loadAll} className="btn btn-ghost btn-sm"><RefreshCw size={13} /> Refresh</button>
      </PageHeader>

      {error && (
        <div className="flex items-center gap-2 p-4 rounded-xl mb-5 text-sm bg-[#181818] border border-red-500/40 text-[#FF3131]">
          <AlertCircle size={16} /> <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="flex items-center gap-2 p-4 rounded-xl mb-5 text-sm bg-[#181818] border border-emerald-500/40 text-emerald-400">
          <CheckCircle size={16} /> <span>{notice}</span>
        </div>
      )}

      {/* Mode 1: Live Monitoring Controls */}
      <div className="glass-panel p-6 mb-6">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5] flex items-center gap-2">
              <Radio size={16} className="text-[#FF3131]" /> Mode 1 — Live Network Monitoring
            </h3>
            <p className="text-xs text-[#888888] mt-1">
              Driver: <span className="text-[#F5F5F5]">{env?.driver_detail || 'Unknown'}</span> · Selected: <span className="font-mono text-[#F5F5F5]">{selected || 'None'}</span> · Status: <span className="font-mono font-bold text-[#FF3131]">{capState}</span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button onClick={() => controlMonitoring('start')} disabled={busy || !selected || capState === 'RUNNING'} className="btn btn-primary btn-sm">
              <Play size={13} /> Start
            </button>
            {capState === 'RUNNING' && (
              <button onClick={() => controlMonitoring('pause')} disabled={busy} className="btn btn-ghost btn-sm">
                <Pause size={13} /> Pause
              </button>
            )}
            {capState === 'PAUSED' && (
              <button onClick={() => controlMonitoring('resume')} disabled={busy} className="btn btn-ghost btn-sm">
                <Play size={13} /> Resume
              </button>
            )}
            <button onClick={() => controlMonitoring('stop')} disabled={busy || capState === 'STOPPED'} className="btn btn-ghost btn-sm">
              <Square size={13} /> Stop
            </button>
          </div>
        </div>

        {monStatus?.live && (
          <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs">
            {[
              { l: 'Captured', v: monStatus.live.filter_stats?.captured ?? 0 },
              { l: 'Processed', v: monStatus.live.filter_stats?.processed ?? 0 },
              { l: 'Excluded', v: monStatus.live.filter_stats?.excluded ?? 0 },
              { l: 'Dropped', v: monStatus.live.capture?.dropped_packets ?? 0 },
              { l: 'Packets/s', v: monStatus.live.packets_per_sec ?? 0 },
              { l: 'Active Flows', v: monStatus.live.active_flows ?? 0 },
            ].map(s => (
              <div key={s.l} className="rounded-xl p-3 bg-[#181818] border border-[#262626]">
                <div className="text-[#888888]">{s.l}</div>
                <div className="text-base font-mono font-bold text-[#F5F5F5] mt-0.5">{s.v}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Interfaces Table */}
      <div className="glass-panel overflow-hidden mb-6">
        <div className="px-6 py-4 border-b border-[#262626] flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">Detected Host Network Interfaces ({interfaces.length})</h3>
            <p className="text-xs text-[#888888] mt-0.5">Select an authorised interface. Ordinary laptop adapters capture traffic visible to that interface only.</p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Interface</th>
                <th>Type</th>
                <th>Status</th>
                <th>IPv4</th>
                <th>Speed</th>
                <th>RX / TX</th>
                <th>Monitoring Scope</th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {interfaces.map(iface => (
                <tr key={iface.name}>
                  <td>
                    <div className="font-semibold text-[#F5F5F5] text-xs flex items-center gap-2">
                      {iface.adapter_type === 'wifi' ? <Wifi size={13} className="text-[#FF6B00]" /> : <Network size={13} className="text-[#888888]" />}
                      {iface.name}
                    </div>
                    <div className="text-[10px] text-[#888888] truncate max-w-[220px]">{iface.description}</div>
                  </td>
                  <td><span className="badge badge-low uppercase">{iface.adapter_type}</span></td>
                  <td>
                    <span className={`badge ${iface.is_up ? 'badge-live' : 'badge-low'}`}>{iface.status}</span>
                  </td>
                  <td className="font-mono text-xs text-[#F5F5F5]">{iface.ipv4[0] || '—'}</td>
                  <td className="font-mono text-xs text-[#888888]">{iface.speed_mbps ? `${iface.speed_mbps} Mbps` : '—'}</td>
                  <td className="font-mono text-xs text-[#888888]">{fmtBytes(iface.bytes_recv)} / {fmtBytes(iface.bytes_sent)}</td>
                  <td className="text-[11px] text-[#888888] max-w-[260px]">{iface.monitoring_scope}</td>
                  <td className="text-right">
                    <button
                      onClick={() => handleSelect(iface.name)}
                      disabled={busy || !iface.capture_supported || selected === iface.name}
                      className={`btn btn-sm ${selected === iface.name ? 'btn-primary' : 'btn-ghost'}`}
                    >
                      {selected === iface.name ? 'Selected' : iface.capture_supported ? 'Select' : 'Unsupported'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Bottom Grid: Packet Filter Settings + Mode 2 PCAP + Mode 3 Demo */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Packet Filter Settings */}
        <div className="glass-panel p-6">
          <div className="flex items-center gap-2 mb-4">
            <Sliders size={16} className="text-[#FF6B00]" />
            <h3 className="text-sm font-semibold text-[#F5F5F5]">Packet Filter Settings</h3>
          </div>
          <p className="text-xs text-[#888888] mb-3">Protocols analysed (HTTP/HTTPS traffic is never blindly skipped):</p>
          <div className="flex flex-wrap gap-2 mb-4">
            {['TCP', 'UDP', 'ICMP', 'ICMPv6'].map(p => {
              const active = filterCfg?.protocols?.includes(p);
              return (
                <button key={p} onClick={() => toggleProtocol(p)}
                  className={`btn btn-sm ${active ? 'btn-primary' : 'btn-ghost'}`}>
                  {p}
                </button>
              );
            })}
          </div>
          <p className="text-[11px] text-[#888888]">
            Loopback self-service ports excluded: <span className="font-mono text-[#F5F5F5]">{(filterCfg?.exclude_loopback_service_ports || []).join(', ') || 'None'}</span>
          </p>
        </div>

        {/* Mode 2: PCAP Analysis */}
        <div className="glass-panel p-6">
          <div className="flex items-center gap-2 mb-4">
            <Upload size={16} className="text-[#E50914]" />
            <h3 className="text-sm font-semibold text-[#F5F5F5]">Mode 2 — PCAP / PCAPNG Analysis</h3>
          </div>
          <p className="text-xs text-[#888888] mb-4">
            Upload an authorised capture file for timestamp-preserving flow reconstruction and ML inference (tagged <span className="font-mono text-[#F5F5F5]">PCAP</span>).
          </p>
          <label className="btn btn-primary btn-sm cursor-pointer inline-flex">
            {uploadingPcap ? <Spinner size={13} /> : <Upload size={13} />}
            {uploadingPcap ? 'Analyzing PCAP...' : 'Upload .pcap / .pcapng'}
            <input type="file" accept=".pcap,.pcapng,.cap" onChange={handlePcapUpload} className="hidden" disabled={uploadingPcap} />
          </label>
          {pcapResult && (
            <div className="mt-4 p-3 rounded-xl bg-[#181818] border border-[#262626] text-xs space-y-1">
              <div>File: <span className="font-mono text-[#F5F5F5]">{pcapResult.filename}</span> ({pcapResult.elapsed_seconds}s)</div>
              <div>Flows: <span className="font-mono text-[#F5F5F5]">{pcapResult.flows_reconstructed}</span> · Attacks: <span className="font-mono text-[#FF3131]">{pcapResult.attacks_detected}</span> · Anomalies: <span className="font-mono text-[#FFB000]">{pcapResult.anomalies_detected}</span></div>
            </div>
          )}
        </div>

        {/* Mode 3: Isolated Demo Mode */}
        <div className="glass-panel p-6">
          <div className="flex items-center gap-2 mb-4">
            <Shield size={16} className="text-[#FFB000]" />
            <h3 className="text-sm font-semibold text-[#F5F5F5]">Mode 3 — Demonstration Simulator</h3>
          </div>
          <p className="text-xs text-[#888888] mb-4">
            Generates synthetic lab flows tagged <span className="badge badge-demo">◈ DEMO</span>. Kept strictly separate from LIVE capture statistics.
          </p>
          <div className="flex items-center gap-2">
            <button onClick={() => toggleDemoSim(true)} disabled={busy || simRunning} className="btn btn-ghost btn-sm">
              <Play size={13} /> Start Demo
            </button>
            <button onClick={() => toggleDemoSim(false)} disabled={busy || !simRunning} className="btn btn-ghost btn-sm">
              <Square size={13} /> Stop Demo
            </button>
          </div>
          <p className="text-[11px] text-[#888888] mt-3">
            Status: <span className="font-mono text-[#F5F5F5]">{simRunning ? `Running (${monStatus?.simulation?.flows_analyzed || 0} flows)` : 'Stopped'}</span>
          </p>
        </div>
      </div>
    </div>
  );
}
