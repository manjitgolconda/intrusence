import { useState, useEffect } from 'react';
import { ArrowRight, Activity, ShieldCheck, AlertTriangle, Cpu } from 'lucide-react';
import client from '../../api/client';
import { Spinner } from '../../components/shared';

export default function ModelOverviewTab() {
  const [status, setStatus] = useState<any>(null);
  const [drift, setDrift] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([client.get('/ml/status'), client.get('/ml/drift')])
      .then(([s, d]) => {
        setStatus(s.data);
        setDrift(d.data);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="flex justify-center py-20"><Spinner size={28} /></div>;

  const pipeline = [
    { step: '1. Packet Capture', desc: 'Scapy + Npcap passive metadata capture (no payloads saved)' },
    { step: '2. Flow Builder', desc: 'Bidirectional 5-tuple flow reconstruction & timeouts' },
    { step: '3. Feature Schema', desc: `${status?.n_features || 65} verified CIC-IDS2017 features (v${status?.schema_version || '3.0.0'})` },
    { step: '4. Isolation Forest', desc: 'Stage 1 anomaly scoring on benign baseline (0–100)' },
    { step: '5. Random Forest', desc: 'Stage 2 multiclass attack classification (15 classes)' },
    { step: '6. Risk & Alerts', desc: '5-factor dynamic risk score, correlation & triage' },
  ];

  return (
    <div className="space-y-4">
      {/* Model Status Banner */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="surface-card p-4">
          <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Active Model Version</div>
          <div className="text-[19px] font-bold font-mono mt-1" style={{ color: 'var(--text-primary)' }}>
            {status?.model_version || 'Unavailable'}
          </div>
          <span className={`badge mt-2 ${status?.live_eligible ? 'badge-success' : 'badge-medium'}`}>
            {status?.live_eligible ? 'Validated for Live' : 'Not Live Eligible'}
          </span>
        </div>
        <div className="surface-card p-4">
          <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Dataset Provenance</div>
          <div className="text-[19px] font-bold uppercase mt-1" style={{ color: 'var(--brand-peach)' }}>
            {status?.dataset_type || '—'}
          </div>
          <div className="text-[12px] mt-1" style={{ color: 'var(--text-muted)' }}>SHA-256 verified artifacts</div>
        </div>
        <div className="surface-card p-4">
          <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Feature Schema</div>
          <div className="text-[19px] font-bold font-mono mt-1" style={{ color: 'var(--text-primary)' }}>
            v{status?.schema_version || '—'}
          </div>
          <div className="text-[12px] mt-1" style={{ color: 'var(--text-muted)' }}>{status?.n_features || 0} active flow features</div>
        </div>
        <div className="surface-card p-4">
          <div className="text-[12px]" style={{ color: 'var(--text-muted)' }}>Load Time</div>
          <div className="text-[19px] font-bold font-mono mt-1" style={{ color: 'var(--text-primary)' }}>
            {status?.model_load_ms ?? 0} ms
          </div>
          <div className="text-[12px] mt-1" style={{ color: 'var(--text-muted)' }}>Loaded once at startup</div>
        </div>
      </div>

      {/* Visual Detection Pipeline */}
      <div className="surface-card p-5">
        <div className="flex items-center gap-2 mb-4">
          <Cpu size={16} style={{ color: 'var(--brand-coral)' }} />
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            Active Two-Stage Detection Pipeline
          </h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-6 gap-3">
          {pipeline.map((p, i) => (
            <div key={p.step} className="relative flex items-center">
              <div
                className="w-full p-3.5 rounded-xl h-full"
                style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
              >
                <div className="text-[12px] font-semibold mb-1" style={{ color: 'var(--brand-peach)' }}>{p.step}</div>
                <div className="text-[11.5px] leading-snug" style={{ color: 'var(--text-secondary)' }}>{p.desc}</div>
              </div>
              {i < pipeline.length - 1 && (
                <ArrowRight size={14} className="hidden xl:block absolute -right-2.5 z-10" style={{ color: 'var(--brand-coral)' }} />
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Live Drift Monitoring Card */}
      <div className="surface-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Activity size={15} style={{ color: 'var(--brand-coral)' }} /> Live Model Drift Monitoring
          </h3>
          <span className={`badge ${drift?.status === 'WARNING' || drift?.status === 'DRIFT_DETECTED' ? 'badge-medium' : 'badge-success'}`}>
            {drift?.status === 'OK' ? <ShieldCheck size={12} /> : <AlertTriangle size={12} />}
            {drift?.status || 'MONITORING'}
          </span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[13px]">
          <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <div className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>Live Window Flows</div>
            <div className="font-mono font-semibold text-[16px] mt-0.5">{drift?.window_flows ?? 0}</div>
          </div>
          <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <div className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>Max Feature PSI</div>
            <div className="font-mono font-semibold text-[16px] mt-0.5">{drift?.max_psi ?? 0}</div>
          </div>
          <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <div className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>Analyst FP Rate</div>
            <div className="font-mono font-semibold text-[16px] mt-0.5">{((drift?.analyst_false_positive_rate ?? 0) * 100).toFixed(1)}%</div>
          </div>
          <div className="p-3 rounded-lg" style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}>
            <div className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>Auto-Retraining</div>
            <div className="font-semibold text-[14px] mt-1" style={{ color: 'var(--brand-peach)' }}>Disabled (Manual Review)</div>
          </div>
        </div>
        <p className="text-[12px]" style={{ color: 'var(--text-muted)' }}>
          {drift?.retrain_policy || 'Drift alerts notify analysts only; models are never automatically retrained on unverified live traffic.'}
        </p>
      </div>
    </div>
  );
}
