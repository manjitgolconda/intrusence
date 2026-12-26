import { useEffect, useState } from 'react';
import { X, ChevronLeft, ChevronRight, Shield, Network, Radio, AlertTriangle, SearchCode, FileText } from 'lucide-react';
import { useNavigate } from 'react-router-dom';

const STEPS = [
  {
    icon: <Network size={22} />,
    title: '1. Select a network interface',
    body: 'Open Network Monitor → Capture Setup and pick an authorised network adapter (for example, your Wi-Fi or Ethernet interface). Intrusence only observes traffic visible to that interface.',
    route: '/network-monitor/capture',
    cta: 'Go to Capture Setup',
  },
  {
    icon: <Radio size={22} />,
    title: '2. Start authorised monitoring',
    body: 'Choose Live Network Monitoring, PCAP File Analysis, or Demonstration Mode. Nothing starts automatically — you always control when monitoring runs.',
    route: '/network-monitor/capture',
    cta: 'Open Mode Controls',
  },
  {
    icon: <Shield size={22} />,
    title: '3. View live network activity',
    body: 'Inspect privacy-preserving packet metadata and reconstructed bidirectional flows under Network Monitor → Live Traffic and Network Flows.',
    route: '/network-monitor/live-traffic',
    cta: 'Open Live Traffic',
  },
  {
    icon: <AlertTriangle size={22} />,
    title: '4. Review unusual activity',
    body: 'Stage 1 (Isolation Forest) highlights unusual patterns and Stage 2 (Random Forest) classifies known CIC-IDS2017 attack families. Filter records persistently from the Security Center.',
    route: '/security-center/detections',
    cta: 'Open Detections',
  },
  {
    icon: <SearchCode size={22} />,
    title: '5. Investigate an alert or flow',
    body: 'Click any alert or incident to open the investigation drawer with risk breakdowns, measured feature attributions, timelines, and analyst feedback labels.',
    route: '/security-center/alerts',
    cta: 'Open Alerts',
  },
  {
    icon: <FileText size={22} />,
    title: '6. Generate a report',
    body: 'Export PDF, CSV, or JSON security summaries from Analytics & Reports. Generated reports clearly show the active filters and data source used.',
    route: '/analytics-reports/reports',
    cta: 'Open Reports',
  },
];

export default function OnboardingModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: (dismissPermanently?: boolean) => void;
}) {
  const [step, setStep] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    if (!open) return;
    setStep(0);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose(true);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const current = STEPS[step];

  return (
    <div
      className="fixed inset-0 z-[65] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="onboarding-title"
    >
      <div className="absolute inset-0 bg-black/65 backdrop-blur-[2px]" onClick={() => onClose(true)} />
      <div className="relative w-full max-w-lg surface-elevated p-6 fade-in">
        <div className="flex items-start justify-between gap-3 mb-4">
          <span className="badge badge-brand">Quick Start Guide · {step + 1} / {STEPS.length}</span>
          <button
            type="button"
            onClick={() => onClose(true)}
            aria-label="Skip guide"
            className="p-1 rounded hover:bg-[#301B20]"
            style={{ color: 'var(--text-muted)' }}
          >
            <X size={16} />
          </button>
        </div>

        <div className="flex items-start gap-4 mb-5">
          <div
            className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0"
            style={{
              background: 'var(--bg-selected)',
              border: '1px solid var(--brand-wine)',
              color: 'var(--brand-coral)',
            }}
          >
            {current.icon}
          </div>
          <div>
            <h3 id="onboarding-title" className="text-[18px] font-semibold mb-1.5" style={{ color: 'var(--text-primary)' }}>
              {current.title}
            </h3>
            <p className="text-[13px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
              {current.body}
            </p>
          </div>
        </div>

        {/* Progress dots */}
        <div className="flex items-center gap-1.5 mb-5">
          {STEPS.map((s, i) => (
            <button
              key={s.title}
              type="button"
              onClick={() => setStep(i)}
              aria-label={`Go to step ${i + 1}`}
              className="h-1.5 rounded-full transition-all"
              style={{
                width: i === step ? '24px' : '8px',
                background: i === step ? 'var(--brand-coral)' : 'var(--border-default)',
              }}
            />
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-3" style={{ borderTop: '1px solid var(--border-default)' }}>
          <button type="button" onClick={() => onClose(true)} className="btn btn-ghost btn-sm">
            Skip tour
          </button>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                onClose(true);
                navigate(current.route);
              }}
              className="btn btn-ghost btn-sm"
              style={{ color: 'var(--brand-peach)' }}
            >
              {current.cta}
            </button>
            <button
              type="button"
              onClick={() => setStep((s) => Math.max(0, s - 1))}
              disabled={step === 0}
              className="btn btn-ghost btn-sm"
              aria-label="Previous step"
            >
              <ChevronLeft size={14} />
            </button>
            {step < STEPS.length - 1 ? (
              <button
                type="button"
                onClick={() => setStep((s) => s + 1)}
                className="btn btn-primary btn-sm"
              >
                Next <ChevronRight size={14} />
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onClose(true)}
                className="btn btn-coral btn-sm"
              >
                Get started
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
