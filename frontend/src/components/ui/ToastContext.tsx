import { createContext, useCallback, useContext, useState } from 'react';
import { CheckCircle2, AlertCircle, Info, X } from 'lucide-react';

type ToastVariant = 'success' | 'error' | 'info' | 'warning';

interface ToastItem {
  id: number;
  message: string;
  variant: ToastVariant;
}

interface ToastContextValue {
  notify: (message: string, variant?: ToastVariant) => void;
}

const ToastContext = createContext<ToastContextValue>({ notify: () => {} });

let nextToastId = 1;

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback((message: string, variant: ToastVariant = 'info') => {
    const id = nextToastId++;
    setToasts((prev) => [...prev.slice(-3), { id, message, variant }]);
    window.setTimeout(() => dismiss(id), 4000);
  }, [dismiss]);

  const iconFor = (v: ToastVariant) => {
    if (v === 'success') return <CheckCircle2 size={15} style={{ color: 'var(--success)' }} />;
    if (v === 'error') return <AlertCircle size={15} style={{ color: 'var(--danger)' }} />;
    if (v === 'warning') return <AlertCircle size={15} style={{ color: 'var(--warning)' }} />;
    return <Info size={15} style={{ color: 'var(--information)' }} />;
  };

  return (
    <ToastContext.Provider value={{ notify }}>
      {children}
      <div
        className="fixed bottom-4 right-4 z-[70] flex flex-col gap-2 max-w-sm w-full pointer-events-none px-2"
        aria-live="polite"
      >
        {toasts.map((t) => (
          <div
            key={t.id}
            className="pointer-events-auto surface-elevated px-3.5 py-2.5 flex items-center gap-2.5 text-[13px] slide-in-right"
            style={{ borderColor: t.variant === 'error' ? 'rgba(255,98,107,0.45)' : 'var(--border-hover)' }}
          >
            {iconFor(t.variant)}
            <span className="flex-1 min-w-0" style={{ color: 'var(--text-primary)' }}>{t.message}</span>
            <button
              type="button"
              onClick={() => dismiss(t.id)}
              aria-label="Dismiss notification"
              className="p-0.5 rounded hover:bg-[#301B20]"
              style={{ color: 'var(--text-muted)' }}
            >
              <X size={13} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
