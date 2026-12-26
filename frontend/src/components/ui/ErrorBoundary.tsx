import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';

interface State {
  hasError: boolean;
  message: string;
}

export default class ErrorBoundary extends React.Component<
  { children: React.ReactNode; fallbackTitle?: string },
  State
> {
  constructor(props: { children: React.ReactNode; fallbackTitle?: string }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error?.message || 'An unexpected rendering error occurred.' };
  }

  componentDidCatch(error: Error) {
    // Keep visible in console for debugging
    console.error('[Intrusence ErrorBoundary]', error);
  }

  render() {
    if (!this.state.hasError) return this.props.children;
    return (
      <div className="p-8 flex items-center justify-center min-h-[320px]">
        <div className="surface-card p-6 max-w-md w-full text-center space-y-3">
          <div
            className="w-11 h-11 rounded-xl mx-auto flex items-center justify-center"
            style={{ background: 'rgba(255,98,107,0.14)', color: 'var(--danger)' }}
          >
            <AlertCircle size={22} />
          </div>
          <h3 className="text-[16px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            {this.props.fallbackTitle || 'Something went wrong in this view'}
          </h3>
          <p className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
            {this.state.message}
          </p>
          <button
            type="button"
            className="btn btn-primary btn-sm mx-auto"
            onClick={() => this.setState({ hasError: false, message: '' })}
          >
            <RefreshCw size={13} /> Reload View
          </button>
        </div>
      </div>
    );
  }
}
