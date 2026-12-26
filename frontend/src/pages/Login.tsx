import { useState, FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Eye, EyeOff, Lock, User, AlertCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import DeveloperWatermark from '../components/ui/DeveloperWatermark';
import { LOGO_SRC } from '../config/branding';

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await login(username, password);
      navigate('/dashboard');
    } catch (err: any) {
      const msg =
        err.response?.data?.detail?.error?.message ||
        err.response?.data?.detail ||
        'Authentication failed. Check your credentials.';
      setError(typeof msg === 'string' ? msg : JSON.stringify(msg));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="min-h-screen flex items-center justify-center p-6 relative overflow-hidden"
      style={{
        background:
          'radial-gradient(ellipse at 18% 45%, rgba(165,46,54,0.18) 0%, transparent 55%), radial-gradient(ellipse at 82% 20%, rgba(255,128,106,0.09) 0%, transparent 50%), var(--bg-app)',
      }}
    >
      <div
        className="absolute inset-0 opacity-[0.07] pointer-events-none"
        style={{
          backgroundImage:
            'linear-gradient(rgba(255,178,157,0.4) 1px, transparent 1px), linear-gradient(90deg, rgba(255,178,157,0.4) 1px, transparent 1px)',
          backgroundSize: '56px 56px',
        }}
      />

      <div className="relative z-10 w-full max-w-md">
        <div className="text-center mb-8">
          <img
            src={LOGO_SRC}
            alt="Intrusence"
            className="w-32 h-32 mx-auto object-contain mb-3 drop-shadow-[0_6px_18px_rgba(226,84,84,0.28)]"
          />
          <h1 className="text-3xl font-bold text-gradient mb-1.5">Intrusence</h1>
          <p className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
            Intelligent Network Security Monitoring &amp; Intrusion Detection
          </p>
          <div className="flex items-center justify-center gap-2 mt-3">
            <span className="status-dot" style={{ backgroundColor: 'var(--success)' }} />
            <span className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
              Platform Ready · CIC-IDS2017 Models
            </span>
          </div>
        </div>

        <div className="surface-card p-7">
          <div className="flex items-center gap-2 mb-5">
            <Lock size={15} style={{ color: 'var(--brand-coral)' }} />
            <h2 className="text-[12px] font-semibold uppercase tracking-widest" style={{ color: 'var(--text-secondary)' }}>
              Analyst Sign In
            </h2>
          </div>

          {error && (
            <div
              className="flex items-start gap-2.5 p-3.5 rounded-xl mb-5 text-[13px]"
              style={{
                background: 'rgba(255,98,107,0.1)',
                border: '1px solid rgba(255,98,107,0.35)',
                color: '#FF858C',
              }}
            >
              <AlertCircle size={15} className="mt-0.5 flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="username" className="block text-[12px] font-medium mb-1.5" style={{ color: 'var(--text-secondary)' }}>
                Username
              </label>
              <div className="relative">
                <User size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-muted)' }} />
                <input
                  id="username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="form-input form-input-with-icon"
                  placeholder="Enter username"
                  autoComplete="username"
                  required
                />
              </div>
            </div>

            <div>
              <label htmlFor="password" className="block text-[12px] font-medium mb-1.5" style={{ color: 'var(--text-secondary)' }}>
                Password
              </label>
              <div className="relative">
                <Lock size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-muted)' }} />
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="form-input form-input-with-icon pr-10"
                  placeholder="Enter password"
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 hover:text-[#FFF4F1]"
                  style={{ color: 'var(--text-muted)' }}
                >
                  {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>

            <button
              id="login-submit"
              type="submit"
              disabled={loading || !username || !password}
              className="btn btn-primary w-full mt-2 font-semibold"
              style={{ height: '42px' }}
            >
              {loading ? 'Signing in…' : (
                <>
                  <Shield size={15} />
                  Sign In to Dashboard
                </>
              )}
            </button>
          </form>

          <div className="mt-6 pt-4 text-center text-[12px]" style={{ borderTop: '1px solid var(--border-default)', color: 'var(--text-muted)' }}>
            <p className="mb-2.5">Secured with JWT authentication · 5 attempts / 60s limit</p>
            <div
              className="inline-block px-3.5 py-2.5 rounded-lg font-mono text-[11.5px] text-left space-y-1"
              style={{ background: 'var(--bg-input)', border: '1px solid var(--border-default)' }}
            >
              <div className="font-sans text-[11px] mb-1" style={{ color: 'var(--text-muted)' }}>
                Local Lab Credentials:
              </div>
              <div>
                <span style={{ color: 'var(--brand-coral)' }}>admin</span> / <span style={{ color: 'var(--text-primary)' }}>AdminPassword123!</span>
              </div>
              <div>
                <span style={{ color: 'var(--brand-peach)' }}>analyst</span> / <span style={{ color: 'var(--text-primary)' }}>AnalystPassword123!</span>
              </div>
            </div>
          </div>
        </div>

        <DeveloperWatermark variant="login" />
      </div>
    </div>
  );
}
