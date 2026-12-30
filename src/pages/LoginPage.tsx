import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Eye, EyeOff, Loader2, Lock, ShieldCheck } from 'lucide-react';
import { BackgroundVideo } from '../components/BackgroundVideo';
import { BrandLogo } from '../components/BrandLogo';
import { apiFetch, setAuthToken } from '../lib/api';
import { googleSignOut, initGoogleAuthListener, signInWithGoogle } from '../lib/googleAuth';
import type { UserProfile } from '../lib/types';

function GoogleGlyph() {
  return (
    <svg
      version="1.1"
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 48 48"
      className="h-[18px] w-[18px] shrink-0 block"
      aria-hidden="true"
    >
      <path
        fill="#EA4335"
        d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
      />
      <path
        fill="#4285F4"
        d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
      />
      <path
        fill="#FBBC05"
        d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
      />
      <path
        fill="#34A853"
        d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
      />
      <path fill="none" d="M0 0h48v48H0z" />
    </svg>
  );
}

export function LoginPage({ onAuthenticated }: { onAuthenticated: (user: UserProfile) => void }) {
  const [mode, setMode] = useState<'login' | 'register' | 'setup'>('login');
  const [needsSetup, setNeedsSetup] = useState(false);
  const [googleAuthConfigured, setGoogleAuthConfigured] = useState(true);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [checkingAutoGoogle, setCheckingAutoGoogle] = useState(true);
  const [googleSigningIn, setGoogleSigningIn] = useState(false);
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const autoAttemptedRef = useRef(false);
  const onAuthRef = useRef(onAuthenticated);
  onAuthRef.current = onAuthenticated;

  useEffect(() => {
    let active = true;
    apiFetch<{ needsSetup: boolean; envAdminConfigured: boolean; googleAuthConfigured?: boolean }>(
      '/api/auth/status',
    )
      .then((res) => {
        if (!active) return;
        setNeedsSetup(res.needsSetup);
        setGoogleAuthConfigured(res.googleAuthConfigured !== false);
        if (res.needsSetup) {
          setMode('setup');
        }
      })
      .catch(() => {
        // Fallback to standard login
      })
      .finally(() => {
        if (active) setLoadingStatus(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    const unsubscribe = initGoogleAuthListener(
      async (idToken) => {
        if (!active || autoAttemptedRef.current) return;
        autoAttemptedRef.current = true;
        setCheckingAutoGoogle(true);
        setError('');
        try {
          const data = await apiFetch<{ token: string; user: UserProfile }>('/api/auth/google', {
            method: 'POST',
            body: JSON.stringify({ idToken }),
          });
          if (!active) return;
          setAuthToken(data.token);
          onAuthRef.current(data.user);
        } catch (err) {
          await googleSignOut();
          if (!active) return;
          setError(err instanceof Error ? err.message : 'Automatic Google sign-in failed.');
          setCheckingAutoGoogle(false);
        }
      },
      () => {
        if (active) {
          setCheckingAutoGoogle(false);
        }
      },
    );

    return () => {
      active = false;
      unsubscribe();
    };
  }, []);

  async function handleGoogleLogin() {
    setError('');
    setGoogleSigningIn(true);
    try {
      const { idToken } = await signInWithGoogle();
      const data = await apiFetch<{ token: string; user: UserProfile }>('/api/auth/google', {
        method: 'POST',
        body: JSON.stringify({ idToken }),
      });
      setAuthToken(data.token);
      onAuthenticated(data.user);
    } catch (err) {
      const code = (err as { code?: string })?.code || '';
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        setError('Google sign-in was cancelled. Click the button again to continue.');
      } else if (code === 'auth/popup-blocked') {
        setError('Pop-up was blocked by the browser. Please allow pop-ups and try again.');
      } else {
        setError(err instanceof Error ? err.message : 'Google sign-in failed. Please try again.');
      }
      await googleSignOut();
    } finally {
      setGoogleSigningIn(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const endpoint =
        mode === 'setup' ? '/api/auth/setup' : mode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const body = mode === 'login' ? { email, password } : { fullName, email, password };
      const data = await apiFetch<{ token: string; user: UserProfile }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setAuthToken(data.token);
      onAuthenticated(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative min-h-screen w-full bg-[#060D1F] flex flex-col lg:flex-row items-stretch">
      <BackgroundVideo overlayClass="bg-gradient-to-br from-[#060D1F]/42 via-[#060D1F]/32 to-[#060D1F]/62" />

      {/* Left Visual Hero Panel */}
      <div className="relative z-10 lg:w-[54%] xl:w-[58%] min-h-[260px] lg:min-h-screen flex flex-col justify-between p-8 lg:p-12 border-b lg:border-b-0 lg:border-r border-white/10">
        <BrandLogo size={38} />
        <div className="max-w-xl">
          <h1 className="font-display text-3xl xl:text-4xl font-bold text-white tracking-tight leading-tight intro-title-glow">
            AI-Powered Multi-Layer Cyber Threat Detection
          </h1>
          <p className="mt-3 text-sm lg:text-[15px] text-sky-50/92 leading-relaxed intro-copy-glow">
            Unified security analysis for phishing URLs, malicious emails, suspicious files, and network traffic anomalies — backed by explainable risk scoring, SQLite audit persistence, and executive PDF reports.
          </p>
          <div className="mt-5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-medium text-sky-100/95 intro-meta-glow">
            <span>Random Forest URL Engine</span>
            <span aria-hidden="true" className="text-cyan-300">·</span>
            <span>TF-IDF Email Classifier</span>
            <span aria-hidden="true" className="text-cyan-300">·</span>
            <span>Isolation Forest Network Analyzer</span>
          </div>
        </div>
      </div>

      {/* Right Authentication Form Panel */}
      <div className="relative z-10 flex-1 flex items-center justify-center p-6 sm:p-10 lg:p-14">
        <div className="w-full max-w-[420px]">
          <div className="ios-glass-card rounded-[28px] p-8 sm:p-9">
            <div className="mb-6">
              <div className="flex items-center gap-2 text-xs font-medium text-sky-200 mb-2">
                {mode === 'setup' ? <ShieldCheck className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
                <span>
                  {mode === 'setup'
                    ? 'First-Run Administrator Setup'
                    : mode === 'register'
                    ? 'Analyst Registration'
                    : 'Protected Security Console'}
                </span>
              </div>
              <h2 className="font-display text-[26px] font-bold tracking-tight text-white">
                {mode === 'setup'
                  ? 'Create Admin Account'
                  : mode === 'register'
                  ? 'Register Analyst Access'
                  : 'Sign In to Dashboard'}
              </h2>
              <p className="mt-1.5 text-sm text-white/75 leading-relaxed">
                {mode === 'setup'
                  ? 'No administrator account exists yet. Set your credentials below to lock initial setup.'
                  : mode === 'register'
                  ? 'Create a standard analyst account or continue instantly with your Google account.'
                  : 'Continue automatically with your Google account or authenticate with your analyst credentials.'}
              </p>
            </div>

            {checkingAutoGoogle && !needsSetup && (
              <div className="mb-5 flex items-center gap-2.5 rounded-[14px] bg-sky-500/16 border border-sky-300/30 backdrop-blur-md px-3.5 py-2.5 text-xs text-sky-100">
                <Loader2 className="h-4 w-4 animate-spin shrink-0 text-sky-200" />
                <span>Checking your Google session for automatic sign-in...</span>
              </div>
            )}

            {!loadingStatus && !needsSetup && googleAuthConfigured && (
              <>
                <button
                  type="button"
                  onClick={handleGoogleLogin}
                  disabled={googleSigningIn || submitting || checkingAutoGoogle}
                  className="glass-option glass-btn w-full flex items-center justify-center gap-3 rounded-[14px] bg-gradient-to-b from-white/18 via-white/10 to-white/6 hover:from-white/24 hover:via-white/15 hover:to-white/10 text-white font-medium text-sm py-2.5 px-4 border border-white/28 shadow-[0_10px_28px_rgba(2,8,24,0.34),inset_0_1px_0_rgba(255,255,255,0.42),inset_0_-1px_0_rgba(255,255,255,0.08)] backdrop-blur-xl disabled:opacity-60 transition-all"
                >
                  {googleSigningIn ? (
                    <Loader2 className="h-[18px] w-[18px] animate-spin text-sky-200 relative z-10" />
                  ) : (
                    <span className="relative z-10 flex items-center justify-center h-6 w-6 rounded-full bg-white/90 shadow-[inset_0_1px_0_rgba(255,255,255,1),0_2px_6px_rgba(2,8,24,0.22)]">
                      <GoogleGlyph />
                    </span>
                  )}
                  <span className="relative z-10">
                    {googleSigningIn ? 'Signing in with Google...' : 'Sign in with Google'}
                  </span>
                </button>

                <div className="relative my-5 flex items-center">
                  <div className="flex-1 border-t border-white/15" />
                  <span className="px-3 text-[11px] uppercase tracking-wider text-white/55">or</span>
                  <div className="flex-1 border-t border-white/15" />
                </div>
              </>
            )}

            {!loadingStatus && !needsSetup && (
              <div className="ios-glass-segment flex items-center gap-1 p-1 mb-5 rounded-[14px]">
                <button
                  type="button"
                  onClick={() => {
                    setMode('login');
                    setError('');
                  }}
                  className={`flex-1 py-2 text-xs font-semibold rounded-[10px] transition-all whitespace-nowrap ${
                    mode === 'login'
                      ? 'bg-white/22 text-white shadow-[0_2px_10px_rgba(0,0,0,0.2),inset_0_1px_0_rgba(255,255,255,0.35)]'
                      : 'text-white/70 hover:text-white'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('register');
                    setError('');
                  }}
                  className={`flex-1 py-2 text-xs font-semibold rounded-[10px] transition-all whitespace-nowrap ${
                    mode === 'register'
                      ? 'bg-white/22 text-white shadow-[0_2px_10px_rgba(0,0,0,0.2),inset_0_1px_0_rgba(255,255,255,0.35)]'
                      : 'text-white/70 hover:text-white'
                  }`}
                >
                  Create Analyst Account
                </button>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {(mode === 'setup' || mode === 'register') && (
                <div>
                  <label className="block text-xs font-medium text-white/85 mb-1.5" htmlFor="bhs-name">
                    Full Name
                  </label>
                  <input
                    id="bhs-name"
                    type="text"
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="ios-glass-input w-full rounded-[14px] px-4 py-2.5 text-sm text-white placeholder-white/45 focus:outline-none"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-white/85 mb-1.5" htmlFor="bhs-email">
                  Analyst Email
                </label>
                <input
                  id="bhs-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@bluehostscanner.local"
                  autoComplete="username"
                  className="ios-glass-input w-full rounded-[14px] px-4 py-2.5 text-sm text-white placeholder-white/45 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-white/85 mb-1.5" htmlFor="bhs-password">
                  Password
                </label>
                <div className="relative">
                  <input
                    id="bhs-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={mode === 'login' ? 1 : 8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === 'login' ? 'Enter password' : 'Minimum 8 characters'}
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                    className="ios-glass-input w-full rounded-[14px] px-4 py-2.5 pr-11 text-sm text-white placeholder-white/45 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 p-1 text-white/65 hover:text-white transition-colors"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {error && (
                <div className="rounded-[12px] bg-red-500/20 border border-red-300/35 backdrop-blur-md px-3.5 py-2.5 text-xs text-red-100">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting || loadingStatus || googleSigningIn}
                className="glass-option w-full rounded-[14px] bg-gradient-to-b from-[#3B82F6]/90 to-[#2563EB]/90 hover:from-[#60A5FA]/95 hover:to-[#3B82F6]/95 border border-white/25 shadow-[0_10px_28px_rgba(37,99,235,0.42),inset_0_1px_0_rgba(255,255,255,0.40)] disabled:opacity-60 text-white font-semibold text-sm py-3 px-4 transition-all"
              >
                {submitting
                  ? 'Authenticating...'
                  : mode === 'setup'
                  ? 'Create Admin & Enter Console'
                  : mode === 'register'
                  ? 'Register & Continue'
                  : 'Sign In'}
              </button>
            </form>

            <p className="mt-5 text-[11px] text-white/60 leading-relaxed text-center">
              Google sessions are verified server-side. Passwords use salted scrypt hashing and app tokens stay strictly in memory.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
