import { useEffect, useState, type FormEvent } from 'react';
import { Lock, Save } from 'lucide-react';
import { apiFetch } from '../lib/api';
import type { UserProfile } from '../lib/types';

export function SettingsPage({
  user,
  onSettingsUpdated,
}: {
  user: UserProfile;
  onSettingsUpdated: () => void;
}) {
  const [settings, setSettings] = useState({
    organization_name: 'BLUEHOST SCANNER Security Lab',
    alert_polling_seconds: '15',
    auto_alert_threshold: 'MEDIUM',
    max_file_size_mb: '10',
  });
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [pwMsg, setPwMsg] = useState('');
  const [pwErr, setPwErr] = useState('');
  const [saveMsg, setSaveMsg] = useState('');

  useEffect(() => {
    apiFetch<{ settings: Record<string, string> }>('/api/settings')
      .then((res) => {
        setSettings((prev) => ({ ...prev, ...res.settings }));
      })
      .catch(() => {});
  }, []);

  async function saveSettings(e: FormEvent) {
    e.preventDefault();
    setSaveMsg('');
    await apiFetch('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify({ settings }),
    });
    setSaveMsg('Platform configuration saved to SQLite.');
    onSettingsUpdated();
  }

  async function updatePassword(e: FormEvent) {
    e.preventDefault();
    setPwMsg('');
    setPwErr('');
    try {
      await apiFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      setPwMsg('Password updated successfully.');
    } catch (err) {
      setPwErr(err instanceof Error ? err.message : 'Unable to change password.');
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white">Settings</h1>
        <p className="text-sm text-slate-400 mt-1">
          Account credentials, polling preferences, and platform security controls.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <form onSubmit={updatePassword} className="glass-panel rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Lock className="h-4 w-4 text-[#22D3EE]" />
            Account & Password
          </div>
          <div className="text-xs text-slate-400">
            Signed in as <strong className="text-white">{user.full_name}</strong> ({user.email}) · Role: <span className="uppercase text-[#22D3EE]">{user.role}</span>
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1.5" htmlFor="cur-pw">Current Password</label>
            <input
              id="cur-pw"
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3.5 py-2 text-sm text-white focus:outline-none focus:border-[#22D3EE]"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1.5" htmlFor="new-pw">New Password (8+ characters)</label>
            <input
              id="new-pw"
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3.5 py-2 text-sm text-white focus:outline-none focus:border-[#22D3EE]"
            />
          </div>
          {pwErr && <div className="text-xs text-red-300">{pwErr}</div>}
          {pwMsg && <div className="text-xs text-emerald-400">{pwMsg}</div>}
          <button
            type="submit"
            className="px-5 py-2 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] text-xs font-semibold text-white"
          >
            Update Password
          </button>
        </form>

        <form onSubmit={saveSettings} className="glass-panel rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Save className="h-4 w-4 text-[#22D3EE]" />
            Platform Configuration {user.role !== 'admin' && <span className="text-xs font-normal text-slate-400">(Read-only for analysts)</span>}
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1.5" htmlFor="org-name">Organization Name (PDF Header)</label>
            <input
              id="org-name"
              type="text"
              disabled={user.role !== 'admin'}
              value={settings.organization_name}
              onChange={(e) => setSettings((s) => ({ ...s, organization_name: e.target.value }))}
              className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3.5 py-2 text-sm text-white disabled:opacity-60 focus:outline-none focus:border-[#22D3EE]"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-slate-300 mb-1.5" htmlFor="poll-sec">Alert Polling Interval (sec)</label>
              <select
                id="poll-sec"
                disabled={user.role !== 'admin'}
                value={settings.alert_polling_seconds}
                onChange={(e) => setSettings((s) => ({ ...s, alert_polling_seconds: e.target.value }))}
                className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3 py-2 text-sm text-white disabled:opacity-60 focus:outline-none focus:border-[#22D3EE]"
              >
                <option value="10">10 seconds</option>
                <option value="15">15 seconds</option>
                <option value="30">30 seconds</option>
                <option value="60">60 seconds</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1.5" htmlFor="alert-thresh">Auto-Alert Severity Threshold</label>
              <select
                id="alert-thresh"
                disabled={user.role !== 'admin'}
                value={settings.auto_alert_threshold}
                onChange={(e) => setSettings((s) => ({ ...s, auto_alert_threshold: e.target.value }))}
                className="w-full rounded-lg bg-[#060D1F] border border-[#1E3156] px-3 py-2 text-sm text-white disabled:opacity-60 focus:outline-none focus:border-[#22D3EE]"
              >
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </div>
          </div>
          {saveMsg && <div className="text-xs text-emerald-400">{saveMsg}</div>}
          {user.role === 'admin' && (
            <button
              type="submit"
              className="px-5 py-2 rounded-lg bg-[#2563EB] hover:bg-[#3B82F6] text-xs font-semibold text-white"
            >
              Save Configuration
            </button>
          )}
        </form>
      </div>

      <div className="glass-panel rounded-xl p-6 space-y-2.5 text-xs text-slate-300 leading-relaxed">
        <h2 className="font-display text-sm font-semibold text-white">Security Architecture Summary</h2>
        <p>
          • <strong className="text-white">Safe Static Analysis:</strong> URLs are parsed strictly as text and are never visited or fetched. Uploaded files are inspected in memory (10 MB cap) and never executed.
        </p>
        <p>
          • <strong className="text-white">Database & Query Safety:</strong> SQLite persistence uses parameterized prepared statements across normalized tables with foreign keys enabled.
        </p>
        <p>
          • <strong className="text-white">Authentication & Sessions:</strong> Passwords are stored with per-user salted scrypt hashes. Session tokens are hashed in SQLite and kept in React memory only.
        </p>
      </div>
    </div>
  );
}
