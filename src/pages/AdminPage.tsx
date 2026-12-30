import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserPlus,
  Users,
  UserX,
  X,
} from 'lucide-react';
import { formatShortDate } from '../components/SeverityText';
import { apiFetch, downloadProtectedFile } from '../lib/api';
import type { AdminUserRow, UserProfile } from '../lib/types';

interface UserSummary {
  total: number;
  active: number;
  inactive: number;
  admins: number;
}

export function AdminPage({ currentUser }: { currentUser: UserProfile }) {
  const [users, setUsers] = useState<AdminUserRow[]>([]);
  const [summary, setSummary] = useState<UserSummary>({ total: 0, active: 0, inactive: 0, admins: 0 });
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'inactive'>('all');
  const [roleFilter, setRoleFilter] = useState<'all' | 'admin' | 'analyst'>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Create user form
  const [newName, setNewName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<'analyst' | 'admin'>('analyst');

  // Password reset modal state
  const [resetTarget, setResetTarget] = useState<AdminUserRow | null>(null);
  const [resetMode, setResetMode] = useState<'generate' | 'custom'>('generate');
  const [customResetPassword, setCustomResetPassword] = useState('');
  const [resetting, setResetting] = useState(false);
  const [generatedTempPassword, setGeneratedTempPassword] = useState<string | null>(null);
  const [copiedTemp, setCopiedTemp] = useState(false);

  // Delete confirmation modal
  const [deleteTarget, setDeleteTarget] = useState<AdminUserRow | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (search.trim()) qs.set('q', search.trim());
      if (statusFilter !== 'all') qs.set('status', statusFilter);
      if (roleFilter !== 'all') qs.set('role', roleFilter);
      const res = await apiFetch<{ users: AdminUserRow[]; summary: UserSummary }>(`/api/admin/users?${qs.toString()}`);
      setUsers(res.users);
      if (res.summary) setSummary(res.summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load users.');
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter, roleFilter]);

  useEffect(() => {
    if (currentUser.role === 'admin') {
      loadUsers();
    }
  }, [currentUser.role, loadUsers]);

  if (currentUser.role !== 'admin') {
    return (
      <div className="glass-panel rounded-[22px] p-10 text-center space-y-2">
        <ShieldCheck className="h-8 w-8 text-sky-200 mx-auto mb-2" />
        <h1 className="font-display text-xl font-bold text-white">Administrator Access Required</h1>
        <p className="text-sm text-white/70">
          Your account has the standard analyst role. User management, password resets, bulk exports, and model retraining are restricted to administrators.
        </p>
      </div>
    );
  }

  async function createUser(e: FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      await apiFetch('/api/admin/users', {
        method: 'POST',
        body: JSON.stringify({ fullName: newName, email: newEmail, password: newPassword, role: newRole }),
      });
      setNewName('');
      setNewEmail('');
      setNewPassword('');
      setNotice('User account created with salted scrypt password hashing.');
      loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create user.');
    }
  }

  async function toggleRole(u: AdminUserRow) {
    setError('');
    setNotice('');
    const nextRole = u.role === 'admin' ? 'analyst' : 'admin';
    try {
      await apiFetch(`/api/admin/users/${u.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ role: nextRole }),
      });
      setNotice(`Updated ${u.full_name} to ${nextRole} role.`);
      loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update role.');
    }
  }

  async function setUserActive(u: AdminUserRow, active: 0 | 1) {
    setError('');
    setNotice('');
    try {
      await apiFetch(`/api/admin/users/${u.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_active: active }),
      });
      setNotice(active === 1 ? `Activated account for ${u.full_name}.` : `Deactivated account and revoked sessions for ${u.full_name}.`);
      loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update status.');
    }
  }

  async function confirmDeleteUser() {
    if (!deleteTarget) return;
    setDeleting(true);
    setError('');
    setNotice('');
    try {
      await apiFetch(`/api/admin/users/${deleteTarget.id}`, { method: 'DELETE' });
      setNotice(`Deleted user #${deleteTarget.id} (${deleteTarget.email}).`);
      setDeleteTarget(null);
      loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete user.');
    } finally {
      setDeleting(false);
    }
  }

  function openResetModal(u: AdminUserRow) {
    setResetTarget(u);
    setResetMode('generate');
    setCustomResetPassword('');
    setGeneratedTempPassword(null);
    setCopiedTemp(false);
    setError('');
  }

  async function handlePasswordReset(e: FormEvent) {
    e.preventDefault();
    if (!resetTarget) return;
    setResetting(true);
    setError('');
    try {
      const res = await apiFetch<{ ok: boolean; temporaryPassword: string | null }>(
        `/api/admin/users/${resetTarget.id}/reset-password`,
        {
          method: 'POST',
          body: JSON.stringify(
            resetMode === 'custom'
              ? { mode: 'custom', newPassword: customResetPassword }
              : { mode: 'generate' }
          ),
        }
      );
      if (resetMode === 'generate' && res.temporaryPassword) {
        setGeneratedTempPassword(res.temporaryPassword);
      } else {
        setNotice(`Password securely reset for ${resetTarget.email}. Active sessions were revoked.`);
        setResetTarget(null);
      }
      setCustomResetPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Password reset failed.');
    } finally {
      setResetting(false);
    }
  }

  function copyTempPassword() {
    if (!generatedTempPassword) return;
    navigator.clipboard?.writeText(generatedTempPassword).catch(() => {});
    setCopiedTemp(true);
    setTimeout(() => setCopiedTemp(false), 1800);
  }

  async function retrainModels() {
    setNotice('');
    try {
      await apiFetch('/api/models/retrain', { method: 'POST' });
      setNotice('All demonstration ML models retrained successfully.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Model retraining failed.');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">User Management</h1>
          <p className="text-sm text-white/70 mt-1">
            Administrator console for registered accounts, status control, and secure temporary password resets.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => downloadProtectedFile('/api/admin/export?format=csv', 'bluehost_scanner_records.csv')}
            className="glass-option glass-btn inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[12px] text-xs text-white whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5 text-sky-200" />
            Export CSV
          </button>
          <button
            onClick={() => downloadProtectedFile('/api/admin/export?format=json', 'bluehost_scanner_records.json')}
            className="glass-option glass-btn inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[12px] text-xs text-white whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5 text-sky-200" />
            Export JSON
          </button>
          <button
            onClick={retrainModels}
            className="glass-option glass-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[12px] text-xs font-semibold text-white whitespace-nowrap"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retrain Models
          </button>
        </div>
      </div>

      {/* Summary KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-panel rounded-[20px] p-4">
          <div className="flex items-center justify-between text-xs text-white/70">
            <span>Total Users</span>
            <Users className="h-4 w-4 text-sky-200" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-white tabular-nums">{summary.total}</div>
        </div>
        <div className="glass-panel rounded-[20px] p-4">
          <div className="flex items-center justify-between text-xs text-white/70">
            <span>Active Accounts</span>
            <UserCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-emerald-300 tabular-nums">{summary.active}</div>
        </div>
        <div className="glass-panel rounded-[20px] p-4">
          <div className="flex items-center justify-between text-xs text-white/70">
            <span>Deactivated</span>
            <UserX className="h-4 w-4 text-red-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-red-300 tabular-nums">{summary.inactive}</div>
        </div>
        <div className="glass-panel rounded-[20px] p-4">
          <div className="flex items-center justify-between text-xs text-white/70">
            <span>Administrators</span>
            <ShieldCheck className="h-4 w-4 text-blue-300" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold text-white tabular-nums">{summary.admins}</div>
        </div>
      </div>

      {error && (
        <div className="rounded-[12px] bg-red-500/20 border border-red-300/35 backdrop-blur-md px-4 py-2.5 text-xs text-red-100">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-[12px] bg-sky-500/15 border border-sky-300/35 backdrop-blur-md px-4 py-2.5 text-xs text-sky-100">
          {notice}
        </div>
      )}

      {/* Add User Card */}
      <form onSubmit={createUser} className="glass-panel rounded-[22px] p-6 space-y-4">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <UserPlus className="h-4 w-4 text-sky-200" />
            Create Platform Account
          </div>
          <span className="text-[11px] text-white/60">Passwords are stored exclusively as salted scrypt hashes</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            required
            placeholder="Full Name"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            className="ios-glass-input rounded-[12px] px-3.5 py-2 text-xs text-white placeholder-white/45 focus:outline-none"
          />
          <input
            type="email"
            required
            placeholder="Analyst Email"
            value={newEmail}
            onChange={(e) => setNewEmail(e.target.value)}
            className="ios-glass-input rounded-[12px] px-3.5 py-2 text-xs text-white placeholder-white/45 focus:outline-none"
          />
          <input
            type="password"
            required
            minLength={8}
            placeholder="Initial Password (8+ chars)"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="ios-glass-input rounded-[12px] px-3.5 py-2 text-xs text-white placeholder-white/45 focus:outline-none"
          />
          <div className="flex gap-2">
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as 'analyst' | 'admin')}
              aria-label="Account role"
              className="ios-glass-input flex-1 rounded-[12px] px-3 py-2 text-xs text-white focus:outline-none"
            >
              <option value="analyst" className="bg-[#0B152B] text-white">Analyst</option>
              <option value="admin" className="bg-[#0B152B] text-white">Admin</option>
            </select>
            <button
              type="submit"
              className="glass-option glass-btn-primary px-4 py-2 rounded-[12px] text-xs font-semibold text-white whitespace-nowrap"
            >
              Add User
            </button>
          </div>
        </div>
      </form>

      {/* Search, Filter & Users Table */}
      <div className="glass-panel rounded-[22px] overflow-hidden">
        <div className="p-4 border-b border-white/12 flex flex-col lg:flex-row gap-3 lg:items-center justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-white/50" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by user ID, full name, or email..."
              className="ios-glass-input w-full rounded-[12px] pl-10 pr-3 py-2 text-xs text-white placeholder-white/45 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="ios-glass-segment flex items-center gap-1 p-1 rounded-[12px]">
              {(['all', 'active', 'inactive'] as const).map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setStatusFilter(s)}
                  className={`glass-option px-3 py-1 text-[11px] font-medium rounded-[8px] whitespace-nowrap ${
                    statusFilter === s
                      ? 'bg-white/22 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.35)]'
                      : 'text-white/65 hover:text-white'
                  }`}
                >
                  {s === 'all' ? 'All Status' : s === 'active' ? 'Active' : 'Deactivated'}
                </button>
              ))}
            </div>

            <select
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value as 'all' | 'admin' | 'analyst')}
              aria-label="Filter by role"
              className="ios-glass-input rounded-[12px] px-3 py-2 text-xs text-white focus:outline-none"
            >
              <option value="all" className="bg-[#0B152B] text-white">All Roles</option>
              <option value="admin" className="bg-[#0B152B] text-white">Administrators</option>
              <option value="analyst" className="bg-[#0B152B] text-white">Analysts</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-white/6 text-white/70 border-b border-white/12">
              <tr>
                <th className="py-3 px-4 font-medium">ID</th>
                <th className="py-3 px-4 font-medium">Full Name</th>
                <th className="py-3 px-4 font-medium">Email Address</th>
                <th className="py-3 px-4 font-medium">Role</th>
                <th className="py-3 px-4 font-medium">Registered</th>
                <th className="py-3 px-4 font-medium">Account Status</th>
                <th className="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/10">
              {loading && users.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-white/60">Loading registered users...</td>
                </tr>
              ) : users.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-white/60">No users match your search or filters.</td>
                </tr>
              ) : (
                users.map((u) => {
                  const isSelf = u.id === currentUser.id;
                  return (
                    <tr key={u.id} className="hover:bg-white/6 transition-colors">
                      <td className="py-3 px-4 font-mono text-sky-200 tabular-nums whitespace-nowrap">#{u.id}</td>
                      <td className="py-3 px-4 text-white font-medium whitespace-nowrap">
                        {u.full_name}
                        {isSelf && <span className="ml-2 text-[11px] text-sky-200/80">(You)</span>}
                      </td>
                      <td className="py-3 px-4 font-mono text-white/80 whitespace-nowrap">{u.email}</td>
                      <td className="py-3 px-4 uppercase text-[11px] font-medium text-sky-200 whitespace-nowrap">{u.role}</td>
                      <td className="py-3 px-4 font-mono text-white/65 tabular-nums whitespace-nowrap">
                        {formatShortDate(u.created_at)}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {u.is_active === 1 ? (
                          <span className="inline-flex items-center gap-1.5 text-emerald-300 font-medium">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            Active
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-red-300 font-medium">
                            <UserX className="h-3.5 w-3.5" />
                            Deactivated
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => openResetModal(u)}
                            className="glass-option glass-btn inline-flex items-center gap-1 px-2.5 py-1.5 rounded-[9px] text-[11px] text-white"
                            title="Reset password"
                          >
                            <KeyRound className="h-3.5 w-3.5 text-sky-200" />
                            Reset Password
                          </button>
                          <button
                            onClick={() => toggleRole(u)}
                            className="glass-option glass-btn px-2.5 py-1.5 rounded-[9px] text-[11px] text-white/85"
                          >
                            {u.role === 'admin' ? 'Make Analyst' : 'Make Admin'}
                          </button>
                          {!isSelf && (
                            <>
                              {u.is_active === 1 ? (
                                <button
                                  onClick={() => setUserActive(u, 0)}
                                  className="glass-option glass-btn px-2.5 py-1.5 rounded-[9px] text-[11px] text-amber-200 hover:border-amber-300/60"
                                >
                                  Deactivate
                                </button>
                              ) : (
                                <button
                                  onClick={() => setUserActive(u, 1)}
                                  className="glass-option glass-btn px-2.5 py-1.5 rounded-[9px] text-[11px] text-emerald-200 hover:border-emerald-300/60"
                                >
                                  Activate
                                </button>
                              )}
                              <button
                                onClick={() => setDeleteTarget(u)}
                                aria-label={`Delete ${u.full_name}`}
                                className="glass-option glass-btn p-1.5 rounded-[9px] text-white/70 hover:text-red-300 hover:border-red-300/60"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Password Reset Modal */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-sm p-4">
          <div className="ios-glass-card rounded-[24px] max-w-md w-full p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 text-xs text-sky-200 mb-1">
                  <KeyRound className="h-4 w-4" />
                  <span>Admin Password Reset</span>
                </div>
                <h3 className="font-display text-lg font-bold text-white">{resetTarget.full_name}</h3>
                <p className="text-xs font-mono text-white/65">{resetTarget.email}</p>
              </div>
              <button
                onClick={() => setResetTarget(null)}
                aria-label="Close password reset modal"
                className="p-1.5 rounded-lg text-white/65 hover:text-white hover:bg-white/10"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {generatedTempPassword ? (
              <div className="space-y-4">
                <p className="text-xs text-white/80 leading-relaxed">
                  A new cryptographically secure temporary password has been hashed and saved, and all prior sessions for this user have been revoked. Copy it now — it is never stored in plaintext and will not be displayed again.
                </p>
                <div className="ios-glass-input rounded-[14px] p-3.5 flex items-center justify-between gap-2">
                  <span className="font-mono text-sm font-semibold text-sky-200 break-all select-all">
                    {generatedTempPassword}
                  </span>
                  <button
                    type="button"
                    onClick={copyTempPassword}
                    className="glass-option glass-btn inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[10px] text-xs text-white shrink-0"
                  >
                    {copiedTemp ? <Check className="h-3.5 w-3.5 text-emerald-300" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedTemp ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => { setResetTarget(null); setGeneratedTempPassword(null); }}
                  className="glass-option glass-btn-primary w-full py-2.5 rounded-[12px] text-xs font-semibold text-white"
                >
                  Done
                </button>
              </div>
            ) : (
              <form onSubmit={handlePasswordReset} className="space-y-4">
                <div className="ios-glass-segment flex items-center gap-1 p-1 rounded-[12px]">
                  <button
                    type="button"
                    onClick={() => setResetMode('generate')}
                    className={`flex-1 py-2 text-xs font-semibold rounded-[9px] transition-all ${
                      resetMode === 'generate' ? 'bg-white/22 text-white' : 'text-white/65 hover:text-white'
                    }`}
                  >
                    Generate Temporary
                  </button>
                  <button
                    type="button"
                    onClick={() => setResetMode('custom')}
                    className={`flex-1 py-2 text-xs font-semibold rounded-[9px] transition-all ${
                      resetMode === 'custom' ? 'bg-white/22 text-white' : 'text-white/65 hover:text-white'
                    }`}
                  >
                    Set Custom Password
                  </button>
                </div>

                {resetMode === 'generate' ? (
                  <p className="text-xs text-white/75 leading-relaxed">
                    Generates a random 14-character temporary password on the server, hashes it immediately with salted scrypt, and revokes the user&apos;s active sessions.
                  </p>
                ) : (
                  <div>
                    <label className="block text-xs text-white/80 mb-1.5" htmlFor="reset-custom-pw">
                      New Password (minimum 8 characters)
                    </label>
                    <input
                      id="reset-custom-pw"
                      type="password"
                      required
                      minLength={8}
                      value={customResetPassword}
                      onChange={(e) => setCustomResetPassword(e.target.value)}
                      placeholder="Enter new password"
                      className="ios-glass-input w-full rounded-[12px] px-3.5 py-2.5 text-sm text-white placeholder-white/45 focus:outline-none"
                    />
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setResetTarget(null)}
                    className="glass-option glass-btn px-4 py-2 rounded-[12px] text-xs font-medium text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={resetting}
                    className="glass-option glass-btn-primary px-5 py-2 rounded-[12px] text-xs font-semibold text-white disabled:opacity-60"
                  >
                    {resetting ? 'Resetting...' : resetMode === 'generate' ? 'Generate & Reset' : 'Reset Password'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Delete User Confirmation Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-sm p-4">
          <div className="ios-glass-card rounded-[24px] max-w-md w-full p-6 space-y-4">
            <h3 className="font-display text-lg font-bold text-white">Delete User Account?</h3>
            <p className="text-xs text-white/75 leading-relaxed">
              This will permanently remove <strong className="text-white">{deleteTarget.full_name}</strong> (<span className="font-mono text-sky-200">{deleteTarget.email}</span>) and revoke all active sessions.
            </p>
            <div className="flex justify-end gap-2.5 pt-1">
              <button
                onClick={() => setDeleteTarget(null)}
                className="glass-option glass-btn px-4 py-2 rounded-[12px] text-xs font-medium text-white"
              >
                Cancel
              </button>
              <button
                disabled={deleting}
                onClick={confirmDeleteUser}
                className="glass-option px-4 py-2 rounded-[12px] bg-red-600/90 hover:bg-red-500 border border-red-300/35 text-xs font-semibold text-white disabled:opacity-60"
              >
                {deleting ? 'Deleting...' : 'Delete Permanently'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
