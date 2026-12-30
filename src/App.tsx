import { useCallback, useEffect, useState, type ComponentType } from 'react';
import {
  Bell,
  BrainCircuit,
  FileSearch,
  FileText,
  Globe,
  History,
  LayoutDashboard,
  LogOut,
  MailWarning,
  Menu,
  Network,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-react';
import { BackgroundVideo } from './components/BackgroundVideo';
import { BrandLogo } from './components/BrandLogo';
import { GlassReflectionLayer } from './components/GlassReflectionLayer';
import { apiFetch, setAuthToken } from './lib/api';
import { googleSignOut } from './lib/googleAuth';
import type { DashboardData, PageId, UserProfile } from './lib/types';
import { AdminPage } from './pages/AdminPage';
import { AlertsPage } from './pages/AlertsPage';
import { DashboardPage } from './pages/DashboardPage';
import { EmailScannerPage } from './pages/EmailScannerPage';
import { FileScannerPage } from './pages/FileScannerPage';
import { HistoryPage } from './pages/HistoryPage';
import { LoginPage } from './pages/LoginPage';
import { NetworkScannerPage } from './pages/NetworkScannerPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { UrlScannerPage } from './pages/UrlScannerPage';

interface NavEntry {
  id: PageId;
  label: string;
  icon: ComponentType<{ className?: string }>;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavEntry[] = [
  { id: 'dashboard', label: 'Main Dashboard', icon: LayoutDashboard },
  { id: 'url', label: 'URL Scanner', icon: Globe },
  { id: 'email', label: 'Email Scanner', icon: MailWarning },
  { id: 'file', label: 'File Scanner', icon: FileSearch },
  { id: 'network', label: 'Network Analyzer', icon: Network },
  { id: 'intelligence', label: 'AI Threat Intel', icon: BrainCircuit },
  { id: 'alerts', label: 'Security Alerts', icon: Bell },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'reports', label: 'PDF Reports', icon: FileText },
  { id: 'admin', label: 'User Management', icon: ShieldCheck, adminOnly: true },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [page, setPage] = useState<PageId>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [loadingDash, setLoadingDash] = useState(false);
  const [unreadAlerts, setUnreadAlerts] = useState(0);

  const refreshDashboard = useCallback(async () => {
    setLoadingDash(true);
    try {
      const data = await apiFetch<DashboardData>('/api/dashboard');
      setDashboard(data);
      setUnreadAlerts(data.unreadAlerts);
    } catch {
      // If session expired, return to login
    } finally {
      setLoadingDash(false);
    }
  }, []);

  useEffect(() => {
    if (!user) return;
    refreshDashboard();
    // Honest HTTP polling for alerts and dashboard summary
    const timer = window.setInterval(() => {
      refreshDashboard();
    }, 15000);
    return () => window.clearInterval(timer);
  }, [user, refreshDashboard]);

  async function handleLogout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Proceed cleanly
    }
    await googleSignOut();
    setAuthToken(null);
    setUser(null);
    setDashboard(null);
    setPage('dashboard');
  }

  function navigateTo(next: PageId) {
    setPage(next);
    setMobileMenuOpen(false);
  }

  if (!user) {
    return (
      <>
        <GlassReflectionLayer />
        <LoginPage onAuthenticated={(u) => setUser(u)} />
      </>
    );
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === page) ?? NAV_ITEMS[0];

  const sidebarContent = (
    <div className="glass-sidebar flex flex-col h-full">
      <div className="px-5 py-5 border-b border-white/15 flex items-center justify-between">
        <BrandLogo size={32} />
        <button
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 rounded-md text-slate-400 hover:text-white"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1.5">
        {NAV_ITEMS.filter((item) => !item.adminOnly || user.role === 'admin').map((item) => {
          const Icon = item.icon;
          const active = page === item.id;
          return (
            <button
              key={item.id}
              onClick={() => navigateTo(item.id)}
              className={`glass-option w-full flex items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-[14px] text-[13px] font-medium whitespace-nowrap ${
                active
                  ? 'glass-option-active text-white'
                  : 'glass-option-idle text-white/75 hover:text-white'
              }`}
            >
              <span className="flex items-center gap-2.5 relative z-10">
                <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-sky-200' : 'text-white/65'}`} />
                <span>{item.label}</span>
              </span>
              {item.id === 'alerts' && unreadAlerts > 0 && (
                <span className="relative z-10 font-mono text-[11px] font-semibold text-sky-200 tabular-nums">
                  {unreadAlerts}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-white/15 space-y-3">
        <div className="px-1">
          <div className="text-xs font-semibold text-white truncate">{user.full_name}</div>
          <div className="text-[11px] text-white/65 truncate mt-0.5">{user.email}</div>
          <div className="text-[11px] uppercase text-sky-200 font-medium mt-1">{user.role}</div>
        </div>
        <button
          onClick={handleLogout}
          className="glass-option glass-btn w-full flex items-center justify-center gap-2 px-3 py-2 rounded-[12px] text-xs font-medium text-white hover:border-red-300/60"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <div className="relative min-h-screen w-full bg-[#060D1F] flex">
      <GlassReflectionLayer />
      <BackgroundVideo overlayClass="bg-gradient-to-br from-[#060D1F]/54 via-[#060D1F]/44 to-[#060D1F]/66" />

      {/* Desktop Sidebar */}
      <aside className="relative z-10 hidden lg:block w-[248px] shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-[260px] h-full">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Dismiss menu backdrop"
            className="flex-1 bg-black/65"
            onClick={() => setMobileMenuOpen(false)}
          />
        </div>
      )}

      {/* Main Content Area */}
      <div className="relative z-10 flex-1 flex flex-col min-w-0">
        <header className="glass-header sticky top-0 z-30 h-16 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="glass-option glass-btn lg:hidden p-2 rounded-[12px] text-white"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="text-sm font-medium text-white/70 whitespace-nowrap truncate">
              BLUEHOST SCANNER <span className="mx-1.5 text-white/35">/</span>{' '}
              <span className="text-white font-semibold">{currentNav.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => navigateTo('alerts')}
              className="glass-option glass-btn flex items-center gap-2 px-3.5 py-1.5 rounded-[12px] text-xs text-white whitespace-nowrap"
            >
              <Bell className="h-3.5 w-3.5 text-sky-200" />
              <span className="hidden sm:inline">Alerts</span>
              <span className="font-mono text-sky-200 tabular-nums">{unreadAlerts}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {page === 'dashboard' && (
            <DashboardPage data={dashboard} loading={loadingDash} onNavigate={navigateTo} />
          )}
          {page === 'url' && <UrlScannerPage onScanComplete={refreshDashboard} />}
          {page === 'email' && <EmailScannerPage onScanComplete={refreshDashboard} />}
          {page === 'file' && <FileScannerPage onScanComplete={refreshDashboard} />}
          {page === 'network' && <NetworkScannerPage onScanComplete={refreshDashboard} />}
          {page === 'intelligence' && <ThreatIntelPage isAdmin={user.role === 'admin'} />}
          {page === 'alerts' && (
            <AlertsPage isAdmin={user.role === 'admin'} onUnreadChange={setUnreadAlerts} />
          )}
          {page === 'history' && (
            <HistoryPage isAdmin={user.role === 'admin'} onDataChanged={refreshDashboard} />
          )}
          {page === 'reports' && <ReportsPage />}
          {page === 'admin' && <AdminPage currentUser={user} />}
          {page === 'settings' && <SettingsPage user={user} onSettingsUpdated={refreshDashboard} />}
        </main>
      </div>
    </div>
  );
}
