import React, { useEffect, useState } from 'react';
import { Search, ChevronDown, UserCheck, Bell, Check, Building2, Menu, Volume2, VolumeX, Clock } from 'lucide-react';
import { NavigationTab } from '../types';
import { useAuth } from '../context/AuthContext';
import { useTimezone } from '../context/TimezoneContext';
import { authorizedFetch } from '../lib/apiClient';
import { RealtimeConnectionState } from '../lib/realtimeStream';
import type { NotificationRecord } from '../hooks/useRealtimeIncidents';

interface TopHeaderProps {
  activeTab: NavigationTab;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  connectionState?: RealtimeConnectionState;
  isStale?: boolean;
  dataSourceMode?: 'live' | 'simulated' | 'demo';
  notifications?: NotificationRecord[];
  onMarkNotificationRead?: (id: string) => void;
  onOpenMobileMenu?: () => void;
}

export const TopHeader: React.FC<TopHeaderProps> = ({
  activeTab,
  searchQuery,
  onSearchChange,
  connectionState = 'connected',
  isStale = false,
  dataSourceMode,
  notifications = [],
  onMarkNotificationRead,
  onOpenMobileMenu,
}) => {
  const { profile, role, setIsLoginModalOpen, setIsProfileModalOpen, user } = useAuth();
  const effectiveDataMode: 'live' | 'simulated' | 'demo' =
    dataSourceMode ?? (user ? 'live' : 'demo');
  const { timezoneMode, toggleTimezoneMode } = useTimezone();
  const [notifOpen, setNotifOpen] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [orgs, setOrgs] = useState<Array<{ org_id: string; role: string; organizations?: { name?: string } }>>([]);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(null);
  const unreadCount = notifications.filter((n) => !n.is_read).length;

  useEffect(() => {
    if (!user) {
      setOrgs([]);
      setActiveOrgId(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const res = await authorizedFetch('/api/orgs');
        if (!res.ok || cancelled) return;
        const data = await res.json();
        if (!cancelled) {
          setOrgs(Array.isArray(data.organizations) ? data.organizations : []);
          setActiveOrgId(data.active_org_id ?? null);
        }
      } catch {
        // Non-fatal
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [user]);

  const handleHeaderSwitchOrg = async (nextOrgId: string) => {
    const targetId = nextOrgId || null;
    try {
      const res = await authorizedFetch('/api/orgs/switch', {
        method: 'POST',
        body: JSON.stringify({ org_id: targetId }),
      });
      if (res.ok) setActiveOrgId(targetId);
    } catch {
      // Non-fatal
    }
  };

  const titles: Record<NavigationTab, { breadcrumb: string; main: string }> = {
    overview: { breadcrumb: 'SOC COMMAND / PRODUCTION', main: 'Security Dashboard' },
    incidents: { breadcrumb: 'SOC COMMAND / INCIDENTS', main: 'Correlated Incidents Center' },
    traffic: { breadcrumb: 'SOC COMMAND / NETWORK', main: 'Live Traffic Monitor' },
    threats: { breadcrumb: 'SOC COMMAND / INTEL', main: 'Threat Intelligence Vault' },
    alerts: { breadcrumb: 'SOC COMMAND / TRIAGE', main: 'Alerts & Incidents Console' },
    rules: { breadcrumb: 'OPERATIONS / FIREWALL', main: 'WAF & Rules Engine' },
    sensors: { breadcrumb: 'OPERATIONS / TELEMETRY', main: 'Sensor Onboarding & Heartbeat' },
    assets: { breadcrumb: 'OPERATIONS / INVENTORY', main: 'Critical Asset Inventory' },
    mlops: { breadcrumb: 'OPERATIONS / AI & ML', main: 'ML Model Ops & Explainability' },
    replay: { breadcrumb: 'OPERATIONS / FORENSICS', main: 'Attack Sequence Replay' },
    audit: { breadcrumb: 'OPERATIONS / COMPLIANCE', main: 'SOC Audit Trail Ledger' },
    reports: { breadcrumb: 'OPERATIONS / INTELLIGENCE', main: 'Security Executive Reports' },
  };

  const currentInfo = titles[activeTab] || titles.overview;

  const getRoleBadgeStyle = (r: typeof role) => {
    switch (r) {
      case 'ADMIN':
        return 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]';
      case 'SOC_LEAD':
        return 'bg-[#334d4a] text-white border-[#334d4a]';
      case 'ANALYST':
        return 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]';
      case 'VIEWER':
      default:
        return 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]';
    }
  };

  return (
    <header className="flex flex-wrap items-center justify-between gap-4 mb-7">
      <div className="flex items-center gap-3">
        {onOpenMobileMenu && (
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="md:hidden bg-white p-2.5 rounded-xl border border-[#d4deda] text-[#334d4a] cursor-pointer shadow-xs"
          >
            <Menu className="w-5 h-5" />
          </button>
        )}
        <div>
          <div className="text-[11px] font-bold tracking-[1px] text-[#6c8582] uppercase mb-1">
            {currentInfo.breadcrumb}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold text-[#253835] tracking-tight">
            {currentInfo.main}
          </h1>
        </div>
      </div>

      <div className="flex items-center gap-3 flex-wrap">
        {/* Search Bar */}
        <div className="flex items-center gap-2.5 bg-white rounded-full px-4 py-1.5 shadow-[0_10px_30px_rgba(40,60,57,0.06)] border border-[#d4deda]/60">
          <Search className="w-4 h-4 text-[#6c8582]" />
          <input
            id="searchInput"
            type="text"
            aria-label="Search IP, node, or rule"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search IP, node, or rule..."
            className="border-none bg-transparent outline-none text-xs text-[#253835] w-40 sm:w-56 placeholder-[#9cb1ae] font-sans"
          />
          <span
            className={`text-[10px] font-mono-code font-bold px-2.5 py-1 rounded-full shrink-0 ${
              connectionState === 'connected' && !isStale
                ? 'bg-[#e8f5e9] text-[#1b5e20]'
                : connectionState === 'loading'
                ? 'bg-[#e3f2fd] text-[#1565c0]'
                : connectionState === 'error'
                ? 'bg-[#fde8e8] text-[#b42318]'
                : 'bg-[#fdf3e1] text-[#b8821a]'
            }`}
          >
            {connectionState === 'connected' && !isStale
              ? 'SSE LIVE'
              : connectionState === 'loading'
              ? 'CONNECTING'
              : connectionState === 'error'
              ? 'OFFLINE'
              : 'RECONNECTING'}
          </span>
        </div>

        {/* Explicit Data Provenance Badge (Live vs Simulated vs Demo) */}
        <span
          data-testid="data-source-badge"
          title={
            effectiveDataMode === 'simulated'
              ? 'Simulated attack or drift injection is currently active'
              : effectiveDataMode === 'live'
              ? 'Connected to live tenant-scoped Supabase telemetry'
              : 'Local demo mode without authenticated Supabase session'
          }
          className={`px-3 py-1.5 rounded-full text-[10px] font-mono-code font-bold border shrink-0 uppercase tracking-wide ${
            effectiveDataMode === 'simulated'
              ? 'bg-[#fdf3e1] text-[#b8821a] border-[#f5d59c]'
              : effectiveDataMode === 'live'
              ? 'bg-[#e8f5e9] text-[#1b5e20] border-[#b7dfc0]'
              : 'bg-[#eef2ff] text-[#3730a3] border-[#c7d2fe]'
          }`}
        >
          {effectiveDataMode === 'simulated'
            ? 'DATA: SIMULATED'
            : effectiveDataMode === 'live'
            ? 'DATA: LIVE'
            : 'DATA: DEMO'}
        </span>

        {/* Local / UTC Timezone Toggle */}
        <button
          type="button"
          onClick={toggleTimezoneMode}
          aria-label="Toggle Local and UTC timestamps"
          title="Switch between Local time and UTC for log comparison"
          className={`px-3 py-2 rounded-full text-[11px] font-mono-code font-bold border cursor-pointer flex items-center gap-1.5 transition-colors shadow-xs ${
            timezoneMode === 'utc'
              ? 'bg-[#334d4a] text-white border-[#334d4a]'
              : 'bg-white text-[#253835] border-[#d4deda]/60 hover:bg-[#f0f5f3]'
          }`}
        >
          <Clock className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{timezoneMode === 'utc' ? 'UTC' : 'LOCAL'}</span>
        </button>

        {/* Live System Indicator */}
        <div className="bg-white px-3.5 py-2 rounded-full text-xs font-bold text-[#253835] shadow-xs flex items-center gap-2 border border-[#d4deda]/60 select-none">
          <span
            className={`w-2 h-2 rounded-full ${
              connectionState === 'connected' && !isStale
                ? 'bg-[#2d9d78] pulse-glow'
                : connectionState === 'loading'
                ? 'bg-[#1976d2] animate-pulse'
                : connectionState === 'error'
                ? 'bg-[#d94b4b]'
                : 'bg-[#d49b28] animate-pulse'
            }`}
          />
          <span className="tracking-wide uppercase text-[10px]">
            {connectionState === 'connected' && !isStale
              ? 'REALTIME CONNECTED'
              : connectionState === 'loading'
              ? 'SYNCING...'
              : connectionState === 'reconnecting'
              ? 'RECONNECTING...'
              : connectionState === 'offline'
              ? 'DATABASE OFFLINE'
              : connectionState === 'error'
              ? 'SYNC ERROR'
              : 'STALE TELEMETRY'}
          </span>
        </div>

        {/* Sound Alert Toggle */}
        <button
          type="button"
          onClick={() => {
            const next = !soundEnabled;
            setSoundEnabled(next);
            if (next && typeof window !== 'undefined') {
              try {
                const AudioCtx = window.AudioContext || (window as any).webkitAudioContext;
                if (AudioCtx) {
                  const ctx = new AudioCtx();
                  const osc = ctx.createOscillator();
                  const gain = ctx.createGain();
                  osc.type = 'sine';
                  osc.frequency.setValueAtTime(660, ctx.currentTime);
                  gain.gain.setValueAtTime(0.05, ctx.currentTime);
                  osc.connect(gain);
                  gain.connect(ctx.destination);
                  osc.start();
                  osc.stop(ctx.currentTime + 0.12);
                }
              } catch {
                // Non-fatal if browser blocks autoplay audio
              }
            }
          }}
          title={soundEnabled ? 'Mute critical alert chimes' : 'Enable critical alert chimes'}
          aria-label="Toggle critical alert audio"
          className={`p-2 rounded-full border shadow-xs cursor-pointer transition-colors ${
            soundEnabled
              ? 'bg-[#334d4a] text-[#d49b28] border-[#334d4a]'
              : 'bg-white text-[#6c8582] border-[#d4deda]/60'
          }`}
        >
          {soundEnabled ? <Volume2 className="w-4 h-4" /> : <VolumeX className="w-4 h-4" />}
        </button>

        {/* Notifications Bell */}
        <div className="relative">
          <button
            type="button"
            aria-label="Open security notifications"
            aria-expanded={notifOpen}
            onClick={() => setNotifOpen((o) => !o)}
            className="bg-white p-2 rounded-full border border-[#d4deda]/60 shadow-xs cursor-pointer relative text-[#334d4a]"
          >
            <Bell className="w-4 h-4" />
            {unreadCount > 0 && (
              <span className="absolute -top-1 -right-1 bg-[#d94b4b] text-white text-[9px] font-extrabold px-1.5 py-0.5 rounded-full">
                {unreadCount}
              </span>
            )}
          </button>

          {notifOpen && (
            <div className="absolute right-0 mt-2 w-80 bg-white rounded-2xl border border-[#d4deda] shadow-xl p-4 z-50">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs font-extrabold text-[#253835]">
                  SOC Notifications ({unreadCount} unread)
                </span>
                <button
                  onClick={() => setNotifOpen(false)}
                  className="text-[11px] text-[#6c8582] bg-transparent border-none cursor-pointer font-bold"
                >
                  Close
                </button>
              </div>
              {notifications.length === 0 ? (
                <p className="text-xs text-[#6c8582] m-0">No notifications recorded.</p>
              ) : (
                <div className="space-y-2 max-h-60 overflow-y-auto">
                  {notifications.slice(0, 8).map((n) => (
                    <div
                      key={n.id}
                      className={`p-2.5 rounded-xl border text-xs ${
                        n.is_read
                          ? 'bg-[#f8faf9] border-[#edf2f0] text-[#6c8582]'
                          : 'bg-[#fdf3e1]/50 border-[#f0cf8e] text-[#253835]'
                      }`}
                    >
                      <div className="flex justify-between items-start gap-2">
                        <b className="font-bold">{n.title}</b>
                        {!n.is_read && onMarkNotificationRead && (
                          <button
                            onClick={() => onMarkNotificationRead(n.id)}
                            title="Mark as read"
                            className="text-[#2d9d78] bg-transparent border-none p-0 cursor-pointer"
                          >
                            <Check className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                      <p className="text-[11px] m-0 mt-0.5">{n.message}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Workspace / Organization Switcher */}
        {user && orgs.length > 0 && (
          <div className="bg-white px-3 py-1.5 rounded-full text-xs font-bold text-[#253835] shadow-xs flex items-center gap-1.5 border border-[#d4deda]/60">
            <Building2 className="w-3.5 h-3.5 text-[#d49b28]" />
            <select
              aria-label="Active workspace"
              value={activeOrgId || ''}
              onChange={(e) => void handleHeaderSwitchOrg(e.target.value)}
              className="bg-transparent border-none outline-none text-[11px] font-bold text-[#253835] cursor-pointer pr-1"
            >
              <option value="">Personal Workspace</option>
              {orgs.map((m) => (
                <option key={m.org_id} value={m.org_id}>
                  {m.organizations?.name || m.org_id} ({m.role})
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Profile / Auth Button */}
        <button
          id="profileBtn"
          onClick={() => setIsProfileModalOpen(true)}
          className="bg-white px-3.5 py-1.5 rounded-full text-xs font-bold text-[#253835] shadow-xs flex items-center gap-2 border border-[#d4deda]/60 cursor-pointer hover:bg-[#e3e9e6]/50 transition-colors"
        >
          <div
            className="w-6 h-6 rounded-full grid place-items-center text-white text-[10px] font-extrabold"
            style={{ backgroundColor: profile.avatarColor }}
          >
            {profile.initials}
          </div>
          <span className="truncate max-w-[110px]">{profile.name.split(' ')[0]}</span>
          <span
            className={`text-[9px] font-extrabold px-2 py-0.5 rounded-full border uppercase ${getRoleBadgeStyle(
              role
            )}`}
          >
            {user ? role : `${role} (DEMO)`}
          </span>
          <ChevronDown className="w-3.5 h-3.5 text-[#6c8582]" />
        </button>

        {!user && (
          <button
            onClick={() => setIsLoginModalOpen(true)}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-4 py-2 rounded-full text-xs font-bold border-none cursor-pointer flex items-center gap-1.5 shadow-xs"
          >
            <UserCheck className="w-3.5 h-3.5 text-[#d49b28]" />
            <span>Sign In</span>
          </button>
        )}
      </div>
    </header>
  );
};
