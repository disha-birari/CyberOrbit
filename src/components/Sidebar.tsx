import React, { useEffect } from 'react';
import { NavigationTab, Operator } from '../types';
import { useAuth } from '../context/AuthContext';
import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Crosshair,
  Bell,
  SlidersHorizontal,
  RotateCcw,
  FileText,
  Sparkles,
  ChevronUp,
  ClipboardList,
  Radio,
  Server,
  Cpu,
  X
} from 'lucide-react';

interface SidebarProps {
  activeTab: NavigationTab;
  onTabChange: (tab: NavigationTab) => void;
  operator?: Operator;
  onOpenRoleModal: () => void;
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onTabChange,
  onOpenRoleModal,
  mobileOpen = false,
  onCloseMobile,
}) => {
  const { profile, user } = useAuth();

  useEffect(() => {
    if (!mobileOpen || !onCloseMobile) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCloseMobile();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen, onCloseMobile]);
  const mainMenuNav = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
    { id: 'traffic', label: 'Live Traffic', icon: Activity },
    { id: 'threats', label: 'Threat Intel', icon: Crosshair },
    { id: 'alerts', label: 'Alerts Console', icon: Bell },
  ] as const;


  const opsNav = [
    { id: 'rules', label: 'Rules Engine', icon: SlidersHorizontal },
    { id: 'sensors', label: 'Sensors', icon: Radio },
    { id: 'assets', label: 'Assets', icon: Server },
    { id: 'mlops', label: 'ML Ops', icon: Cpu },
    { id: 'replay', label: 'Attack Replay', icon: RotateCcw },
    { id: 'audit', label: 'Audit Trail', icon: ClipboardList },
    { id: 'reports', label: 'Reports', icon: FileText },
  ] as const;

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/50 backdrop-blur-xs md:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        aria-label="Primary navigation"
        className={`bg-[#334d4a] p-8 text-white min-h-screen flex-col justify-between w-[260px] shrink-0 select-none border-r border-[#d4deda]/10 transition-transform duration-200 ${
          mobileOpen
            ? 'fixed inset-y-0 left-0 z-50 flex translate-x-0 shadow-2xl md:sticky md:top-0 md:h-screen'
            : 'hidden md:flex md:sticky md:top-0 md:h-screen'
        }`}
      >
        <div>
          {/* Brand Header */}
          <div className="flex items-center justify-between gap-3 pb-9 font-display font-extrabold text-2xl tracking-tight text-white">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 border-2 border-[#d49b28] rounded-full grid place-items-center text-[#d49b28] shadow-[0_0_12px_rgba(212,155,40,0.3)] bg-[#d49b28]/10">
                <Sparkles className="w-5 h-5 text-[#d49b28]" aria-hidden="true" />
              </div>
              <span className="tracking-wide">CyberOrbit</span>
            </div>
            {onCloseMobile && (
              <button
                type="button"
                onClick={onCloseMobile}
                aria-label="Close navigation menu"
                className="md:hidden text-white/80 hover:text-white bg-white/10 p-1.5 rounded-full border-none cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>

          {/* Main Menu */}
          <div className="text-[10px] font-bold text-white/40 uppercase tracking-widest mb-4 px-1">
            Command Center
          </div>
          <nav aria-label="Command Center" className="flex flex-col gap-2 mb-8">
            {mainMenuNav.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  id={`nav-${item.id}`}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => {
                    onTabChange(item.id);
                    onCloseMobile?.();
                  }}
                  className={`w-full border-none rounded-xl text-left px-4 py-3 flex items-center gap-3 text-sm font-bold cursor-pointer transition-all duration-200 ${
                    isActive
                      ? 'bg-white text-[#334d4a] shadow-lg font-extrabold'
                      : 'text-white/80 hover:bg-white/10'
                  }`}
                >
                  <Icon
                    aria-hidden="true"
                    className={`w-4 h-4 ${
                      isActive ? 'text-[#d49b28]' : 'opacity-60'
                    }`}
                  />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Operations */}
          <div className="text-[10px] font-bold text-white/40 uppercase tracking-widest mb-4 px-1">
            Security Operations
          </div>
          <nav aria-label="Security Operations" className="flex flex-col gap-2">
            {opsNav.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  id={`nav-${item.id}`}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => {
                    onTabChange(item.id);
                    onCloseMobile?.();
                  }}
                  className={`w-full border-none rounded-xl text-left px-4 py-3 flex items-center gap-3 text-sm font-bold cursor-pointer transition-all duration-200 ${
                    isActive
                      ? 'bg-white text-[#334d4a] shadow-lg font-extrabold'
                      : 'text-white/80 hover:bg-white/10'
                  }`}
                >
                  <Icon
                    aria-hidden="true"
                    className={`w-4 h-4 ${
                      isActive ? 'text-[#d49b28]' : 'opacity-60'
                    }`}
                  />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Operator Footer */}
        <div className="pt-5 border-t border-white/12 mt-auto">
          <button
            id="operatorProfileBtn"
            type="button"
            aria-label="Open operator profile and workspace settings"
            onClick={() => {
              onOpenRoleModal();
              onCloseMobile?.();
            }}
            className="w-full flex items-center justify-between p-1.5 rounded-xl hover:bg-white/5 transition-colors cursor-pointer text-left border border-transparent hover:border-white/10"
          >
            <div className="flex items-center gap-3">
              <div
                className="w-10 h-10 rounded-full border-2 border-[#d49b28] bg-[#d49b28]/15 grid place-items-center font-bold text-sm text-[#d49b28] shrink-0"
                style={{ borderColor: profile.avatarColor, color: profile.avatarColor }}
              >
                {profile.initials}
              </div>
              <div className="overflow-hidden">
                <b className="block text-[13.5px] text-white font-semibold truncate">
                  {profile.name}
                </b>
                <small className="text-white/60 text-[11px] block truncate">
                  {profile.role} {user ? '' : '· Demo'}
                </small>
              </div>
            </div>
            <ChevronUp className="w-4 h-4 text-white/40 shrink-0" aria-hidden="true" />
          </button>
        </div>
      </aside>
    </>
  );
};
