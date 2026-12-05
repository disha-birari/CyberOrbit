import React, { useEffect, useState } from 'react';
import { useAuth, UserRole } from '../context/AuthContext';
import { supabase } from '../lib/supabase';
import {
  X,
  LogOut,
  CheckCircle2,
  XCircle,
  Key,
  Copy,
  ShieldCheck,
} from 'lucide-react';

interface UserProfileModalProps {
  onClose: () => void;
  onTriggerToast: (msg: string) => void;
}

export const UserProfileModal: React.FC<UserProfileModalProps> = ({ onClose, onTriggerToast }) => {
  const { profile, role, permissions, logout, switchRole, user } = useAuth();
  const [generatedToken, setGeneratedToken] = useState<string | null>(null);
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);

  // Phase 1 MFA (TOTP 2FA) state
  const [mfaFactorCount, setMfaFactorCount] = useState<number>(0);
  const [mfaQrSvg, setMfaQrSvg] = useState<string | null>(null);
  const [mfaFactorId, setMfaFactorId] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaError, setMfaError] = useState<string | null>(null);

  useEffect(() => {
    if (!supabase || !user || !supabase.auth?.mfa) return;
    supabase.auth.mfa.listFactors().then(({ data }) => {
      const verified = (data?.totp || []).filter((f: any) => f.status === 'verified');
      setMfaFactorCount(verified.length);
    }).catch(() => {});
  }, [user]);

  const handleEnrollMfa = async () => {
    if (!supabase?.auth?.mfa || !user) return;
    setMfaBusy(true);
    setMfaError(null);
    try {
      const { data, error } = await supabase.auth.mfa.enroll({
        factorType: 'totp',
        friendlyName: 'CyberOrbit Authenticator',
      });
      if (error) throw error;
      setMfaFactorId(data.id);
      setMfaQrSvg(data.totp?.qr_code || null);
    } catch (err: any) {
      setMfaError(err?.message || 'Failed to start TOTP MFA enrollment.');
    } finally {
      setMfaBusy(false);
    }
  };

  const handleVerifyMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!supabase?.auth?.mfa || !mfaFactorId || !mfaCode.trim()) return;
    setMfaBusy(true);
    setMfaError(null);
    try {
      const { error } = await supabase.auth.mfa.challengeAndVerify({
        factorId: mfaFactorId,
        code: mfaCode.trim(),
      });
      if (error) throw error;
      setMfaFactorCount((c) => c + 1);
      setMfaQrSvg(null);
      setMfaFactorId(null);
      setMfaCode('');
      onTriggerToast('TOTP Multi-Factor Authentication verified & enabled');
    } catch (err: any) {
      setMfaError(err?.message || 'Invalid 6-digit verification code.');
    } finally {
      setMfaBusy(false);
    }
  };

  const handleGenerateCollectorToken = async () => {
    if (!supabase || !user) {
      setTokenError('Sign in with Supabase Auth to generate a personal collector token.');
      return;
    }

    setTokenBusy(true);
    setTokenError(null);
    try {
      const randomBytes = new Uint8Array(24);
      crypto.getRandomValues(randomBytes);
      const rawHex = Array.from(randomBytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      const rawToken = `cyb_${rawHex}`;

      const digestBuf = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(rawToken)
      );
      const tokenHash = Array.from(new Uint8Array(digestBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');

      const { error } = await supabase.from('collector_tokens').insert([
        {
          owner_id: user.id,
          label: `Sensor (${new Date().toISOString().slice(0, 10)})`,
          token_hash: tokenHash,
          token_prefix: rawToken.slice(0, 12),
          is_active: true,
        },
      ]);

      if (error) throw error;
      setGeneratedToken(rawToken);
      onTriggerToast('Personal collector token created. Copy it now — it will not be shown again.');
    } catch (err: any) {
      setTokenError(err?.message || 'Failed to create collector token.');
    } finally {
      setTokenBusy(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    onTriggerToast('Logged out successfully. Session reset to VIEWER (Read-Only).');
    onClose();
  };

  const handleRoleSwitch = (newRole: UserRole) => {
    switchRole(newRole);
    onTriggerToast(`Switched active role to ${newRole}`);
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in duration-200">
      <div className="bg-white rounded-[32px] max-w-md w-full p-8 shadow-2xl border border-[#d4deda] relative overflow-hidden">
        {/* Header */}
        <div className="flex justify-between items-start mb-6">
          <div className="flex items-center gap-3">
            <div
              className="w-12 h-12 rounded-2xl grid place-items-center text-white font-extrabold text-base shadow-xs"
              style={{ backgroundColor: profile.avatarColor }}
            >
              {profile.initials}
            </div>
            <div>
              <h2 className="font-display text-lg font-bold text-[#253835] m-0">
                {profile.name}
              </h2>
              <p className="text-xs text-[#6c8582] m-0 font-mono-code mt-0.5">
                {profile.email}
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="text-[#6c8582] hover:text-[#253835] bg-[#f0f5f3] hover:bg-[#e3eae7] p-2 rounded-full border-none cursor-pointer transition-all"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Current Active Role Badge */}
        <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] mb-6">
          <div className="flex justify-between items-center mb-2">
            <span className="text-[10px] font-extrabold text-[#6c8582] uppercase tracking-wider">
              AUTHENTICATED SOC ROLE
            </span>
            <span
              className={`text-[10px] font-extrabold px-3 py-1 rounded-full uppercase border ${
                role === 'ADMIN'
                  ? 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]'
                  : role === 'SOC_LEAD'
                  ? 'bg-[#334d4a] text-white border-[#334d4a]'
                  : role === 'ANALYST'
                  ? 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]'
                  : 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]'
              }`}
            >
              {role}
            </span>
          </div>

          {/* Quick Role Switcher for Testing */}
          <span className="text-[10px] font-bold text-[#334d4a] block mb-1">
            Switch Active Role (RBAC Simulation):
          </span>
          <div className="grid grid-cols-4 gap-1.5">
            {(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'] as const).map((r) => (
              <button
                key={r}
                onClick={() => handleRoleSwitch(r)}
                className={`py-1.5 px-2 rounded-xl text-[10px] font-bold border cursor-pointer transition-all ${
                  role === r
                    ? 'bg-[#334d4a] text-white border-[#334d4a]'
                    : 'bg-white text-[#6c8582] border-[#d4deda] hover:text-[#253835]'
                }`}
              >
                {r === 'SOC_LEAD' ? 'LEAD' : r}
              </button>
            ))}
          </div>
        </div>

        {/* Permissions Matrix */}
        <div className="space-y-3 mb-6">
          <span className="text-[10px] font-extrabold text-[#334d4a] uppercase tracking-wider block">
            Role Authorization Checklist:
          </span>

          <div className="space-y-2 text-xs">
            <div className="flex justify-between items-center bg-[#f0f5f3] p-2.5 rounded-xl">
              <span className="font-semibold text-[#253835]">Alert & Incident Triage:</span>
              {permissions.canTriageAlerts ? (
                <span className="text-[#2d9d78] font-bold flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Allowed
                </span>
              ) : (
                <span className="text-[#d94b4b] font-bold flex items-center gap-1">
                  <XCircle className="w-3.5 h-3.5" /> Blocked (Read-Only)
                </span>
              )}
            </div>

            <div className="flex justify-between items-center bg-[#f0f5f3] p-2.5 rounded-xl">
              <span className="font-semibold text-[#253835]">Approve Response Actions:</span>
              {permissions.canApproveResponseActions ? (
                <span className="text-[#2d9d78] font-bold flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Allowed
                </span>
              ) : (
                <span className="text-[#d94b4b] font-bold flex items-center gap-1">
                  <XCircle className="w-3.5 h-3.5" /> Blocked
                </span>
              )}
            </div>

            <div className="flex justify-between items-center bg-[#f0f5f3] p-2.5 rounded-xl">
              <span className="font-semibold text-[#253835]">Manage Security Rules:</span>
              {permissions.canManageSecurityRules ? (
                <span className="text-[#2d9d78] font-bold flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Allowed
                </span>
              ) : (
                <span className="text-[#d94b4b] font-bold flex items-center gap-1">
                  <XCircle className="w-3.5 h-3.5" /> Blocked
                </span>
              )}
            </div>

            <div className="flex justify-between items-center bg-[#f0f5f3] p-2.5 rounded-xl">
              <span className="font-semibold text-[#253835]">AI Gemini Analysis:</span>
              {permissions.canTriggerAIAnalysis ? (
                <span className="text-[#2d9d78] font-bold flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" /> Allowed
                </span>
              ) : (
                <span className="text-[#d94b4b] font-bold flex items-center gap-1">
                  <XCircle className="w-3.5 h-3.5" /> Blocked
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Personal Real-Time Collector Token (Multi-Tenant Isolation) */}
        <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] mb-5">
          <div className="flex justify-between items-center gap-2 mb-2">
            <span className="text-[10px] font-extrabold text-[#334d4a] uppercase tracking-wider flex items-center gap-1.5">
              <Key className="w-3.5 h-3.5 text-[#d49b28]" />
              Personal Real-Time Collector Token
            </span>
            <button
              onClick={handleGenerateCollectorToken}
              disabled={!user || tokenBusy}
              className="px-3 py-1 rounded-full bg-[#334d4a] text-white text-[10px] font-bold border-none cursor-pointer disabled:opacity-40"
            >
              {tokenBusy ? 'Generating...' : 'Generate Token'}
            </button>
          </div>
          {!user ? (
            <p className="text-[11px] text-[#6c8582] m-0">
              Sign in with Supabase Auth to isolate real-time telemetry to your own account and generate a sensor token.
            </p>
          ) : (
            <div className="space-y-2 text-[11px]">
              <p className="text-[#6c8582] m-0 font-mono-code break-all">
                Tenant Owner ID: <b className="text-[#253835]">{user.id}</b>
              </p>
              {tokenError && <p className="text-[#d94b4b] font-semibold m-0">{tokenError}</p>}
              {generatedToken && (
                <div className="bg-[#253835] text-[#86efac] p-2.5 rounded-xl font-mono-code text-[10px] space-y-1.5">
                  <div className="flex justify-between items-center gap-2">
                    <span className="break-all">{generatedToken}</span>
                    <button
                      onClick={() => {
                        void navigator.clipboard?.writeText(generatedToken);
                        onTriggerToast('Collector token copied');
                      }}
                      className="text-white/80 hover:text-white bg-white/10 p-1 rounded border-none cursor-pointer shrink-0"
                      title="Copy token"
                    >
                      <Copy className="w-3 h-3" />
                    </button>
                  </div>
                  <div className="text-white/75 break-all">
                    CYBERORBIT_INGEST_URL=http://localhost:3000/api/ingest/telemetry CYBERORBIT_COLLECTOR_TOKEN={generatedToken} python -m backend.collector.suricata_collector --watch
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Multi-Factor Authentication (Phase 1 TOTP 2FA) */}
        <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] mb-5">
          <div className="flex justify-between items-center gap-2 mb-1.5">
            <span className="text-[10px] font-extrabold text-[#334d4a] uppercase tracking-wider flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-[#2d9d78]" />
              2FA / TOTP Authenticator
            </span>
            {user && mfaFactorCount === 0 && !mfaQrSvg && (
              <button
                onClick={handleEnrollMfa}
                disabled={mfaBusy}
                className="px-3 py-1 rounded-full bg-[#334d4a] text-white text-[10px] font-bold border-none cursor-pointer disabled:opacity-40"
              >
                {mfaBusy ? 'Starting...' : 'Enable 2FA'}
              </button>
            )}
          </div>
          {!user ? (
            <p className="text-[11px] text-[#6c8582] m-0">
              Sign in with Supabase Auth to enroll a TOTP authenticator factor.
            </p>
          ) : mfaFactorCount > 0 ? (
            <p className="text-[11px] font-semibold text-[#2d9d78] m-0">
              Verified TOTP MFA active ({mfaFactorCount} factor enrolled).
            </p>
          ) : (
            <div className="space-y-2 text-[11px]">
              {!mfaQrSvg && (
                <p className="text-[#6c8582] m-0">
                  No TOTP factor enrolled yet. Recommended for ADMIN and SOC_LEAD accounts.
                </p>
              )}
              {mfaError && <p className="text-[#d94b4b] font-semibold m-0">{mfaError}</p>}
              {mfaQrSvg && (
                <form onSubmit={handleVerifyMfa} className="space-y-2 pt-1">
                  <img
                    src={mfaQrSvg}
                    alt="Scan TOTP QR code with authenticator app"
                    className="w-28 h-28 bg-white p-1.5 rounded-xl border border-[#d4deda]"
                  />
                  <div className="flex gap-2">
                    <input
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      value={mfaCode}
                      onChange={(e) => setMfaCode(e.target.value)}
                      placeholder="6-digit code"
                      className="flex-1 px-3 py-1.5 rounded-xl border border-[#d4deda] text-xs font-mono-code bg-white"
                    />
                    <button
                      type="submit"
                      disabled={mfaBusy || mfaCode.trim().length < 6}
                      className="px-3.5 py-1.5 rounded-full bg-[#2d9d78] text-white text-[11px] font-bold border-none cursor-pointer disabled:opacity-40"
                    >
                      Verify
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="pt-4 border-t border-[#d4deda] flex justify-between items-center">
          <span className="text-[10px] text-[#6c8582] font-mono-code">
            Supabase Auth: {user ? 'Connected' : 'Demo Mode'}
          </span>

          <button
            onClick={handleLogout}
            className="bg-[#fde8e8] hover:bg-[#fbd5d5] text-[#d94b4b] border border-[#f8b4b4] px-5 py-2.5 rounded-full font-bold text-xs cursor-pointer flex items-center gap-2 transition-all"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign Out / Reset</span>
          </button>
        </div>
      </div>
    </div>
  );
};
