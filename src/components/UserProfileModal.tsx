import React, { useCallback, useEffect, useState } from 'react';
import { useAuth, UserRole } from '../context/AuthContext';
import { supabase } from '../lib/supabase';
import { authorizedFetch } from '../lib/apiClient';
import {
  X,
  LogOut,
  CheckCircle2,
  XCircle,
  Key,
  Copy,
  ShieldCheck,
  RefreshCw,
  Trash2,
  Users,
} from 'lucide-react';

interface TeamMemberProfile {
  id: string;
  user_id?: string | null;
  email: string;
  name: string;
  role: UserRole;
}

interface CollectorTokenItem {
  id: string;
  label: string;
  token_prefix: string;
  is_active: boolean;
  last_used_at: string | null;
  created_at: string;
}

interface UserProfileModalProps {
  onClose: () => void;
  onTriggerToast: (msg: string) => void;
}

export const UserProfileModal: React.FC<UserProfileModalProps> = ({ onClose, onTriggerToast }) => {
  const { profile, role, permissions, logout, switchRole, user } = useAuth();
  const [generatedToken, setGeneratedToken] = useState<string | null>(null);
  const [tokenLabel, setTokenLabel] = useState('');
  const [collectorTokens, setCollectorTokens] = useState<CollectorTokenItem[]>([]);
  const [tokensLoading, setTokensLoading] = useState(false);
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);

  // Admin Team Role Management state
  const [teamMembers, setTeamMembers] = useState<TeamMemberProfile[]>([]);
  const [teamLoading, setTeamLoading] = useState(false);
  const [teamBusyId, setTeamBusyId] = useState<string | null>(null);
  const [teamError, setTeamError] = useState<string | null>(null);

  // Organization Workspace state
  const [orgNameInput, setOrgNameInput] = useState('');
  const [orgs, setOrgs] = useState<any[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(null);
  const [orgBusy, setOrgBusy] = useState(false);
  const [orgMembers, setOrgMembers] = useState<Array<{ org_id: string; user_id: string; email?: string; name?: string; role: UserRole }>>([]);
  const [orgRequesterRole, setOrgRequesterRole] = useState<string | null>(null);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('ANALYST');
  const [inviteBusy, setInviteBusy] = useState(false);
  const [orgMemberError, setOrgMemberError] = useState<string | null>(null);

  const loadOrgMembers = useCallback(async (orgId: string | null) => {
    if (!user || !orgId) {
      setOrgMembers([]);
      setOrgRequesterRole(null);
      return;
    }
    try {
      const res = await authorizedFetch(`/api/orgs/${orgId}/members`);
      if (!res.ok) return;
      const data = await res.json();
      setOrgMembers(Array.isArray(data.members) ? data.members : []);
      setOrgRequesterRole(data.requester_role ?? null);
    } catch {
      // Non-fatal
    }
  }, [user]);

  const [pendingInvites, setPendingInvites] = useState<Array<{ org_id: string; role: string; organizations?: { name?: string } }>>([]);

  const loadOrganizations = useCallback(async () => {
    if (!user) return;
    try {
      const invitesRes = await authorizedFetch('/api/orgs/invites');
      if (invitesRes.ok) setPendingInvites((await invitesRes.json()).invites || []);
      const res = await authorizedFetch('/api/orgs');
      if (!res.ok) return;
      const data = await res.json();
      setOrgs(Array.isArray(data.organizations) ? data.organizations : []);
      const nextActive = data.active_org_id ?? null;
      setActiveOrgId(nextActive);
      await loadOrgMembers(nextActive);
    } catch {
      // Non-fatal
    }
  }, [user, loadOrgMembers]);

  useEffect(() => {
    void loadOrganizations();
  }, [loadOrganizations]);

  const handleSwitchOrg = async (orgId: string | null) => {
    if (!user) return;
    setOrgBusy(true);
    setOrgMemberError(null);
    try {
      const res = await authorizedFetch('/api/orgs/switch', {
        method: 'POST',
        body: JSON.stringify({ org_id: orgId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setActiveOrgId(orgId);
      await loadOrgMembers(orgId);
      onTriggerToast(orgId ? 'Switched active organization workspace' : 'Switched to Personal Workspace');
    } catch (err: any) {
      setOrgMemberError(err?.message || 'Failed to switch organization.');
    } finally {
      setOrgBusy(false);
    }
  };

  const handleAcceptInvite = async (orgId: string) => {
    setOrgMemberError(null);
    const res = await authorizedFetch(`/api/orgs/invites/${orgId}/accept`, { method: 'POST' });
    if (!res.ok) {
      setOrgMemberError((await res.json().catch(() => ({}))).error || `HTTP ${res.status}`);
      return;
    }
    onTriggerToast('Joined organization');
    await loadOrganizations();
  };

  const handleInviteMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrgId || !inviteEmail.trim()) return;
    setInviteBusy(true);
    setOrgMemberError(null);
    try {
      const res = await authorizedFetch(`/api/orgs/${activeOrgId}/invite`, {
        method: 'POST',
        body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setInviteEmail('');
      await loadOrgMembers(activeOrgId);
      onTriggerToast(`Invited ${data.member?.email || inviteEmail.trim()} as ${inviteRole}`);
    } catch (err: any) {
      setOrgMemberError(err?.message || 'Failed to invite member.');
    } finally {
      setInviteBusy(false);
    }
  };

  const handleUpdateOrgMemberRole = async (targetUserId: string, nextRole: UserRole) => {
    if (!activeOrgId) return;
    setOrgMemberError(null);
    try {
      const res = await authorizedFetch(`/api/orgs/${activeOrgId}/members/${targetUserId}`, {
        method: 'PATCH',
        body: JSON.stringify({ role: nextRole }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setOrgMembers((prev) => prev.map((m) => (m.user_id === targetUserId ? { ...m, role: nextRole } : m)));
      onTriggerToast(`Updated organization member role to ${nextRole}`);
    } catch (err: any) {
      setOrgMemberError(err?.message || 'Failed to update member role.');
    }
  };

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orgNameInput.trim() || !user) return;
    setOrgBusy(true);
    try {
      const res = await authorizedFetch('/api/orgs', {
        method: 'POST',
        body: JSON.stringify({ name: orgNameInput.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setOrgNameInput('');
      await loadOrganizations();
      onTriggerToast(`Created organization workspace "${data.organization?.name}"`);
    } catch (err: any) {
      onTriggerToast(err?.message || 'Failed to create organization.');
    } finally {
      setOrgBusy(false);
    }
  };

  const loadTeamMembers = useCallback(async () => {
    if (!supabase || !user || role !== 'ADMIN') return;
    setTeamLoading(true);
    setTeamError(null);
    try {
      const { data, error } = await supabase
        .from('user_profiles')
        .select('id, user_id, email, name, role')
        .order('created_at', { ascending: false })
        .limit(30);
      if (error) throw error;
      if (Array.isArray(data)) {
        setTeamMembers(data as TeamMemberProfile[]);
      }
    } catch (err: any) {
      setTeamError(err?.message || 'Unable to load user profiles.');
    } finally {
      setTeamLoading(false);
    }
  }, [user, role]);

  useEffect(() => {
    void loadTeamMembers();
  }, [loadTeamMembers]);

  const handleUpdateMemberRole = async (member: TeamMemberProfile, nextRole: UserRole) => {
    if (!supabase || !user || role !== 'ADMIN') return;
    if (member.role === nextRole) return;
    setTeamBusyId(member.id);
    setTeamError(null);
    try {
      const { error } = await supabase
        .from('user_profiles')
        .update({ role: nextRole, updated_at: new Date().toISOString() })
        .eq('id', member.id);
      if (error) throw error;
      setTeamMembers((prev) =>
        prev.map((m) => (m.id === member.id ? { ...m, role: nextRole } : m))
      );
      onTriggerToast(`Updated ${member.email} role to ${nextRole}`);
    } catch (err: any) {
      setTeamError(err?.message || 'Failed to update member role.');
    } finally {
      setTeamBusyId(null);
    }
  };

  const loadCollectorTokens = useCallback(async () => {
    if (!supabase || !user) return;
    setTokensLoading(true);
    try {
      const { data, error } = await supabase
        .from('collector_tokens')
        .select('id, label, token_prefix, is_active, last_used_at, created_at')
        .eq('owner_id', user.id)
        .order('created_at', { ascending: false })
        .limit(10);
      if (!error && Array.isArray(data)) {
        setCollectorTokens(data as CollectorTokenItem[]);
      }
    } finally {
      setTokensLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void loadCollectorTokens();
  }, [loadCollectorTokens]);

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

      const effectiveLabel = tokenLabel.trim() || `Sensor (${new Date().toISOString().slice(0, 10)})`;
      const { error } = await supabase.from('collector_tokens').insert([
        {
          owner_id: user.id,
          label: effectiveLabel,
          token_hash: tokenHash,
          token_prefix: rawToken.slice(0, 12),
          is_active: true,
        },
      ]);

      if (error) throw error;
      setGeneratedToken(rawToken);
      setTokenLabel('');
      await loadCollectorTokens();
      onTriggerToast('Personal collector token created. Copy it now — it will not be shown again.');
    } catch (err: any) {
      setTokenError(err?.message || 'Failed to create collector token.');
    } finally {
      setTokenBusy(false);
    }
  };

  const handleRevokeToken = async (tok: CollectorTokenItem) => {
    if (!supabase || !user) return;
    setTokenBusy(true);
    setTokenError(null);
    try {
      const { error } = await supabase
        .from('collector_tokens')
        .update({ is_active: false })
        .eq('id', tok.id)
        .eq('owner_id', user.id);
      if (error) throw error;
      await loadCollectorTokens();
      onTriggerToast(`Revoked collector token "${tok.label}"`);
    } catch (err: any) {
      setTokenError(err?.message || 'Failed to revoke collector token.');
    } finally {
      setTokenBusy(false);
    }
  };

  const handleDeleteToken = async (tok: CollectorTokenItem) => {
    if (!supabase || !user) return;
    setTokenBusy(true);
    setTokenError(null);
    try {
      const { error } = await supabase
        .from('collector_tokens')
        .delete()
        .eq('id', tok.id)
        .eq('owner_id', user.id);
      if (error) throw error;
      await loadCollectorTokens();
      onTriggerToast(`Deleted collector token "${tok.label}"`);
    } catch (err: any) {
      setTokenError(err?.message || 'Failed to delete collector token.');
    } finally {
      setTokenBusy(false);
    }
  };

  const handleRotateToken = async (tok: CollectorTokenItem) => {
    if (!supabase || !user) return;
    setTokenLabel(tok.label);
    await handleRevokeToken(tok);
    await handleGenerateCollectorToken();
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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const ingestOrigin = typeof window !== 'undefined' ? window.location.origin : '';

  return (
    <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in duration-200">
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Operator profile and security settings"
        className="bg-white rounded-[32px] max-w-lg w-full max-h-[90vh] overflow-y-auto p-8 shadow-2xl border border-[#d4deda] relative"
      >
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

          {/* Quick Role Switcher (Demo mode only; authenticated users are bound to DB role) */}
          {user ? (
            <p className="text-[10px] text-[#6c8582] m-0">
              Role is enforced server-side from <code className="font-mono-code">public.user_profiles</code>.
            </p>
          ) : (
            <>
              <span className="text-[10px] font-bold text-[#334d4a] block mb-1">
                Switch Active Role (Demo RBAC Simulation):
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
            </>
          )}
        </div>

        {/* Admin User Role Management (ADMIN only) */}
        {user && role === 'ADMIN' && (
          <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] mb-6">
            <div className="flex justify-between items-center gap-2 mb-2.5">
              <span className="text-[10px] font-extrabold text-[#334d4a] uppercase tracking-wider flex items-center gap-1.5">
                <Users className="w-3.5 h-3.5 text-[#d49b28]" />
                Admin User Role Management
              </span>
              <button
                onClick={() => void loadTeamMembers()}
                disabled={teamLoading}
                className="px-2.5 py-1 rounded-full bg-white border border-[#d4deda] text-[10px] font-bold text-[#334d4a] cursor-pointer disabled:opacity-40"
              >
                {teamLoading ? 'Loading...' : 'Refresh'}
              </button>
            </div>
            {teamError && <p className="text-[11px] text-[#d94b4b] font-semibold mb-2 m-0">{teamError}</p>}
            {teamLoading && teamMembers.length === 0 ? (
              <p className="text-[11px] text-[#6c8582] m-0">Loading team profiles...</p>
            ) : teamMembers.length === 0 ? (
              <p className="text-[11px] text-[#6c8582] m-0">No user profiles found.</p>
            ) : (
              <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                {teamMembers.map((member) => {
                  const isSelf = member.id === user.id || member.user_id === user.id;
                  return (
                    <div
                      key={member.id}
                      className="flex items-center justify-between gap-2 bg-white px-2.5 py-2 rounded-xl border border-[#d4deda]"
                    >
                      <div className="min-w-0">
                        <div className="text-[11px] font-bold text-[#253835] truncate">
                          {member.name} {isSelf && <span className="text-[#6c8582]">(You)</span>}
                        </div>
                        <div className="text-[10px] text-[#6c8582] font-mono-code truncate">
                          {member.email}
                        </div>
                      </div>
                      <select
                        value={member.role}
                        disabled={teamBusyId === member.id || isSelf}
                        onChange={(e) => void handleUpdateMemberRole(member, e.target.value as UserRole)}
                        className="bg-[#f0f5f3] text-[#253835] text-[10px] font-bold px-2 py-1 rounded-lg border border-[#d4deda] outline-none cursor-pointer disabled:opacity-50"
                      >
                        <option value="VIEWER">VIEWER</option>
                        <option value="ANALYST">ANALYST</option>
                        <option value="SOC_LEAD">SOC_LEAD</option>
                        <option value="ADMIN">ADMIN</option>
                      </select>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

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
            <div className="space-y-2.5 text-[11px]">
              <p className="text-[#6c8582] m-0 font-mono-code break-all">
                Tenant Owner ID: <b className="text-[#253835]">{user.id}</b>
              </p>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={tokenLabel}
                  onChange={(e) => setTokenLabel(e.target.value)}
                  placeholder="Sensor label (e.g. prod-gateway-zeek)"
                  className="flex-1 px-2.5 py-1.5 rounded-lg border border-[#d4deda] text-[11px] bg-white outline-none"
                />
              </div>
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
                  <div className="flex justify-between items-start gap-2 text-white/75 break-all">
                    <span>
                      CYBERORBIT_INGEST_URL={ingestOrigin}/api/ingest/telemetry CYBERORBIT_COLLECTOR_TOKEN={generatedToken} python -m backend.collector.suricata_collector --watch
                    </span>
                    <button
                      onClick={() => {
                        void navigator.clipboard?.writeText(
                          `CYBERORBIT_INGEST_URL=${ingestOrigin}/api/ingest/telemetry CYBERORBIT_COLLECTOR_TOKEN=${generatedToken} python -m backend.collector.suricata_collector --watch`
                        );
                        onTriggerToast('Collector command copied');
                      }}
                      className="text-white/80 hover:text-white bg-white/10 p-1 rounded border-none cursor-pointer shrink-0"
                      title="Copy collector command"
                    >
                      <Copy className="w-3 h-3" />
                    </button>
                  </div>
                </div>
              )}

              {/* Existing Tokens List */}
              <div className="pt-1 space-y-1.5">
                {tokensLoading ? (
                  <p className="text-[#6c8582] m-0">Loading collector tokens...</p>
                ) : collectorTokens.length === 0 ? (
                  <p className="text-[#6c8582] m-0">No sensor tokens issued yet.</p>
                ) : (
                  collectorTokens.map((tok) => (
                    <div
                      key={tok.id}
                      className="flex items-center justify-between gap-2 bg-white px-2.5 py-2 rounded-xl border border-[#d4deda]"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="font-bold text-[#253835] truncate">{tok.label}</span>
                          <span
                            className={`text-[9px] font-bold px-1.5 py-0.5 rounded-full ${
                              tok.is_active
                                ? 'bg-[#e8f5e9] text-[#2d9d78]'
                                : 'bg-[#fde8e8] text-[#d94b4b]'
                            }`}
                          >
                            {tok.is_active ? 'ACTIVE' : 'REVOKED'}
                          </span>
                        </div>
                        <div className="text-[10px] text-[#6c8582] font-mono-code">
                          {tok.token_prefix}… · Last used:{' '}
                          {tok.last_used_at ? new Date(tok.last_used_at).toLocaleString() : 'Never'}
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        {tok.is_active && (
                          <>
                            <button
                              onClick={() => void handleRotateToken(tok)}
                              disabled={tokenBusy}
                              title="Rotate token"
                              className="p-1.5 rounded-lg bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] border-none cursor-pointer disabled:opacity-40"
                            >
                              <RefreshCw className="w-3 h-3" />
                            </button>
                            <button
                              onClick={() => void handleRevokeToken(tok)}
                              disabled={tokenBusy}
                              className="px-2 py-1 rounded-lg bg-[#fde8e8] hover:bg-[#f8d7da] text-[#d94b4b] text-[10px] font-bold border-none cursor-pointer disabled:opacity-40"
                            >
                              Revoke
                            </button>
                          </>
                        )}
                        {!tok.is_active && (
                          <button
                            onClick={() => void handleDeleteToken(tok)}
                            disabled={tokenBusy}
                            title="Delete revoked token"
                            className="p-1.5 rounded-lg bg-[#f0f5f3] hover:bg-[#fde8e8] text-[#6c8582] hover:text-[#d94b4b] border-none cursor-pointer disabled:opacity-40"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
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

        {/* Team / Organization Workspace */}
        {user && (
          <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] mb-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] font-extrabold text-[#334d4a] uppercase tracking-wider">
                Team / Organization Workspace
              </span>
              {activeOrgId && (
                <button
                  type="button"
                  onClick={() => void handleSwitchOrg(null)}
                  disabled={orgBusy}
                  className="text-[10px] font-bold text-[#6c8582] hover:text-[#253835] bg-white px-2.5 py-1 rounded-full border border-[#d4deda] cursor-pointer"
                >
                  Use Personal Workspace
                </button>
              )}
            </div>

            {orgs.length > 0 ? (
              <div className="space-y-1.5">
                {orgs.map((m: any) => {
                  const isActive = m.org_id === activeOrgId;
                  return (
                    <div
                      key={m.org_id}
                      className={`flex items-center justify-between px-3 py-2 rounded-xl border text-[11px] ${
                        isActive ? 'bg-[#e8f5e9]/60 border-[#2d9d78]' : 'bg-white border-[#d4deda]'
                      }`}
                    >
                      <div>
                        <span className="font-bold text-[#253835]">
                          {m.organizations?.name || m.org_id}
                        </span>
                        <span className="ml-2 text-[10px] font-bold text-[#6c8582]">({m.role})</span>
                      </div>
                      {isActive ? (
                        <span className="text-[10px] font-extrabold text-[#2d9d78]">ACTIVE</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void handleSwitchOrg(m.org_id)}
                          disabled={orgBusy}
                          className="px-2.5 py-1 rounded-full bg-[#334d4a] text-white text-[10px] font-bold border-none cursor-pointer disabled:opacity-40"
                        >
                          Switch
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="text-[11px] text-[#6c8582] m-0">
                Single-user tenant mode. Create an organization to collaborate with teammates.
              </p>
            )}

            {pendingInvites.map((inv) => (
              <div key={inv.org_id} className="flex items-center justify-between gap-2 text-[11px] text-[#253835]">
                <span>Invite to {inv.organizations?.name || inv.org_id} as {inv.role}</span>
                <button
                  type="button"
                  onClick={() => void handleAcceptInvite(inv.org_id)}
                  className="px-3 py-1.5 rounded-full bg-[#334d4a] text-white text-[10px] font-bold border-none cursor-pointer"
                >
                  Accept
                </button>
              </div>
            ))}

            <form onSubmit={handleCreateOrg} className="flex gap-2">
              <input
                type="text"
                value={orgNameInput}
                onChange={(e) => setOrgNameInput(e.target.value)}
                placeholder="New org name (e.g. Acme SecOps)"
                className="flex-1 px-2.5 py-1.5 rounded-lg border border-[#d4deda] text-[11px] bg-white outline-none"
              />
              <button
                type="submit"
                disabled={orgBusy || !orgNameInput.trim()}
                className="px-3 py-1.5 rounded-full bg-[#334d4a] text-white text-[10px] font-bold border-none cursor-pointer disabled:opacity-40"
              >
                {orgBusy ? 'Creating...' : 'Create Org'}
              </button>
            </form>

            {activeOrgId && (
              <div className="pt-2 border-t border-[#d4deda] space-y-2.5">
                <div className="text-[10px] font-extrabold text-[#334d4a] uppercase tracking-wider">
                  Organization Members & Invites
                </div>
                {orgMemberError && (
                  <p className="text-[11px] text-[#d94b4b] font-semibold m-0">{orgMemberError}</p>
                )}
                {(orgRequesterRole === 'ADMIN' || orgRequesterRole === 'SOC_LEAD') && (
                  <form onSubmit={handleInviteMember} className="flex flex-wrap gap-2">
                    <input
                      type="email"
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                      placeholder="Invite analyst by email..."
                      className="flex-1 min-w-[160px] px-2.5 py-1.5 rounded-lg border border-[#d4deda] text-[11px] bg-white outline-none"
                    />
                    <select
                      value={inviteRole}
                      onChange={(e) => setInviteRole(e.target.value as UserRole)}
                      className="px-2 py-1.5 rounded-lg border border-[#d4deda] text-[11px] font-bold bg-white text-[#253835]"
                    >
                      <option value="ADMIN">ADMIN</option>
                      <option value="SOC_LEAD">SOC_LEAD</option>
                      <option value="ANALYST">ANALYST</option>
                      <option value="VIEWER">VIEWER</option>
                    </select>
                    <button
                      type="submit"
                      disabled={inviteBusy || !inviteEmail.trim()}
                      className="px-3 py-1.5 rounded-full bg-[#d49b28] text-white text-[10px] font-bold border-none cursor-pointer disabled:opacity-40"
                    >
                      {inviteBusy ? 'Inviting...' : 'Invite'}
                    </button>
                  </form>
                )}

                <div className="space-y-1 max-h-36 overflow-y-auto">
                  {orgMembers.map((mem) => (
                    <div
                      key={mem.user_id}
                      className="flex items-center justify-between gap-2 bg-white px-2.5 py-1.5 rounded-xl border border-[#d4deda] text-[11px]"
                    >
                      <div className="min-w-0">
                        <div className="font-bold text-[#253835] truncate">{mem.name || 'SOC Member'}</div>
                        <div className="text-[10px] text-[#6c8582] truncate">{mem.email || mem.user_id}</div>
                      </div>
                      {orgRequesterRole === 'ADMIN' && mem.user_id !== user.id ? (
                        <select
                          value={mem.role}
                          onChange={(e) => void handleUpdateOrgMemberRole(mem.user_id, e.target.value as UserRole)}
                          className="px-2 py-1 rounded-lg border border-[#d4deda] text-[10px] font-bold bg-[#f8faf9] text-[#253835]"
                        >
                          <option value="ADMIN">ADMIN</option>
                          <option value="SOC_LEAD">SOC_LEAD</option>
                          <option value="ANALYST">ANALYST</option>
                          <option value="VIEWER">VIEWER</option>
                        </select>
                      ) : (
                        <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-[#f0f5f3] text-[#334d4a]">
                          {mem.role}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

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
