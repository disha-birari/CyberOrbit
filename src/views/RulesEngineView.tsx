import React, { useCallback, useEffect, useState } from 'react';
import { SecurityRule } from '../types';
import { logAuditAction } from '../lib/auditLogger';
import { useAuth } from '../context/AuthContext';
import { authorizedFetch } from '../lib/apiClient';
import { supabase } from '../lib/supabase';
import {
  SlidersHorizontal,
  Plus,
  Power,
  Terminal,
  Play,
  CheckCircle2,
  Shield,
  Lock,
  Pencil,
  Trash2,
  ArrowUp,
  ArrowDown,
  Download,
  Cpu,
  RefreshCw,
} from 'lucide-react';

interface RulesEngineViewProps {
  rules: SecurityRule[];
  onToggleRule: (id: string) => void;
  onAddRule: (
    rule: SecurityRule
  ) => Promise<{ ok: boolean; error?: string; rule?: SecurityRule } | void> | void;
  onUpdateRule?: (
    id: string,
    patch: Partial<Pick<SecurityRule, 'name' | 'pattern' | 'action' | 'category' | 'priority'>>
  ) => Promise<{ ok: boolean; error?: string }>;
  onDeleteRule?: (id: string) => Promise<{ ok: boolean; error?: string }>;
  onReorderRule?: (id: string, direction: 'up' | 'down') => Promise<{ ok: boolean; error?: string }>;
}

export const RulesEngineView: React.FC<RulesEngineViewProps> = ({
  rules,
  onToggleRule,
  onAddRule,
  onUpdateRule,
  onDeleteRule,
  onReorderRule,
}) => {
  const { profile, permissions, role } = useAuth();
  const [testPayload, setTestPayload] = useState("GET /search?q=1' OR '1'='1 HTTP/1.1");
  const [testPattern, setTestPattern] = useState("(union\\s+select|select\\s+.*\\s+from|'\\s*or\\s*'1'='1')");
  const [testResult, setTestResult] = useState<{ matched: boolean; matchText?: string } | null>(null);

  // Add / Edit rule modal state
  const [isAddOpen, setIsAddOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [newRuleName, setNewRuleName] = useState('');
  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRuleAction, setNewRuleAction] = useState<SecurityRule['action']>('BLOCK');
  const [newRuleCategory, setNewRuleCategory] = useState('Application Layer');

  // NL-to-Rule AI Generator state
  const [nlPrompt, setNlPrompt] = useState('');
  const [nlGenerating, setNlGenerating] = useState(false);

  // Alert Suppression Rules state
  interface SuppressionRuleItem {
    id: string;
    rule_id?: string | null;
    source_ip?: string | null;
    asset?: string | null;
    reason: string;
    expires_at: string;
    created_by: string;
  }
  const [suppressionRules, setSuppressionRules] = useState<SuppressionRuleItem[]>([]);
  const [supRuleId, setSupRuleId] = useState('');
  const [supSourceIp, setSupSourceIp] = useState('');
  const [supAsset, setSupAsset] = useState('');
  const [supReason, setSupReason] = useState('');
  const [supDays, setSupDays] = useState(7);
  const [supError, setSupError] = useState<string | null>(null);
  const [supSaving, setSupSaving] = useState(false);

  const loadSuppressionRules = useCallback(async () => {
    try {
      const res = await authorizedFetch('/api/suppression-rules');
      if (!res.ok) return;
      const data = await res.json().catch(() => ({}));
      if (Array.isArray(data.rules)) setSuppressionRules(data.rules);
    } catch {
      // Non-fatal
    }
  }, []);

  useEffect(() => {
    void loadSuppressionRules();
  }, [loadSuppressionRules]);

  const handleCreateSuppressionRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setSupError(null);
    if (!supRuleId.trim() && !supSourceIp.trim() && !supAsset.trim()) {
      setSupError('Provide at least one matcher: Rule ID, Source IP, or Asset.');
      return;
    }
    if (supReason.trim().length < 3) {
      setSupError('Provide a reason (minimum 3 characters).');
      return;
    }
    setSupSaving(true);
    try {
      const expiresAt = new Date(Date.now() + Math.max(1, supDays) * 86_400_000).toISOString();
      const res = await authorizedFetch('/api/suppression-rules', {
        method: 'POST',
        body: JSON.stringify({
          rule_id: supRuleId.trim() || null,
          source_ip: supSourceIp.trim() || null,
          asset: supAsset.trim() || null,
          reason: supReason.trim(),
          expires_at: expiresAt,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setSupRuleId('');
      setSupSourceIp('');
      setSupAsset('');
      setSupReason('');
      await loadSuppressionRules();
    } catch (err: any) {
      setSupError(err?.message || 'Failed to create suppression rule.');
    } finally {
      setSupSaving(false);
    }
  };

  const handleDeleteSuppressionRule = async (id: string) => {
    try {
      const res = await authorizedFetch(`/api/suppression-rules/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setSuppressionRules((prev) => prev.filter((r) => r.id !== id));
      }
    } catch {
      // Non-fatal
    }
  };

  const handleGenerateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nlPrompt.trim()) return;
    setNlGenerating(true);
    try {
      const res = await authorizedFetch('/api/rules/generate', {
        method: 'POST',
        body: JSON.stringify({ description: nlPrompt.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setNewRuleName(data.name || '');
      setNewRulePattern(data.pattern || '');
      setTestPattern(data.pattern || '');
      if (data.action) setNewRuleAction(data.action);
      if (data.category) setNewRuleCategory(data.category);
      setIsAddOpen(true);
    } catch (err: any) {
      setMlMessage(err?.message || 'Failed to generate rule from description.');
    } finally {
      setNlGenerating(false);
    }
  };

  // ML Ops & Explainability state
  const [mlMeta, setMlMeta] = useState<Record<string, any> | null>(null);
  const [mlAlerts, setMlAlerts] = useState<any[]>([]);
  const [mlBusy, setMlBusy] = useState(false);
  const [mlMessage, setMlMessage] = useState<string | null>(null);

  // Sigma Rule Registry state
  const [sigmaRules, setSigmaRules] = useState<any[]>([]);
  const [sigmaMatches, setSigmaMatches] = useState<any[]>([]);
  const [sigmaRunning, setSigmaRunning] = useState(false);

  const loadSigmaRegistry = useCallback(async () => {
    try {
      const res = await authorizedFetch('/api/rules/sigma');
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.rules)) setSigmaRules(data.rules);
    } catch {
      // Non-fatal
    }
  }, []);

  const handleRunSigmaAgainstEvents = async () => {
    setSigmaRunning(true);
    try {
      const res = await authorizedFetch('/api/rules/sigma/run', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (Array.isArray(data.rules)) setSigmaRules(data.rules);
      setSigmaMatches(Array.isArray(data.matches) ? data.matches : []);
    } catch {
      // Non-fatal
    } finally {
      setSigmaRunning(false);
    }
  };

  const loadMlStatus = useCallback(async () => {
    try {
      const res = await authorizedFetch('/api/ml/status');
      if (!res.ok) return;
      const data = await res.json();
      setMlMeta(data.metadata || null);
      setMlAlerts(Array.isArray(data.recent_ml_alerts) ? data.recent_ml_alerts : []);
    } catch {
      // Non-fatal
    }
  }, []);

  useEffect(() => {
    void loadMlStatus();
    void loadSigmaRegistry();
  }, [loadMlStatus, loadSigmaRegistry]);

  const handleRetrainMl = async () => {
    setMlBusy(true);
    setMlMessage(null);
    try {
      const res = await authorizedFetch('/api/ml/retrain', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status} retraining model`);
      setMlMeta(data.metadata || null);
      setMlMessage(
        `Retrained IsolationForest on ${data.metadata?.real_events_used ?? 0} tenant flows (+${data.metadata?.augmented_baseline_samples ?? 0} baseline).`
      );
    } catch (err: any) {
      setMlMessage(err?.message || 'Model retraining failed.');
    } finally {
      setMlBusy(false);
    }
  };

  const handleMarkFalsePositive = async (alertId: string) => {
    try {
      const res = await authorizedFetch('/api/ml/feedback', {
        method: 'POST',
        body: JSON.stringify({
          alert_id: alertId,
          verdict: 'FALSE_POSITIVE',
          tuning_reason: 'Marked false positive from Rules Engine view',
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setMlMessage(data.error || `HTTP ${res.status} marking alert as false positive.`);
        return;
      }
      setMlAlerts((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, status: 'DISMISSED' } : a))
      );
      setMlMessage(`Alert ${alertId.slice(0, 8)} marked DISMISSED (False Positive feedback recorded).`);
    } catch (err: any) {
      setMlMessage(err?.message || 'Failed to record false positive feedback.');
    }
  };

  const handleTestRegex = () => {
    try {
      const jsSafePattern = testPattern.replace(/^\(\?i\)/, '');
      const regex = new RegExp(jsSafePattern, 'i');
      const match = testPayload.match(regex);
      if (match) {
        setTestResult({ matched: true, matchText: match[0] });
      } else {
        setTestResult({ matched: false });
      }
    } catch {
      setTestResult({ matched: false, matchText: 'Invalid Regex Expression Syntax' });
    }
  };

  const openEditModal = (rule: SecurityRule) => {
    setEditingRuleId(rule.id);
    setNewRuleName(rule.name);
    setNewRulePattern(rule.pattern);
    setNewRuleAction(rule.action);
    setNewRuleCategory(rule.category);
    setIsAddOpen(true);
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!permissions.canManageSecurityRules) return;
    if (!newRuleName.trim() || !newRulePattern.trim()) return;

    if (editingRuleId && onUpdateRule) {
      const prev = rules.find((r) => r.id === editingRuleId);
      const res = await onUpdateRule(editingRuleId, {
        name: newRuleName.trim(),
        pattern: newRulePattern.trim(),
        action: newRuleAction,
        category: newRuleCategory,
      });
      if (res.ok) {
        void logAuditAction({
          user: profile?.email || 'ANALYST',
          action: 'RULE_UPDATED',
          entity: editingRuleId,
          old_value: prev ?? null,
          new_value: {
            name: newRuleName.trim(),
            pattern: newRulePattern.trim(),
            action: newRuleAction,
            category: newRuleCategory,
          },
        });
      }
      setEditingRuleId(null);
      setIsAddOpen(false);
      setNewRuleName('');
      setNewRulePattern('');
      return;
    }

    const generatedId =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : '00000000-0000-4000-8000-' + Date.now().toString(16).padStart(12, '0');

    const rule: SecurityRule = {
      id: generatedId,
      name: newRuleName.trim(),
      pattern: newRulePattern.trim(),
      action: newRuleAction,
      status: 'ACTIVE',
      matchesCount: 0,
      priority: rules.length + 1,
      category: newRuleCategory,
      lastTriggered: 'Never',
    };

    const res = await onAddRule(rule);
    if (!res || res.ok) {
      const persistedRule = res?.rule || rule;
      await logAuditAction({
        user: profile?.email || 'ANALYST',
        action: 'RULE_CREATED',
        entity: persistedRule.id,
        old_value: null,
        new_value: persistedRule,
      });
    }

    setEditingRuleId(null);
    setIsAddOpen(false);
    setNewRuleName('');
    setNewRulePattern('');
  };

  const sortedRules = [...rules].sort((a, b) => a.priority - b.priority);

  const handleExportRules = (format: 'suricata' | 'modsecurity') => {
    const active = sortedRules.filter((r) => r.status === 'ACTIVE');
    const lines =
      format === 'suricata'
        ? active.map((r, idx) => {
            const action = r.action === 'BLOCK' ? 'drop' : 'alert';
            const msg = r.name.replace(/"/g, '\\"');
            const pcre = r.pattern.replace(/"/g, '\\"');
            return `${action} http any any -> any any (msg:"CyberOrbit: ${msg}"; pcre:"/${pcre}/i"; sid:${9000001 + idx}; rev:1;)`;
          })
        : active.map((r, idx) => {
            const action = r.action === 'BLOCK' ? 'deny,status:403' : r.action === 'RATE_LIMIT' ? 'deny,status:429' : 'pass';
            const msg = r.name.replace(/'/g, '');
            const rx = r.pattern.replace(/"/g, '\\"');
            return `SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "@rx ${rx}" "id:${910001 + idx},phase:2,${action},log,msg:'CyberOrbit: ${msg}'"`;
          });
    const content = [
      `# CyberOrbit ${format === 'suricata' ? 'Suricata' : 'ModSecurity'} Rules Export (${new Date().toISOString()})`,
      ...lines,
      '',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = format === 'suricata' ? 'cyberorbit-waf.rules' : 'cyberorbit-modsecurity.conf';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Top Banner */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <SlidersHorizontal className="w-5 h-5 text-[#d49b28]" />
            <span>WAF & Edge Rule Configuration Engine</span>
          </h2>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Deploy dynamic pattern-matching filters, TCP flags, and bot-mitigation policies.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleExportRules('suricata')}
            disabled={rules.length === 0}
            className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] px-4 py-2.5 rounded-full font-bold text-xs border border-[#d4deda] cursor-pointer flex items-center gap-1.5 transition-colors disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export .rules</span>
          </button>
          <button
            onClick={() => handleExportRules('modsecurity')}
            disabled={rules.length === 0}
            className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] px-4 py-2.5 rounded-full font-bold text-xs border border-[#d4deda] cursor-pointer flex items-center gap-1.5 transition-colors disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export ModSecurity</span>
          </button>
          {permissions.canManageSecurityRules ? (
            <button
              onClick={() => setIsAddOpen(true)}
              className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-5 py-2.5 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-2 transition-colors shadow-md"
            >
              <Plus className="w-4 h-4" />
              <span>Deploy New Rule</span>
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full bg-[#f0f5f3] border border-[#d4deda] text-xs font-bold text-[#6c8582]">
              <Lock className="w-3.5 h-3.5" />
              <span>Rule Management Restricted ({role})</span>
            </span>
          )}
        </div>
      </div>

      {/* NL-to-Rule AI Generator */}
      {permissions.canManageSecurityRules && (
        <form
          onSubmit={handleGenerateRule}
          className="bg-white rounded-[24px] p-4 border border-[#d4deda] shadow-xs flex flex-wrap items-center gap-3"
        >
          <span className="text-[11px] font-extrabold text-[#334d4a] uppercase tracking-wider px-2">
            AI Rule Synthesizer
          </span>
          <input
            type="text"
            value={nlPrompt}
            onChange={(e) => setNlPrompt(e.target.value)}
            placeholder="Describe threat in plain English (e.g. Block SQL injection union select or xp_cmdshell)..."
            className="flex-1 min-w-[240px] bg-[#f0f5f3] border border-[#d4deda] px-4 py-2 rounded-full text-xs text-[#253835] outline-none"
          />
          <button
            type="submit"
            disabled={nlGenerating || !nlPrompt.trim()}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-5 py-2 rounded-full text-xs font-bold border-none cursor-pointer disabled:opacity-40"
          >
            {nlGenerating ? 'Synthesizing...' : 'Generate Rule'}
          </button>
        </form>
      )}

      {/* Regex Pattern Tester Console */}
      <div className="bg-[#334d4a] text-white rounded-[32px] p-6 border border-white/10 shadow-xl">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-5 h-5 text-[#d49b28]" />
            <h3 className="font-display text-base font-bold text-white m-0">
              Interactive Rule Regex Tester
            </h3>
          </div>
          <span className="text-[10px] font-mono-code bg-white/10 text-[#d49b28] px-2.5 py-1 rounded">
            PCRE2 ENGINE ACTIVE
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
          <div>
            <label className="text-[11px] font-bold text-white/70 block mb-1">
              REGULAR EXPRESSION PATTERN
            </label>
            <input
              type="text"
              value={testPattern}
              onChange={(e) => setTestPattern(e.target.value)}
              className="w-full bg-white/10 border border-white/20 px-3.5 py-2 rounded-xl text-xs font-mono-code text-[#d49b28] outline-none"
            />
          </div>

          <div>
            <label className="text-[11px] font-bold text-white/70 block mb-1">
              TEST PACKET / HTTP PAYLOAD
            </label>
            <input
              type="text"
              value={testPayload}
              onChange={(e) => setTestPayload(e.target.value)}
              className="w-full bg-white/10 border border-white/20 px-3.5 py-2 rounded-xl text-xs font-mono-code text-white outline-none"
            />
          </div>
        </div>

        <div className="flex items-center justify-between">
          <button
            onClick={handleTestRegex}
            className="bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold py-2 px-5 rounded-full text-xs border-none cursor-pointer flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>Test Pattern Match</span>
          </button>

          {testResult && (
            <div
              className={`text-xs font-bold px-4 py-1.5 rounded-full flex items-center gap-2 ${
                testResult.matched
                  ? 'bg-[#d94b4b] text-white'
                  : 'bg-[#2d9d78] text-white'
              }`}
            >
              <span>
                {testResult.matched
                  ? `MATCH DETECTED: "${testResult.matchText}"`
                  : 'NO MATCH - PAYLOAD CLEARED'}
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Rules Table */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="font-display text-base font-extrabold text-[#253835] mb-4">
          Active Security Rules ({rules.length})
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#d4deda]">
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  RULE NAME
                </th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  PATTERN / REGEX
                </th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  ACTION
                </th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  MATCHES
                </th>
                <th className="text-right py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  STATUS
                </th>
              </tr>
            </thead>
            <tbody>
              {sortedRules.map((rule, idx) => (
                <tr key={rule.id} className="border-b border-[#edf2f0] hover:bg-[#f0f5f3]">
                  <td className="py-3.5 px-3">
                    <b className="block text-[#253835] font-bold">{rule.name}</b>
                    <small className="text-[#6c8582] text-[10px] block">
                      {rule.category} · Priority #{rule.priority}
                    </small>
                  </td>
                  <td className="py-3.5 px-3 font-mono-code text-[11px] text-[#334d4a]">
                    {rule.pattern}
                  </td>
                  <td className="py-3.5 px-3 font-bold">
                    <span
                      className={`px-2.5 py-1 rounded-full text-[10px] ${
                        rule.action === 'BLOCK'
                          ? 'bg-[#fde8e8] text-[#d94b4b]'
                          : rule.action === 'RATE_LIMIT'
                          ? 'bg-[#fdf3e1] text-[#b8821a]'
                          : 'bg-[#e3f2fd] text-[#1976d2]'
                      }`}
                    >
                      {rule.action}
                    </span>
                  </td>
                  <td className="py-3.5 px-3 font-mono-code font-semibold text-[#253835]">
                    {rule.matchesCount.toLocaleString()}
                  </td>
                  <td className="py-3.5 px-3 text-right">
                    <div className="flex items-center justify-end gap-1.5">
                      {onReorderRule && (
                        <>
                          <button
                            disabled={!permissions.canManageSecurityRules || idx === 0}
                            onClick={() => void onReorderRule(rule.id, 'up')}
                            title="Move priority up"
                            className="p-1.5 rounded-lg bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] border-none cursor-pointer disabled:opacity-35"
                          >
                            <ArrowUp className="w-3 h-3" />
                          </button>
                          <button
                            disabled={!permissions.canManageSecurityRules || idx === sortedRules.length - 1}
                            onClick={() => void onReorderRule(rule.id, 'down')}
                            title="Move priority down"
                            className="p-1.5 rounded-lg bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] border-none cursor-pointer disabled:opacity-35"
                          >
                            <ArrowDown className="w-3 h-3" />
                          </button>
                        </>
                      )}
                      {onUpdateRule && (
                        <button
                          disabled={!permissions.canManageSecurityRules}
                          onClick={() => openEditModal(rule)}
                          title="Edit rule"
                          className="p-1.5 rounded-lg bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] border-none cursor-pointer disabled:opacity-40"
                        >
                          <Pencil className="w-3 h-3" />
                        </button>
                      )}
                      {onDeleteRule && (
                        <button
                          disabled={!permissions.canManageSecurityRules}
                          onClick={async () => {
                            const res = await onDeleteRule(rule.id);
                            if (res.ok) {
                              void logAuditAction({
                                user: profile?.email || 'ANALYST',
                                action: 'RULE_UPDATED',
                                entity: rule.id,
                                old_value: rule,
                                new_value: { deleted: true },
                              });
                            }
                          }}
                          title="Delete rule"
                          className="p-1.5 rounded-lg bg-[#fde8e8] hover:bg-[#f8d7da] text-[#d94b4b] border-none cursor-pointer disabled:opacity-40"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      )}
                      <button
                        disabled={!permissions.canManageSecurityRules}
                        onClick={() => onToggleRule(rule.id)}
                        className={`px-3 py-1 rounded-full text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5 transition-all disabled:opacity-50 ${
                          rule.status === 'ACTIVE'
                            ? 'bg-[#2d9d78] text-white'
                            : 'bg-[#dce3e0] text-[#6c8582]'
                        }`}
                      >
                        <Power className="w-3 h-3" />
                        <span>{rule.status}</span>
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* ML Anomaly Ops & Explainability Panel */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex flex-wrap justify-between items-center gap-3 mb-4">
          <div>
            <h3 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
              <Cpu className="w-4 h-4 text-[#d49b28]" />
              <span>IsolationForest ML Anomaly Ops & Explainability</span>
            </h3>
            <p className="text-xs text-[#6c8582] mt-0.5 m-0">
              Model {mlMeta?.model_version || 'v1.0.0'} · Trained on{' '}
              {mlMeta?.num_samples_trained ?? '—'} samples · Contamination{' '}
              {mlMeta?.contamination ?? 0.05}
            </p>
          </div>
          {permissions.canManageSecurityRules && (
            <button
              onClick={() => void handleRetrainMl()}
              disabled={mlBusy}
              className="bg-[#334d4a] hover:bg-[#253835] text-white px-4 py-2 rounded-full text-xs font-bold border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${mlBusy ? 'animate-spin' : ''}`} />
              <span>{mlBusy ? 'Retraining...' : 'Retrain Model'}</span>
            </button>
          )}
        </div>

        {mlMessage && (
          <div className="mb-3 bg-[#f0f5f3] border border-[#d4deda] text-[#253835] px-3.5 py-2 rounded-xl text-xs font-semibold">
            {mlMessage}
          </div>
        )}

        {mlAlerts.length === 0 ? (
          <p className="text-xs text-[#6c8582] m-0">
            No recent IsolationForest ML anomaly alerts recorded yet.
          </p>
        ) : (
          <div className="space-y-2">
            {mlAlerts.slice(0, 5).map((alt) => {
              const drivers: any[] = alt?.raw_event?.ml_explanation?.top_contributing_features || [];
              return (
                <div
                  key={alt.id}
                  className="flex flex-wrap items-center justify-between gap-2 bg-[#f8faf9] p-3 rounded-2xl border border-[#d4deda] text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-bold text-[#253835]">
                      {alt.ip} → {alt.asset} ({alt.confidence}% confidence)
                    </div>
                    <div className="text-[11px] text-[#6c8582] font-mono-code truncate">
                      {drivers.length > 0
                        ? drivers.map((d) => `${d.feature} (${d.z_score}σ)`).join(', ')
                        : alt.payload_snippet}
                    </div>
                  </div>
                  <button
                    disabled={!permissions.canTriageAlerts || alt.status === 'DISMISSED'}
                    onClick={() => void handleMarkFalsePositive(alt.id)}
                    className="px-3 py-1 rounded-full bg-white border border-[#d4deda] text-[11px] font-bold text-[#334d4a] cursor-pointer disabled:opacity-45"
                  >
                    {alt.status === 'DISMISSED' ? 'False Positive Marked' : 'Mark False Positive'}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Sigma Rule Registry (Test Case, Owner, Last-Fired Date, Health Status & Live Event Runner) */}
      <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs" data-testid="sigma-registry-panel">
        <div className="flex flex-wrap justify-between items-center gap-3 mb-4">
          <div>
            <h3 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
              <Shield className="w-4 h-4 text-[#d49b28]" />
              <span>Sigma Rule Registry</span>
            </h3>
            <p className="text-xs text-[#6c8582] mt-0.5 m-0">
              Every rule carries a positive/negative test case, owner, last-fired timestamp, and verified health status.
            </p>
          </div>
          <button
            type="button"
            disabled={sigmaRunning || !permissions.canTriageAlerts}
            onClick={() => void handleRunSigmaAgainstEvents()}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-4 py-2 rounded-full text-xs font-bold border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{sigmaRunning ? 'Running Sigma...' : 'Run Against Events'}</span>
          </button>
        </div>

        {sigmaRules.length === 0 ? (
          <p className="text-xs text-[#6c8582] m-0">Loading Sigma rule registry...</p>
        ) : (
          <div className="flex flex-col gap-2.5">
            {sigmaRules.map((sr) => (
              <div
                key={sr.id}
                className="rounded-xl border border-[#d4deda] bg-[#f8faf9] p-3.5 flex flex-wrap justify-between items-center gap-3"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono-code text-[11px] font-bold text-[#334d4a]">{sr.id}</span>
                    <span className="text-xs font-extrabold text-[#253835]">{sr.title}</span>
                    <span
                      className={`text-[10px] font-extrabold px-2 py-0.5 rounded-full ${
                        sr.healthStatus === 'HEALTHY'
                          ? 'bg-[#e8f5e9] text-[#1b5e20]'
                          : 'bg-[#fde8e8] text-[#a61b1b]'
                      }`}
                    >
                      {sr.healthStatus}
                    </span>
                  </div>
                  <div className="text-[11px] text-[#6c8582] flex flex-wrap gap-3">
                    <span>Owner: <strong className="text-[#253835]">{sr.owner}</strong></span>
                    <span>
                      Last Fired:{' '}
                      <strong className="text-[#253835]">
                        {sr.lastFiredAt ? new Date(sr.lastFiredAt).toLocaleString() : 'Never fired'}
                      </strong>
                    </span>
                    <span
                      className={`font-bold ${
                        sr.lastFiredAt ? 'text-[#2d9d78]' : 'text-[#8a5d0b]'
                      }`}
                    >
                      Monitor: {sr.lastFiredAt ? 'ACTIVE' : 'SILENT (NEVER FIRED)'}
                    </span>
                    <span>
                      Test Case:{' '}
                      <strong className={sr.testCase?.lastTestPassed ? 'text-[#2d9d78]' : 'text-[#a61b1b]'}>
                        {sr.testCase?.lastTestPassed ? 'PASS' : 'FAIL'}
                      </strong>
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {sigmaMatches.length > 0 && (
          <div className="mt-3 text-xs font-semibold text-[#2d9d78]">
            Matched {sigmaMatches.length} event(s): {sigmaMatches.map((m) => `${m.ruleId}→${m.eventId}`).join(', ')}
          </div>
        )}
      </div>

      {/* Add Rule Modal */}
      {isAddOpen && (
        <div className="fixed inset-0 z-50 bg-black/40 backdrop-blur-xs grid place-items-center p-4">
          <form
            onSubmit={handleCreateRule}
            className="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl border border-[#d4deda] relative"
          >
            <h3 className="font-display text-lg font-bold text-[#253835] mb-4">
              {editingRuleId ? 'Edit WAF Security Rule' : 'Deploy New WAF Security Rule'}
            </h3>

            <div className="flex flex-col gap-3 mb-5">
              <div>
                <label className="text-xs font-bold text-[#6c8582] block mb-1">
                  Rule Name
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Zero-Day Exploit Filter"
                  value={newRuleName}
                  onChange={(e) => setNewRuleName(e.target.value)}
                  className="w-full border border-[#d4deda] p-2.5 rounded-xl text-xs outline-none"
                />
              </div>

              <div>
                <label className="text-xs font-bold text-[#6c8582] block mb-1">
                  Regex Pattern
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. (?i)(eval\(|base64_decode)"
                  value={newRulePattern}
                  onChange={(e) => setNewRulePattern(e.target.value)}
                  className="w-full border border-[#d4deda] p-2.5 rounded-xl text-xs font-mono-code outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs font-bold text-[#6c8582] block mb-1">
                    Enforcement Action
                  </label>
                  <select
                    value={newRuleAction}
                    onChange={(e) => setNewRuleAction(e.target.value as any)}
                    className="w-full border border-[#d4deda] p-2.5 rounded-xl text-xs outline-none"
                  >
                    <option value="BLOCK">BLOCK</option>
                    <option value="RATE_LIMIT">RATE_LIMIT</option>
                    <option value="CHALLENGE">CHALLENGE</option>
                    <option value="LOG">LOG ONLY</option>
                  </select>
                </div>

                <div>
                  <label className="text-xs font-bold text-[#6c8582] block mb-1">
                    Category
                  </label>
                  <select
                    value={newRuleCategory}
                    onChange={(e) => setNewRuleCategory(e.target.value)}
                    className="w-full border border-[#d4deda] p-2.5 rounded-xl text-xs outline-none"
                  >
                    <option value="Application Layer">Application Layer</option>
                    <option value="Network Transport">Network Transport</option>
                    <option value="Bot Mitigation">Bot Mitigation</option>
                    <option value="Geofencing">Geofencing</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-3">
              <button
                type="button"
                onClick={() => setIsAddOpen(false)}
                className="bg-[#dce3e0] text-[#253835] font-bold px-4 py-2 rounded-full text-xs border-none cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold px-5 py-2 rounded-full text-xs border-none cursor-pointer"
              >
                Deploy Rule
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Alert Suppression Rules (Mute harmless alerts with reason & expiry) */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
        <div className="flex flex-wrap justify-between items-center gap-3">
          <div>
            <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
              Alert Suppression Rules (Mute with Reason & Expiry)
            </h3>
            <p className="text-xs text-[#6c8582] mt-0.5 m-0">
              Automatically mute known harmless alerts matching a Rule ID, Source IP, or Asset until the expiry date.
            </p>
          </div>
          <span className="text-[11px] font-bold px-3 py-1 rounded-full bg-[#eef2f0] text-[#334d4a]">
            {suppressionRules.length} active
          </span>
        </div>

        <form onSubmit={handleCreateSuppressionRule} className="grid grid-cols-1 md:grid-cols-6 gap-2.5">
          <input
            type="text"
            value={supRuleId}
            onChange={(e) => setSupRuleId(e.target.value)}
            placeholder="Rule ID (e.g. SIGMA-001)"
            className="border border-[#d4deda] rounded-xl px-3 py-2 text-xs text-[#253835] outline-none"
          />
          <input
            type="text"
            value={supSourceIp}
            onChange={(e) => setSupSourceIp(e.target.value)}
            placeholder="Source IP (optional)"
            className="border border-[#d4deda] rounded-xl px-3 py-2 text-xs text-[#253835] outline-none"
          />
          <input
            type="text"
            value={supAsset}
            onChange={(e) => setSupAsset(e.target.value)}
            placeholder="Asset (optional)"
            className="border border-[#d4deda] rounded-xl px-3 py-2 text-xs text-[#253835] outline-none"
          />
          <input
            type="text"
            value={supReason}
            onChange={(e) => setSupReason(e.target.value)}
            placeholder="Reason (required)"
            className="border border-[#d4deda] rounded-xl px-3 py-2 text-xs text-[#253835] outline-none md:col-span-2"
          />
          <div className="flex gap-2">
            <select
              value={supDays}
              onChange={(e) => setSupDays(Number(e.target.value))}
              className="border border-[#d4deda] rounded-xl px-2.5 py-2 text-xs text-[#253835] outline-none"
            >
              <option value={1}>1 day</option>
              <option value={7}>7 days</option>
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
            </select>
            <button
              type="submit"
              disabled={supSaving}
              className="bg-[#334d4a] hover:bg-[#253835] text-white font-bold px-3.5 py-2 rounded-xl text-xs border-none cursor-pointer disabled:opacity-50"
            >
              {supSaving ? 'Saving...' : 'Mute'}
            </button>
          </div>
        </form>

        {supError && <p className="text-xs font-semibold text-[#d94b4b] m-0">{supError}</p>}

        {suppressionRules.length === 0 ? (
          <p className="text-xs text-[#6c8582] m-0">No active alert suppression rules.</p>
        ) : (
          <div className="space-y-2">
            {suppressionRules.map((sr) => (
              <div
                key={sr.id}
                className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 rounded-2xl bg-[#f7faf9] border border-[#e3ebe8] text-xs"
              >
                <div className="space-y-0.5">
                  <div className="font-bold text-[#253835]">
                    {[
                      sr.rule_id ? `Rule: ${sr.rule_id}` : null,
                      sr.source_ip ? `IP: ${sr.source_ip}` : null,
                      sr.asset ? `Asset: ${sr.asset}` : null,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </div>
                  <div className="text-[#6c8582]">
                    Reason: {sr.reason} · Expires {new Date(sr.expires_at).toLocaleDateString()} · By {sr.created_by}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void handleDeleteSuppressionRule(sr.id)}
                  className="text-[#d94b4b] hover:underline font-bold bg-transparent border-none cursor-pointer text-xs"
                >
                  Remove
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
