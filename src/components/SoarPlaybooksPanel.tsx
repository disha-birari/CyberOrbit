import React, { useCallback, useEffect, useState } from 'react';
import {
  Bell,
  Play,
  Plus,
  Power,
  ShieldAlert,
  Sparkles,
  Trash2,
  Workflow,
} from 'lucide-react';
import { authorizedFetch } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';

export interface SoarPlaybookRecord {
  id: string;
  name: string;
  description?: string | null;
  enabled: boolean;
  trigger_severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'ANY';
  require_threat_intel: boolean;
  action_notify_webhook: boolean;
  action_queue_block_ip: boolean;
  action_block_ttl_minutes: number;
  action_auto_create_incident: boolean;
  execution_count: number;
  last_triggered_at?: string | null;
}

interface SoarPlaybooksPanelProps {
  onTriggerToast: (msg: string) => void;
  onPlaybookTriggered?: () => void;
}

export const SoarPlaybooksPanel: React.FC<SoarPlaybooksPanelProps> = ({
  onTriggerToast,
  onPlaybookTriggered,
}) => {
  const { permissions } = useAuth();
  const [playbooks, setPlaybooks] = useState<SoarPlaybookRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Builder form state
  const [name, setName] = useState('');
  const [triggerSeverity, setTriggerSeverity] = useState<SoarPlaybookRecord['trigger_severity']>('CRITICAL');
  const [requireThreatIntel, setRequireThreatIntel] = useState(true);
  const [notifyWebhook, setNotifyWebhook] = useState(true);
  const [queueBlockIp, setQueueBlockIp] = useState(true);
  const [blockTtlMinutes, setBlockTtlMinutes] = useState(60);
  const [autoCreateIncident, setAutoCreateIncident] = useState(true);
  const [testIp, setTestIp] = useState('');
  const [testAsset, setTestAsset] = useState('');

  const loadPlaybooks = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/playbooks');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setPlaybooks(Array.isArray(data.playbooks) ? data.playbooks : []);
    } catch (err: any) {
      setError(err?.message || 'Failed to load SOAR playbooks.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPlaybooks();
  }, [loadPlaybooks]);

  const applyCriticalTemplate = () => {
    setShowCreateForm(true);
    setName('Critical Threat-Intel Auto-Containment');
    setTriggerSeverity('CRITICAL');
    setRequireThreatIntel(true);
    setNotifyWebhook(true);
    setQueueBlockIp(true);
    setBlockTtlMinutes(60);
    setAutoCreateIncident(true);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/playbooks', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          trigger_severity: triggerSeverity,
          require_threat_intel: requireThreatIntel,
          action_notify_webhook: notifyWebhook,
          action_queue_block_ip: queueBlockIp,
          action_block_ttl_minutes: blockTtlMinutes,
          action_auto_create_incident: autoCreateIncident,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setName('');
      setShowCreateForm(false);
      await loadPlaybooks();
      onTriggerToast(`Created SOAR playbook "${data.playbook?.name}"`);
    } catch (err: any) {
      setError(err?.message || 'Failed to create playbook.');
    } finally {
      setCreating(false);
    }
  };

  const handleToggle = async (pb: SoarPlaybookRecord) => {
    try {
      const res = await authorizedFetch(`/api/playbooks/${pb.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !pb.enabled }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setPlaybooks((prev) => prev.map((p) => (p.id === pb.id ? { ...p, enabled: !pb.enabled } : p)));
      onTriggerToast(`${pb.enabled ? 'Paused' : 'Enabled'} playbook "${pb.name}"`);
    } catch (err: any) {
      setError(err?.message || 'Failed to toggle playbook.');
    }
  };

  const handleDelete = async (pb: SoarPlaybookRecord) => {
    try {
      const res = await authorizedFetch(`/api/playbooks/${pb.id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setPlaybooks((prev) => prev.filter((p) => p.id !== pb.id));
      onTriggerToast(`Deleted playbook "${pb.name}"`);
    } catch (err: any) {
      setError(err?.message || 'Failed to delete playbook.');
    }
  };

  const handleDryRunTrigger = async (pb: SoarPlaybookRecord) => {
    setTestingId(pb.id);
    setError(null);
    try {
      const res = await authorizedFetch('/api/playbooks/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          severity: pb.trigger_severity === 'ANY' ? 'CRITICAL' : pb.trigger_severity,
          ip: testIp.trim() || 'test-source-ip',
          asset: testAsset.trim() || 'test-target-asset',
          event: `Playbook Trigger Test (${pb.name})`,
          threat_intel_match: pb.require_threat_intel,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      await loadPlaybooks();
      onPlaybookTriggered?.();
      onTriggerToast(
        `Evaluated playbooks: ${data.triggered_count || 0} triggered (BLOCK_IP queued for approval)`
      );
    } catch (err: any) {
      setError(err?.message || 'Failed to evaluate playbook.');
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
      <div className="flex flex-wrap justify-between items-center gap-3">
        <div>
          <h3 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Workflow className="w-5 h-5 text-[#d49b28]" />
            <span>Configurable SOAR Playbooks (If-This-Then-That)</span>
          </h3>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Automate Slack/PagerDuty alerts, Incident creation, and TTL-scoped BLOCK_IP queues for human approval.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            aria-label="Test target IP"
            value={testIp}
            onChange={(e) => setTestIp(e.target.value)}
            placeholder="Test IP (optional)"
            className="px-3 py-1.5 rounded-full border border-[#d4deda] bg-[#f8faf9] text-xs font-mono-code text-[#253835] w-36"
          />
          <input
            type="text"
            aria-label="Test target asset"
            value={testAsset}
            onChange={(e) => setTestAsset(e.target.value)}
            placeholder="Test asset (optional)"
            className="px-3 py-1.5 rounded-full border border-[#d4deda] bg-[#f8faf9] text-xs font-mono-code text-[#253835] w-36"
          />
        </div>

        {permissions.canApproveResponseActions && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={applyCriticalTemplate}
              className="px-3.5 py-2 rounded-full bg-[#fdf3e1] text-[#b8821a] border border-[#f6d79b] text-xs font-bold cursor-pointer flex items-center gap-1.5"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>Critical Threat-Intel Template</span>
            </button>
            <button
              type="button"
              onClick={() => setShowCreateForm((v) => !v)}
              className="px-4 py-2 rounded-full bg-[#334d4a] hover:bg-[#253835] text-white border-none text-xs font-bold cursor-pointer flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New Playbook</span>
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="bg-[#fde8e8] text-[#d94b4b] p-3 rounded-xl text-xs font-semibold border border-[#f8b4b4]">
          {error}
        </div>
      )}

      {showCreateForm && permissions.canApproveResponseActions && (
        <form
          onSubmit={handleCreate}
          className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] space-y-3"
        >
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Playbook Name (e.g. Critical CISA-KEV Block)"
              className="px-3 py-2 rounded-xl border border-[#d4deda] bg-white text-xs text-[#253835] outline-none"
            />
            <select
              value={triggerSeverity}
              onChange={(e) => setTriggerSeverity(e.target.value as any)}
              className="px-3 py-2 rounded-xl border border-[#d4deda] bg-white text-xs font-bold text-[#253835]"
            >
              <option value="CRITICAL">IF Severity == CRITICAL</option>
              <option value="HIGH">IF Severity == HIGH</option>
              <option value="MEDIUM">IF Severity == MEDIUM</option>
              <option value="ANY">IF Severity == ANY</option>
            </select>
            <select
              value={blockTtlMinutes}
              onChange={(e) => setBlockTtlMinutes(Number(e.target.value))}
              className="px-3 py-2 rounded-xl border border-[#d4deda] bg-white text-xs font-bold text-[#253835]"
            >
              <option value={15}>BLOCK_IP TTL: 15 Minutes</option>
              <option value={60}>BLOCK_IP TTL: 1 Hour</option>
              <option value={1440}>BLOCK_IP TTL: 24 Hours</option>
            </select>
          </div>

          <div className="flex flex-wrap gap-4 text-xs font-semibold text-[#253835]">
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={requireThreatIntel}
                onChange={(e) => setRequireThreatIntel(e.target.checked)}
              />
              <span>AND Threat Intel Match</span>
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={notifyWebhook}
                onChange={(e) => setNotifyWebhook(e.target.checked)}
              />
              <span>THEN Send Slack/PagerDuty Alert</span>
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={queueBlockIp}
                onChange={(e) => setQueueBlockIp(e.target.checked)}
              />
              <span>THEN Queue BLOCK_IP (HITL)</span>
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={autoCreateIncident}
                onChange={(e) => setAutoCreateIncident(e.target.checked)}
              />
              <span>THEN Auto-Open Incident</span>
            </label>
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="px-4 py-1.5 rounded-full bg-white border border-[#d4deda] text-xs font-bold text-[#6c8582] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating || !name.trim()}
              className="px-5 py-1.5 rounded-full bg-[#2d9d78] text-white border-none text-xs font-bold cursor-pointer disabled:opacity-40"
            >
              {creating ? 'Saving...' : 'Save Playbook'}
            </button>
          </div>
        </form>
      )}

      {loading && playbooks.length === 0 ? (
        <div className="py-6 text-center text-xs text-[#6c8582]">Loading SOAR playbooks...</div>
      ) : playbooks.length === 0 ? (
        <div className="py-6 text-center bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc] text-xs text-[#6c8582]">
          No SOAR playbooks configured yet. Click <b>Critical Threat-Intel Template</b> or <b>New Playbook</b> to automate containment workflows.
        </div>
      ) : (
        <div className="space-y-2.5">
          {playbooks.map((pb) => (
            <div
              key={pb.id}
              className={`p-4 rounded-2xl border flex flex-wrap justify-between items-center gap-3 ${
                pb.enabled ? 'bg-[#f8faf9] border-[#d4deda]' : 'bg-[#f0f5f3]/50 border-[#e2e8e5] opacity-75'
              }`}
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-bold text-xs text-[#253835]">{pb.name}</span>
                  <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-[#334d4a] text-white">
                    IF {pb.trigger_severity}
                    {pb.require_threat_intel ? ' + THREAT INTEL' : ''}
                  </span>
                  <span className="text-[10px] font-bold text-[#6c8582]">
                    Runs: {pb.execution_count}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-[10px] font-bold text-[#334d4a]">
                  {pb.action_notify_webhook && (
                    <span className="inline-flex items-center gap-1 bg-white px-2 py-0.5 rounded-full border border-[#d4deda]">
                      <Bell className="w-3 h-3 text-[#d49b28]" /> Webhook Alert
                    </span>
                  )}
                  {pb.action_queue_block_ip && (
                    <span className="inline-flex items-center gap-1 bg-white px-2 py-0.5 rounded-full border border-[#d4deda]">
                      <ShieldAlert className="w-3 h-3 text-[#d94b4b]" /> Queue BLOCK_IP (TTL {pb.action_block_ttl_minutes}m)
                    </span>
                  )}
                  {pb.action_auto_create_incident && (
                    <span className="inline-flex items-center gap-1 bg-white px-2 py-0.5 rounded-full border border-[#d4deda]">
                      Auto-Open Incident
                    </span>
                  )}
                </div>
              </div>

              {permissions.canApproveResponseActions && (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={!pb.enabled || testingId === pb.id}
                    onClick={() => void handleDryRunTrigger(pb)}
                    className="px-3 py-1.5 rounded-full bg-[#d49b28] hover:bg-[#b8821a] text-white text-[11px] font-bold border-none cursor-pointer flex items-center gap-1 disabled:opacity-40"
                  >
                    <Play className="w-3 h-3" />
                    <span>{testingId === pb.id ? 'Running...' : 'Trigger Now'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleToggle(pb)}
                    title={pb.enabled ? 'Pause Playbook' : 'Enable Playbook'}
                    className="p-1.5 rounded-full bg-white border border-[#d4deda] text-[#334d4a] cursor-pointer"
                  >
                    <Power className={`w-3.5 h-3.5 ${pb.enabled ? 'text-[#2d9d78]' : 'text-[#6c8582]'}`} />
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDelete(pb)}
                    title="Delete Playbook"
                    className="p-1.5 rounded-full bg-white border border-[#f8b4b4] text-[#d94b4b] cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
