import React, { useCallback, useEffect, useState } from 'react';
import { Server, Plus, RefreshCw, AlertTriangle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { authorizedFetch } from '../lib/apiClient';

export interface AssetItem {
  id: string;
  ip: string;
  hostname: string;
  owner: string;
  importance: 'critical' | 'high' | 'normal' | 'low';
  created_at?: string;
}

interface AssetsViewProps {
  onTriggerToast?: (msg: string) => void;
}

const IMPORTANCE_BADGE: Record<AssetItem['importance'], string> = {
  critical: 'bg-[#fde8e8] text-[#a61b1b] border-[#f8b4b4]',
  high: 'bg-[#fff3e0] text-[#b45309] border-[#fbd38d]',
  normal: 'bg-[#e8f5e9] text-[#1b5e20] border-[#a5d6a7]',
  low: 'bg-[#f4f7f6] text-[#5a6b68] border-[#d4deda]',
};

export const AssetsView: React.FC<AssetsViewProps> = ({ onTriggerToast }) => {
  const { permissions } = useAuth();
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [ip, setIp] = useState('');
  const [hostname, setHostname] = useState('');
  const [owner, setOwner] = useState('');
  const [importance, setImportance] = useState<AssetItem['importance']>('critical');

  const fetchAssets = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/assets');
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.error || `Failed to load assets (${res.status})`);
      }
      setAssets(Array.isArray(body.assets) ? body.assets : []);
    } catch (err: any) {
      setError(err?.message || 'Unable to load assets');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAssets();
  }, [fetchAssets]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ip.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/assets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: ip.trim(),
          hostname: hostname.trim(),
          owner: owner.trim(),
          importance,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.error || `Failed to save asset (${res.status})`);
      }
      if (body.asset) {
        setAssets((prev) => [body.asset, ...prev]);
      } else {
        await fetchAssets();
      }
      setIp('');
      setHostname('');
      setOwner('');
      setImportance('critical');
      onTriggerToast?.('Asset added to inventory');
    } catch (err: any) {
      setError(err?.message || 'Unable to add asset');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-extrabold text-[#1a2b28] flex items-center gap-2">
            <Server className="w-5 h-5 text-[#2d9d78]" />
            Asset Inventory
          </h1>
          <p className="text-xs text-[#5a6b68] mt-1">
            Register critical hosts and servers. Alerts targeting high or critical assets are automatically escalated.
          </p>
        </div>
        <button
          type="button"
          onClick={fetchAssets}
          className="px-3 py-1.5 rounded-lg border border-[#d4deda] bg-white text-xs font-bold text-[#253835] hover:bg-[#f4f7f6] flex items-center gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] text-xs font-semibold flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {permissions.canManageRules !== false && (
        <form
          onSubmit={handleSubmit}
          className="bg-white border border-[#e3eae7] rounded-2xl p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
        >
          <div>
            <label className="block text-[11px] font-bold text-[#4a5b58] mb-1">IP Address *</label>
            <input
              type="text"
              required
              placeholder="10.0.1.50"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-[#d4deda] text-xs font-mono-code focus:outline-none focus:border-[#2d9d78]"
            />
          </div>
          <div>
            <label className="block text-[11px] font-bold text-[#4a5b58] mb-1">Hostname</label>
            <input
              type="text"
              placeholder="prod-auth-01"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-[#d4deda] text-xs focus:outline-none focus:border-[#2d9d78]"
            />
          </div>
          <div>
            <label className="block text-[11px] font-bold text-[#4a5b58] mb-1">Owner / Team</label>
            <input
              type="text"
              placeholder="Platform Security"
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-[#d4deda] text-xs focus:outline-none focus:border-[#2d9d78]"
            />
          </div>
          <div>
            <label className="block text-[11px] font-bold text-[#4a5b58] mb-1">Importance</label>
            <select
              value={importance}
              onChange={(e) => setImportance(e.target.value as AssetItem['importance'])}
              className="w-full px-3 py-2 rounded-lg border border-[#d4deda] text-xs bg-white focus:outline-none focus:border-[#2d9d78]"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="normal">Normal</option>
              <option value="low">Low</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={submitting || !ip.trim()}
            className="px-4 py-2 rounded-lg bg-[#2d9d78] text-white text-xs font-bold hover:bg-[#248263] disabled:opacity-50 flex items-center justify-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" />
            {submitting ? 'Saving...' : 'Add Asset'}
          </button>
        </form>
      )}

      <div className="bg-white border border-[#e3eae7] rounded-2xl overflow-hidden">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="bg-[#f8faf9] border-b border-[#e3eae7] text-[11px] font-bold text-[#5a6b68] uppercase tracking-wider">
              <th className="py-3 px-4">IP Address</th>
              <th className="py-3 px-4">Hostname</th>
              <th className="py-3 px-4">Owner</th>
              <th className="py-3 px-4">Importance</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#eef3f1] text-xs">
            {loading && assets.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-8 text-center text-[#5a6b68]">
                  Loading asset inventory...
                </td>
              </tr>
            ) : assets.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-8 text-center text-[#5a6b68]">
                  No assets registered yet. Add your first host above.
                </td>
              </tr>
            ) : (
              assets.map((asset) => (
                <tr key={asset.id} className="hover:bg-[#f8faf9]">
                  <td className="py-3 px-4 font-mono-code font-semibold text-[#1a2b28]">
                    {asset.ip}
                  </td>
                  <td className="py-3 px-4 text-[#253835]">{asset.hostname || '—'}</td>
                  <td className="py-3 px-4 text-[#5a6b68]">{asset.owner || '—'}</td>
                  <td className="py-3 px-4">
                    <span
                      className={`inline-flex px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                        IMPORTANCE_BADGE[asset.importance] || IMPORTANCE_BADGE.normal
                      }`}
                    >
                      {asset.importance}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
