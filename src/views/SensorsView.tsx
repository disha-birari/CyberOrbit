import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Copy,
  Key,
  Radio,
  RefreshCw,
  Terminal,
  Trash2,
} from 'lucide-react';
import { authorizedFetch } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';

interface SensorHeartbeatItem {
  id: string;
  label: string;
  token_prefix: string;
  is_active: boolean;
  last_used_at: string | null;
  created_at: string;
  status: 'ONLINE' | 'IDLE' | 'OFFLINE' | 'REVOKED';
  events_per_sec: number;
}

type SensorPlatform = 'suricata' | 'zeek' | 'tetragon';

interface SensorsViewProps {
  onTriggerToast?: (msg: string) => void;
}

export const SensorsView: React.FC<SensorsViewProps> = ({ onTriggerToast }) => {
  const { user, permissions } = useAuth();
  const [sensors, setSensors] = useState<SensorHeartbeatItem[]>([]);
  const [globalEps, setGlobalEps] = useState(0);
  const [totalEvents60s, setTotalEvents60s] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [sensorPlatform, setSensorPlatform] = useState<SensorPlatform>('suricata');
  const [tokenLabel, setTokenLabel] = useState('edge-suricata-01');
  const [generatedToken, setGeneratedToken] = useState<string | null>(null);
  const [tokenBusy, setTokenBusy] = useState(false);

  const loadHeartbeat = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/sensors/heartbeat');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setSensors(Array.isArray(data.sensors) ? data.sensors : []);
      setGlobalEps(Number(data.global_eps || 0));
      setTotalEvents60s(Number(data.total_events_last_60s || 0));
    } catch (err: any) {
      setError(err?.message || 'Failed to load sensor heartbeats.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHeartbeat();
    const timer = setInterval(() => void loadHeartbeat(), 10_000);
    return () => clearInterval(timer);
  }, [loadHeartbeat]);

  const handleGenerateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokenLabel.trim()) return;
    setTokenBusy(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/sensors/tokens', {
        method: 'POST',
        body: JSON.stringify({ label: tokenLabel.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setGeneratedToken(data.token || null);
      await loadHeartbeat();
      onTriggerToast?.(`Issued collector token "${tokenLabel.trim()}"`);
    } catch (err: any) {
      setError(err?.message || 'Failed to generate collector token.');
    } finally {
      setTokenBusy(false);
    }
  };

  const handleRevokeToken = async (id: string, label: string) => {
    try {
      const res = await authorizedFetch(`/api/sensors/tokens/${id}`, {
        method: 'DELETE',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      await loadHeartbeat();
      onTriggerToast?.(`Revoked sensor token "${label}"`);
    } catch (err: any) {
      setError(err?.message || 'Failed to revoke token.');
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const tokenPlaceholder = generatedToken || '<CYBERORBIT_COLLECTOR_TOKEN>';

  const commandByPlatform: Record<SensorPlatform, { title: string; cli: string; docker: string }> = {
    suricata: {
      title: 'Suricata EVE JSON Collector',
      cli: `CYBERORBIT_INGEST_URL=${origin}/api/ingest/telemetry \\\nCYBERORBIT_COLLECTOR_TOKEN=${tokenPlaceholder} \\\npython -m backend.collector.suricata_collector --watch --eve /var/log/suricata/eve.json`,
      docker: `docker run -d --name cyberorbit-suricata \\\n  -e CYBERORBIT_INGEST_URL=${origin}/api/ingest/telemetry \\\n  -e CYBERORBIT_COLLECTOR_TOKEN=${tokenPlaceholder} \\\n  -v /var/log/suricata:/var/log/suricata:ro \\\n  cyberorbit-collector python -m backend.collector.suricata_collector --watch`,
    },
    zeek: {
      title: 'Zeek Network Metadata Collector',
      cli: `CYBERORBIT_INGEST_URL=${origin}/api/ingest/telemetry \\\nCYBERORBIT_COLLECTOR_TOKEN=${tokenPlaceholder} \\\npython -m backend.collector.zeek_collector --watch --dir /usr/local/zeek/logs/current`,
      docker: `docker run -d --name cyberorbit-zeek \\\n  -e CYBERORBIT_INGEST_URL=${origin}/api/ingest/telemetry \\\n  -e CYBERORBIT_COLLECTOR_TOKEN=${tokenPlaceholder} \\\n  -v /usr/local/zeek/logs:/logs:ro \\\n  cyberorbit-collector python -m backend.collector.zeek_collector --watch --dir /logs/current`,
    },
    tetragon: {
      title: 'Cilium Tetragon eBPF Runtime Telemetry',
      cli: `CYBERORBIT_INGEST_URL=${origin}/api/ingest/telemetry \\\nCYBERORBIT_COLLECTOR_TOKEN=${tokenPlaceholder} \\\npython -m backend.collector.ebpf_collector --watch --file /var/run/cilium/tetragon/tetragon.log`,
      docker: `docker run -d --name cyberorbit-tetragon \\\n  -e CYBERORBIT_INGEST_URL=${origin}/api/ingest/telemetry \\\n  -e CYBERORBIT_COLLECTOR_TOKEN=${tokenPlaceholder} \\\n  -v /var/run/cilium/tetragon:/var/run/cilium/tetragon:ro \\\n  cyberorbit-collector python -m backend.collector.ebpf_collector --watch`,
    },
  };

  const copyText = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text);
    onTriggerToast?.(`Copied ${label} to clipboard`);
  };

  const statusBadgeClass = (status: SensorHeartbeatItem['status']) => {
    switch (status) {
      case 'ONLINE':
        return 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]';
      case 'IDLE':
        return 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]';
      case 'REVOKED':
        return 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]';
      default:
        return 'bg-[#f0f5f3] text-[#6c8582] border-[#d4deda]';
    }
  };

  const activeCmd = commandByPlatform[sensorPlatform];

  return (
    <div className="flex flex-col gap-5">
      {/* Top Summary Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white rounded-[28px] p-5 border border-[#d4deda] shadow-xs flex items-center justify-between">
          <div>
            <div className="text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
              Active Sensors
            </div>
            <div className="text-2xl font-extrabold text-[#253835] mt-1">
              {sensors.filter((s) => s.status === 'ONLINE').length} / {sensors.filter((s) => s.is_active).length}
            </div>
          </div>
          <div className="p-3 rounded-2xl bg-[#e8f5e9] text-[#2d9d78]">
            <Radio className="w-5 h-5" />
          </div>
        </div>

        <div className="bg-white rounded-[28px] p-5 border border-[#d4deda] shadow-xs flex items-center justify-between">
          <div>
            <div className="text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
              Live Ingestion Velocity
            </div>
            <div className="text-2xl font-extrabold text-[#253835] mt-1">{globalEps} ev/s</div>
          </div>
          <div className="p-3 rounded-2xl bg-[#fdf3e1] text-[#b8821a]">
            <Activity className="w-5 h-5" />
          </div>
        </div>

        <div className="bg-white rounded-[28px] p-5 border border-[#d4deda] shadow-xs flex items-center justify-between">
          <div>
            <div className="text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
              Events (Last 60s)
            </div>
            <div className="text-2xl font-extrabold text-[#253835] mt-1">{totalEvents60s}</div>
          </div>
          <div className="p-3 rounded-2xl bg-[#334d4a]/10 text-[#334d4a]">
            <CheckCircle2 className="w-5 h-5" />
          </div>
        </div>
      </div>

      {/* Connect Sensor Wizard */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
        <div className="flex flex-wrap justify-between items-center gap-3">
          <div>
            <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
              <Terminal className="w-5 h-5 text-[#d49b28]" />
              <span>Connect Sensor Wizard</span>
            </h2>
            <p className="text-xs text-[#6c8582] mt-0.5 m-0">
              Issue a tenant-scoped collector token and deploy Suricata, Zeek, or Tetragon eBPF telemetry agents.
            </p>
          </div>

          <div className="flex bg-[#f0f5f3] p-1 rounded-full border border-[#d4deda]">
            {(['suricata', 'zeek', 'tetragon'] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setSensorPlatform(p)}
                className={`px-3.5 py-1.5 rounded-full text-xs font-bold border-none cursor-pointer transition-all capitalize ${
                  sensorPlatform === p ? 'bg-[#334d4a] text-white' : 'text-[#6c8582] bg-transparent'
                }`}
              >
                {p === 'tetragon' ? 'Tetragon eBPF' : p}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <div className="bg-[#fde8e8] text-[#d94b4b] p-3 rounded-xl text-xs font-semibold border border-[#f8b4b4]">
            {error}
          </div>
        )}

        <form onSubmit={handleGenerateToken} className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2 flex-1 min-w-[220px] bg-[#f0f5f3] px-3.5 py-2 rounded-full border border-[#d4deda]">
            <Key className="w-4 h-4 text-[#6c8582]" />
            <input
              type="text"
              value={tokenLabel}
              onChange={(e) => setTokenLabel(e.target.value)}
              placeholder="Sensor label (e.g. prod-gateway-suricata)"
              className="w-full bg-transparent border-none outline-none text-xs text-[#253835]"
            />
          </div>
          <button
            type="submit"
            disabled={!user || tokenBusy || !permissions.canModifyData}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-5 py-2 rounded-full text-xs font-bold border-none cursor-pointer disabled:opacity-40"
          >
            {tokenBusy ? 'Generating...' : 'Generate Collector Token'}
          </button>
        </form>

        {!user && (
          <p className="text-[11px] text-[#6c8582] m-0">
            Sign in with Supabase Auth to generate live collector tokens. Below are template commands for your sensor.
          </p>
        )}

        {generatedToken && (
          <div className="bg-[#253835] text-[#86efac] p-3 rounded-2xl font-mono-code text-[11px] flex items-center justify-between gap-3">
            <span className="break-all">CYBERORBIT_COLLECTOR_TOKEN={generatedToken}</span>
            <button
              type="button"
              onClick={() => copyText(generatedToken, 'collector token')}
              className="px-2.5 py-1 rounded-lg bg-white/10 text-white border-none cursor-pointer text-[10px] font-bold flex items-center gap-1 shrink-0"
            >
              <Copy className="w-3 h-3" /> Copy
            </button>
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda]">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[11px] font-extrabold text-[#334d4a] uppercase">
                {activeCmd.title} — Python CLI
              </span>
              <button
                type="button"
                onClick={() => copyText(activeCmd.cli, `${sensorPlatform} CLI command`)}
                className="text-[10px] font-bold text-[#334d4a] bg-white px-2.5 py-1 rounded-full border border-[#d4deda] cursor-pointer flex items-center gap-1"
              >
                <Copy className="w-3 h-3" /> Copy CLI
              </button>
            </div>
            <pre className="m-0 text-[11px] font-mono-code text-[#253835] whitespace-pre-wrap break-all">
              {activeCmd.cli}
            </pre>
          </div>

          <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda]">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[11px] font-extrabold text-[#334d4a] uppercase">
                {activeCmd.title} — Docker Agent
              </span>
              <button
                type="button"
                onClick={() => copyText(activeCmd.docker, `${sensorPlatform} Docker command`)}
                className="text-[10px] font-bold text-[#334d4a] bg-white px-2.5 py-1 rounded-full border border-[#d4deda] cursor-pointer flex items-center gap-1"
              >
                <Copy className="w-3 h-3" /> Copy Docker
              </button>
            </div>
            <pre className="m-0 text-[11px] font-mono-code text-[#253835] whitespace-pre-wrap break-all">
              {activeCmd.docker}
            </pre>
          </div>
        </div>
      </div>

      {/* Live Sensor Heartbeat Table */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex justify-between items-center mb-4">
          <div>
            <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
              Live Sensor Heartbeat Monitor
            </h3>
            <p className="text-xs text-[#6c8582] m-0 mt-0.5">
              Auto-polls every 10 seconds for `last_used_at` and real-time ingestion throughput.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadHeartbeat()}
            disabled={loading}
            className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] px-4 py-2 rounded-full font-bold text-xs border border-[#d4deda] cursor-pointer flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {sensors.length === 0 ? (
          <div className="py-10 text-center bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc]">
            <Radio className="w-7 h-7 text-[#6c8582] mx-auto mb-2 opacity-60" />
            <p className="text-xs font-bold text-[#334d4a] m-0">No Sensors Registered Yet</p>
            <p className="text-[11px] text-[#6c8582] m-0 mt-1">
              Generate a collector token above to onboard your first Suricata, Zeek, or Tetragon sensor.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#d4deda] text-left text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  <th className="py-3 px-3">SENSOR LABEL</th>
                  <th className="py-3 px-3">TOKEN PREFIX</th>
                  <th className="py-3 px-3">STATUS</th>
                  <th className="py-3 px-3">LAST HEARTBEAT</th>
                  <th className="py-3 px-3">EVENTS / SEC</th>
                  <th className="py-3 px-3 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody>
                {sensors.map((s) => (
                  <tr key={s.id} className="border-b border-[#edf2f0] hover:bg-[#f0f5f3]">
                    <td className="py-3 px-3 font-bold text-[#253835]">{s.label}</td>
                    <td className="py-3 px-3 font-mono-code text-[11px] text-[#6c8582]">
                      {s.token_prefix}…
                    </td>
                    <td className="py-3 px-3">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-extrabold border ${statusBadgeClass(
                          s.status
                        )}`}
                      >
                        {s.status}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-mono-code text-[11px] text-[#6c8582]">
                      {s.last_used_at ? new Date(s.last_used_at).toLocaleString() : 'Never'}
                    </td>
                    <td className="py-3 px-3 font-mono-code font-bold text-[#253835]">
                      {s.events_per_sec} ev/s
                    </td>
                    <td className="py-3 px-3 text-right">
                      {s.is_active && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeToken(s.id, s.label)}
                          className="text-[#d94b4b] hover:bg-[#fde8e8] px-2.5 py-1 rounded-full text-[11px] font-bold border border-[#f8b4b4] bg-white cursor-pointer inline-flex items-center gap-1"
                        >
                          <Trash2 className="w-3 h-3" /> Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
