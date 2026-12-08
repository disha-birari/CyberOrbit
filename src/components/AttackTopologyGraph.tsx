import React, { useMemo, useState } from 'react';
import { ExternalLink, Network, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react';
import { AnomalyEvent, CyberIncident } from '../types';

interface ResponseActionItem {
  action_type: string;
  target: string;
  status: string;
}

interface AttackTopologyGraphProps {
  alerts: AnomalyEvent[];
  incidents: CyberIncident[];
  responseActions?: ResponseActionItem[];
  onInspectEntity?: (target: string) => void;
}

type NodeTier = 'process' | 'external' | 'edge' | 'internal';
type GraphMode = 'topology' | 'provenance';
type ContainmentState = 'BLOCKED' | 'ISOLATED' | 'ACTIVE_THREAT' | 'NORMAL';

interface TopologyNode {
  id: string;
  label: string;
  tier: NodeTier;
  x: number;
  y: number;
  riskScore: number;
  alertCount: number;
  containment: ContainmentState;
}

interface TopologyEdge {
  id: string;
  from: TopologyNode;
  to: TopologyNode;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  label: string;
  isLateral: boolean;
  isBlocked: boolean;
}

const SEVERITY_WEIGHT: Record<string, number> = {
  CRITICAL: 92,
  HIGH: 74,
  MEDIUM: 50,
  LOW: 22,
};

export const AttackTopologyGraph: React.FC<AttackTopologyGraphProps> = ({
  alerts,
  incidents,
  responseActions = [],
  onInspectEntity,
}) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [graphMode, setGraphMode] = useState<GraphMode>('topology');

  const { nodes, edges } = useMemo(() => {
    const blockedTargets = new Set<string>();
    const isolatedTargets = new Set<string>();

    for (const act of responseActions) {
      if (act.status === 'EXECUTED' || act.status === 'APPROVED') {
        if (act.action_type === 'BLOCK_IP') blockedTargets.add(act.target);
        if (act.action_type === 'ISOLATE_HOST') isolatedTargets.add(act.target);
      }
    }
    for (const inc of incidents) {
      if (inc.status === 'CONTAINED') {
        if (inc.target_asset) isolatedTargets.add(inc.target_asset);
        if (inc.source_ip) blockedTargets.add(inc.source_ip);
      }
    }

    const attackerMap = new Map<string, { risk: number; count: number }>();
    const edgeAssets = new Set<string>();
    const internalAssets = new Set<string>();
    const assetStats = new Map<string, { risk: number; count: number }>();

    const recordAsset = (assetName: string, sev: string) => {
      const a = assetName || 'unassigned-asset';
      if (a.includes('db') || a.includes('cluster') || a.includes('internal') || a.includes('worker')) {
        internalAssets.add(a);
      } else {
        edgeAssets.add(a);
      }
      const prev = assetStats.get(a) || { risk: 15, count: 0 };
      assetStats.set(a, {
        risk: Math.max(prev.risk, SEVERITY_WEIGHT[sev] || 40),
        count: prev.count + 1,
      });
    };

    for (const a of alerts.slice(0, 60)) {
      if (a.ip) {
        const prev = attackerMap.get(a.ip) || { risk: 30, count: 0 };
        attackerMap.set(a.ip, {
          risk: Math.max(prev.risk, SEVERITY_WEIGHT[a.severity] || 50),
          count: prev.count + 1,
        });
      }
      recordAsset(a.asset, a.severity);
    }

    for (const inc of incidents.slice(0, 20)) {
      if (inc.source_ip) {
        const prev = attackerMap.get(inc.source_ip) || { risk: 40, count: 0 };
        attackerMap.set(inc.source_ip, {
          risk: Math.max(prev.risk, inc.risk_score || 75),
          count: prev.count + (inc.alert_count || 1),
        });
      }
      recordAsset(inc.target_asset, inc.severity);
    }

    const topAttackers = Array.from(attackerMap.entries())
      .sort((a, b) => b[1].risk - a[1].risk || b[1].count - a[1].count)
      .slice(0, 3);

    if (topAttackers.length === 0) {
      topAttackers.push(['External Attacker IP', { risk: 20, count: 0 }]);
    }

    const edgeList = Array.from(edgeAssets).slice(0, 3);
    const internalList = Array.from(internalAssets).slice(0, 3);

    const placeColumn = (
      items: Array<{ id: string; label: string; risk: number; count: number }>,
      tier: NodeTier,
      x: number
    ): TopologyNode[] => {
      const spacing = 240 / (items.length + 1);
      return items.map((item, idx) => {
        let containment: ContainmentState = 'NORMAL';
        if (blockedTargets.has(item.id)) containment = 'BLOCKED';
        else if (isolatedTargets.has(item.id)) containment = 'ISOLATED';
        else if (item.risk >= 50 && item.count > 0) containment = 'ACTIVE_THREAT';

        return {
          id: item.id,
          label: item.label,
          tier,
          x,
          y: Math.round(spacing * (idx + 1)),
          riskScore: item.risk,
          alertCount: item.count,
          containment,
        };
      });
    };

    const extNodes = placeColumn(
      topAttackers.map(([ip, st]) => ({ id: ip, label: ip, risk: st.risk, count: st.count })),
      'external',
      110
    );
    const gwNodes = placeColumn(
      edgeList.map((a) => ({
        id: a,
        label: a,
        risk: assetStats.get(a)?.risk ?? 15,
        count: assetStats.get(a)?.count ?? 0,
      })),
      'edge',
      380
    );
    const intNodes = placeColumn(
      internalList.map((a) => ({
        id: a,
        label: a,
        risk: assetStats.get(a)?.risk ?? 15,
        count: assetStats.get(a)?.count ?? 0,
      })),
      'internal',
      650
    );

    const allNodes = [...extNodes, ...gwNodes, ...intNodes];
    const nodeById = new Map(allNodes.map((n) => [n.id, n]));
    const builtEdges: TopologyEdge[] = [];
    const seenEdge = new Set<string>();

    for (const a of alerts.slice(0, 40)) {
      const src = nodeById.get(a.ip);
      const dst = nodeById.get(a.asset);
      if (src && dst) {
        if (dst.tier === 'internal' && gwNodes.length > 0) {
          // Show lateral movement path External -> Edge Gateway -> Internal Asset
          const gw = gwNodes[0];
          const k1 = `${src.id}->${gw.id}`;
          if (!seenEdge.has(k1)) {
            seenEdge.add(k1);
            builtEdges.push({
              id: k1,
              from: src,
              to: gw,
              severity: a.severity,
              label: 'Ingress Probe',
              isLateral: false,
              isBlocked: src.containment === 'BLOCKED' || gw.containment === 'ISOLATED',
            });
          }
          const k2 = `${gw.id}->${dst.id}`;
          if (!seenEdge.has(k2)) {
            seenEdge.add(k2);
            builtEdges.push({
              id: k2,
              from: gw,
              to: dst,
              severity: a.severity,
              label: 'Lateral Movement',
              isLateral: true,
              isBlocked: gw.containment === 'ISOLATED' || dst.containment === 'ISOLATED',
            });
          }
        } else {
          const key = `${src.id}->${dst.id}`;
          if (!seenEdge.has(key)) {
            seenEdge.add(key);
            builtEdges.push({
              id: key,
              from: src,
              to: dst,
              severity: a.severity,
              label: a.attackVector || a.event.slice(0, 22),
              isLateral: false,
              isBlocked: src.containment === 'BLOCKED' || dst.containment === 'ISOLATED',
            });
          }
        }
      }
    }

    if (builtEdges.length === 0 && extNodes[0] && gwNodes[0] && intNodes[0]) {
      builtEdges.push(
        {
          id: 'baseline-1',
          from: extNodes[0],
          to: gwNodes[0],
          severity: 'LOW',
          label: 'Edge Ingress',
          isLateral: false,
          isBlocked: false,
        },
        {
          id: 'baseline-2',
          from: gwNodes[0],
          to: intNodes[0],
          severity: 'LOW',
          label: 'Internal Hop',
          isLateral: false,
          isBlocked: false,
        }
      );
    }

    return { nodes: allNodes, edges: builtEdges };
  }, [alerts, incidents, responseActions]);

  const provenance = useMemo(() => {
    const chains: Array<{
      id: string;
      parentProcess: string;
      processLabel: string;
      host: string;
      externalIp: string;
      severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
    }> = [];

    for (const a of alerts.slice(0, 40)) {
      const raw = (a as any).raw_event || {};
      const procBin = raw.process_binary || raw.binary;
      const pid = raw.pid;
      const parentBin = raw.parent_binary || 'systemd';
      const snippet = String(a.payloadSnippet || '');
      const pidMatch = snippet.match(/pid[=:\s]+(\d+)/i);
      const binMatch = snippet.match(/(\/(?:tmp|bin|usr\/bin|dev\/shm)\/[^\s,;]+|python3?|bash|ncat|curl)/i);

      if (procBin || pid || binMatch) {
        const resolvedBin = String(procBin || binMatch?.[1] || 'unknown-process');
        const resolvedPid = String(pid || pidMatch?.[1] || '?');
        chains.push({
          id: a.id,
          parentProcess: String(parentBin),
          processLabel: `${resolvedBin} (PID ${resolvedPid})`,
          host: a.asset || String(raw.node_name || 'linux-host'),
          externalIp: a.ip || 'local-socket',
          severity: a.severity,
        });
      }
    }
    return chains.slice(0, 6);
  }, [alerts]);

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || nodes[0] || null;

  const nodeColor = (n: TopologyNode) => {
    if (n.containment === 'BLOCKED' || n.containment === 'ISOLATED') {
      return { fill: '#f3e5f5', stroke: '#8e24aa', text: '#6a1b9a' };
    }
    if (n.riskScore >= 75 && n.alertCount > 0) {
      return { fill: '#fde8e8', stroke: '#d94b4b', text: '#b71c1c' };
    }
    if (n.riskScore >= 50 && n.alertCount > 0) {
      return { fill: '#fdf3e1', stroke: '#d49b28', text: '#9a6b0d' };
    }
    return { fill: '#e8f5e9', stroke: '#2d9d78', text: '#1b5e20' };
  };

  return (
    <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
      <div className="flex flex-wrap justify-between items-center gap-3">
        <div>
          <h3 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Network className="w-5 h-5 text-[#d49b28]" />
            <span>Interactive Attack Topology & Asset Graph</span>
          </h3>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Maps External Attacker IPs → Edge Gateways → Internal Assets with live lateral movement & containment status.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[10px] font-bold">
          <div className="inline-flex rounded-full bg-[#f0f5f3] p-0.5 border border-[#d4deda]" role="group" aria-label="Graph visualization mode">
            <button
              type="button"
              onClick={() => setGraphMode('topology')}
              className={`px-3 py-1 rounded-full border-none cursor-pointer text-[10px] font-bold transition-colors ${
                graphMode === 'topology' ? 'bg-[#334d4a] text-white' : 'bg-transparent text-[#6c8582]'
              }`}
            >
              Network Topology
            </button>
            <button
              type="button"
              onClick={() => setGraphMode('provenance')}
              className={`px-3 py-1 rounded-full border-none cursor-pointer text-[10px] font-bold transition-colors ${
                graphMode === 'provenance' ? 'bg-[#334d4a] text-white' : 'bg-transparent text-[#6c8582]'
              }`}
            >
              eBPF Provenance ({provenance.length})
            </button>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-[#fde8e8] text-[#d94b4b]">CRITICAL RISK</span>
          <span className="px-2.5 py-1 rounded-full bg-[#fdf3e1] text-[#b8821a]">ELEVATED</span>
          <span className="px-2.5 py-1 rounded-full bg-[#f3e5f5] text-[#8e24aa]">BLOCKED / ISOLATED</span>
          <span className="px-2.5 py-1 rounded-full bg-[#e8f5e9] text-[#2d9d78]">HEALTHY</span>
        </div>
      </div>

      {graphMode === 'provenance' ? (
        <div className="bg-[#f8faf9] rounded-2xl border border-[#d4deda] p-4 space-y-3">
          {provenance.length === 0 ? (
            <div className="py-8 text-center">
              <p className="text-xs font-bold text-[#334d4a] m-0">
                No Cross-Layer eBPF Process Provenance Chains Detected Yet
              </p>
              <p className="text-[11px] text-[#6c8582] mt-1 m-0">
                Stream Cilium Tetragon telemetry via <code>backend.collector.ebpf_collector</code> to link kernel PIDs with outbound network alerts.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5">
              {provenance.map((chain) => (
                <div
                  key={chain.id}
                  className="bg-white rounded-xl border border-[#d4deda] p-3 flex flex-wrap items-center gap-2 text-xs font-mono-code"
                >
                  <span className="px-2.5 py-1 rounded-lg bg-[#f0f5f3] text-[#334d4a] font-bold">
                    {chain.parentProcess}
                  </span>
                  <span className="text-[#6c8582]">─ fork_exec →</span>
                  <span className="px-2.5 py-1 rounded-lg bg-[#fde8e8] text-[#d94b4b] font-bold border border-[#f8b4b4]">
                    {chain.processLabel}
                  </span>
                  <span className="text-[#6c8582]">─ runs_on →</span>
                  <button
                    type="button"
                    onClick={() => onInspectEntity?.(chain.host)}
                    className="px-2.5 py-1 rounded-lg bg-[#fdf3e1] text-[#b8821a] font-bold border border-[#f6d79b] cursor-pointer"
                  >
                    {chain.host}
                  </button>
                  <span className="text-[#6c8582]">─ socket →</span>
                  <button
                    type="button"
                    onClick={() => onInspectEntity?.(chain.externalIp)}
                    className="px-2.5 py-1 rounded-lg bg-[#334d4a] text-white font-bold border-none cursor-pointer"
                  >
                    {chain.externalIp}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-stretch">
        <div className="lg:col-span-2 bg-[#f8faf9] rounded-2xl border border-[#d4deda] p-3 overflow-x-auto">
          <svg viewBox="0 0 760 250" className="w-full min-w-[560px] h-[250px]">
            <defs>
              <marker id="arrow-red" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#d94b4b" />
              </marker>
              <marker id="arrow-amber" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#d49b28" />
              </marker>
              <marker id="arrow-slate" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#6c8582" />
              </marker>
              <marker id="arrow-purple" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#8e24aa" />
              </marker>
            </defs>

            {/* Tier Column Labels */}
            <text x="110" y="18" textAnchor="middle" className="fill-[#6c8582] text-[10px] font-bold">
              EXTERNAL ATTACKER IPs
            </text>
            <text x="380" y="18" textAnchor="middle" className="fill-[#6c8582] text-[10px] font-bold">
              EDGE GATEWAYS
            </text>
            <text x="650" y="18" textAnchor="middle" className="fill-[#6c8582] text-[10px] font-bold">
              INTERNAL ASSETS
            </text>

            {/* Edges */}
            {edges.map((e) => {
              const stroke = e.isBlocked
                ? '#8e24aa'
                : e.severity === 'CRITICAL'
                ? '#d94b4b'
                : e.severity === 'HIGH'
                ? '#d49b28'
                : '#6c8582';
              const marker = e.isBlocked
                ? 'url(#arrow-purple)'
                : e.severity === 'CRITICAL'
                ? 'url(#arrow-red)'
                : e.severity === 'HIGH'
                ? 'url(#arrow-amber)'
                : 'url(#arrow-slate)';
              const x1 = e.from.x + 68;
              const y1 = e.from.y;
              const x2 = e.to.x - 68;
              const y2 = e.to.y;
              return (
                <g key={e.id}>
                  <line
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke={stroke}
                    strokeWidth={e.isLateral ? 2.5 : 1.8}
                    strokeDasharray={e.isBlocked ? '4 4' : e.isLateral ? '6 3' : undefined}
                    markerEnd={marker}
                  />
                  <text
                    x={(x1 + x2) / 2}
                    y={(y1 + y2) / 2 - 6}
                    textAnchor="middle"
                    className="fill-[#334d4a] text-[9px] font-semibold"
                  >
                    {e.isBlocked ? 'CONTAINED' : e.isLateral ? 'LATERAL PATH' : e.label.slice(0, 18)}
                  </text>
                </g>
              );
            })}

            {/* Nodes */}
            {nodes.map((n) => {
              const c = nodeColor(n);
              const isSelected = selectedNode?.id === n.id;
              return (
                <g
                  key={n.id}
                  onClick={() => setSelectedNodeId(n.id)}
                  className="cursor-pointer"
                >
                  <rect
                    x={n.x - 66}
                    y={n.y - 22}
                    width={132}
                    height={44}
                    rx={14}
                    fill={c.fill}
                    stroke={isSelected ? '#253835' : c.stroke}
                    strokeWidth={isSelected ? 2.5 : 1.5}
                    strokeDasharray={
                      n.containment === 'BLOCKED' || n.containment === 'ISOLATED' ? '4 2' : undefined
                    }
                  />
                  <text
                    x={n.x}
                    y={n.y - 3}
                    textAnchor="middle"
                    fill={c.text}
                    className="text-[11px] font-bold"
                  >
                    {n.label.length > 18 ? `${n.label.slice(0, 16)}…` : n.label}
                  </text>
                  <text
                    x={n.x}
                    y={n.y + 12}
                    textAnchor="middle"
                    className="fill-[#6c8582] text-[9px] font-semibold"
                  >
                    {n.containment === 'BLOCKED' || n.containment === 'ISOLATED'
                      ? n.containment
                      : `Risk ${n.riskScore} · ${n.alertCount} alerts`}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Selected Node Details */}
        <div className="bg-[#f8faf9] rounded-2xl border border-[#d4deda] p-4 flex flex-col justify-between">
          {selectedNode ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-extrabold uppercase tracking-wider text-[#6c8582]">
                  {selectedNode.tier} Node
                </span>
                <span className="text-[10px] font-extrabold px-2.5 py-0.5 rounded-full bg-white border border-[#d4deda] text-[#253835] flex items-center gap-1">
                  {selectedNode.containment === 'BLOCKED' ||
                  selectedNode.containment === 'ISOLATED' ? (
                    <ShieldOff className="w-3 h-3 text-[#8e24aa]" />
                  ) : selectedNode.riskScore >= 75 ? (
                    <ShieldAlert className="w-3 h-3 text-[#d94b4b]" />
                  ) : (
                    <ShieldCheck className="w-3 h-3 text-[#2d9d78]" />
                  )}
                  {selectedNode.containment}
                </span>
              </div>

              <div className="font-mono-code text-sm font-extrabold text-[#253835] break-all">
                {selectedNode.label}
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                  <div className="text-[10px] text-[#6c8582] font-bold">Risk Score</div>
                  <div className="text-base font-extrabold text-[#253835]">
                    {selectedNode.riskScore}/100
                  </div>
                </div>
                <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                  <div className="text-[10px] text-[#6c8582] font-bold">Alerts</div>
                  <div className="text-base font-extrabold text-[#253835]">
                    {selectedNode.alertCount}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <p className="text-xs text-[#6c8582]">Select any node in the graph to inspect.</p>
          )}

          {selectedNode && onInspectEntity && selectedNode.id !== 'External Attacker IP' && (
            <button
              type="button"
              onClick={() => onInspectEntity(selectedNode.id)}
              className="mt-4 w-full py-2 px-4 rounded-full bg-[#334d4a] hover:bg-[#253835] text-white text-xs font-bold border-none cursor-pointer flex items-center justify-center gap-1.5"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              <span>Open Entity Dossier</span>
            </button>
          )}
        </div>
      </div>
      )}
    </div>
  );
};
