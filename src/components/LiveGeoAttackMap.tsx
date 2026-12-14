import React, { useMemo } from 'react';
import { Globe, Radio, ShieldAlert } from 'lucide-react';
import { AnomalyEvent } from '../types';

interface LiveGeoAttackMapProps {
  anomalies: AnomalyEvent[];
  onInspectEntity?: (target: string) => void;
}

interface MapNode {
  id: string;
  label: string;
  sublabel: string;
  x: number;
  y: number;
  severity: AnomalyEvent['severity'];
  asset: string;
}

const REGION_COORDS: Array<{ match: RegExp; x: number; y: number }> = [
  { match: /\b(US|NA|USA|NYC|SFO|IHN|VA)\b/i, x: 185, y: 110 },
  { match: /\b(BR|SA|GRU)\b/i, x: 265, y: 195 },
  { match: /\b(DE|FRA|UK|LON|EU|NL|AMS|FR|RU)\b/i, x: 430, y: 95 },
  { match: /\b(ZA|AF|NBO)\b/i, x: 450, y: 185 },
  { match: /\b(IN|BOM|BLR|DEL|AE|DXB)\b/i, x: 560, y: 135 },
  { match: /\b(SG|SGP|CN|JP|TYO|KR|HK|AP)\b/i, x: 645, y: 120 },
  { match: /\b(AU|SYD)\b/i, x: 675, y: 205 },
];

const HUB = { x: 470, y: 130, label: 'SOC Core Hub' };

function hashCoord(seed: string): { x: number; y: number } {
  let h = 0;
  for (let i = 0; i < seed.length; i += 1) {
    h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  }
  const x = 90 + (h % 600);
  const y = 65 + ((h >> 8) % 145);
  return { x, y };
}

export const LiveGeoAttackMap: React.FC<LiveGeoAttackMapProps> = ({
  anomalies,
  onInspectEntity,
}) => {
  const activeVectors = useMemo<MapNode[]>(() => {
    const seen = new Set<string>();
    const nodes: MapNode[] = [];
    for (const a of anomalies.slice(0, 20)) {
      if (!a.ip || seen.has(a.ip)) continue;
      seen.add(a.ip);
      const geo = a.geoOrigin || '';
      const matched = REGION_COORDS.find((r) => r.match.test(geo));
      const pos = matched ? { x: matched.x + ((nodes.length * 13) % 24) - 12, y: matched.y + ((nodes.length * 11) % 18) - 9 } : hashCoord(a.ip);
      nodes.push({
        id: a.id,
        label: a.ip,
        sublabel: a.geoOrigin && a.geoOrigin !== 'UNKNOWN' ? a.geoOrigin : a.asset,
        x: pos.x,
        y: pos.y,
        severity: a.severity,
        asset: a.asset,
      });
      if (nodes.length >= 8) break;
    }
    return nodes;
  }, [anomalies]);

  const sevColor = (sev: AnomalyEvent['severity']) => {
    switch (sev) {
      case 'CRITICAL':
        return '#ff5c5c';
      case 'HIGH':
        return '#f0b429';
      case 'MEDIUM':
        return '#4dabf7';
      default:
        return '#51cf66';
    }
  };

  return (
    <div className="bg-[#1b2e2b] text-white rounded-[32px] p-6 border border-[#2f4b46] shadow-md space-y-4">
      <div className="flex flex-wrap justify-between items-center gap-3">
        <div>
          <h3 className="font-display text-base font-extrabold text-white flex items-center gap-2 m-0">
            <Globe className="w-5 h-5 text-[#d49b28]" />
            <span>Live Threat Vector Geo-Arc Map</span>
          </h3>
          <p className="text-xs text-white/65 mt-0.5 m-0">
            Real-time ingress threat arcs mapped from active alert origins to protected SOC infrastructure.
          </p>
        </div>

        <div className="flex items-center gap-2 text-[11px] font-bold">
          <span className="px-3 py-1 rounded-full bg-white/10 border border-white/15 flex items-center gap-1.5">
            <Radio className="w-3.5 h-3.5 text-[#51cf66] animate-pulse" />
            <span>{activeVectors.length} Active Origin(s)</span>
          </span>
        </div>
      </div>

      <div className="relative rounded-2xl overflow-hidden bg-[#132220] border border-[#2c4540] p-2">
        <svg viewBox="0 0 780 250" className="w-full h-[230px]">
          {/* Subtle Command Grid */}
          <defs>
            <pattern id="cyber-grid" width="30" height="30" patternUnits="userSpaceOnUse">
              <path d="M 30 0 L 0 0 0 30" fill="none" stroke="rgba(255,255,255,0.05)" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="780" height="250" fill="url(#cyber-grid)" />

          {/* Simplified World Continent Silhouettes */}
          <path d="M90,70 L215,65 L235,120 L180,145 L125,130 Z" fill="rgba(255,255,255,0.06)" />
          <path d="M225,155 L285,165 L270,225 L235,215 Z" fill="rgba(255,255,255,0.06)" />
          <path d="M380,65 L490,60 L505,115 L390,120 Z" fill="rgba(255,255,255,0.06)" />
          <path d="M405,130 L480,135 L465,215 L410,195 Z" fill="rgba(255,255,255,0.06)" />
          <path d="M510,70 L685,75 L665,155 L535,150 Z" fill="rgba(255,255,255,0.06)" />
          <path d="M625,180 L705,185 L690,225 L630,220 Z" fill="rgba(255,255,255,0.06)" />

          {/* Attack Arcs */}
          {activeVectors.map((v) => {
            const color = sevColor(v.severity);
            const cx = (v.x + HUB.x) / 2;
            const cy = Math.min(v.y, HUB.y) - 42;
            return (
              <g key={v.id}>
                <path
                  d={`M ${v.x} ${v.y} Q ${cx} ${cy} ${HUB.x} ${HUB.y}`}
                  fill="none"
                  stroke={color}
                  strokeWidth="1.8"
                  strokeDasharray="5 4"
                  opacity="0.85"
                />
                <circle cx={v.x} cy={v.y} r="7" fill={color} opacity="0.22" />
                <circle
                  cx={v.x}
                  cy={v.y}
                  r="4"
                  fill={color}
                  className="cursor-pointer"
                  onClick={() => onInspectEntity?.(v.label)}
                />
                <text
                  x={v.x}
                  y={v.y - 10}
                  textAnchor="middle"
                  className="fill-white/85 text-[9px] font-mono-code font-bold cursor-pointer"
                  onClick={() => onInspectEntity?.(v.label)}
                >
                  {v.label}
                </text>
              </g>
            );
          })}

          {/* Protected SOC Hub */}
          <circle cx={HUB.x} cy={HUB.y} r="14" fill="#2d9d78" opacity="0.2" />
          <circle cx={HUB.x} cy={HUB.y} r="6" fill="#51cf66" stroke="#ffffff" strokeWidth="1.5" />
          <text
            x={HUB.x}
            y={HUB.y + 18}
            textAnchor="middle"
            className="fill-[#86efac] text-[9px] font-bold"
          >
            {HUB.label}
          </text>
        </svg>

        {activeVectors.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
            <div className="bg-[#1b2e2b]/90 border border-white/15 px-4 py-2 rounded-full text-xs font-bold text-white/80 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-[#51cf66]" />
              <span>Monitoring — No Active Threat Vectors</span>
            </div>
          </div>
        )}
      </div>

      {activeVectors.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {activeVectors.map((v) => (
            <button
              key={v.id}
              type="button"
              onClick={() => onInspectEntity?.(v.label)}
              className="px-3 py-1 rounded-full bg-white/10 hover:bg-white/20 border border-white/15 text-[11px] font-mono-code text-white cursor-pointer flex items-center gap-1.5"
            >
              <span
                className="w-2 h-2 rounded-full"
                style={{ backgroundColor: sevColor(v.severity) }}
              />
              <span>{v.label}</span>
              <span className="text-white/60">({v.sublabel})</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
};
