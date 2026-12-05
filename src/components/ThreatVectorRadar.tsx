import React from 'react';
import { ThreatVector } from '../types';
import { ArrowRight, ShieldAlert, CheckCircle2, WifiOff, AlertTriangle } from 'lucide-react';
import { RealtimeConnectionState } from '../lib/realtimeStream';
import { useAuth } from '../context/AuthContext';

interface ThreatVectorRadarProps {
  vector: ThreatVector | null;
  onIsolateVector: () => void;
  loading?: boolean;
  connectionState?: RealtimeConnectionState;
  error?: string | null;
  stale?: boolean;
}

export const ThreatVectorRadar: React.FC<ThreatVectorRadarProps> = ({
  vector,
  onIsolateVector,
  loading = false,
  connectionState = 'connected',
  error = null,
  stale = false,
}) => {
  const { permissions } = useAuth();
  if (loading && !vector) {
    return (
      <div className="bg-[#334d4a] text-white rounded-2xl p-6 border border-[#253835] flex flex-col justify-center items-center h-full min-h-[260px] text-center">
        <p className="text-xs font-bold text-white/80 m-0">Loading threat vector telemetry...</p>
      </div>
    );
  }

  if (!vector && (connectionState === 'offline' || connectionState === 'error')) {
    return (
      <div className="bg-[#334d4a] text-white rounded-2xl p-6 border border-[#253835] flex flex-col justify-center items-center h-full min-h-[260px] text-center">
        {connectionState === 'offline' ? (
          <WifiOff className="w-7 h-7 text-[#d49b28] mb-2" aria-hidden="true" />
        ) : (
          <AlertTriangle className="w-7 h-7 text-[#d94b4b] mb-2" aria-hidden="true" />
        )}
        <p className="text-sm font-bold text-white m-0">
          {connectionState === 'offline' ? 'Threat Feed Offline' : 'Threat Feed Query Error'}
        </p>
        <p className="text-xs text-white/70 mt-1 m-0 max-w-xs">
          {error || 'Unable to retrieve primary threat indicator.'}
        </p>
      </div>
    );
  }

  if (!vector) {
    return (
      <div className="bg-[#334d4a] text-white rounded-2xl p-6 border border-[#253835] flex flex-col justify-center items-center h-full min-h-[260px] text-center">
        <CheckCircle2 className="w-7 h-7 text-[#2d9d78] mb-2" aria-hidden="true" />
        <p className="text-sm font-bold text-white m-0">No Active Threat Vectors</p>
        <p className="text-xs text-white/70 mt-1 m-0">
          Connected to Supabase. Zero records in public.threat_indicators.
        </p>
      </div>
    );
  }

  return (
    <div className="bg-[#334d4a] text-white rounded-2xl p-6 flex flex-col justify-between border border-[#253835] h-full">
      <div>
        <div className="text-[10px] font-bold tracking-widest text-[#d49b28] uppercase flex items-center justify-between">
          <span>Primary Threat Vector</span>
          <span>{stale ? 'STALE' : vector.isIsolated ? 'ISOLATED' : 'ACTIVE'}</span>
        </div>

        <div className="flex justify-between items-center my-4 gap-2">
          <div className="min-w-0">
            <small className="opacity-70 text-[10px] font-bold uppercase tracking-wider block">
              ORIGIN ({vector.originCode})
            </small>
            <h2 className="font-display text-lg font-extrabold m-0 text-white tracking-tight truncate">
              {vector.origin}
            </h2>
          </div>

          <ArrowRight className="w-4 h-4 text-[#d49b28] shrink-0" aria-hidden="true" />

          <div className="text-right min-w-0">
            <small className="opacity-70 text-[10px] font-bold uppercase tracking-wider block">
              TARGET ({vector.targetCode})
            </small>
            <h2 className="font-display text-lg font-extrabold m-0 text-white tracking-tight truncate">
              {vector.target}
            </h2>
          </div>
        </div>

        <div className="bg-white/10 rounded-xl p-3 border border-white/10 text-xs mb-3 flex items-center justify-between">
          <span className="text-white/75">Classification</span>
          <span className="font-bold text-[#d49b28]">
            {vector.isIsolated ? 'ISOLATED & REROUTED' : vector.attackType}
          </span>
        </div>
      </div>

      <div>
        <div className="flex justify-between text-xs my-1">
          <span className="text-white/75 font-semibold">Risk Score</span>
          <span className="text-[#d49b28] font-extrabold">{vector.riskLabel}</span>
        </div>

        <div
          role="progressbar"
          aria-valuenow={vector.isIsolated ? 8 : vector.riskScore}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label="Threat vector risk score"
          className="h-2 bg-white/15 rounded-full overflow-hidden my-2"
        >
          <div
            className={`h-full rounded-full transition-all duration-300 ${
              vector.isIsolated ? 'bg-[#2d9d78]' : 'bg-[#d49b28]'
            }`}
            style={{ width: vector.isIsolated ? '8%' : `${Math.min(100, Math.max(0, vector.riskScore))}%` }}
          />
        </div>

        <button
          id="isolateBtn"
          onClick={onIsolateVector}
          disabled={vector.isIsolated || !permissions.canApproveResponseActions}
          className={`w-full mt-2 py-2.5 px-4 rounded-full font-bold text-xs cursor-pointer transition-colors border-none flex items-center justify-center gap-2 disabled:opacity-60 disabled:cursor-not-allowed ${
            vector.isIsolated
              ? 'bg-[#2d9d78] text-white'
              : 'bg-[#d49b28] hover:bg-[#b8821a] text-white'
          }`}
        >
          {vector.isIsolated ? (
            <>
              <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
              <span>Vector Isolated</span>
            </>
          ) : (
            <>
              <ShieldAlert className="w-4 h-4" aria-hidden="true" />
              <span>Isolate Threat Vector</span>
            </>
          )}
        </button>
      </div>
    </div>
  );
};
