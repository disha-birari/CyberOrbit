import React, { useEffect, useRef, useState } from 'react';
import { EntityDossierData, fetchEntityDossier } from '../lib/entityDossier';
import { supabase } from '../lib/supabase';

const dossierPreviewCache = new Map<string, EntityDossierData>();

export function clearIpHoverPreviewCache(): void {
  dossierPreviewCache.clear();
}

interface IpHoverPreviewProps {
  ip: string;
  onInspect?: (target: string) => void;
  className?: string;
}

export const IpHoverPreview: React.FC<IpHoverPreviewProps> = ({
  ip,
  onInspect,
  className = 'font-mono-code text-[11px] font-bold text-[#334d4a] hover:underline bg-transparent border-none p-0 cursor-pointer',
}) => {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<EntityDossierData | null>(() => dossierPreviewCache.get(ip) ?? null);
  const hoverTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current);
    };
  }, []);

  useEffect(() => {
    setData(dossierPreviewCache.get(ip) ?? null);
    setOpen(false);
    setLoading(false);
  }, [ip]);

  const handleMouseEnter = () => {
    if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current);
    hoverTimerRef.current = setTimeout(() => {
      if (!mountedRef.current) return;
      setOpen(true);
      const cached = dossierPreviewCache.get(ip);
      if (cached) {
        setData(cached);
        return;
      }
      setLoading(true);
      fetchEntityDossier({ client: supabase, target: ip })
        .then((res) => {
          dossierPreviewCache.set(ip, res);
          if (mountedRef.current) setData(res);
        })
        .catch(() => {})
        .finally(() => {
          if (mountedRef.current) setLoading(false);
        });
    }, 180);
  };

  const handleMouseLeave = () => {
    if (hoverTimerRef.current) {
      clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    setOpen(false);
  };

  return (
    <span
      className="relative inline-block"
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
    >
      {onInspect ? (
        <button
          type="button"
          data-testid="entity-ip-btn"
          onClick={(e) => {
            e.stopPropagation();
            onInspect(ip);
          }}
          className={className}
        >
          {ip}
        </button>
      ) : (
        <span className={className}>{ip}</span>
      )}

      {open && (
        <div
          role="tooltip"
          className="absolute left-0 top-full mt-1.5 z-50 w-72 bg-white rounded-2xl border border-[#d4deda] shadow-lg p-3.5 text-left text-[11px] text-[#253835]"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="flex items-center justify-between border-b border-[#edf2f0] pb-2 mb-2">
            <span className="font-mono-code font-extrabold text-[#253835]">{ip}</span>
            {data?.highestThreatScore !== null && data?.highestThreatScore !== undefined ? (
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-[#fde8e8] text-[#d94b4b]">
                Risk {data.highestThreatScore}
              </span>
            ) : (
              <span className="text-[10px] font-semibold text-[#6c8582]">IP History</span>
            )}
          </div>

          {loading && !data ? (
            <p className="text-[#6c8582] m-0">Loading IP history...</p>
          ) : data ? (
            <div className="space-y-2">
              <div className="grid grid-cols-3 gap-1.5 text-center bg-[#f7faf9] rounded-xl p-2 border border-[#e3ebe8]">
                <div>
                  <div className="text-[9px] font-bold uppercase text-[#6c8582]">Alerts</div>
                  <div className="font-bold text-[#253835]">{data.alerts.length}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold uppercase text-[#6c8582]">Flows</div>
                  <div className="font-bold text-[#253835]">{data.flowCount}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold uppercase text-[#6c8582]">Actions</div>
                  <div className="font-bold text-[#253835]">{data.responseActions.length}</div>
                </div>
              </div>

              {data.timeline.length === 0 ? (
                <p className="text-[#6c8582] m-0">No prior history recorded.</p>
              ) : (
                <div className="space-y-1">
                  {data.timeline.slice(0, 3).map((ev) => (
                    <div key={`${ev.kind}-${ev.id}`} className="truncate text-[10px] text-[#6c8582]">
                      <span className="font-bold text-[#334d4a]">{ev.kind}</span> · {ev.title}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <p className="text-[#6c8582] m-0">Hover to load IP history.</p>
          )}
        </div>
      )}
    </span>
  );
};
