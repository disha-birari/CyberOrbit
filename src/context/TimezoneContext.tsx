import React, { createContext, useContext, useState } from 'react';

export type TimezoneMode = 'local' | 'utc';

const STORAGE_KEY = 'cyberorbit_tz_mode';

export function formatTimestampWithMode(
  rawTs: string | number | Date | null | undefined,
  mode: TimezoneMode,
  includeDate: boolean = true
): string {
  if (!rawTs) return '—';
  const d = rawTs instanceof Date ? rawTs : new Date(rawTs);
  if (!Number.isFinite(d.getTime())) return String(rawTs);

  if (mode === 'utc') {
    const iso = d.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
    if (!includeDate) return `${iso.slice(11, 19)} UTC`;
    return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
  }

  const timeStr = d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
  if (!includeDate) return timeStr;
  return `${d.toLocaleDateString()} ${timeStr}`;
}

interface TimezoneContextValue {
  timezoneMode: TimezoneMode;
  setTimezoneMode: (mode: TimezoneMode) => void;
  toggleTimezoneMode: () => void;
  formatTimestamp: (rawTs: string | number | Date | null | undefined, includeDate?: boolean) => string;
}

const defaultValue: TimezoneContextValue = {
  timezoneMode: 'local',
  setTimezoneMode: () => {},
  toggleTimezoneMode: () => {},
  formatTimestamp: (rawTs, includeDate = true) => formatTimestampWithMode(rawTs, 'local', includeDate),
};

const TimezoneContext = createContext<TimezoneContextValue>(defaultValue);

export const TimezoneProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [timezoneMode, setTimezoneModeState] = useState<TimezoneMode>(() => {
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        const saved = window.localStorage.getItem(STORAGE_KEY);
        if (saved === 'utc' || saved === 'local') return saved;
      }
    } catch {
      // Ignore storage errors
    }
    return 'local';
  });

  const setTimezoneMode = (mode: TimezoneMode) => {
    setTimezoneModeState(mode);
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.setItem(STORAGE_KEY, mode);
      }
    } catch {
      // Ignore storage errors
    }
  };

  const toggleTimezoneMode = () => {
    setTimezoneMode(timezoneMode === 'local' ? 'utc' : 'local');
  };

  const formatTimestamp = (rawTs: string | number | Date | null | undefined, includeDate: boolean = true) =>
    formatTimestampWithMode(rawTs, timezoneMode, includeDate);

  return (
    <TimezoneContext.Provider
      value={{ timezoneMode, setTimezoneMode, toggleTimezoneMode, formatTimestamp }}
    >
      {children}
    </TimezoneContext.Provider>
  );
};

export function useTimezone(): TimezoneContextValue {
  return useContext(TimezoneContext);
}
