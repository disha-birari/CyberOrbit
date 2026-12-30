import React, { useState, useRef, useEffect } from 'react';
import { ChatMessage } from '../types';
import { Sparkles, Send, Loader2, ShieldAlert, Check, BookOpen } from 'lucide-react';
import { authorizedFetch } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';
import type { RealtimeConnectionState } from '../lib/realtimeStream';

interface OrbitCopilotCardProps {
  messages: ChatMessage[];
  onSendMessage: (text: string) => void;
  isLoading: boolean;
  connectionState?: RealtimeConnectionState;
}

export const OrbitCopilotCard: React.FC<OrbitCopilotCardProps> = ({
  messages,
  onSendMessage,
  isLoading,
  connectionState = 'loading',
}) => {
  const { permissions } = useAuth();
  const [inputText, setInputText] = useState('');
  const [queuedMsgIds, setQueuedMsgIds] = useState<Record<string, boolean>>({});
  const [seedStatus, setSeedStatus] = useState<string | null>(null);
  const [seedBusy, setSeedBusy] = useState(false);
  const chatLogRef = useRef<HTMLDivElement>(null);

  const handleQueueAction = async (msg: ChatMessage) => {
    if (!msg.recommendedAction) return;
    try {
      const res = await authorizedFetch('/api/response-actions/recommend', {
        method: 'POST',
        body: JSON.stringify(msg.recommendedAction),
      });
      if (res.ok) {
        setQueuedMsgIds((prev) => ({ ...prev, [msg.id]: true }));
      }
    } catch {
      // Non-fatal
    }
  };

  const handleSeedMitre = async () => {
    setSeedBusy(true);
    setSeedStatus(null);
    try {
      const res = await authorizedFetch('/api/knowledge/seed-mitre', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setSeedStatus(`Seeded ${data.seeded ?? 0} MITRE ATT&CK TTPs into pgvector RAG.`);
    } catch (err: any) {
      setSeedStatus(err?.message || 'MITRE KB seed unavailable.');
    } finally {
      setSeedBusy(false);
    }
  };

  useEffect(() => {
    if (chatLogRef.current) {
      chatLogRef.current.scrollTop = chatLogRef.current.scrollHeight;
    }
  }, [messages, isLoading]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputText.trim() || isLoading) return;
    onSendMessage(inputText.trim());
    setInputText('');
  };

  const quickPrompts = [
    'What is the priority item?',
    'Analyze gateway-01 SYN anomaly',
    'Generate WAF rule for HTTP Flood',
  ];

  return (
    <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs flex flex-col justify-between h-full min-h-[360px]">
      <div>
        <div className="flex justify-between items-center mb-4">
          <div>
            <div className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-[#d49b28]" />
              <span>Orbit AI Copilot</span>
            </div>
            <div className="text-xs text-[#6c8582] mt-0.5">
              Evidence-Grounded Tenant Assistant (Cites Event IDs)
            </div>
          </div>
          <div className="flex items-center gap-2">
            {permissions.canTriageAlerts && (
              <button
                onClick={() => void handleSeedMitre()}
                disabled={seedBusy}
                title="Seed MITRE ATT&CK TTPs into pgvector RAG"
                className="text-[10px] font-bold px-2.5 py-1 rounded-full bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] border border-[#d4deda] cursor-pointer flex items-center gap-1 disabled:opacity-50"
              >
                <BookOpen className="w-3 h-3 text-[#d49b28]" />
                <span>{seedBusy ? 'Seeding...' : 'Seed MITRE'}</span>
              </button>
            )}
            <span className="text-[11px] font-bold px-3 py-1 rounded-full bg-[#dce3e0] text-[#253835] flex items-center gap-1.5">
              <span
                className={`w-2 h-2 rounded-full ${
                  isLoading
                    ? 'bg-[#1976d2] animate-pulse'
                    : connectionState === 'connected'
                    ? 'bg-[#2d9d78]'
                    : connectionState === 'error'
                    ? 'bg-[#d94b4b]'
                    : 'bg-[#d49b28]'
                }`}
              />
              <span>
                {isLoading
                  ? 'ANALYZING'
                  : connectionState === 'connected'
                  ? 'READY'
                  : connectionState === 'error'
                  ? 'OFFLINE'
                  : connectionState === 'loading'
                  ? 'CONNECTING'
                  : 'DEGRADED'}
              </span>
            </span>
          </div>
        </div>
        {seedStatus && (
          <div className="mb-2 text-[11px] font-semibold text-[#334d4a] bg-[#f0f5f3] px-3 py-1.5 rounded-xl border border-[#d4deda]">
            {seedStatus}
          </div>
        )}

        {/* Chat Logs */}
        <div
          ref={chatLogRef}
          id="chatlog"
          className="flex flex-col gap-2.5 max-h-[220px] overflow-y-auto mb-3.5 pr-1"
        >
          {messages.map((msg) => (
            <div
              key={msg.id}
              className={`p-3 rounded-2xl text-[12.5px] leading-relaxed max-w-[90%] ${
                msg.sender === 'user'
                  ? 'bg-[#334d4a] text-white self-end rounded-br-none'
                  : 'bg-[#f0f5f3] text-[#253835] border border-[#d4deda] self-start rounded-bl-none'
              }`}
            >
              <small
                className={`block text-[10px] font-bold mb-1 ${
                  msg.sender === 'user' ? 'text-white/60' : 'text-[#6c8582]'
                }`}
              >
                {msg.sender === 'user' ? 'YOU' : 'ORBIT AI'}
              </small>
              <span>{msg.text}</span>
              {msg.sender === 'bot' && Array.isArray(msg.citedEventIds) && msg.citedEventIds.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  <span className="text-[10px] font-bold text-[#6c8582] mr-1">Cited Events:</span>
                  {msg.citedEventIds.map((id) => (
                    <span
                      key={id}
                      className="text-[10px] font-mono-code font-bold px-2 py-0.5 rounded-full bg-white border border-[#d4deda] text-[#334d4a]"
                    >
                      {id}
                    </span>
                  ))}
                </div>
              )}
              {msg.sender === 'bot' && msg.recommendedAction && permissions.canTriageAlerts && (
                <div className="mt-2 pt-2 border-t border-[#d4deda] flex items-center justify-between gap-2">
                  <span className="text-[10px] font-mono-code text-[#6c8582]">
                    {msg.recommendedAction.action} → {msg.recommendedAction.target}
                  </span>
                  <button
                    onClick={() => void handleQueueAction(msg)}
                    disabled={queuedMsgIds[msg.id]}
                    className="px-2.5 py-1 rounded-full bg-[#334d4a] text-white text-[10px] font-bold border-none cursor-pointer flex items-center gap-1 disabled:bg-[#2d9d78]"
                  >
                    {queuedMsgIds[msg.id] ? (
                      <>
                        <Check className="w-3 h-3" />
                        <span>Queued</span>
                      </>
                    ) : (
                      <>
                        <ShieldAlert className="w-3 h-3 text-[#d49b28]" />
                        <span>Queue Action</span>
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>
          ))}

          {isLoading && (
            <div className="bg-[#f0f5f3] text-[#253835] border border-[#d4deda] p-3 rounded-2xl rounded-bl-none self-start text-[12.5px] flex items-center gap-2">
              <Loader2 className="w-3.5 h-3.5 text-[#d49b28] animate-spin" />
              <span className="text-xs font-semibold text-[#6c8582]">
                Correlating telemetry logs with Gemini...
              </span>
            </div>
          )}
        </div>
      </div>

      <div>
        {/* Quick Prompts */}
        <div className="flex gap-1.5 overflow-x-auto pb-2 mb-2 no-scrollbar">
          {quickPrompts.map((prompt, idx) => (
            <button
              key={idx}
              onClick={() => onSendMessage(prompt)}
              className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] text-[11px] font-bold px-3 py-1 rounded-full whitespace-nowrap border border-[#d4deda] cursor-pointer transition-colors shrink-0"
            >
              {prompt}
            </button>
          ))}
        </div>

        {/* Form Input */}
        <form id="chatForm" onSubmit={handleSubmit} className="flex gap-2">
          <input
            id="chatInput"
            type="text"
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            placeholder="Ask Orbit a question..."
            className="flex-1 border border-[#d4deda] bg-[#e3e9e6]/40 px-4 py-2.5 rounded-full text-[12.5px] outline-none text-[#253835] placeholder-[#9cb1ae] focus:border-[#d49b28]"
          />
          <button
            type="submit"
            disabled={isLoading || !inputText.trim()}
            className="bg-[#d49b28] hover:bg-[#b8821a] text-white border-none py-2.5 px-5 rounded-full font-bold text-xs cursor-pointer transition-colors disabled:opacity-50 flex items-center justify-center"
          >
            <Send className="w-3.5 h-3.5" />
          </button>
        </form>
      </div>
    </div>
  );
};
